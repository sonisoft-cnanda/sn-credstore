import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomUUID } from 'node:crypto';
import { readdir } from 'node:fs/promises';
import { dirname, basename, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { ICredentialStore } from '../store/ICredentialStore.js';
import { Creds, KeyStore, OAuthCred, parseKeyStore, serializeKeyStore, isInRefreshWindow } from '../types.js';
import { blockingProblems, describeProblems, findCredentialProblems, findCredsProblems, isPlausibleExpiresAtSeconds } from '../validate.js';
import { assertRemovalDefault, mergeKeyStores, RemovalDefaultConflictError } from './merge.js';
import { acquireLock } from '../lock/FileLock.js';
import { assertUnshadowedAlias, lockPathFor } from '../config.js';
import { logger } from '../logger.js';
import { CredentialConflictError, CredentialStoreError, ReadOnlyStoreError, StoreCorruptError, StoreUnavailableError } from '../errors.js';
import { CredentialChange, copyChanges, copyKeyStore, copyLoginChange, sameCreds } from './transfer.js';
import { writeFileAtomic, readFileVersioned, deleteFileIfExists } from '../store/atomicFile.js';

interface Operation {
    active: boolean;
    locked: boolean;
    removal: boolean;
    base: KeyStore | null;
    failure?: unknown;
}

interface PendingUpdate {
    version: 1;
    base: KeyStore | null;
    incoming: KeyStore;
    allowRemovals: boolean;
    refresh?: boolean;
}

type Tokens = Pick<OAuthCred, 'access_token' | 'expires_at' | 'token_type'> & Partial<Pick<OAuthCred, 'refresh_token'>>;
const fingerprint = (creds: OAuthCred): string => createHash('sha256')
    .update(JSON.stringify([creds.instanceUrl, creds.access_token, creds.refresh_token, creds.expires_at, creds.token_type]))
    .digest('hex');

export interface VaultOptions {
    blobPath: string;
    lockTimeoutMs?: number;
}

function selectDefaultAlias(store: KeyStore, clientAlias?: string): string | undefined {
    const defaults = Object.keys(store).filter(alias => store[alias]!.isDefault === true);
    if (defaults.length > 1) throw new StoreCorruptError('Multiple stored aliases are marked as default.', 'Use auth --use to select the default alias.');
    const alias = defaults[0];
    if (alias !== undefined && clientAlias !== undefined) assertUnshadowedAlias(alias, clientAlias);
    return alias;
}

function selectStoredCredential(store: KeyStore, alias: string | undefined, clientAlias?: string): { alias: string; creds: Creds } {
    const selected = alias ?? selectDefaultAlias(store, clientAlias);
    if (!selected || !Object.hasOwn(store, selected)) {
        throw new CredentialStoreError('AUTH_ALIAS_NOT_FOUND', alias === undefined ? 'No default credential alias is configured.' : 'The requested credential alias was not found.',
            'Run auth --list to see the stored aliases or auth --add to sign in.');
    }
    const { creds } = store[selected]!;
    if (blockingProblems(findCredsProblems(selected, creds)).length || typeof creds.instanceUrl !== 'string' || !creds.instanceUrl.trim() ||
        (creds.type === 'oauth' && (!isPlausibleExpiresAtSeconds(creds.expires_at) || typeof creds.token_type !== 'string' || !/^bearer$/i.test(creds.token_type)))) {
        throw new StoreCorruptError('The selected alias contains an invalid credential.', 'Sign in again for the selected alias.');
    }
    if (creds.type === 'oauth' && (typeof creds.refresh_token !== 'string' || !creds.refresh_token.trim())) {
        throw new CredentialStoreError('AUTH_INVALID_GRANT', 'The selected OAuth alias has no refresh token.', 'Sign in again for the selected alias.');
    }
    return { alias: selected, creds };
}

export class CredentialVault {
    private readonly lockPath: string;
    private readonly operations = new AsyncLocalStorage<Operation>();
    private readonly observed = new Map<string, Set<string>>();
    private lastReadStore: KeyStore | null = null;

    constructor(private readonly store: ICredentialStore, private readonly options: VaultOptions) {
        this.lockPath = lockPathFor(options.blobPath);
    }

    private operation(): Operation | undefined {
        const operation = this.operations.getStore();
        return operation?.active ? operation : undefined;
    }

    /** True only while a reviewed SDK mutation wrapper owns the transaction. */
    isTransactionActive(): boolean {
        return this.operation()?.locked === true;
    }

    private remember(store: KeyStore): void {
        for (const [alias, entry] of Object.entries(store)) {
            if (entry.creds.type !== 'oauth') continue;
            const key = fingerprint(entry.creds);
            const aliases = this.observed.get(key) ?? new Set<string>();
            aliases.add(alias);
            this.observed.delete(key);
            this.observed.set(key, aliases);
        }
        while (this.observed.size > 4096) this.observed.delete(this.observed.keys().next().value!);
    }

    private async readStore(): Promise<{ store: KeyStore; blob: string | null; version: string | null }> {
        const { blob, version } = await this.store.read();
        if (blob === null) return { store: {}, blob, version };
        const store = parseKeyStore(blob);
        if (store === null) {
            await writeFileAtomic(`${this.options.blobPath}.corrupt.${randomUUID()}`, blob).catch(() => {});
            throw new StoreCorruptError('Credential store is not a valid keystore.', 'Preserve the store and inspect it with sn-credstore doctor.');
        }
        return { store, blob, version };
    }

    /** Read credentials without arming a speculative refresh lease; null means empty only. */
    async getPassword(): Promise<string | null> {
        await this.absorbPendingSidecars();
        const { store, blob } = await this.readStore();
        const problems = findCredentialProblems(store);
        if (problems.length) logger.warn(`credential store has field problems:\n${describeProblems(problems)}`);
        this.remember(store);
        this.lastReadStore = blob === null ? null : store;
        const operation = this.operation();
        if (operation) operation.base = this.lastReadStore;
        return blob;
    }

    private async readTransferStore(): Promise<{ store: KeyStore; version: string | null }> {
        const { blob, version } = await this.store.read();
        let parsed: unknown = {};
        if (blob !== null) {
            try { parsed = JSON.parse(blob); }
            catch { throw new StoreCorruptError('Invalid credential store JSON.', 'Preserve the store and inspect it with sn-credstore doctor.'); }
        }
        return { store: copyKeyStore(parsed), version };
    }

    /** Return a strictly validated, independent copy containing secrets under the vault lock. */
    async readCredentialSnapshot(): Promise<KeyStore> {
        return this.withTransferTransaction(async () => (await this.readTransferStore()).store, 'credential-snapshot');
    }

    /** Recover pending writes and capture the selected credential before sign-in. */
    async readCredentialForLogin(alias: string): Promise<Creds | null> {
        return this.withTransaction(async () => {
            const { store } = await this.readStore();
            return Object.hasOwn(store, alias) ? store[alias]!.creds : null;
        }, 'login-snapshot');
    }

    /** Resolve the effective vault default without fetching or returning its credentials. */
    async resolveDefaultAlias(clientAlias?: string): Promise<string | undefined> {
        await this.absorbPendingSidecars();
        return selectDefaultAlias((await this.readStore()).store, clientAlias);
    }

    /** Resolve a native alias and serialize only the OAuth refresh against other vault writers. */
    async resolveCredential(alias: string | undefined, clientAlias: string | undefined, refresh: (credential: OAuthCred) => Promise<OAuthCred>): Promise<Creds> {
        await this.absorbPendingSidecars();
        const { alias: selected, creds: previous } = selectStoredCredential((await this.readStore()).store, alias, clientAlias);
        if (previous.type !== 'oauth' || !isInRefreshWindow(previous)) return previous;

        return this.withTransaction(async () => {
            const { store } = await this.readStore();
            const { creds } = selectStoredCredential(store, selected);
            if (creds.type !== 'oauth' || creds.instanceUrl !== previous.instanceUrl) throw new CredentialConflictError([selected]);
            if (!isInRefreshWindow(creds)) return creds;

            // A concurrent resolution may already have renewed even a short-lived token.
            const now = Math.floor(Date.now() / 1000);
            if (creds.expires_at > now && fingerprint(creds) !== fingerprint(previous)) return creds;

            this.assertRefreshCanPersist(store);
            const renewed = await refresh(creds);
            await this.persistRefresh(store, creds, renewed);
            return renewed;
        }, 'oauth-refresh');
    }

    private async withTransferTransaction<T>(fn: () => Promise<T>, op: string): Promise<T> {
        return this.runTransaction(async () => {
            if ((await this.pendingSidecars()).length > 0) {
                throw new StoreUnavailableError('Pending credential recovery is required before credential transfer.', 'Resolve credentials through the SDK to recover pending writes, then retry the transfer.');
            }
            return fn();
        }, op, false, false);
    }

    private async writeVerifiedStore(store: KeyStore, version: string | null, login = false): Promise<KeyStore> {
        await this.store.write(serializeKeyStore(store), version);
        let verified: KeyStore;
        try {
            verified = (await (login ? this.readStore() : this.readTransferStore())).store;
            if (JSON.stringify(verified) !== JSON.stringify(store)) throw new Error('Verification mismatch');
        } catch {
            if (login) {
                throw new StoreUnavailableError('Credential login may have committed but could not be verified.', 'Inspect the selected alias before signing in again.');
            }
            throw new StoreUnavailableError('Credential transfer may have committed but could not be verified.', 'Read a fresh credential snapshot and inspect the intended replacements before retrying.');
        }
        this.lastReadStore = verified;
        this.operation()!.base = verified;
        this.remember(verified);
        return verified;
    }

    /** Atomically replace exact expected credentials, preserving alias metadata and unrelated entries. */
    async applyCredentialChanges(changes: readonly CredentialChange[]): Promise<void> {
        const requested = copyChanges(changes);
        await this.withTransferTransaction(() => this.replaceCredentials(requested), 'credential-transfer');
    }

    /** Recover updates made during sign-in, then compare, replace and select the alias under one lock. */
    async saveCredentialForLogin(change: CredentialChange): Promise<void> {
        const { alias, expected, creds } = copyLoginChange(change);
        assertUnshadowedAlias(alias);
        await this.withTransaction(async () => {
            const { store, version } = await this.readStore();
            const current = Object.hasOwn(store, alias) ? store[alias]!.creds : null;
            if (!isDeepStrictEqual(current, expected, { skipPrototype: true })) throw new CredentialConflictError([alias]);
            assertUnshadowedAlias(alias);
            for (const entry of Object.values(store)) {
                if (entry.isDefault) entry.isDefault = false;
            }
            store[alias] = { alias, isDefault: true, creds };
            await this.writeVerifiedStore(store, version, true);
        }, 'login-commit');
    }

    private async replaceCredentials(requested: readonly CredentialChange[]): Promise<void> {
        const { store, version } = await this.readTransferStore();
        if (requested.length === 0) return;
        const conflicts = requested.filter(change => {
            const current = Object.hasOwn(store, change.alias) ? store[change.alias] : undefined;
            return change.expected === null ? current !== undefined : !current || !sameCreds(current.creds, change.expected);
        }).map(change => change.alias);
        if (conflicts.length) throw new CredentialConflictError(conflicts);
        for (const change of requested) {
            const entry = store[change.alias];
            store[change.alias] = { alias: change.alias, isDefault: entry?.isDefault ?? false, creds: change.creds };
        }
        await this.writeVerifiedStore(store, version);
    }

    /** Import a validated snapshot in one write; the first import adopts a default. Returns secrets. */
    async importCredentialSnapshot(source: KeyStore, overwrite = false): Promise<{ imported: number; skipped: string[]; verified: KeyStore }> {
        const incoming = copyKeyStore(source);
        return this.withTransferTransaction(async () => {
            const { store, version } = await this.readTransferStore();
            const empty = Object.keys(store).length === 0;
            const aliases = Object.keys(incoming);
            const skipped = aliases.filter(alias => Object.hasOwn(store, alias) && !overwrite);
            const selected = aliases.filter(alias => !Object.hasOwn(store, alias) || overwrite);
            const preferred = empty ? aliases.find(alias => incoming[alias]!.isDefault) ?? aliases[0] : undefined;
            for (const alias of selected) {
                const isDefault = empty ? alias === preferred : store[alias]?.isDefault ?? false;
                if (isDefault) assertUnshadowedAlias(alias);
                store[alias] = { alias, isDefault, creds: incoming[alias]!.creds };
            }
            const verified = selected.length > 0 ? await this.writeVerifiedStore(store, version) : store;
            return { imported: selected.length, skipped, verified };
        }, 'import');
    }

    /**
     * Run a complete mutation under one lock, with a baseline isolated from sibling calls.
     * `recoverPending: false` skips absorbing pending updates first; only a caller about
     * to delete everything (which discards them too) should pass it.
     */
    async withTransaction<T>(fn: () => Promise<T>, op = 'write', removal = false, recoverPending = true): Promise<T> {
        return this.runTransaction(fn, op, removal, recoverPending);
    }

    private async runTransaction<T>(fn: () => Promise<T>, op: string, removal: boolean, recoverPending: boolean): Promise<T> {
        const existing = this.operation();
        if (existing?.locked) return fn();
        const lock = await acquireLock(this.lockPath, { timeoutMs: this.options.lockTimeoutMs, op });
        const operation: Operation = { active: true, locked: true, removal, base: null };
        try {
            return await this.operations.run(operation, async () => {
                if (recoverPending) await this.absorbPendingSidecars();
                const result = await fn();
                if (operation.failure) throw operation.failure;
                return result;
            });
        } finally {
            operation.active = false;
            await lock.release();
        }
    }

    /** Persist SDK-issued rotation before releasing its lock, then update the SDK's credential object. */
    async refreshCredentials(creds: OAuthCred, refresh: (current: OAuthCred) => Promise<Tokens | undefined>): Promise<void> {
        if (!isInRefreshWindow(creds)) return;
        const aliases = this.observed.get(fingerprint(creds));
        if (!aliases?.size) {
            throw new StoreUnavailableError('Cannot associate this refresh with a stored alias.', 'Resolve credentials again through the SDK before refreshing.');
        }
        await this.withTransaction(async () => {
            const { store } = await this.readStore();
            const candidates = [...aliases].map(alias => store[alias]).filter(entry => entry?.creds.type === 'oauth' && entry.creds.instanceUrl === creds.instanceUrl);
            const current = candidates[0]?.creds;
            if (!current || current.type !== 'oauth' || candidates.some(entry => entry && entry.creds.type === 'oauth' && fingerprint(entry.creds) !== fingerprint(current))) {
                throw new StoreUnavailableError('Stored alias changed or became ambiguous before refresh.', 'Resolve the selected alias again.');
            }
            this.assertRefreshCanPersist(store);
            const tokens = await refresh({ ...current });
            const renewed: OAuthCred = { ...current, ...tokens, refresh_token: tokens?.refresh_token ?? current.refresh_token };
            if (renewed.expires_at <= Math.floor(Date.now() / 1000)) {
                throw new StoreUnavailableError('SDK returned expired credentials after refresh.', 'Check instance connectivity and retry.');
            }
            if (tokens) await this.persistRefresh(store, current, renewed);
            // The reviewed SDK returns this same object when refreshAccessToken
            // returns undefined. Suppress its later, unlocked read-modify-write:
            // both the rotated token and alias metadata are already durable here.
            Object.assign(creds, renewed);
        }, 'oauth-refresh');
    }

    private assertRefreshCanPersist(store: KeyStore): void {
        if (!this.store.writable) throw new ReadOnlyStoreError('Cannot refresh credentials in a read-only store.',
            'Use a writable credential store before refreshing.');
        const [problem] = blockingProblems(findCredentialProblems(store));
        if (problem) {
            throw new StoreCorruptError(`Cannot refresh credentials because alias ${JSON.stringify(problem.alias)} has an invalid ${problem.field} field.`,
                'Sign in again for the affected alias, then retry.');
        }
    }

    private async persistRefresh(store: KeyStore, current: OAuthCred, renewed: OAuthCred): Promise<void> {
        const updated: KeyStore = { ...store };
        const original = fingerprint(current);
        const { access_token, refresh_token, expires_at, token_type } = renewed;
        for (const [alias, entry] of Object.entries(store)) {
            if (entry.creds.type === 'oauth' && fingerprint(entry.creds) === original) {
                updated[alias] = { ...entry, creds: { ...entry.creds, access_token, refresh_token, expires_at, token_type } };
            }
        }
        const operation = this.operation()!;
        operation.base = store;
        await this.writeUpdate(serializeKeyStore(updated), true);
        if (operation.failure) throw operation.failure;
        this.remember(updated);
    }

    /** Preserve valid SDK updates in an emergency sidecar if normal persistence fails. Never throws. */
    async setPassword(blob: string): Promise<void> {
        await this.writeUpdate(blob, false);
    }

    private async writeUpdate(blob: string, refresh: boolean): Promise<void> {
        const incoming = parseKeyStore(blob);
        const blocking = incoming === null ? [] : blockingProblems(findCredentialProblems(incoming));
        if (incoming === null || blocking.length > 0) {
            const error = new StoreCorruptError('Refusing malformed credential update.', 'Inspect the caller and run sn-credstore doctor.');
            const operation = this.operation();
            if (operation) operation.failure = error;
            logger.error(error.message);
            return;
        }
        try {
            await this.persist(incoming, refresh);
        } catch (error: unknown) {
            if (error instanceof RemovalDefaultConflictError) {
                const operation = this.operation();
                if (operation) operation.failure = error;
                else logger.error(error.message);
                return;
            }
            try {
                await this.writePendingSidecar(incoming, refresh);
            } catch {
                const operation = this.operation();
                if (operation) operation.failure = new StoreUnavailableError('Credential update and emergency recovery write both failed.', 'Restore writable credential storage before retrying.');
                logger.error('Could not persist credential update or its emergency sidecar.');
            }
            logger.error('Credential store write failed; a pending update is retained when recovery storage is writable.');
        }
    }

    /**
     * Whether anything is stored, without parsing or locking.
     *
     * Backs the 4.14+ SDK's `credentialStore.hasStoredData()`, which gates
     * `auth --delete all`. That command is the recovery path for an unreadable
     * store, so this must answer even when the blob would fail validation — hence
     * the raw store and no keystore parse. A pending sidecar counts as data: it is a
     * write that has not landed yet.
     *
     * A store that cannot be read at all (systemd-creds refusing to decrypt after a
     * machine change, a corrupt file) also answers `true`, as the SDK's own check
     * does for an unreadable key: something is there, and `false` would turn the
     * recovery command into a silent no-op. The deletion that follows reports any
     * real backend failure itself.
     */
    async hasStoredData(): Promise<boolean> {
        try {
            const { blob } = await this.store.read();
            if (blob !== null) return true;
        } catch (error: unknown) {
            logger.debug(`hasStoredData: store unreadable (${(error as Error).message}); reporting data present`);
            return true;
        }
        return (await this.pendingSidecars()).length > 0;
    }

    /**
     * Delete the complete store under the same lock used by refresh and writes.
     *
     * Pending updates go with it: they are writes that never landed, and one left
     * behind would be absorbed back on the next read. They are deleted rather than
     * absorbed first, because absorbing reads the main blob — and deleting
     * everything is the recovery path for a blob that cannot be read.
     *
     * They go FIRST. A process that dies after removing the blob but before the
     * updates would leave one to be replayed onto an empty store, resurrecting
     * part of it; dying the other way round leaves the whole store as it was.
     */
    async deletePassword(): Promise<boolean> {
        return this.runTransaction(async () => {
            const dir = dirname(this.options.blobPath);
            for (const entry of await this.pendingSidecars()) await deleteFileIfExists(join(dir, entry));
            const removed = await this.store.delete();
            this.lastReadStore = null;
            return removed;
        }, 'delete', true, false);
    }

    /** Authorize deletions only within this asynchronous operation. */
    async withRemovalIntent<T>(fn: () => Promise<T>): Promise<T> {
        const existing = this.operation();
        const operation: Operation = { active: true, locked: existing?.locked ?? false, removal: true, base: existing?.base ?? this.lastReadStore };
        try { return await this.operations.run(operation, fn); }
        finally { operation.active = false; }
    }

    /** Kept for callers predating operation-scoped locking; reads no longer hold leases. */
    async abandonLease(): Promise<void> {}

    private async persist(incoming: KeyStore, refresh: boolean): Promise<void> {
        const base = this.operation()?.base ?? this.lastReadStore;
        const removal = this.operation()?.removal ?? false;
        const write = async (): Promise<void> => {
            for (let attempt = 0; ; attempt++) {
                const { store: current, version } = await this.readStore();
                const { merged, protectedAliases } = mergeKeyStores(base ?? current, incoming, current, { allowRemovals: removal, refresh });
                if (removal) assertRemovalDefault(merged);
                if (protectedAliases.length) logger.warn(`preserved ${protectedAliases.length} aliases absent from this update`);
                try { await this.store.write(serializeKeyStore(merged), version); }
                catch (error: unknown) {
                    if (attempt === 2) throw error;
                    continue;
                }
                this.lastReadStore = merged;
                const operation = this.operation();
                if (operation) operation.base = merged;
                return;
            }
        };
        if (this.operation()?.locked) await write();
        else await this.withTransaction(write);
    }

    private async writePendingSidecar(incoming: KeyStore, refresh: boolean): Promise<void> {
        const path = `${this.options.blobPath}.pending-${Date.now()}-${randomUUID()}`;
        const operation = this.operation();
        const pending: PendingUpdate = { version: 1, incoming, base: operation?.base ?? this.lastReadStore,
            allowRemovals: operation?.removal ?? false, refresh: refresh || undefined };
        await writeFileAtomic(path, JSON.stringify(pending));
        logger.error(`Credential update preserved in ${path}; the next successful read will recover it.`);
    }

    private async pendingSidecars(): Promise<string[]> {
        const dir = dirname(this.options.blobPath);
        const prefix = `${basename(this.options.blobPath)}.pending-`;
        return readdir(dir).then(names => names.filter(name => name.startsWith(prefix)).sort(), error => {
            if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
            throw error;
        });
    }

    private async absorbPendingSidecars(): Promise<void> {
        const dir = dirname(this.options.blobPath);
        const entries = await this.pendingSidecars();
        if (!entries.length) return;
        if (!this.operation()?.locked) {
            await this.withTransaction(async () => {}, 'recover');
            return;
        }
        for (const entry of entries) {
            const path = join(dir, entry);
            const { content } = await readFileVersioned(path);
            if (content === null) continue;
            let value: unknown;
            try { value = JSON.parse(content); }
            catch { throw new StoreCorruptError('Malformed pending credential update.', 'Inspect pending updates with the credential clients stopped.'); }
            const envelope = value as Partial<PendingUpdate> | null;
            const wrapped = envelope?.version === 1 && envelope.incoming !== undefined;
            const pending = wrapped ? parseKeyStore(JSON.stringify(envelope.incoming)) : parseKeyStore(content);
            const base = wrapped && envelope.base !== null ? parseKeyStore(JSON.stringify(envelope.base)) : null;
            if (pending === null || blockingProblems(findCredentialProblems(pending)).length > 0) {
                throw new StoreCorruptError('Malformed pending credential update.', 'Inspect pending updates with the credential clients stopped.');
            }
            const { store: current, version } = await this.readStore();
            if (wrapped && envelope.base !== null && base === null) {
                throw new StoreCorruptError('Malformed pending credential baseline.', 'Inspect pending updates with the credential clients stopped.');
            }
            const { merged } = mergeKeyStores(base ?? current, pending, current, {
                allowRemovals: wrapped && envelope.allowRemovals === true,
                refresh: base !== null && wrapped && envelope.refresh === true,
            });
            await this.store.write(serializeKeyStore(merged), version);
            await deleteFileIfExists(path);
        }
    }
}
