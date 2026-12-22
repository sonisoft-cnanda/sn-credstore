/**
 * Programmatic facade over the store and vault.
 *
 * Exists so that two front-ends — `sn-credstore` and `nex auth` — share one
 * implementation instead of each reaching for the vault directly and drifting.
 * Everything here returns data; nothing prints. Rendering belongs to the caller,
 * because oclif wants structured output and the zero-dep CLI wants plain text.
 *
 * `listAliases` returns metadata only. Credential transfer explicitly returns
 * secrets; callers must keep snapshots out of logs and persist them securely.
 */
import { ResolvedConfig, assertUnshadowedAlias, loadConfig } from './config.js';
import { createStore } from './store/StoreFactory.js';
import { CredentialVault } from './vault/CredentialVault.js';
import { Creds, KeyStore, parseKeyStore, serializeKeyStore } from './types.js';
import { assertRemovalDefault, normalizeDefaults } from './vault/merge.js';
import { clientConfig, refreshStoredOAuth, resolveClientOAuth } from './oauth/providers.js';
import { StoreCorruptError } from './errors.js';
import type { CredentialChange } from './vault/transfer.js';
export type { CredentialChange } from './vault/transfer.js';

/** Per-alias metadata, with every secret field omitted rather than masked. */
export interface AliasInfo {
    alias: string;
    isDefault: boolean;
    type: 'basic' | 'oauth';
    instanceUrl: string;
    /** basic only */
    username?: string;
    /** oauth only — UNIX seconds, matching the SDK's own units. */
    expiresAt?: number;
    /** oauth only. Expired is normal: the next use refreshes it. */
    expired?: boolean;
}

export interface StoreSummary {
    /** Backend id: 'file' | 'systemd-creds' | 'keyring'. */
    store: string;
    /** Human-readable backend description, including the encryption state. */
    description: string;
    path: string;
    aliases: AliasInfo[];
}

export function vaultFor(config: ResolvedConfig): CredentialVault {
    return new CredentialVault(createStore(config), {
        blobPath: config.blobPath,
        lockTimeoutMs: config.lockTimeoutMs,
    });
}

/** Resolve fresh credentials for an explicit alias or the native vault default. Contains secrets. */
export async function resolveCredential(alias?: string): Promise<Creds> {
    const clientAlias = process.env.SN_CRED_STORE_CLIENT_ALIAS;
    if (alias !== undefined && alias === clientAlias) return resolveClientOAuth(clientConfig()!);
    return vaultFor(loadConfig()).resolveCredential(alias, clientAlias, refreshStoredOAuth);
}

/** Return the native vault's default alias without attempting any OAuth grant. */
export async function resolveDefaultAlias(config: ResolvedConfig = loadConfig()): Promise<string | undefined> {
    return vaultFor(config).resolveDefaultAlias(process.env.SN_CRED_STORE_CLIENT_ALIAS);
}

/** Describe the environment-configured identity without accessing the vault or secret file. */
export function getClientCredentialAlias(): AliasInfo | undefined {
    const client = clientConfig();
    if (client) return { alias: client.alias, instanceUrl: client.origin, type: 'oauth', isDefault: false };
    return undefined;
}

function toAliasInfo(store: KeyStore): AliasInfo[] {
    return Object.keys(store)
        .sort()
        .map((alias) => {
            const entry = store[alias]!;
            const creds = entry.creds;
            const base = {
                alias,
                isDefault: entry.isDefault,
                type: creds.type,
                instanceUrl: creds.instanceUrl,
            };
            return creds.type === 'basic'
                ? { ...base, username: creds.username }
                : {
                      ...base,
                      expiresAt: creds.expires_at,
                      // expires_at is SECONDS. Comparing it to Date.now()
                      // directly would report every token as expired.
                      expired: creds.expires_at * 1000 < Date.now(),
                  };
        }) as AliasInfo[];
}

/**
 * Read the store without taking the lock.
 *
 * Deliberately reads through the raw store rather than the vault: listing must
 * never trigger the refresh lease, or `nex auth list` would block behind a
 * concurrent agent's token refresh just to print a table.
 */
export async function listAliases(config: ResolvedConfig = loadConfig()): Promise<StoreSummary> {
    const store = createStore(config);
    const { blob } = await store.read();
    const parsed = blob === null ? {} : parseKeyStore(blob);
    if (parsed === null) {
        throw new StoreCorruptError('Credential store is not a valid keystore.', 'Preserve the store and inspect it with sn-credstore doctor.');
    }

    return {
        store: store.id,
        description: store.describe(),
        path: config.blobPath,
        aliases: toAliasInfo(parsed),
    };
}

/** Read a strictly validated deep copy containing secrets. Never log this snapshot. */
export async function readCredentialSnapshot(config: ResolvedConfig = loadConfig()): Promise<KeyStore> {
    return vaultFor(config).readCredentialSnapshot();
}

/**
 * Apply exact expected replacements under one lock; new aliases are not default.
 * After a write or verification error, read a fresh snapshot before retrying.
 */
export async function applyCredentialChanges(
    changes: readonly CredentialChange[],
    config: ResolvedConfig = loadConfig(),
): Promise<void> {
    await vaultFor(config).applyCredentialChanges(changes);
}

/** Set the default alias. Returns false if the alias does not exist. */
export async function setDefaultAlias(
    alias: string,
    config: ResolvedConfig = loadConfig(),
): Promise<boolean> {
    assertUnshadowedAlias(alias);
    const vault = vaultFor(config);
    return vault.withTransaction(async () => {
        const blob = await vault.getPassword();
        const store = blob === null ? null : parseKeyStore(blob);
        if (store === null || !Object.hasOwn(store, alias)) return false;
        assertUnshadowedAlias(alias);
        await vault.setPassword(serializeKeyStore(normalizeDefaults(store, alias)));
        return true;
    }, 'set-default');
}

/**
 * Remove one alias. Returns false if it does not exist.
 *
 * Goes through the vault's explicit removal intent — a delete is
 * indistinguishable from the store-wipe the clobber guard exists to prevent, so
 * without declaring intent the guard would (correctly) refuse it.
 */
export async function deleteAlias(
    alias: string,
    config: ResolvedConfig = loadConfig(),
): Promise<boolean> {
    const vault = vaultFor(config);
    return vault.withTransaction(async () => {
        const blob = await vault.getPassword();
        const store = blob === null ? null : parseKeyStore(blob);
        if (store === null || !Object.hasOwn(store, alias)) return false;
        const next = { ...store };
        delete next[alias];
        normalizeDefaults(next);
        assertRemovalDefault(next);
        await vault.setPassword(serializeKeyStore(next));
        return true;
    }, 'delete-alias', true);
}

/** Remove every alias. */
export async function deleteAllAliases(config: ResolvedConfig = loadConfig()): Promise<void> {
    await vaultFor(config).deletePassword();
}
