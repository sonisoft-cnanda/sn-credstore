/**
 * Read-only view of the OS keyring entry SDK releases up to 4.13 store
 * credentials in (service `ServiceNow`, account `now-sdk`).
 *
 * This exists ONLY to migrate credentials out (and, via an explicit escape
 * hatch, to sync them back for rollback). It is never the active store — that
 * is the whole problem we are solving.
 *
 * SDK 4.14+ moved its credentials into ~/.now-sdk/credentials.enc and stopped
 * updating this entry (it is kept, frozen, for older SDKs on the same host). Read
 * that store with NowSdkFileSource instead.
 */
import { ICredentialStore, StoreReadResult } from './ICredentialStore.js';
import { ReadOnlyStoreError, StoreUnavailableError } from '../errors.js';
import { logger } from '../logger.js';
import { SDK_KEYRING_SERVICE, SdkKeyringModule, loadSdkKeyring, withKeyringTimeout } from './sdkKeyring.js';

/** Hardcoded in the SDK at dist/auth/keychain/index.js. */
const SERVICE = SDK_KEYRING_SERVICE;
const ACCOUNT = 'now-sdk';

/**
 * A locked wallet shows a GUI prompt and blocks indefinitely. Without a bound,
 * `sn-credstore doctor` would hang forever on a headless box.
 */
const DEFAULT_TIMEOUT_MS = 15_000;

export class KeyringStore implements ICredentialStore {
    readonly id = 'keyring' as const;
    /** Deliberately false. Writes require the explicit escape hatch below. */
    readonly writable = false;

    constructor(
        private readonly timeoutMs: number = DEFAULT_TIMEOUT_MS,
        /** Only `export --to keyring` sets this. */
        private readonly allowWrite = false,
    ) {}

    private loadKeyring(): SdkKeyringModule {
        return loadSdkKeyring(this.id);
    }

    private withTimeout<T>(label: string, fn: () => T): Promise<T> {
        return withKeyringTimeout(label, this.timeoutMs, this.id, fn);
    }

    async isAvailable(): Promise<boolean> {
        try {
            this.loadKeyring();
            return true;
        } catch {
            return false;
        }
    }

    async read(): Promise<StoreReadResult> {
        const { Entry } = this.loadKeyring();
        const entry = new Entry(SERVICE, ACCOUNT);

        const blob = await this.withTimeout('keyring read', () => {
            try {
                return entry.getPassword();
            } catch (err) {
                // Unlike the SDK, we do NOT collapse this into "no credentials".
                // Distinguishing locked-keyring from empty-keyring is the entire
                // point of this package.
                throw new StoreUnavailableError(
                    `OS keyring read failed: ${(err as Error).message}`,
                    'The keyring is unavailable or locked. On a headless session there is usually no D-Bus ' +
                        'secret service at all — run the import from a desktop session where the wallet can unlock.',
                    { storeId: this.id, cause: err },
                );
            }
        });

        // A genuine absence. Only reachable when the keyring itself answered.
        if (blob === null) return { blob: null, version: null };

        // The keyring has no version concept; a content hash is enough for CAS.
        return { blob, version: `keyring-${blob.length}` };
    }

    async write(blob: string): Promise<string> {
        if (!this.allowWrite) {
            throw new ReadOnlyStoreError(
                'the keyring backend is read-only',
                'It exists to migrate credentials out. To deliberately write back (for rollback), use: ' +
                    'sn-credstore export --to keyring',
                { storeId: this.id },
            );
        }
        const { Entry } = this.loadKeyring();
        const entry = new Entry(SERVICE, ACCOUNT);
        await this.withTimeout('keyring write', () => entry.setPassword(blob));
        logger.warn('wrote credentials back to the OS keyring');
        return `keyring-${blob.length}`;
    }

    async delete(): Promise<boolean> {
        if (!this.allowWrite) {
            throw new ReadOnlyStoreError(
                'refusing to delete the OS keyring entry',
                // Not `now-sdk auth --delete all`: from now-sdk 4.14 it also deletes
                // credentials.enc and its keyring key, and with the shim on, this store.
                'The keyring copy is deliberately preserved as a rollback path after migration. To remove ' +
                    'now-sdk\'s copies, follow "Removing now-sdk\'s copy" in the sn-credstore README.',
                { storeId: this.id },
            );
        }
        const { Entry } = this.loadKeyring();
        const entry = new Entry(SERVICE, ACCOUNT);
        return this.withTimeout('keyring delete', () => entry.deletePassword());
    }

    describe(): string {
        return `OS keyring (service="${SERVICE}", account="${ACCOUNT}", read-only)`;
    }
}
