/**
 * Shared access to the OS keyring the ServiceNow SDK uses, for READ-ONLY import
 * paths (KeyringStore for the <= 4.13 blob, NowSdkFileSource for the >= 4.14 key).
 *
 * @napi-rs/keyring is resolved lazily from the SDK's own node_modules rather
 * than declared as a dependency here: it is a native module, and this package
 * must stay installable for the `now-sdk-x` wrapper on hosts where a prebuild
 * may not exist. If the SDK is not installed, import simply is not available.
 */
import { createRequire } from 'node:module';
import { StoreUnavailableError } from '../errors.js';
import { findSdkCliCandidates } from '../shim/locateSdkCli.js';

/** Hardcoded by the SDK in every release (dist/auth/keychain/index.js). */
export const SDK_KEYRING_SERVICE = 'ServiceNow';

export interface SdkKeyringEntry {
    getPassword(): string | null;
    setPassword(password: string): void;
    deletePassword(): boolean;
    /** Present in @napi-rs/keyring >= 1.2, which every 4.14+ SDK ships. */
    getSecret?(): ArrayLike<number> | null;
}

/**
 * @napi-rs/keyring's promise API (present in every 4.14+ SDK). The native call
 * runs on the libuv thread pool rather than the event loop, so a timer can fire
 * while a locked wallet sits on its unlock prompt.
 */
export interface SdkKeyringAsyncEntry {
    getSecret?(): Promise<ArrayLike<number> | null | undefined>;
}

export interface SdkKeyringModule {
    Entry: new (service: string, account: string) => SdkKeyringEntry;
    AsyncEntry?: new (service: string, account: string) => SdkKeyringAsyncEntry;
}

let cached: SdkKeyringModule | null = null;

/** Resolve @napi-rs/keyring from whichever SDK tree we can see. */
export function loadSdkKeyring(storeId: string): SdkKeyringModule {
    if (cached !== null) return cached;

    const bases = findSdkCliCandidates().map((c) => c.packageRoot);
    bases.push(process.cwd());

    for (const base of bases) {
        try {
            const mod = createRequire(`${base}/`)('@napi-rs/keyring') as SdkKeyringModule;
            if (typeof mod?.Entry === 'function') {
                cached = mod;
                return mod;
            }
        } catch {
            /* not visible from this base */
        }
    }

    throw new StoreUnavailableError(
        'could not load @napi-rs/keyring from any @servicenow/sdk-cli installation',
        'The keyring backend is only used to import existing credentials. Install the ServiceNow SDK ' +
            '(npm i -g @servicenow/sdk), or provision credentials directly: sn-credstore import --stdin',
        { storeId },
    );
}

/**
 * Bound any keyring call in time.
 *
 * A locked wallet shows a GUI prompt and blocks indefinitely. A synchronous
 * native call (`Entry`) blocks the event loop with it, so the timer cannot fire
 * until the call returns; pass an `AsyncEntry` call where there is one. Neither
 * interrupts the native call itself: after the timeout is reported, a pending
 * `AsyncEntry` request can keep the process alive until the wallet prompt is
 * answered or dismissed. This bounds the *await*, letting the caller report a
 * useful error instead of appearing hung. That distinction matters for
 * `doctor`, whose whole job is to explain what is wrong.
 */
export function withKeyringTimeout<T>(label: string, timeoutMs: number, storeId: string, fn: () => T | Promise<T>): Promise<T> {
    return new Promise<T>((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
            rejectPromise(
                new StoreUnavailableError(
                    `${label} timed out after ${timeoutMs}ms`,
                    'The OS keyring is most likely locked and waiting on an interactive unlock prompt. ' +
                        'Run this from a desktop session, or use a store that does not need one.',
                    { storeId },
                ),
            );
        }, timeoutMs);
        timer.unref?.();

        let pending: T | Promise<T>;
        try {
            pending = fn();
        } catch (err) {
            clearTimeout(timer);
            rejectPromise(err);
            return;
        }
        Promise.resolve(pending).then(
            (value) => {
                clearTimeout(timer);
                resolvePromise(value);
            },
            (err: unknown) => {
                clearTimeout(timer);
                rejectPromise(err);
            },
        );
    });
}

/** For tests: forget the resolved module so a fixture tree can be loaded. */
export function resetSdkKeyringForTesting(): void {
    cached = null;
}
