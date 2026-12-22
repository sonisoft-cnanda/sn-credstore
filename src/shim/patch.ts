/**
 * Rewires the SDK's credential storage onto our vault.
 *
 * Two storage layouts exist (see StorageLayout in locateSdkCli.ts), and both are
 * served by the same vault and the same blob:
 *   - sdk-cli <= 4.13: KeyChain IS the store; its get/set/deletePassword are patched.
 *   - sdk-cli >= 4.14: credential-store/index.js is the store; its four exports are
 *     replaced, and KeyChain — now the encryption-key provider — becomes a tripwire.
 *
 * Two things about the mechanism are easy to get wrong, and both were verified
 * empirically rather than assumed (in the keychain layout; the credential-store
 * patch relies on the same call-time property lookup — see patchCredentialStore):
 *
 * 1. PATCH THE PROTOTYPE, NOT THE EXPORT. `dist/auth/index.js` does
 *    `const keyChain = new KeyChain(SERVICE)` at module scope. Replacing
 *    `exports.KeyChain` is a silent no-op whenever that module already loaded —
 *    the singleton captured the original class. Patching the prototype works
 *    regardless of load order, because the existing instance resolves its
 *    methods through it.
 *
 * 2. IT DOES NOT HAVE TO RUN FIRST. Because `_entry` is only constructed inside
 *    the method bodies we replace, @napi-rs/keyring's `Entry` is never
 *    constructed at all once patched — even if `dist/auth/index.js` loaded long
 *    before us. The real constraint is only "patch before the first credential
 *    call", which is a far weaker requirement than the load-order dance it looks
 *    like it needs.
 *
 * FAILING LOUDLY IS THE POINT. If the patch does not apply, the process falls
 * back to the OS keyring, gets a swallowed error, sees null, and the SDK's next
 * write wipes the store. That is destruction, not degradation — so an
 * unrecognised SDK version or a missing method aborts rather than continuing.
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { loadConfig, ResolvedConfig } from '../config.js';
import { logger } from '../logger.js';
import { ShimPreconditionError } from '../errors.js';
import { CredentialVault } from '../vault/CredentialVault.js';
import { createStore } from '../store/StoreFactory.js';
import { OAuthCred } from '../types.js';
import {
    CREDENTIAL_STORE_PATH_RE,
    KEYCHAIN_PATH_RE,
    KNOWN_GOOD_VERSIONS,
    findSdkCliCandidates,
    findLoadedKeychainModules,
    keychainPathForCredentialStore,
    storageLayoutFor,
    versionForKeychainPath,
    moduleInternals,
} from './locateSdkCli.js';

/** Marks a prototype as already patched, so repeated installs are harmless. */
const SHIM_SYMBOL = Symbol.for('@sonisoft/sn-credstore.patched');
const OPERATION_SYMBOL = Symbol.for('@sonisoft/sn-credstore.operations');
const TRANSACTION_REQUIRED_SYMBOL = Symbol.for('@sonisoft/sn-credstore.transaction-required');
const OAUTH_PATH_RE = /@servicenow[/\\]sdk-cli[/\\]dist[/\\]auth[/\\]OAuth[/\\]index\.js$/;
const AUTH_PATH_RE = /@servicenow[/\\]sdk-cli[/\\]dist[/\\]auth[/\\]index\.js$/;
const REVIEWED_AUTH_HASHES = new Set([
    'b30fa90d9b440818499699249f5585fb143ec273665a80a008e4996c94ae58b1',
    'f59db643397f587a02c60d705877c5e5227e2298550f3142aab358b78912d0ae',
    'feb1b5f30c698fe83ecfc4cb140e3c1994f9f4e397b699ef849ecc7a51137f94',
]);
/**
 * The reviewed auth sources that route storage through credential-store (4.14.0+).
 * An auth source and the layout on disk must agree: a credential-store auth module
 * beside a keychain-layout package (or the reverse) is a tree we never reviewed.
 */
const CREDENTIAL_STORE_AUTH_HASHES = new Set([
    'feb1b5f30c698fe83ecfc4cb140e3c1994f9f4e397b699ef849ecc7a51137f94',
]);
const OAUTH_HASHES = new Set(['1a8a9623bff7cb3ad0bc76b00c7394b1386d3dd31ac00101916df33dd24da39f',
    'ee0c69264c990395f32d1e3206e5c5e0202d8d85207dd8db08d779748caf35bd']);
/** dist/auth/credential-store/index.js: 4.14.0, 4.14.2–4.14.4, and 4.15.0. */
const REVIEWED_CREDENTIAL_STORE_HASHES = new Set([
    '114fbe76528534e694db94e8a7e20e897648700167c157a4565505ecfc6d63fb',
    'ed0e784f8161739bf8af42986e275b96c9615f300240dd52ed775bfa5db7083e',
    '18484530887fb67e2b17cf85fccf1f54c0c5c3baafcad483a94abc8b71b9081e',
]);
/** Everything auth/index.js calls on credential-store; the shim replaces all of them. */
const CREDENTIAL_STORE_FUNCTIONS = ['read', 'write', 'hasStoredData', 'reset'] as const;
/** credential-store/file-store's exports that change credentials.enc. */
/**
 * credential-store/file-store's functions that touch credentials.enc's contents.
 * The reader is included: with SN_SDK_KEY_SOURCE=env, a read captured before the
 * shim installed needs neither the keyring nor a mutator, and would return the
 * SDK's own (possibly stale) credentials instead of the vault's.
 */
const FILE_STORE_TRIPWIRES = ['readEncryptedFile', 'writeEncryptedFileAtomic', 'deleteEncryptedFile'] as const;
/**
 * Set on globalThis once the shim is installed in this process. Unlike
 * PATCHED_ENV_VAR it is not inherited, so a child process that runs the SDK
 * natively cannot mistake itself for one whose storage sn-credstore owns.
 */
export const ACTIVE_SYMBOL = Symbol.for('@sonisoft/sn-credstore.active');
const INITIALIZING_SYMBOL = Symbol.for('@sonisoft/sn-credstore.initializing-operations');
const transactionRequiredPaths = new Set<string>();

/** Set so downstream tools can assert the preload actually ran. */
export const PATCHED_ENV_VAR = 'NOW_SDK_KEYCHAIN_PATCHED';

export interface KeyChainLike {
    prototype: {
        getPassword?: () => Promise<string | null>;
        setPassword?: (password: string) => Promise<void>;
        deletePassword?: () => Promise<boolean>;
        /** credential-store layout only: the encryption key. */
        getSecret?: () => Promise<Uint8Array | null>;
        setSecret?: (secret: Uint8Array) => Promise<void>;
        [SHIM_SYMBOL]?: boolean;
        [TRANSACTION_REQUIRED_SYMBOL]?: boolean;
    };
}

interface CredentialStoreModule {
    read?: () => Promise<unknown>;
    write?: (store: unknown) => Promise<void>;
    hasStoredData?: () => Promise<boolean>;
    reset?: () => Promise<void>;
    [OPERATION_SYMBOL]?: boolean;
}

export interface ShimHandle {
    patchedFiles: string[];
    uninstall: () => void;
}

let vaultSingleton: CredentialVault | null = null;

/** One vault per process — it holds the read baseline the clobber guard needs. */
function getVault(config: ResolvedConfig): CredentialVault {
    if (vaultSingleton === null) {
        vaultSingleton = new CredentialVault(createStore(config), {
            blobPath: config.blobPath,
            lockTimeoutMs: config.lockTimeoutMs,
        });
    }
    return vaultSingleton;
}

export function assertPatchable(keychainPath: string, exported: KeyChainLike): void {
    const version = versionForKeychainPath(keychainPath);

    if (version !== null && !KNOWN_GOOD_VERSIONS.has(version)) {
        // Do NOT tell the reader to allowlist once the KeyChain methods exist. That
        // was this message's advice, and for 4.14 it was wrong in the worst way:
        // the methods all still exist, but storage moved and deletePassword began
        // deleting the encryption key. Allowlisting on method presence would have
        // routed credentials around the vault and let `auth --delete all` wipe it.
        throw new ShimPreconditionError(
            `@servicenow/sdk-cli ${version} at ${keychainPath} has not been verified against this shim`,
            `The SDK's credential storage may have changed. Review it before adding "${version}" to ` +
                `KNOWN_GOOD_VERSIONS: node scripts/sdk-watch/review-sdk-version.mjs ${version} (a seams-changed ` +
                `verdict needs a human review; method presence alone proves nothing). ` +
                `To bypass temporarily (and fall back to the SDK's own storage): SN_CRED_STORE_DISABLE=1`,
        );
    }

    const methods = storageLayoutFor(keychainPath) === 'credential-store'
        ? ['getPassword', 'setPassword', 'deletePassword', 'getSecret', 'setSecret'] as const
        : ['getPassword', 'setPassword', 'deletePassword'] as const;
    for (const method of methods) {
        if (typeof exported.prototype?.[method] !== 'function') {
            throw new ShimPreconditionError(
                `KeyChain.prototype.${method} is missing at ${keychainPath}`,
                `The SDK's credential storage layer has changed. This shim must be updated before it can be used.`,
            );
        }
    }
}

/** Refuse a mutation whose SDK transaction wrapper was bypassed (see patchOperations). */
function assertTransactionIfRequired(required: boolean, vault: CredentialVault): void {
    if (required && !vault.isTransactionActive()) {
        throw new ShimPreconditionError(
            'SDK credential mutation was captured before its transaction wrapper was installed.',
            'Load @sonisoft/sn-credstore/register before the SDK auth module or use the CommonJS preload.',
        );
    }
}

/**
 * credential-store layout: make every KeyChain method a hard failure.
 *
 * In this layout the SDK reaches KeyChain only from inside credential-store, whose
 * four exports the shim replaces — so a call landing here came through a path no
 * one reviewed. Redirecting it to the vault (the keychain-layout behaviour) would be
 * destructive: `deletePassword` now deletes the ENCRYPTION KEY, and get/setSecret
 * handle key bytes, not a credential blob. Letting it through to the OS keyring is
 * the silent fallback this package exists to prevent. So it fails loudly instead,
 * before @napi-rs/keyring's Entry is ever constructed.
 */
function installKeyringTripwire(proto: KeyChainLike['prototype'], keychainPath: string): void {
    const methods = proto as Record<string, unknown>;
    for (const method of ['getPassword', 'setPassword', 'deletePassword', 'getSecret', 'setSecret']) {
        methods[method] = async function keyringTripwire(): Promise<never> {
            throw new ShimPreconditionError(
                `SDK credential storage reached KeyChain.${method} at ${keychainPath} while sn-credstore is installed`,
                'This SDK keeps credentials in dist/auth/credential-store, which the shim replaces; something ' +
                    'reached the OS keyring around it. Report the SDK version and command. ' +
                    'To bypass temporarily (and use the SDK\'s own storage): SN_CRED_STORE_DISABLE=1',
            );
        };
    }
}

function patchPrototype(keychainPath: string, moduleExports: unknown, config: ResolvedConfig): boolean {
    const exported = (moduleExports as { KeyChain?: KeyChainLike })?.KeyChain;
    if (exported?.prototype === undefined) return false;
    if (exported.prototype[SHIM_SYMBOL] === true) return false; // already ours

    assertPatchable(keychainPath, exported);

    const proto = exported.prototype;
    if (storageLayoutFor(keychainPath) === 'credential-store') {
        installKeyringTripwire(proto, keychainPath);
        proto[SHIM_SYMBOL] = true;
        logger.debug(`installed the keyring tripwire on KeyChain at ${keychainPath}`);
        return true;
    }

    if (transactionRequiredPaths.has(keychainPath)) proto[TRANSACTION_REQUIRED_SYMBOL] = true;
    proto.getPassword = async function getPassword(): Promise<string | null> {
        return getVault(config).getPassword();
    };
    proto.setPassword = async function setPassword(password: string): Promise<void> {
        const vault = getVault(config);
        assertTransactionIfRequired(proto[TRANSACTION_REQUIRED_SYMBOL] === true, vault);
        return vault.setPassword(password);
    };
    proto.deletePassword = async function deletePassword(): Promise<boolean> {
        const vault = getVault(config);
        // `auth --delete all` only reaches this through removeCredentials, which runs
        // under withTransaction; a captured reference is refused like any other mutation.
        assertTransactionIfRequired(proto[TRANSACTION_REQUIRED_SYMBOL] === true, vault);
        return vault.deletePassword();
    };
    proto[SHIM_SYMBOL] = true;

    logger.debug(`patched KeyChain at ${keychainPath}`);
    return true;
}

/**
 * credential-store layout: route the SDK's storage module through the vault.
 *
 * auth/index.js holds `credentialStore = __importStar(require('./credential-store'))`.
 * The module sets `__esModule`, so __importStar returns this same exports object and
 * every `credentialStore.read()` resolves the property at call time — replacing the
 * properties takes effect even when auth/index.js loaded first. The reviewed
 * auth/index.js hash pins that shape.
 *
 * The plaintext the SDK hands to `write` and expects from `read` is the same
 * `{alias: {isDefault, alias, creds}}` object the keychain layout stored as JSON,
 * so both layouts share one vault: a 4.12 and a 4.14 sdk-cli in one process (or on
 * one host) see the same aliases, defaults and rotated tokens.
 */
function patchCredentialStore(path: string, moduleExports: unknown, config: ResolvedConfig): boolean {
    if (moduleExports === null || typeof moduleExports !== 'object') {
        throw new ShimPreconditionError('SDK credential-store module has an unexpected shape.', 'Verify the SDK auth implementation before enabling this shim.');
    }
    const mod = moduleExports as CredentialStoreModule;
    if (mod[OPERATION_SYMBOL]) return false;
    const keychainPath = assertReviewedOperationSource(path);
    for (const name of CREDENTIAL_STORE_FUNCTIONS) {
        if (typeof mod[name] !== 'function') {
            throw new ShimPreconditionError(`SDK credential-store.${name} is missing at ${path}`, 'The SDK\'s credential storage layer has changed. This shim must be updated before it can be used.');
        }
    }

    mod.read = async function read(): Promise<unknown> {
        // The vault validated the blob as a keystore before returning it, and
        // `null` means genuinely empty — which the SDK spells `undefined`.
        const blob = await getVault(config).getPassword();
        return blob === null ? undefined : JSON.parse(blob);
    };
    mod.write = async function write(store: unknown): Promise<void> {
        const vault = getVault(config);
        // Checked at call time: auth/index.js may be wrapped after this module loads.
        assertTransactionIfRequired(transactionRequiredPaths.has(keychainPath), vault);
        // Same serialisation as the keychain layout's setPassword(JSON.stringify(keyStore)).
        return vault.setPassword(JSON.stringify(store));
    };
    mod.hasStoredData = async function hasStoredData(): Promise<boolean> {
        return getVault(config).hasStoredData();
    };
    mod.reset = async function reset(): Promise<void> {
        const vault = getVault(config);
        assertTransactionIfRequired(transactionRequiredPaths.has(keychainPath), vault);
        await vault.deletePassword();
    };
    installFileStoreTripwire(path);
    mod[OPERATION_SYMBOL] = true;

    logger.debug(`patched credential-store at ${path}`);
    return true;
}

/**
 * Make credential-store's file reader and mutators hard failures.
 *
 * Replacing credential-store's exports cannot revoke a reference taken before the
 * shim installed (an ESM import snapshots CommonJS exports). Such a captured
 * `reset` would run the published one, which deletes credentials.enc BEFORE it
 * reaches the KeyChain tripwire, and a captured `read` with an env-supplied key
 * would decrypt the SDK's own copy without touching the keyring. Every reviewed
 * release calls these through `(0, file_store_1.name)()`, a property read at call
 * time, so replacing them here stops both before the file is read or changed.
 * Nothing outside credential-store calls them, and the vault never does.
 *
 * By the time credential-store's exports reach the shim, its top-level
 * require('./file-store') has run, so the instance it uses is in the module
 * cache under its sibling path.
 */
function installFileStoreTripwire(credentialStorePath: string): void {
    const fileStorePath = credentialStorePath.replace(/index\.js$/, 'file-store.js');
    let fileStore = moduleInternals._cache?.[fileStorePath]?.exports as Record<string, unknown> | undefined;
    if (fileStore === undefined) {
        try {
            fileStore = createRequire(credentialStorePath)(fileStorePath) as Record<string, unknown>;
        } catch {
            fileStore = undefined;
        }
    }
    for (const name of FILE_STORE_TRIPWIRES) {
        if (typeof fileStore?.[name] !== 'function') {
            throw new ShimPreconditionError(`SDK credential-store/file-store.${name} is missing at ${fileStorePath}`,
                'The SDK\'s credential storage layer has changed. This shim must be updated before it can be used.');
        }
    }
    for (const name of FILE_STORE_TRIPWIRES) {
        fileStore![name] = function fileStoreTripwire(): never {
            throw new ShimPreconditionError(
                `SDK credential storage reached file-store.${name} at ${fileStorePath} while sn-credstore is installed`,
                'A reference to the SDK\'s own credential-store, taken before the shim installed, tried to use ' +
                    'credentials.enc; it was neither read nor modified. Load @sonisoft/sn-credstore/register before the SDK.',
            );
        };
    }
}

/**
 * The keychain module beside a seam, spelled with the seam path's own separator.
 * It keys `transactionRequiredPaths` and the module-cache lookup, so it must equal
 * the path Node caches the keychain under: on Windows that is all backslashes.
 */
export function keychainPathForSeam(path: string): string {
    if (OAUTH_PATH_RE.test(path)) return path.replace(/OAuth([/\\])index\.js$/, 'keychain$1index.js');
    if (CREDENTIAL_STORE_PATH_RE.test(path)) return keychainPathForCredentialStore(path);
    return path.replace(/([/\\])index\.js$/, '$1keychain$1index.js');
}

function assertReviewedOperationSource(path: string): string {
    const keychainPath = keychainPathForSeam(path);
    const version = versionForKeychainPath(keychainPath);
    if (version === null || !KNOWN_GOOD_VERSIONS.has(version)) {
        throw new ShimPreconditionError('Unverified SDK authentication operation.', 'Use an SDK version in KNOWN_GOOD_VERSIONS.');
    }
    try {
        const authPath = keychainPath.replace(/keychain[/\\]index\.js$/, 'index.js');
        const authHash = createHash('sha256').update(readFileSync(authPath)).digest('hex');
        const operationHash = createHash('sha256').update(readFileSync(path)).digest('hex');
        const credentialStoreLayout = storageLayoutFor(keychainPath) === 'credential-store';
        if (!REVIEWED_AUTH_HASHES.has(authHash) || CREDENTIAL_STORE_AUTH_HASHES.has(authHash) !== credentialStoreLayout) throw new Error('unverified source');
        if (OAUTH_PATH_RE.test(path) && !OAUTH_HASHES.has(operationHash)) throw new Error('unverified source');
        if (CREDENTIAL_STORE_PATH_RE.test(path) && !REVIEWED_CREDENTIAL_STORE_HASHES.has(operationHash)) throw new Error('unverified source');
    } catch {
        throw new ShimPreconditionError('SDK authentication source differs from the reviewed implementation.', 'Reinstall a supported SDK or review its auth source before updating the shim allowlist.');
    }
    return keychainPath;
}

function requireTransactionForKeychain(keychainPath: string): void {
    transactionRequiredPaths.add(keychainPath);
    const cached = moduleInternals._cache?.[keychainPath]?.exports as { KeyChain?: KeyChainLike } | undefined;
    if (cached?.KeyChain?.prototype) cached.KeyChain.prototype[TRANSACTION_REQUIRED_SYMBOL] = true;
}

function patchOperations(path: string, value: unknown, config: ResolvedConfig): boolean {
    if (!OAUTH_PATH_RE.test(path) && !AUTH_PATH_RE.test(path)) return false;
    if (value === null || typeof value !== 'object') {
        throw new ShimPreconditionError('SDK authentication module has an unexpected shape.', 'Verify the SDK auth implementation before enabling this shim.');
    }
    const mod = value as Record<string | symbol, unknown>;
    if (mod[OPERATION_SYMBOL]) return false;
    const keychainPath = assertReviewedOperationSource(path);
    if (OAUTH_PATH_RE.test(path)) {
        const original = mod.refreshAccessToken;
        if (typeof original !== 'function') throw new ShimPreconditionError('SDK refreshAccessToken is missing.', 'Verify the SDK auth implementation before enabling this shim.');
        const refresh = original as (creds: OAuthCred) => Promise<Pick<OAuthCred, 'access_token' | 'refresh_token' | 'expires_at' | 'token_type'> | undefined>;
        mod.refreshAccessToken = async (creds: OAuthCred): Promise<undefined> => {
            await getVault(config).refreshCredentials(creds, refresh);
            return undefined;
        };
    } else {
        // Node's ESM facade snapshots named CommonJS exports. If auth was the
        // first static import, those old function references cannot be replaced
        // retroactively. Requiring an active transaction at the KeyChain write
        // boundary makes such references fail closed instead of performing an
        // unlocked read-modify-write. Calls through the patched CommonJS export
        // continue normally under withTransaction().
        requireTransactionForKeychain(keychainPath);
        const names = ['storeCredentials', 'updateDefaultCredential', 'removeCredentials'];
        for (const name of names) {
            if (typeof mod[name] !== 'function') throw new ShimPreconditionError(`SDK ${name} is missing.`, 'Verify the SDK auth implementation before enabling this shim.');
        }
        for (const name of names) {
            const original = mod[name];
            const operation = original as (...args: unknown[]) => Promise<unknown>;
            mod[name] = (...args: unknown[]): Promise<unknown> => getVault(config).withTransaction(
                () => operation(...args), name, name === 'removeCredentials',
                // `--delete all` is the recovery path for a store that cannot be
                // read; absorbing pending updates first would read it. The vault's
                // deletePassword discards those updates along with the store.
                !(name === 'removeCredentials' && args[0] === 'all'),
            );
        }
    }
    mod[OPERATION_SYMBOL] = true;
    return true;
}

/** Patch whichever reviewed SDK seam module `path` is; false for anything else. */
function patchSeamModule(path: string, value: unknown, config: ResolvedConfig): boolean {
    if (CREDENTIAL_STORE_PATH_RE.test(path)) return patchCredentialStore(path, value, config);
    return patchOperations(path, value, config);
}

/** The exports a seam module must publish before it can be patched. */
function seamExportNames(path: string): readonly string[] | null {
    if (OAUTH_PATH_RE.test(path)) return ['refreshAccessToken'];
    if (AUTH_PATH_RE.test(path)) return ['storeCredentials', 'updateDefaultCredential', 'removeCredentials'];
    if (CREDENTIAL_STORE_PATH_RE.test(path)) return CREDENTIAL_STORE_FUNCTIONS;
    return null;
}

/**
 * Arm an auth module that Node has cached before evaluating its CommonJS body.
 *
 * Static ESM imports are linked before evaluation. When an ESM entry point
 * imports both /register and the SDK auth module, Node can therefore expose the
 * auth module in Module._cache with `loaded=false` and an empty exports object
 * while /register is running. Treating that object as a finished module causes
 * a false missing-method failure. Ignoring it is also unsafe: its eventual load
 * does not necessarily pass through our later Module._load hook.
 *
 * The reviewed SDK sources publish their operation functions via ordinary
 * assignments to the exports object. Accessors let those assignments complete
 * normally, then synchronously replace the reviewed operations as soon as the
 * complete required set exists. No credential caller can observe an unwrapped
 * exported function in between.
 */
function watchInitializingOperations(path: string, value: unknown, config: ResolvedConfig): boolean {
    const names = seamExportNames(path);
    if (names === null) return false;
    if (value === null || typeof value !== 'object') return false;
    const mod = value as Record<string | symbol, unknown>;
    if (mod[OPERATION_SYMBOL] || mod[INITIALIZING_SYMBOL]) return false;
    // Validate the file and exact SDK version before accepting a deferred
    // module. For reviewed sources, the required top-of-file assignments are
    // guaranteed; a modified source that omits one fails now rather than
    // leaving an armed-but-never-completed installation.
    assertReviewedOperationSource(path);

    const values = new Map<string, unknown>();
    for (const name of names) {
        if (Object.prototype.hasOwnProperty.call(mod, name)) values.set(name, mod[name]);
    }
    mod[INITIALIZING_SYMBOL] = true;

    let completed = false;
    const completeIfReady = (): void => {
        if (completed || names.some((name) => typeof values.get(name) !== 'function')) return;
        completed = true;
        for (const name of names) {
            delete mod[name];
            mod[name] = values.get(name);
        }
        delete mod[INITIALIZING_SYMBOL];
        patchSeamModule(path, mod, config);
    };

    for (const name of names) {
        Object.defineProperty(mod, name, {
            configurable: true,
            enumerable: true,
            get: () => values.get(name),
            set: (operation: unknown) => {
                values.set(name, operation);
                completeIfReady();
            },
        });
    }
    completeIfReady();
    return true;
}

/**
 * Patch a reviewed SDK operation module in compatibility fixtures: auth/index.js,
 * auth/OAuth/index.js, or (4.14+) auth/credential-store/index.js.
 */
export function patchSdkOperationModule(path: string, value: unknown, config: ResolvedConfig): boolean {
    return patchSeamModule(path, value, config);
}

/** Patch one explicitly loaded module for real-package compatibility tests. */
export function patchKeyChainModule(
    keychainPath: string,
    moduleExports: unknown,
    config: ResolvedConfig,
): boolean {
    return patchPrototype(keychainPath, moduleExports, config);
}

/**
 * Install the shim.
 *
 * Idempotent. No-ops entirely when SN_CRED_STORE_DISABLE=1, which is the escape
 * hatch for diagnosing whether a problem is ours or the SDK's.
 */
export function installKeyChainShim(overrides: Partial<ResolvedConfig> = {}): ShimHandle {
    const config = { ...loadConfig(), ...overrides };

    if (config.disabled) {
        logger.debug('SN_CRED_STORE_DISABLE is set — leaving the OS keyring in place');
        return { patchedFiles: [], uninstall: () => {} };
    }

    // Construct the vault (and thus the store) now, not on first use: backend
    // selection can refuse (PlaintextNotPermittedError on hosts that cannot run
    // systemd-creds --user), and that must fail loudly at install time rather
    // than inside setPassword, whose upstream call site has no try/catch.
    getVault(config);

    const patchedFiles: string[] = [];

    // 1. Anything already loaded.
    for (const path of findLoadedKeychainModules()) {
        const cached = moduleInternals._cache?.[path];
        if (cached?.exports && patchPrototype(path, cached.exports, config)) patchedFiles.push(path);
    }
    for (const [path, cached] of Object.entries(moduleInternals._cache ?? {})) {
        const value = cached.exports;
        if (!value) continue;
        if (cached.loaded === false) {
            if (watchInitializingOperations(path, value, config)) patchedFiles.push(path);
        } else if (patchSeamModule(path, value, config)) {
            patchedFiles.push(path);
        }
    }

    const originalLoad = moduleInternals._load;
    if (typeof originalLoad !== 'function') {
        throw new ShimPreconditionError(
            'Module._load is not available, so the SDK keychain cannot be intercepted',
            'This Node build is not supported. Report it with the output of `node --version`.',
        );
    }

    // 2. Anything loaded from here on. This is what handles the 2-4 copies per
    //    tree — resolving a single path would patch the wrong one about half the
    //    time. Fires for CJS-from-ESM too, since Node routes those through the
    //    CJS loader.
    const hooked = function patchedLoad(this: unknown, request: string, parent: unknown, isMain: boolean): unknown {
        const result = originalLoad.call(this ?? moduleInternals, request, parent, isMain);
        try {
            const resolved = moduleInternals._resolveFilename?.(request, parent, isMain);
            if (resolved !== undefined && KEYCHAIN_PATH_RE.test(resolved)) {
                if (patchPrototype(resolved, result, config)) patchedFiles.push(resolved);
            }
            if (resolved !== undefined && patchSeamModule(resolved, result, config)) patchedFiles.push(resolved);
        } catch (err) {
            // A precondition failure must surface — silently continuing would
            // leave the process on the broken keyring path.
            if (err instanceof ShimPreconditionError) throw err;
            /* resolution failed for an unrelated request — not our concern */
        }
        return result;
    };
    moduleInternals._load = hooked;

    // 3. Eager sweep: force-load every resolvable copy so short-lived processes
    //    (and `doctor`) see a patched store without waiting for a lazy require.
    //    Legal because @servicenow/sdk-cli declares no `exports` map.
    //    Only the keychain module is loaded, in both layouts: that is enough to
    //    run the version gate and arm the 4.14 tripwire. credential-store is NOT
    //    preloaded — it pulls in Inquirer and @servicenow/sdk-build-core —
    //    and the hook above patches it the moment auth/index.js requires it.
    for (const candidate of findSdkCliCandidates()) {
        try {
            createRequire(`${candidate.packageRoot}/`)(candidate.keychainPath);
        } catch (err) {
            if (err instanceof ShimPreconditionError) throw err;
            logger.debug(`eager load skipped for ${candidate.keychainPath}`);
        }
    }

    process.env[PATCHED_ENV_VAR] = '1';
    (globalThis as Record<symbol, unknown>)[ACTIVE_SYMBOL] = true;
    logger.debug(`shim installed (store: ${config.store}, path: ${config.blobPath})`);

    return {
        patchedFiles,
        uninstall: () => {
            moduleInternals._load = originalLoad;
            // Modules already patched stay patched, and new ones load natively, so
            // ownership is no longer this process-wide fact.
            delete (globalThis as Record<symbol, unknown>)[ACTIVE_SYMBOL];
        },
    };
}

/** For tests: drop the cached vault so a new config takes effect. */
export function resetVaultForTesting(): void {
    vaultSingleton = null;
}
