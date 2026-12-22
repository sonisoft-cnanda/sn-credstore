/**
 * Finding the @servicenow/sdk-cli copies that matter.
 *
 * There are typically 2-4 installs reachable from any given process:
 *   <repo>/node_modules/@servicenow/sdk-cli
 *   <repo>/node_modules/@sonisoft/now-sdk-ext-core/node_modules/@servicenow/sdk-cli
 *   ~/.nodenv/.../@servicenow/sdk/node_modules/@servicenow/sdk-cli
 *   ~/.nodenv/.../@sonisoft/now-sdk-ext-cli/node_modules/@servicenow/sdk-cli
 *
 * Resolving one path from a guessed base patches the wrong copy roughly half the
 * time — which is worse than not patching at all, because the process then falls
 * back to the broken keyring and the first write wipes the store. Hence the
 * Module._load hook in patch.ts; this module only supplies best-effort eager
 * candidates and the diagnostics for `doctor`.
 */
import Module, { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { readFileSync, existsSync } from 'node:fs';

/**
 * This file is compiled to BOTH ESM and CJS, so the bare `require`,
 * `require.cache` and `require.main` globals are off-limits — they are undefined
 * in the ESM build. Everything goes through the `node:module` API, which behaves
 * identically under both.
 */
interface ModuleInternals {
    _cache?: Record<string, CachedModuleLike>;
    _resolveFilename?: (request: string, parent: unknown, isMain: boolean) => string;
    _load?: (request: string, parent: unknown, isMain: boolean) => unknown;
}

export interface CachedModuleLike {
    exports?: unknown;
    /** False while Node is evaluating a CommonJS module. */
    loaded?: boolean;
}

export const moduleInternals = Module as unknown as ModuleInternals;

export const KEYCHAIN_SUBPATH = '@servicenow/sdk-cli/dist/auth/keychain/index.js';

/** Matches the keychain module regardless of which node_modules tree it is in. */
export const KEYCHAIN_PATH_RE = /@servicenow[/\\]sdk-cli[/\\]dist[/\\]auth[/\\]keychain[/\\]index\.js$/;

/** Matches the 4.14+ credential-store module, the storage seam in that layout. */
export const CREDENTIAL_STORE_PATH_RE = /@servicenow[/\\]sdk-cli[/\\]dist[/\\]auth[/\\]credential-store[/\\]index\.js$/;

/**
 * Where an sdk-cli release keeps the credential blob.
 *
 * - `keychain` (<= 4.13): KeyChain IS the store. One keyring entry
 *   (`ServiceNow`/`now-sdk`) holds the whole JSON blob, so get/set/deletePassword
 *   are the seam.
 * - `credential-store` (>= 4.14): dist/auth/credential-store/index.js encrypts the
 *   same JSON blob into ~/.now-sdk/credentials.enc and keeps only the AES key in
 *   the keyring (`ServiceNow`/`now-sdk-credentials-key`). KeyChain is now ALSO the
 *   key provider — `deletePassword` deletes the key — so redirecting it to the
 *   vault would be actively destructive. The seam is credential-store's
 *   read/write/hasStoredData/reset instead.
 *
 * Decided by what is on disk next to the keychain module, not by a version
 * comparison, so a layout change can never be inferred from a version number.
 */
export type StorageLayout = 'keychain' | 'credential-store';

export function storageLayoutFor(keychainPath: string): StorageLayout {
    const credentialStore = join(dirname(dirname(keychainPath)), 'credential-store', 'index.js');
    return existsSync(credentialStore) ? 'credential-store' : 'keychain';
}

/**
 * dist/auth/credential-store/index.js -> dist/auth/keychain/index.js of the same package.
 *
 * Spelled exactly as patch.ts derives the keychain path from auth/index.js and
 * OAuth/index.js (a `keychain/index.js` suffix replacement), because the result is a
 * key into the shim's per-package transaction set: `path.join` would use `\` on
 * Windows, miss that key, and silently drop the transaction requirement.
 */
export function keychainPathForCredentialStore(credentialStorePath: string): string {
    // Keep the path's own separator: Node caches a Windows module under
    // `...\\auth\\keychain\\index.js`, and a mixed `\\keychain/index.js` key never matches it.
    return credentialStorePath.replace(/credential-store([/\\])index\.js$/, 'keychain$1index.js');
}

/**
 * Versions whose storage seam we have actually inspected.
 *
 * Deliberately an allowlist rather than a range: the patch replaces method
 * bodies wholesale, so an unreviewed version could change semantics under us
 * without any signal. Better to refuse and be told than to silently mispatch.
 *
 * The newest reviewed release is 4.15.0.
 *
 * keychain layout: the keychain seam in every listed release up to 4.13.6 is
 * byte-identical (sha256 1de3ae85c2f856931d3528982a5a5419f9788b0053f77239c8a9a0f587d3e129).
 * 4.12.0's auth module removes the old OAuth-to-CSRF session conversion but
 * preserves the keychain mutations and refresh boundary wrapped here; 4.12.1,
 * 4.12.2, 4.13.0, 4.13.3 and 4.13.6 ship that same auth/OAuth source (hashes
 * f59db643… / ee0c6926…). 4.13.x's only auth change is interactive MFA in the
 * basic-auth UI session login (basic-auth/UISession.js, mfa-code-prompt.js), which
 * never reaches the keychain or the stored credential shape.
 *
 * credential-store layout (4.14.0+, reviewed by hand — the review script reports
 * `seams-changed` against any keychain-layout baseline, as it should): auth/index.js
 * (feb1b5f3…) differs from 4.13.x only in routing getParsedCredentials and the
 * three mutations through credentialStore.read/write/hasStoredData/reset; the
 * refresh boundary and the stored JSON shape are unchanged, and OAuth/index.js is
 * still ee0c6926…. keychain/index.js (60f0da92…) gains an account parameter and
 * getSecret/setSecret for the encryption key. credential-store/index.js is
 * 114fbe76… in 4.14.0 and ed0e784f… in 4.14.2–4.14.4 (an env-supplied key source
 * and a refusal to overwrite an unreadable file); both export the same four
 * functions and the shim replaces all four, so neither release's storage internals
 * — including 4.14.0's raw-key bug on Secret Service backends that are not
 * binary-safe — are reachable while the shim is installed. No module outside
 * dist/auth, in sdk-cli or in @servicenow/sdk, references the keychain,
 * credential-store or key-provider modules.
 *
 * review-sdk-version.mjs verdicts, release by release: 4.13.6 is `identical` to
 * 4.13.3 (every dist/auth file byte-identical); 4.14.0 (vs 4.13.6) and 4.14.2 (vs
 * 4.14.0, key-provider.js) are `seams-changed` and were the hand review above;
 * 4.14.3 and 4.14.4 are `identical` to 4.14.2. 4.15.0 is `seams-changed` against
 * 4.14.4: credential-store/index.js (18484530…) switches the decrypt-failure
 * confirmation to @inquirer/confirm. The storage functions, file format, key
 * provider and OAuth refresh seam are unchanged. CodeGrant changes the prompt
 * and browser fallback, and UISession changes interactive MFA. No release adds
 * a keychain or credential-store caller outside dist/auth.
 * The registry never published 4.11.1, 4.13.1, 4.13.2, 4.13.4, 4.13.5 or 4.14.1;
 * 4.9.1 and 4.10.0 remain unlisted because they were not reviewed, not by oversight.
 */
export const KNOWN_GOOD_VERSIONS = new Set(['4.9.0', '4.9.2', '4.10.1', '4.11.0', '4.11.2', '4.12.0', '4.12.1', '4.12.2', '4.13.0', '4.13.3', '4.13.6', '4.14.0', '4.14.2', '4.14.3', '4.14.4', '4.15.0']);

export interface SdkCliCandidate {
    keychainPath: string;
    packageRoot: string;
    version: string | null;
}


/**
 * Global node_modules roots, without shelling out to `npm root -g`.
 *
 * Derived from process.execPath so it follows nodenv/nvm/volta automatically:
 *   <prefix>/bin/node  ->  <prefix>/lib/node_modules
 * `npm root -g` would be authoritative but costs a subprocess on every shim
 * install, which is on the hot path for every CLI invocation.
 */
function globalNodeModulesRoots(): string[] {
    const roots: string[] = [];
    try {
        const prefix = dirname(dirname(process.execPath)); // .../bin/node -> ...
        roots.push(`${prefix}/lib/node_modules`);
    } catch {
        /* non-standard layout */
    }
    if (process.env.NODE_PATH) {
        for (const p of process.env.NODE_PATH.split(':')) if (p) roots.push(p);
    }
    return roots.filter((r) => existsSync(r));
}

function versionOfPackageAt(keychainPath: string): { root: string; version: string | null } {
    // dist/auth/keychain/index.js -> up four levels is the package root
    const root = dirname(dirname(dirname(dirname(keychainPath))));
    try {
        const pkg = JSON.parse(readFileSync(`${root}/package.json`, 'utf8')) as { version?: string };
        return { root, version: pkg.version ?? null };
    } catch {
        return { root, version: null };
    }
}

/**
 * Best-effort eager discovery. Legal because @servicenow/sdk-cli declares no
 * `exports` map, so deep requires resolve normally.
 *
 * Every resolution is individually guarded — a base that cannot see the package
 * is the common case, not an error.
 */
export function findSdkCliCandidates(extraBases: string[] = []): SdkCliCandidate[] {
    const bases = new Set<string>([process.cwd(), ...extraBases]);

    if (process.argv[1]) bases.add(dirname(process.argv[1]));

    // The global install matters and is not reachable from cwd. `now-sdk` is
    // typically installed with `npm i -g`, so the SDK — and the native
    // @napi-rs/keyring beside it — live under the global root, which ordinary
    // node resolution from a project directory will never find.
    for (const globalRoot of globalNodeModulesRoots()) {
        bases.add(globalRoot);
        bases.add(`${globalRoot}/@servicenow/sdk`);
    }

    const found = new Map<string, SdkCliCandidate>();
    for (const base of bases) {
        try {
            const req = createRequire(base.endsWith('/') ? base : `${base}/`);
            const keychainPath = req.resolve(KEYCHAIN_SUBPATH);
            if (!found.has(keychainPath)) {
                const { root, version } = versionOfPackageAt(keychainPath);
                found.set(keychainPath, { keychainPath, packageRoot: root, version });
            }
        } catch {
            /* this base cannot see the package — expected */
        }
    }
    return [...found.values()];
}

/** Copies already in the CJS module cache, which the eager sweep must also patch. */
export function findLoadedKeychainModules(): string[] {
    return Object.keys(moduleInternals._cache ?? {}).filter((p) => KEYCHAIN_PATH_RE.test(p));
}

export function versionForKeychainPath(keychainPath: string): string | null {
    return versionOfPackageAt(keychainPath).version;
}
