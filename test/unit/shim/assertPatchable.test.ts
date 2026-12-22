import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assertPatchable, KeyChainLike, keychainPathForSeam } from '../../../src/shim/patch.js';
import { KNOWN_GOOD_VERSIONS } from '../../../src/shim/locateSdkCli.js';
import { ShimPreconditionError, isCredentialStoreError } from '../../../src/errors.js';

let dir: string;

/**
 * assertPatchable derives the version from the package.json four levels above
 * the keychain path, so a fixture only needs that file — no real module.
 */
async function keychainPathForVersion(version: string, credentialStore = false): Promise<string> {
    const root = join(dir, `sdk-cli-${version}${credentialStore ? '-credential-store' : ''}`, '@servicenow', 'sdk-cli');
    await mkdir(join(root, 'dist', 'auth', 'keychain'), { recursive: true });
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: '@servicenow/sdk-cli', version }));
    if (credentialStore) {
        // The layout is detected from this file's presence next to the keychain.
        await mkdir(join(root, 'dist', 'auth', 'credential-store'), { recursive: true });
        await writeFile(join(root, 'dist', 'auth', 'credential-store', 'index.js'), '');
    }
    return join(root, 'dist', 'auth', 'keychain', 'index.js');
}

function goodKeyChain(): KeyChainLike {
    return {
        prototype: {
            getPassword: async () => null,
            setPassword: async () => {},
            deletePassword: async () => true,
        },
    };
}

/** The 4.14+ KeyChain, which also serves the encryption key as a binary secret. */
function secretKeyChain(): KeyChainLike {
    const keychain = goodKeyChain();
    keychain.prototype.getSecret = async () => null;
    keychain.prototype.setSecret = async () => {};
    return keychain;
}

beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'sncs-shim-'));
});

afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
});

describe('assertPatchable version gate', () => {
    it('contains exactly the reviewed versions', () => {
        expect([...KNOWN_GOOD_VERSIONS]).toEqual(['4.9.0', '4.9.2', '4.10.1', '4.11.0', '4.11.2', '4.12.0', '4.12.1', '4.12.2', '4.13.0', '4.13.3',
            '4.13.6', '4.14.0', '4.14.2', '4.14.3', '4.14.4', '4.15.0']);
    });

    it.each([...KNOWN_GOOD_VERSIONS])('accepts verified version %s', async (version) => {
        const path = await keychainPathForVersion(version);
        expect(() => assertPatchable(path, goodKeyChain())).not.toThrow();
    });

    // Derived from the newest reviewed release, so allowlisting a new version never
    // turns one of these into an accepted one. 4.8.0 predates the shim; 4.11.1,
    // 4.13.4 and 4.14.1 were never published.
    const newest = [...KNOWN_GOOD_VERSIONS].map((v) => v.split('.').map(Number))
        .sort((a, b) => a[0]! - b[0]! || a[1]! - b[1]! || a[2]! - b[2]!).at(-1)!;
    const unreviewed = ['4.8.0', '4.11.1', '4.13.4', '4.14.1', `${newest[0]}.${newest[1]! + 1}.0`, `${newest[0]! + 1}.0.0`];

    it.each(unreviewed)('refuses unverified version %s', async (version) => {
        const path = await keychainPathForVersion(version);
        let thrown: unknown;
        try {
            assertPatchable(path, goodKeyChain());
        } catch (err) {
            thrown = err;
        }
        expect(thrown).toBeInstanceOf(ShimPreconditionError);
        if (!isCredentialStoreError(thrown)) throw new Error('unreachable');
        expect(thrown.remediation).toContain('KNOWN_GOOD_VERSIONS');
        expect(thrown.remediation).toContain('SN_CRED_STORE_DISABLE');
        // Method presence is not a review: 4.14 kept every KeyChain method and still moved storage.
        expect(thrown.remediation).toContain(`review-sdk-version.mjs ${version}`);
        expect(thrown.remediation).not.toMatch(/once the methods exist/i);
    });

    it('passes the version gate when no package.json is readable, but still checks shape', () => {
        const path = join(dir, 'nowhere', 'dist', 'auth', 'keychain', 'index.js');
        expect(() => assertPatchable(path, goodKeyChain())).not.toThrow();
        expect(() => assertPatchable(path, { prototype: {} })).toThrow(ShimPreconditionError);
    });
});

describe('assertPatchable shape check', () => {
    it.each(['getPassword', 'setPassword', 'deletePassword'] as const)(
        'refuses a keychain missing %s',
        async (method) => {
            const path = await keychainPathForVersion('4.10.1');
            const keychain = goodKeyChain();
            delete keychain.prototype[method];
            let thrown: unknown;
            try {
                assertPatchable(path, keychain);
            } catch (err) {
                thrown = err;
            }
            expect(thrown).toBeInstanceOf(ShimPreconditionError);
            expect((thrown as Error).message).toContain(method);
        },
    );

    it.each(['getPassword', 'setPassword', 'deletePassword', 'getSecret', 'setSecret'] as const)(
        'refuses a credential-store layout keychain missing %s',
        async (method) => {
            const path = await keychainPathForVersion('4.14.4', true);
            expect(() => assertPatchable(path, secretKeyChain())).not.toThrow();
            const keychain = secretKeyChain();
            delete keychain.prototype[method];
            expect(() => assertPatchable(path, keychain)).toThrow(method);
        },
    );

    it('does not require the secret methods in the keychain layout', async () => {
        const path = await keychainPathForVersion('4.13.6');
        expect(() => assertPatchable(path, goodKeyChain())).not.toThrow();
    });

    it('refuses an export without a prototype', async () => {
        const path = await keychainPathForVersion('4.10.1');
        expect(() => assertPatchable(path, {} as KeyChainLike)).toThrow(ShimPreconditionError);
    });
});

/**
 * The keychain path derived from a seam keys transactionRequiredPaths and the
 * module-cache lookup, so it must be the exact string Node caches the keychain
 * under. A mixed `\\keychain/index.js` on Windows matches neither, and the
 * captured-mutation guard silently never arms.
 */
describe('keychainPathForSeam', () => {
    const roots = {
        posix: '/p/node_modules/@servicenow/sdk-cli/dist/auth/',
        windows: 'C:\\p\\node_modules\\@servicenow\\sdk-cli\\dist\\auth\\',
    };
    it.each(Object.entries(roots))('keeps %s separators for every seam', (_name, root) => {
        const sep = root.endsWith('\\') ? '\\' : '/';
        const keychain = `${root}keychain${sep}index.js`;
        expect(keychainPathForSeam(`${root}index.js`)).toBe(keychain);
        expect(keychainPathForSeam(`${root}OAuth${sep}index.js`)).toBe(keychain);
        expect(keychainPathForSeam(`${root}credential-store${sep}index.js`)).toBe(keychain);
    });
});
