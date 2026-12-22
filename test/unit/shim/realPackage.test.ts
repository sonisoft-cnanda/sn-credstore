import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { createHash, randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import { access, cp, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { runInNewContext } from 'node:vm';
import { loadConfig } from '../../../src/config.js';
import { listAliases } from '../../../src/api.js';
import { sanitizeProcessError } from '../../../src/redact.js';
import { KNOWN_GOOD_VERSIONS, storageLayoutFor } from '../../../src/shim/locateSdkCli.js';
import { assertPatchable, patchKeyChainModule, patchSdkOperationModule, resetVaultForTesting } from '../../../src/shim/patch.js';
import { FILE_STORE_TRIPWIRES, ensureSdkCliFixture, seedFileStore } from '../../helpers/sdkCliFixture.js';
import { requireOption } from '../../helpers/nodeOptions.js';

/** keychain/index.js is byte-identical across every reviewed release of a storage layout. */
const REVIEWED_KEYCHAIN_SHA256 = {
    keychain: '1de3ae85c2f856931d3528982a5a5419f9788b0053f77239c8a9a0f587d3e129',
    'credential-store': '60f0da92d479e085820970a1601bfc7750631c6ad005dfd024cdcb55989988d6',
} as const;
/** The bootstrap-order tests install these published releases in full, one per storage layout. */
const KEYCHAIN_LAYOUT_SDK = '4.13.6';
const NEWEST_SDK = '4.15.0';

const dirs: string[] = [];
const execFileAsync = promisify(execFile);

beforeEach(() => resetVaultForTesting());
afterAll(async () => Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true }))));

const ONE_ALIAS = {
    fixturealias: {
        isDefault: true,
        alias: 'fixturealias',
        creds: { instanceUrl: 'https://fixture.invalid', type: 'basic', username: 'fixture', password: 'fabricated' },
    },
};
const TWO_ALIASES = {
    ...ONE_ALIAS,
    secondfixture: {
        isDefault: false,
        alias: 'secondfixture',
        creds: { instanceUrl: 'https://second.invalid', type: 'basic', username: 'fixture', password: 'fabricated' },
    },
};

/**
 * Environment for a child process that loads a real, fully installed SDK.
 *
 * Belt and braces on top of the shim: with an env-supplied key and a run-owned
 * credentials dir, a 4.14+ SDK that slipped past the patch writes into this sandbox
 * (and the test then fails on its assertions) rather than into the developer's
 * keyring or ~/.now-sdk. No D-Bus session means no Secret Service for older SDKs.
 */
function sandboxEnv(blobPath: string, sdkCredentialsDir: string, keyringGuard: string): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {
        ...process.env,
        SN_CRED_STORE: 'file',
        SN_CRED_STORE_PATH: blobPath,
        SN_SDK_CREDENTIALS_DIR: sdkCredentialsDir,
        SN_SDK_KEY_SOURCE: 'env',
        SN_SDK_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
        NODE_OPTIONS: requireOption(keyringGuard),
        // Were SN_CRED_STORE_PATH ever ignored, the fallback store and config resolve
        // here too, not in the developer's own state and config directories.
        XDG_CONFIG_HOME: join(dirname(blobPath), 'xdg-config'),
        XDG_STATE_HOME: join(dirname(blobPath), 'xdg-state'),
    };
    // The SDK deliberately makes removeCredentials a no-op under test. These are
    // fresh real-package integration processes, not mocked SDK units, so exercise
    // the production branch.
    for (const key of ['NODE_ENV', 'DBUS_SESSION_BUS_ADDRESS', 'SN_CRED_STORE_DISABLE']) delete env[key];
    return env;
}

/**
 * Preloaded into every child: @napi-rs/keyring resolves to a stub, so no code path
 * can reach the developer's real OS keyring, and a process that so much as opens an
 * entry exits non-zero. The SDK's KeyChain swallows errors, hence the exit check
 * rather than relying on the throw.
 */
const KEYRING_GUARD = `'use strict';
const Module = require('node:module');
let reached = 0;
const load = Module._load;
Module._load = function (request, ...rest) {
    if (request === '@napi-rs/keyring') {
        return { Entry: class { constructor() { reached++; throw new Error('OS keyring reached'); } } };
    }
    return load.call(this, request, ...rest);
};
process.on('exit', () => {
    if (reached > 0) { process.stderr.write('OS keyring reached ' + reached + ' time(s)\\n'); process.exitCode = 1; }
});
`;

/**
 * A fabricated @napi-rs/keyring for the keyring import: it serves the pre-4.14
 * entry (ServiceNow/now-sdk) and, when the fixture has one, now-sdk 4.14's key
 * (ServiceNow/now-sdk-credentials-key) from the JSON file SNCS_KEYRING_FIXTURE
 * names. It has no write or delete methods, and any other entry fails the process.
 */
const KEYRING_FIXTURE = `'use strict';
const Module = require('node:module');
const { readFileSync } = require('node:fs');
const load = Module._load;
const fixture = () => JSON.parse(readFileSync(process.env.SNCS_KEYRING_FIXTURE, 'utf8'));
const secretFor = (account) => {
    if (account === 'now-sdk') return fixture().legacy;
    if (account === 'now-sdk-credentials-key') return fixture().key;
    process.stderr.write('unexpected keyring entry ' + account + '\\n');
    process.exit(3);
};
Module._load = function (request, ...rest) {
    if (request === '@napi-rs/keyring') {
        return {
            Entry: class {
                constructor(service, account) { this.account = account; }
                getPassword() { return secretFor(this.account); }
                getSecret() { const v = secretFor(this.account); return v === null ? null : Buffer.from(v, 'utf8'); }
            },
            AsyncEntry: class {
                constructor(service, account) { this.account = account; }
                async getSecret() { const v = secretFor(this.account); return v === null ? undefined : Buffer.from(v, 'utf8'); }
            },
        };
    }
    return load.call(this, request, ...rest);
};
`;

async function writeKeyringGuard(dir: string): Promise<string> {
    const guard = join(dir, 'keyring-guard.cjs');
    await writeFile(guard, KEYRING_GUARD);
    return guard;
}

let packed: Promise<string> | undefined;
/** `npm pack` this package once per run. */
function packedTarball(): Promise<string> {
    packed ??= (async () => {
        const packDir = await mkdtemp(join(tmpdir(), 'sncs-pack-'));
        dirs.push(packDir);
        const result = await execFileAsync('npm', ['pack', '--pack-destination', packDir], {
            cwd: resolve(process.cwd()),
            timeout: 120_000,
        });
        return join(packDir, result.stdout.trim().split('\n').at(-1)!);
    })();
    return packed;
}

const consumers = new Map<string, Promise<{ dir: string; consumerDir: string; nestedDir: string }>>();
/** A consumer project with the published sdk-cli and the packed shim installed, plus a nested copy. */
function consumerFor(version: string): Promise<{ dir: string; consumerDir: string; nestedDir: string }> {
    let consumer = consumers.get(version);
    if (consumer === undefined) {
        consumer = (async () => {
            const dir = await mkdtemp(join(tmpdir(), `sncs-bootstrap-${version}-`));
            dirs.push(dir);
            const consumerDir = join(dir, 'consumer');
            const nestedDir = join(consumerDir, 'nested');
            await mkdir(nestedDir, { recursive: true });
            // Each its own package.json, or npm walks up to the nearest one and installs
            // there: the "nested" copy would land in the consumer, and the consumer in
            // whatever project the temp directory happens to sit inside.
            await writeFile(join(consumerDir, 'package.json'), JSON.stringify({ name: 'consumer-fixture', private: true }));
            await writeFile(join(nestedDir, 'package.json'), JSON.stringify({ name: 'nested-fixture', private: true }));
            const npmEnv = { ...process.env };
            // npm exports the user's global allow-scripts setting into npm-run
            // children. npm 11 rejects that option for a project-scoped install
            // even when --ignore-scripts is explicit, so keep the fixture isolated
            // from user configuration.
            delete npmEnv.npm_config_allow_scripts;
            const install = ['install', '--userconfig=/dev/null', '--ignore-scripts', '--no-audit', '--no-fund'];
            await execFileAsync('npm', [...install, `@servicenow/sdk-cli@${version}`, await packedTarball()],
                { cwd: consumerDir, env: npmEnv, timeout: 180_000 });
            await execFileAsync('npm', [...install, `@servicenow/sdk-cli@${version}`],
                { cwd: nestedDir, env: npmEnv, timeout: 180_000 });
            return { dir, consumerDir, nestedDir };
        })();
        consumers.set(version, consumer);
    }
    return consumer;
}

/** Evaluate a published CommonJS source with an explicit dependency map. */
function evaluate(source: string, dependencies: Record<string, unknown>): Record<string, unknown> {
    const exports: Record<string, unknown> = {};
    runInNewContext(source, { exports, process, Buffer,
        require: (name: string): unknown => {
            if (!(name in dependencies)) throw new Error(`Unexpected SDK dependency: ${name}`);
            return dependencies[name];
        },
    });
    return exports;
}

/** A dependency the patched path must never touch: any property read fails the test. */
function unreachable(name: string): unknown {
    return new Proxy({}, { get: (_target, property) => { throw new Error(`${name}.${String(property)} reached`); } });
}

describe('published sdk-cli compatibility', () => {
    it.each([KEYCHAIN_LAYOUT_SDK, NEWEST_SDK])('supports every fresh-process bootstrap order with the packed package (sdk-cli %s)', async (version) => {
        const { dir, consumerDir, nestedDir } = await consumerFor(version);

        const operationBody = `
            const expectedPath = process.env.SN_CRED_STORE_PATH;
            const api = await import('@sonisoft/sn-credstore');
            if ((await api.listAliases()).path !== expectedPath) throw new Error('sandbox path mismatch');
            const fabricated = {type:'basic',instanceUrl:'https://fixture.invalid',username:'fixture',password:'fabricated'};
            await auth.storeCredentials('first', fabricated, true);
            await auth.storeCredentials('second', fabricated, false);
            await auth.updateDefaultCredential('second');
            await auth.removeCredentials('first');
            const aliases = await api.listAliases();
            if (aliases.aliases.length !== 1 || aliases.aliases[0].alias !== 'second' || !aliases.aliases[0].isDefault) {
                throw new Error('fabricated operations did not persist safely');
            }
            process.stdout.write('verified');
        `;
        const authFirstBody = `
            const api = await import('@sonisoft/sn-credstore');
            if ((await api.listAliases()).path !== process.env.SN_CRED_STORE_PATH) throw new Error('sandbox path mismatch');
            if (await auth.getDefaultCredentials() !== undefined) throw new Error('expected an empty run-owned store');
            const fabricated = {type:'basic',instanceUrl:'https://fixture.invalid',username:'fixture',password:'fabricated'};
            const {createRequire} = await import('node:module');
            const current = createRequire(import.meta.url)('@servicenow/sdk-cli/dist/auth/index.js');
            await current.storeCredentials('blocked', fabricated, true);
            await current.storeCredentials('other', fabricated, false);
            for (const [name, operation] of [
                ['store', () => auth.storeCredentials('captured', fabricated, false)],
                ['default', () => auth.updateDefaultCredential('other')],
                ['remove', () => auth.removeCredentials('blocked')],
                ['remove all', () => auth.removeCredentials('all')],
            ]) {
                try { await operation(); throw new Error('captured ' + name + ' mutation did not fail closed'); }
                catch (error) {
                    if (error.code !== 'SHIM_PRECONDITION_FAILED') throw error;
                }
            }
            if ((await api.listAliases()).aliases.length !== 2) throw new Error('a captured mutation changed the store');
            await current.removeCredentials('blocked');
            await current.removeCredentials('other');
            await current.storeCredentials('first', fabricated, true);
            await current.storeCredentials('second', fabricated, false);
            await current.updateDefaultCredential('second');
            await current.removeCredentials('first');
            const aliases = await api.listAliases();
            if (aliases.aliases.length !== 1 || aliases.aliases[0].alias !== 'second' || !aliases.aliases[0].isDefault) {
                throw new Error('wrapped mutations did not persist safely');
            }
            process.stdout.write('verified');
        `;
        const scripts: Array<[string, string, string[]]> = [
            ['register-first.mjs', `import '@sonisoft/sn-credstore/register';\nimport * as auth from '@servicenow/sdk-cli/dist/auth/index.js';\n${operationBody}`, []],
            // Node snapshots named CommonJS exports before the later register
            // module can replace mutation functions in this order. Reads remain
            // safe through the patched storage seam; captured mutations must fail
            // closed, while the current CommonJS exports remain transactional.
            ['auth-first.mjs', `import * as auth from '@servicenow/sdk-cli/dist/auth/index.js';\nimport '@sonisoft/sn-credstore/register';\n${authFirstBody}`, []],
            ['dynamic.mjs', `await import('@sonisoft/sn-credstore/register');\nconst auth = await import('@servicenow/sdk-cli/dist/auth/index.js');\n${operationBody}`, []],
            ['preload.cjs', `(async () => { const auth = require('@servicenow/sdk-cli/dist/auth/index.js');\n${operationBody} })().catch((error) => { console.error(error.message); process.exitCode = 1; });`, [
                '--require', join(consumerDir, 'node_modules', '@sonisoft', 'sn-credstore', 'preload.cjs'),
            ]],
            ['repeat-and-nested.cjs', `(async () => {
                const shim = require('@sonisoft/sn-credstore');
                shim.installKeyChainShim();
                shim.installKeyChainShim();
                const {createRequire} = require('node:module');
                const nestedRequire = createRequire(${JSON.stringify(join(nestedDir, 'entry.cjs'))});
                const authPath = '@servicenow/sdk-cli/dist/auth/index.js';
                if (nestedRequire.resolve(authPath) === require.resolve(authPath)) throw new Error('the nested copy is the consumer copy');
                const auth = nestedRequire(authPath);
                ${operationBody}
            })().catch((error) => { console.error(error.message); process.exitCode = 1; });`, []],
        ];

        const keyringGuard = await writeKeyringGuard(dir);
        for (const [name, source, nodeArgs] of scripts) {
            const script = join(consumerDir, name);
            const blobPath = join(dir, `${name}.credentials.json`);
            const sdkCredentialsDir = join(dir, `${name}.now-sdk`);
            await writeFile(script, source);
            const result = await execFileAsync(process.execPath, [...nodeArgs, script], {
                cwd: consumerDir,
                env: sandboxEnv(blobPath, sdkCredentialsDir, keyringGuard),
                timeout: 30_000,
            });
            expect(result.stdout.trimEnd().endsWith('verified')).toBe(true);
            expect(`${result.stdout}\n${result.stderr}`).not.toMatch(/fabricated|refresh_token|access_token/i);
            // The SDK's own 4.14+ store was never written: everything went to the vault.
            await expect(access(join(sdkCredentialsDir, 'credentials.enc'))).rejects.toMatchObject({ code: 'ENOENT' });
        }
    }, 600_000);

    it(`imports and renews a regular OAuth grant written by sdk-cli ${NEWEST_SDK} in fresh headless processes`, async () => {
        const { dir, consumerDir } = await consumerFor(NEWEST_SDK);
        const blobPath = join(dir, 'import.credentials.json');
        const sdkCredentialsDir = join(dir, 'import.now-sdk');
        const env = sandboxEnv(blobPath, sdkCredentialsDir, await writeKeyringGuard(dir));
        for (const key of ['DISPLAY', 'WAYLAND_DISPLAY', 'XDG_RUNTIME_DIR', 'KDE_FULL_SESSION', 'SDK_OAUTH_APP_CLIENT_ID',
            'SN_CRED_STORE_CLIENT_ALIAS', 'SN_CRED_STORE_INSTANCE_URL', 'SN_CRED_STORE_CLIENT_ID',
            'SN_CRED_STORE_CLIENT_SECRET', 'SN_CRED_STORE_CLIENT_SECRET_FILE']) delete env[key];
        const runFixture = async (name: string, args: string[], processEnv = env) => {
            try {
                return await execFileAsync(process.execPath, args, { cwd: consumerDir, env: processEnv, timeout: 30_000 });
            } catch (error) {
                const safe = sanitizeProcessError(error);
                throw new Error(`OAuth import fixture ${name} failed (exit=${safe.code}, signal=${safe.signal})`);
            }
        };
        const cli = join(process.cwd(), 'bin', 'sn-credstore.js');
        const listed = await runFixture('list', [cli, 'auth', '--list', '--json']);
        expect(JSON.parse(listed.stdout).path).toBe(blobPath);
        // The guard trips: opening any keyring entry fails the process, even when the error is swallowed.
        const probe = join(consumerDir, 'keyring-guard-probe.cjs');
        await writeFile(probe, `try { new (require('@napi-rs/keyring').Entry)('ServiceNow', 'now-sdk'); } catch {}`);
        await expect(execFileAsync(process.execPath, [probe], { cwd: consumerDir, env, timeout: 30_000 }))
            .rejects.toMatchObject({ code: 1, stderr: expect.stringContaining('OS keyring reached') });

        // 1. The real SDK, WITHOUT the shim, writes its own encrypted store.
        const writer = join(consumerDir, 'write-now-sdk-store.cjs');
        await writeFile(writer, `(async () => {
            const auth = require('@servicenow/sdk-cli/dist/auth/index.js');
            const oauth = {type:'oauth',instanceUrl:'https://fixture.invalid',token_type:'Bearer',
                access_token:'fabricated-access-initial', refresh_token:'fabricated-refresh-initial',
                expires_at:Math.floor(Date.now() / 1000) + 3600};
            await auth.storeCredentials('first', oauth, true);
            await auth.storeCredentials('second', {type:'basic',instanceUrl:'https://second.invalid',
                username:'fixture',password:'fabricated'}, false);
            process.stdout.write('written');
        })().catch(() => { console.error('SDK fixture write failed'); process.exitCode = 1; });`);
        const written = await runFixture('SDK write', [writer]);
        expect(written.stdout).toContain('written');
        const encrypted = join(sdkCredentialsDir, 'credentials.enc');
        const before = await readFile(encrypted);

        // 2. The keyring blob is no longer the SDK's copy once credentials.enc exists.
        await expect(execFileAsync(process.execPath, [cli, 'import', '--from', 'keyring'], { env, timeout: 30_000 }))
            .rejects.toMatchObject({ code: 2 });
        // 3. --from now-sdk imports both aliases with the default intact.
        const imported = await runFixture('import', [cli, 'import', '--from', 'now-sdk']);
        expect(`${imported.stdout}\n${imported.stderr}`).not.toMatch(/fabricated/);
        const config = { ...loadConfig(), store: 'file' as const, disabled: false, blobPath };
        const { path, aliases } = await listAliases(config);
        expect(path).toBe(blobPath);
        expect(aliases.map((a) => [a.alias, a.isDefault, a.type])).toEqual([['first', true, 'oauth'], ['second', false, 'basic']]);
        const originalSecond = JSON.parse(await readFile(blobPath, 'utf8')).second;

        // 4. Run the packed native resolver with only the imported store. The test
        // intercepts the HTTPS exchange so no child can reach an actual instance.
        const resolver = join(consumerDir, 'resolve-imported-grant.mjs');
        const requests = join(dir, 'import.refresh-requests');
        await writeFile(resolver, `
            import { appendFile } from 'node:fs/promises';
            import { listAliases, resolveCredential } from '@sonisoft/sn-credstore';

            const [phase, advance, requests, alias] = process.argv.slice(2);
            const systemNow = Date.now;
            Date.now = () => systemNow() + Number(advance) * 1000;
            if ((await listAliases()).path !== process.env.SN_CRED_STORE_PATH) throw new Error('Sandbox mismatch');
            const expectedRefresh = phase === 'rotate' ? 'fabricated-refresh-initial' : 'fabricated-refresh-rotated';
            globalThis.fetch = async (url, options) => {
                if (!['rotate', 'omit', 'reject'].includes(phase)) throw new Error('Unexpected refresh attempt');
                const form = options?.body;
                if (String(url) !== 'https://fixture.invalid/oauth_token.do' || options.method !== 'POST' ||
                    form.size !== 3 || form.get('grant_type') !== 'refresh_token' ||
                    form.get('client_id') !== '543e5655f77746a28228c6009a599dfb' ||
                    form.get('refresh_token') !== expectedRefresh) throw new Error('Unexpected refresh request');
                await appendFile(requests, phase + '\\n');
                if (phase === 'reject') {
                    return Response.json({ error: 'invalid_grant', error_description: 'fabricated-private-server-detail' }, { status: 400 });
                }
                return Response.json({
                    access_token: phase === 'rotate' ? 'fabricated-access-rotated' : 'fabricated-access-unrotated',
                    ...(phase === 'rotate' ? { refresh_token: 'fabricated-refresh-rotated' } : {}),
                    token_type: 'Bearer', expires_in: 3600,
                });
            };

            try {
                const cred = await resolveCredential(alias);
                const access = { fresh: 'initial', rotate: 'rotated', reuse: 'rotated', omit: 'unrotated' }[phase];
                const refresh = phase === 'fresh' ? 'initial' : 'rotated';
                if (!access || cred.type !== 'oauth' || cred.access_token !== 'fabricated-access-' + access ||
                    cred.refresh_token !== 'fabricated-refresh-' + refresh || cred.expires_at <= Date.now() / 1000 + 900) {
                    throw new Error('Unexpected credential result');
                }
            } catch (error) {
                if (phase !== 'reject' || error.code !== 'AUTH_INVALID_GRANT' || !error.remediation.includes('auth --add') ||
                    JSON.stringify(error).includes('fabricated-private-server-detail') || error.message.includes('fabricated')) {
                    console.error('Stored credential resolution failed', error.code ?? '');
                    process.exit(1);
                }
            }
            process.stdout.write('verified');
        `);
        const resolveGrant = async (phase: string, advance = 0, alias?: string): Promise<void> => {
            const args = [resolver, phase, String(advance), requests, ...(alias === undefined ? [] : [alias])];
            const output = await runFixture(phase, args, {
                ...env, SN_SDK_CREDENTIALS_DIR: join(dir, 'absent-sdk-store'), SN_SDK_ENCRYPTION_KEY: undefined,
            });
            expect(output.stdout === 'verified').toBe(true);
            expect(/fabricated|OS keyring reached/i.test(output.stderr)).toBe(false);
        };
        await resolveGrant('fresh');
        await expect(access(requests)).rejects.toMatchObject({ code: 'ENOENT' });
        await Promise.all(Array.from({ length: 20 }, (_, index) => resolveGrant('rotate', 3601, index % 2 ? 'first' : undefined)));
        await resolveGrant('reuse', 3601);
        expect(await readFile(requests, 'utf8')).toBe('rotate\n');
        await resolveGrant('omit', 7202);
        const saved = await readFile(blobPath, 'utf8');
        const savedStore = JSON.parse(saved);
        expect(savedStore.first.creds.refresh_token === 'fabricated-refresh-rotated').toBe(true);
        expect(savedStore.first.creds.access_token === 'fabricated-access-unrotated').toBe(true);
        expect(Object.keys(savedStore).sort()).toEqual(['first', 'second']);
        expect(savedStore.first.isDefault).toBe(true);
        expect(JSON.stringify(savedStore.second) === JSON.stringify(originalSecond)).toBe(true);
        expect((await readdir(dir)).some((name) => name.endsWith('.lock') || name.includes('.tmp.') || name.includes('.pending-'))).toBe(false);
        expect(await readdir(blobPath + '.lock.queue')).toEqual([]);
        await resolveGrant('reject', 10803);
        expect(await readFile(requests, 'utf8')).toBe('rotate\nomit\nreject\n');
        expect((await readFile(blobPath, 'utf8')) === saved).toBe(true);

        // 5. The SDK's copy is byte-for-byte untouched, and the cleanup advice says
        //    what `now-sdk auth --delete all` takes with it.
        expect(await readFile(encrypted)).toEqual(before);
        expect(imported.stdout).toContain('that deletes this store instead');
        expect(imported.stdout).not.toContain('SN_CRED_STORE_DISABLE=1');
    }, 600_000);

    it(`recovers an unreadable store with a pending update through sdk-cli ${NEWEST_SDK}'s removeCredentials('all')`, async () => {
        // The SDK's own `auth --delete all` path, wrapped by the shim: absorbing the
        // pending update first would read the unreadable blob and fail before reset.
        const { dir, consumerDir } = await consumerFor(NEWEST_SDK);
        const storeDir = join(dir, 'delete-all');
        await mkdir(storeDir, { recursive: true });
        const blobPath = join(storeDir, 'credentials.json');
        const env = sandboxEnv(blobPath, join(dir, 'delete-all.now-sdk'), await writeKeyringGuard(dir));
        await writeFile(blobPath, '{not valid json', { mode: 0o600 });
        await writeFile(`${blobPath}.pending-1-fixture`, JSON.stringify(ONE_ALIAS), { mode: 0o600 });

        const script = join(consumerDir, 'delete-all.cjs');
        await writeFile(script, `const shim = require('@sonisoft/sn-credstore');
            shim.installKeyChainShim();
            (async () => {
                // Verify the sandbox before deleting. Listing validates the
                // keystore, and this fixture is deliberately corrupt.
                const config = shim.loadConfig();
                if (config.store !== 'file' || config.blobPath !== process.env.SN_CRED_STORE_PATH) throw new Error('sandbox path mismatch');
                if (globalThis[shim.ACTIVE_SYMBOL] !== true) throw new Error('shim not marked active');
                const auth = require('@servicenow/sdk-cli/dist/auth/index.js');
                await auth.removeCredentials('all');
                process.stdout.write('verified');
            })().catch((error) => { console.error(error.code ?? error.message); process.exitCode = 1; });`);
        const result = await execFileAsync(process.execPath, [script], { cwd: consumerDir, env, timeout: 30_000 });
        expect(result.stdout).toContain('verified');
        expect((await readdir(storeDir)).filter((f) => f === 'credentials.json' || f.includes('.pending-'))).toEqual([]);
    }, 600_000);

    it('imports the pre-4.14 keyring copy only while no now-sdk 4.14 key is in the keyring', async () => {
        const dir = await mkdtemp(join(tmpdir(), 'sncs-keyring-import-'));
        dirs.push(dir);
        const blobPath = join(dir, 'credentials.json');
        const fixture = join(dir, 'keyring.json');
        const keyring = join(dir, 'keyring-fixture.cjs');
        await writeFile(keyring, KEYRING_FIXTURE);
        // The selected SN_SDK_CREDENTIALS_DIR is empty throughout.
        const env = { ...sandboxEnv(blobPath, join(dir, 'now-sdk'), keyring), SNCS_KEYRING_FIXTURE: fixture };
        const cli = join(process.cwd(), 'bin', 'sn-credstore.js');
        const importKeyring = () => execFileAsync(process.execPath, [cli, 'import', '--from', 'keyring'], { env, timeout: 30_000 });

        // 1. A 4.14 key means some directory (here, not the selected one) holds the
        //    current copy: the keyring copy is stale, and nothing is imported.
        await writeFile(fixture, JSON.stringify({ legacy: JSON.stringify(ONE_ALIAS), key: randomBytes(32).toString('base64') }));
        await expect(importKeyring()).rejects.toMatchObject({ code: 2, stderr: expect.stringContaining('encryption key in the OS keyring') });
        await expect(stat(blobPath)).rejects.toMatchObject({ code: 'ENOENT' });

        // 2. No key: the keyring copy is the current one. It is imported, and the
        //    advice never recommends the delete that would remove it.
        await writeFile(fixture, JSON.stringify({ legacy: JSON.stringify(ONE_ALIAS), key: null }));
        const imported = await importKeyring();
        expect(`${imported.stdout}\n${imported.stderr}`).not.toMatch(/fabricated/);
        expect(imported.stdout).toContain('Leave it in place');
        expect(imported.stdout).not.toMatch(/SN_CRED_STORE_DISABLE=1|now-sdk's own copy/);
        const config = { ...loadConfig(), store: 'file' as const, disabled: false, blobPath };
        expect((await listAliases(config)).aliases.map((a) => a.alias)).toEqual(Object.keys(ONE_ALIAS));
    }, 120_000);

    it(`refuses references to sdk-cli ${NEWEST_SDK}'s own credential-store taken before the shim installed`, async () => {
        const { dir, consumerDir } = await consumerFor(NEWEST_SDK);
        const blobPath = join(dir, 'captured.credentials.json');
        const sdkCredentialsDir = join(dir, 'captured.now-sdk');
        const env = sandboxEnv(blobPath, sdkCredentialsDir, await writeKeyringGuard(dir));
        // Stands in for the SDK's file. Neither call below may change or delete it.
        await mkdir(sdkCredentialsDir, { recursive: true });
        const encrypted = join(sdkCredentialsDir, 'credentials.enc');
        const placeholder = randomBytes(64);
        await writeFile(encrypted, placeholder, { mode: 0o600 });

        // An ESM import snapshots the CommonJS exports, so these are the published
        // functions however the shim later replaces the module's properties.
        const script = join(consumerDir, 'captured-credential-store.mjs');
        await writeFile(script, `import * as sdkStore from '@servicenow/sdk-cli/dist/auth/credential-store/index.js';
            import '@sonisoft/sn-credstore/register';
            const api = await import('@sonisoft/sn-credstore');
            if ((await api.listAliases()).path !== process.env.SN_CRED_STORE_PATH) throw new Error('sandbox path mismatch');
            // read rewraps the tripwire as its own decrypt failure, so look along the cause chain.
            const tripped = (error) => error?.code === 'SHIM_PRECONDITION_FAILED' || (error?.cause !== undefined && tripped(error.cause));
            for (const [name, operation] of [['read', () => sdkStore.read()], ['write', () => sdkStore.write({})], ['reset', () => sdkStore.reset()]]) {
                let result;
                try { result = await operation(); } catch (error) { if (tripped(error)) continue; throw error; }
                throw new Error('captured ' + name + ' did not fail closed' + (name === 'read' && result !== undefined ? ' and returned credentials' : ''));
            }
            process.stdout.write('verified');
        `);
        const result = await execFileAsync(process.execPath, [script], { cwd: consumerDir, env, timeout: 30_000 });
        expect(result.stdout).toContain('verified');
        expect(await readFile(encrypted)).toEqual(placeholder);
    }, 600_000);

    it.each([...KNOWN_GOOD_VERSIONS])('patches the real published package %s', async (version) => {
        const fixture = await ensureSdkCliFixture(version);
        const pkg = JSON.parse(await readFile(join(fixture.packageRoot, 'package.json'), 'utf8')) as { version: string };
        expect(pkg.version).toBe(version);
        const layout = storageLayoutFor(fixture.keychainPath);
        const seam = await readFile(fixture.keychainPath);
        expect(createHash('sha256').update(seam).digest('hex')).toBe(REVIEWED_KEYCHAIN_SHA256[layout]);
        if (layout === 'credential-store') {
            await verifyCredentialStoreLayout(fixture.packageRoot, fixture.keyringPath, version);
            return;
        }

        const req = createRequire(join(fixture.base, 'fixture.cjs'));
        const mod = req(fixture.keychainPath) as { KeyChain: new () => KeyChainInstance };
        const keyring = req(fixture.keyringPath) as { getConstructionCount: () => number };
        expect(typeof mod.KeyChain).toBe('function');
        for (const method of ['getPassword', 'setPassword', 'deletePassword'] as const) {
            expect(typeof mod.KeyChain.prototype[method]).toBe('function');
        }

        const instance = new mod.KeyChain();
        await expect(instance.deletePassword()).resolves.toBe(false);
        const beforePatch = keyring.getConstructionCount();
        expect(beforePatch).toBeGreaterThanOrEqual(1);
        expect(() => assertPatchable(fixture.keychainPath, mod.KeyChain)).not.toThrow();

        const dir = await mkdtemp(join(tmpdir(), `sncs-real-${version}-`));
        dirs.push(dir);
        const blobPath = join(dir, 'credentials.json');
        await writeFile(blobPath, JSON.stringify(ONE_ALIAS), { mode: 0o600 });
        expect(patchKeyChainModule(fixture.keychainPath, mod, { ...loadConfig(), store: 'file', disabled: false, blobPath })).toBe(true);
        expect(JSON.parse((await instance.getPassword()) ?? '{}')).toHaveProperty('fixturealias');
        await instance.setPassword(JSON.stringify(TWO_ALIASES));
        expect(JSON.parse(await readFile(blobPath, 'utf8'))).toHaveProperty('secondfixture');
        expect((await stat(blobPath)).mode & 0o777).toBe(0o600);
        expect(await instance.deletePassword()).toBe(true);
        await expect(access(blobPath)).rejects.toMatchObject({ code: 'ENOENT' });
        expect(keyring.getConstructionCount()).toBe(beforePatch);
    }, 120_000);
});

/**
 * 4.14+: KeyChain becomes a tripwire and credential-store's real source is routed
 * through the vault.
 *
 * Runs on a private copy of the package: Node's module cache is shared by the test
 * files in a worker, and a prototype or transaction flag set by another file would
 * hide exactly what this needs to see.
 */
async function verifyCredentialStoreLayout(packageRoot: string, keyringPath: string, version: string): Promise<void> {
    const dir = await mkdtemp(join(tmpdir(), `sncs-real-${version}-`));
    dirs.push(dir);
    const root = join(dir, 'node_modules', '@servicenow', 'sdk-cli');
    const privateKeyring = join(dir, 'node_modules', '@napi-rs', 'keyring');
    await cp(packageRoot, root, { recursive: true });
    await cp(keyringPath, privateKeyring, { recursive: true });
    const keychainPath = join(root, 'dist', 'auth', 'keychain', 'index.js');
    const credentialStorePath = join(root, 'dist', 'auth', 'credential-store', 'index.js');

    const req = createRequire(join(dir, 'fixture.cjs'));
    const mod = req(keychainPath) as { KeyChain: KeyChainClass };
    const keyring = req(privateKeyring) as { getConstructionCount: () => number };
    for (const method of TRIPWIRE_METHODS) expect(typeof mod.KeyChain.prototype[method]).toBe('function');
    expect(() => assertPatchable(keychainPath, mod.KeyChain)).not.toThrow();

    const blobPath = join(dir, 'credentials.json');
    const config = { ...loadConfig(), store: 'file' as const, disabled: false, blobPath };
    expect((await listAliases(config)).path).toBe(blobPath);
    const constructions = keyring.getConstructionCount();

    // KeyChain is the encryption-key provider in this layout: every method refuses.
    expect(patchKeyChainModule(keychainPath, mod, config)).toBe(true);
    const key = new mod.KeyChain('ServiceNow', 'now-sdk-credentials-key');
    for (const method of TRIPWIRE_METHODS) {
        await expect((key[method] as () => Promise<unknown>)()).rejects.toMatchObject({ code: 'SHIM_PRECONDITION_FAILED' });
    }

    // credential-store's published source, with its storage internals unreachable.
    const source = await readFile(credentialStorePath, 'utf8');
    const dependencies = {
        '@inquirer/prompts': unreachable('@inquirer/prompts'),
        '@inquirer/confirm': (): never => { throw new Error('@inquirer/confirm reached'); },
        '../../logger': { logger: {} }, '../keychain': mod,
        './crypto': unreachable('crypto'), './file-store': unreachable('file-store'),
        // 4.14.0 constructs its key provider at load; nothing may call it afterwards.
        './key-provider': {
            KEY_ENV_VAR: 'SN_SDK_ENCRYPTION_KEY',
            OsKeyringProvider: class { getKey(): never { throw new Error('key provider reached'); } },
            getActiveKeyProvider: (): never => { throw new Error('key provider reached'); },
        },
    };
    const store = evaluate(source, dependencies) as unknown as CredentialStoreExports;
    const fileStore = await seedFileStore(credentialStorePath);
    expect(patchSdkOperationModule(credentialStorePath, store, config)).toBe(true);
    expect(patchSdkOperationModule(credentialStorePath, store, config)).toBe(false);

    // credentials.enc's reader and mutators are tripwires: a reference to the SDK's
    // own credential-store taken before the shim installed can neither read nor
    // change the file.
    for (const name of FILE_STORE_TRIPWIRES) {
        expect(() => (fileStore[name] as () => unknown)()).toThrow(/while sn-credstore is installed/);
    }
    // The published reset unlinks credentials.enc before it reaches the keyring.
    expect(source).toContain('(0, file_store_1.deleteEncryptedFile)();');
    const captured = evaluate(source, { ...dependencies, './file-store': fileStore }) as unknown as CredentialStoreExports;
    await expect(captured.reset()).rejects.toMatchObject({ code: 'SHIM_PRECONDITION_FAILED' });

    expect(await store.hasStoredData()).toBe(false);
    expect(await store.read()).toBeUndefined();
    await writeFile(blobPath, JSON.stringify(ONE_ALIAS), { mode: 0o600 });
    expect(await store.read()).toHaveProperty('fixturealias');
    await store.write(TWO_ALIASES);
    expect(JSON.parse(await readFile(blobPath, 'utf8'))).toHaveProperty('secondfixture');
    expect((await stat(blobPath)).mode & 0o777).toBe(0o600);
    expect(await store.hasStoredData()).toBe(true);
    await store.reset();
    await expect(access(blobPath)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(keyring.getConstructionCount()).toBe(constructions);
}

const TRIPWIRE_METHODS = ['getPassword', 'setPassword', 'deletePassword', 'getSecret', 'setSecret'] as const;

interface KeyChainInstance {
    getPassword(): Promise<string | null>;
    setPassword(password: string): Promise<void>;
    deletePassword(): Promise<boolean>;
}

type KeyChainClass = {
    new (service: string, account?: string): KeyChainInstance & { getSecret(): Promise<unknown>; setSecret(secret: Uint8Array): Promise<void> };
    prototype: Record<(typeof TRIPWIRE_METHODS)[number], unknown>;
};

interface CredentialStoreExports {
    read(): Promise<unknown>;
    write(store: unknown): Promise<void>;
    hasStoredData(): Promise<boolean>;
    reset(): Promise<void>;
}
