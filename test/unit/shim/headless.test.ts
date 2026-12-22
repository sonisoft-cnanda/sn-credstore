import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { execFileSync, execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { promisify } from 'node:util';
import { sanitizeProcessError } from '../../../src/redact.js';
import { requireOption } from '../../helpers/nodeOptions.js';

const execFileAsync = promisify(execFile);

const dockerContainer = process.env.SN_CRED_STORE_TEST_DOCKER;
(dockerContainer ? it : it.skip)('file backend works in Docker and encrypted selection refuses downgrade', async () => {
    const run = async (args: string[], timeoutMs = 30_000): Promise<string> => {
        try {
            const operation = execFileAsync('docker', args, {timeout: timeoutMs});
            const result = await operation;
            if (operation.child.killed) throw new Error('Docker fixture exceeded its subprocess timeout.');
            return result.stdout;
        } catch (error: unknown) { throw new Error(JSON.stringify(sanitizeProcessError(error))); }
    };
    const directory = (await run(['exec', dockerContainer!, 'mktemp', '-d', '/tmp/sncs-headless-XXXXXX'])).trim();
    if (!directory.startsWith('/tmp/sncs-headless-')) throw new Error('Unexpected Docker sandbox');
    try {
        await run(['cp', resolve('dist'), dockerContainer + ':' + directory + '/dist']);
        await run(['cp', resolve('package.json'), dockerContainer + ':' + directory + '/package.json']);
        const script = `
            import {listAliases,readCredentialSnapshot,applyCredentialChanges} from '${directory}/dist/esm/index.js';
            import {createStore} from '${directory}/dist/esm/store/StoreFactory.js';
            import {loadConfig} from '${directory}/dist/esm/config.js';
            const config=loadConfig();
            if((await listAliases(config)).path!==process.env.SN_CRED_STORE_PATH) throw new Error('Sandbox mismatch');
            await createStore(config).write('{}');
            const legacy={type:'basic',instanceUrl:'https://example.invalid',host:'https://example.invalid',username:'fixture',password:'fabricated-password'};
            await applyCredentialChanges([{alias:'legacy',expected:null,creds:legacy}],config);
            await applyCredentialChanges([{alias:'unrelated',expected:null,creds:{...legacy}}],config);
            const snapshot=await readCredentialSnapshot(config);
            if(snapshot.legacy.creds.host!==legacy.host||snapshot.unrelated.creds.host!==legacy.host)throw new Error('Legacy host was lost');
            let refused=false;
            try {await createStore({...config,store:'systemd-creds'}).read();} catch {refused=true;}
            if(!refused) throw new Error('Encrypted backend did not refuse');
            process.stdout.write('verified');
        `;
        const result = await run(['exec', '-e', 'SN_CRED_STORE=file', '-e',
            'SN_CRED_STORE_PATH=' + directory + '/credentials.json', dockerContainer!,
            'node', '--input-type=module', '-e', script]);
        expect(result).toBe('verified');
        await run(['exec', dockerContainer!, 'mkdir', directory + '/scripts']);
        await run(['cp', resolve('scripts/verify-lock-recovery.mjs'), dockerContainer + ':' + directory + '/scripts/verify-lock-recovery.mjs']);
        const recovery = await run(['exec', dockerContainer!, 'node', directory + '/scripts/verify-lock-recovery.mjs'], 120_000);
        expect(recovery.match(/40 exclusive writes/g)).toHaveLength(3);
    } finally { await run(['exec', '-u', '0', dockerContainer!, 'rm', '-rf', directory]); }
}, 150_000);

/**
 * Phase 5 — the headless ladder, as executable tests.
 *
 * The bug this whole package exists for only appears in a session that lacks a
 * D-Bus secret service AND a populated session keyring. Unit tests cannot see
 * it: they run in the developer's desktop session where the keyring works. The
 * reentrancy self-deadlock is the proof — every unit test was green while a real
 * headless invocation burned 20 seconds on a lock it already held.
 *
 * So these tests actually spawn processes under a stripped environment, and
 * where available under a fresh kernel session keyring via `keyctl session -`,
 * which is what SSH and systemd services really get.
 */

// jest runs from the package root, so cwd is stable here. import.meta.url would
// be more precise but ts-jest compiles this file with a module setting that
// rejects it, and this test does not need that precision.
const pkgRoot = resolve(process.cwd());
const preload = join(pkgRoot, 'preload.cjs');
const wrapper = join(pkgRoot, 'bin', 'now-sdk-wrapped.cjs');

/** Environment variables whose absence defines a headless session. */
const SESSION_VARS = ['DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR', 'DISPLAY', 'WAYLAND_DISPLAY', 'KDE_FULL_SESSION'];

function have(bin: string): boolean {
    try {
        execFileSync('sh', ['-c', `command -v ${bin}`], { stdio: 'ignore' });
        return true;
    } catch {
        return false;
    }
}

const hasKeyctl = have('keyctl');
const hasNowSdk = have('now-sdk');

/** A copy of process.env with every desktop-session marker removed. */
function headlessEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
    const env = { ...process.env, ...extra };
    for (const v of SESSION_VARS) delete env[v];

    // Jest sets NODE_ENV=test, and the SDK short-circuits on it:
    // dist/auth/index.js makes fetchCredentials return an empty Map and
    // removeCredentials a no-op when NODE_ENV === 'test'. Inheriting it into a
    // spawned CLI makes `auth --list` report "No credentials found" no matter
    // what the store holds — which looks exactly like the bug under test.
    delete env.NODE_ENV;

    // SDK 4.14+ keeps its own store in ~/.now-sdk/credentials.enc with the key in
    // the OS keyring. Stock `now-sdk` runs here without the shim, so keep it off
    // both: a run-owned directory, and a random key from the environment so it
    // never opens the keyring. Without keyctl (or on macOS, where stripping D-Bus
    // leaves the login keychain reachable) a keyring-sourced 4.14 would otherwise
    // migrate the developer's legacy blob and leave a real key behind for a file
    // this test then deletes.
    env.SN_SDK_CREDENTIALS_DIR = join(dir, 'now-sdk');
    env.SN_SDK_KEY_SOURCE = 'env';
    env.SN_SDK_ENCRYPTION_KEY = randomBytes(32).toString('base64');
    // 4.14.0 predates SN_SDK_KEY_SOURCE and always uses the keyring, and older SDKs
    // and `doctor` read the legacy entry. No child may reach the real keyring, so
    // @napi-rs/keyring is a stub that refuses every entry: to the SDK that reads as
    // the locked keyring of a headless session. NODE_OPTIONS is replaced, not
    // appended to: an inherited --require that loaded the SDK first would bind the
    // real keyring before the stub installed.
    env.NODE_OPTIONS = requireOption(keyringStub);
    return env;
}

/**
 * Run under a brand-new anonymous session keyring when keyctl is available.
 *
 * This is the part that genuinely reproduces the failure: @napi-rs/keyring reads
 * the keyutils session keyring first, and that keyring is per-login. A fresh one
 * is exactly what an SSH session or systemd service starts with.
 */
async function runHeadless(cmd: string, args: string[], env: NodeJS.ProcessEnv): Promise<string> {
    const useKeyctl = hasKeyctl;
    const [bin, argv] = useKeyctl
        ? ['keyctl', ['session', '-', cmd, ...args]]
        : [cmd, args];
    try {
        const { stdout, stderr } = await execFileAsync(bin, argv, { env, timeout: 60_000 });
        return `${stdout}\n${stderr}`;
    } catch (err) {
        // Non-zero exit is meaningful output here, not a test failure.
        const e = err as { stdout?: string; stderr?: string; message?: string };
        return `${e.stdout ?? ''}\n${e.stderr ?? ''}\n${e.message ?? ''}`;
    }
}

let dir: string;
let blobPath: string;
let keyringStub: string;

beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'sncs-headless-'));
    blobPath = join(dir, 'credentials.json');
    keyringStub = join(dir, 'keyring-stub.cjs');
    await writeFile(keyringStub, `'use strict';
const Module = require('node:module');
const load = Module._load;
Module._load = function (request, ...rest) {
    if (request === '@napi-rs/keyring') {
        // Recorded on stderr, so a test can tell an attempt from a store that never looked.
        const refuse = () => { process.stderr.write('KEYRING_ENTRY_OPENED\\n'); throw new Error('OS keyring unavailable (test stub)'); };
        return { Entry: class { constructor() { refuse(); } }, AsyncEntry: class { constructor() { refuse(); } } };
    }
    return load.call(this, request, ...rest);
};
`);

    // A plaintext store keeps this test independent of systemd availability;
    // the encrypted backend has its own coverage.
    await writeFile(
        blobPath,
        JSON.stringify({
            headlessfixture: {
                isDefault: true,
                alias: 'headlessfixture',
                creds: {
                    instanceUrl: 'https://headlessfixture.service-now.com',
                    type: 'basic',
                    username: 'svc',
                    password: 'not-a-real-password',
                },
            },
        }),
        { mode: 0o600 },
    );
});

afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
});

describe('headless session', () => {
    it('preserves legacy basic fields in a stripped-session transfer', async () => {
        const script = `
            import {loadConfig,listAliases,readCredentialSnapshot,applyCredentialChanges,setDefaultAlias} from './dist/esm/index.js';
            const config=loadConfig();
            if(config.blobPath!==process.env.SN_CRED_STORE_PATH||(await listAliases(config)).path!==config.blobPath)throw new Error('Sandbox mismatch');
            const legacy={type:'basic',instanceUrl:'https://example.invalid',host:'https://example.invalid',username:'fixture',password:'fabricated-password'};
            await applyCredentialChanges([{alias:'legacy',expected:null,creds:legacy}],config);
            await setDefaultAlias('legacy',config);
            const copy=await readCredentialSnapshot(config);
            copy.legacy.creds.host='https://copy.invalid';
            await applyCredentialChanges([{alias:'added',expected:null,creds:legacy}],config);
            const snapshot=await readCredentialSnapshot(config);
            if(snapshot.legacy.creds.host!==legacy.host||snapshot.added.creds.host!==legacy.host||!snapshot.legacy.isDefault||snapshot.added.isDefault)throw new Error('Legacy transfer invariant failed');
            process.stdout.write('legacy-transfer-verified');
        `;
        const out = await runHeadless(process.execPath, ['--input-type=module', '-e', script],
            headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: join(dir, 'legacy-transfer.json') }));
        expect(out).toContain('legacy-transfer-verified');
        expect(out).not.toContain('fabricated-password');
    });

    it('reports the run-owned store path before any mutation-capable command', async () => {
        const out = await runHeadless(
            process.execPath,
            [join(pkgRoot, 'bin', 'sn-credstore.js'), 'doctor', '--json'],
            headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: blobPath }),
        );
        const jsonStart = out.indexOf('{');
        const result = JSON.parse(out.slice(jsonStart, out.lastIndexOf('}') + 1)) as {
            config: { store: string; blobPath: string };
        };
        expect(result.config).toEqual({ store: 'file', blobPath });
    });

    it('reads the store with no D-Bus, no XDG_RUNTIME_DIR and no DISPLAY', async () => {
        const out = await runHeadless(
            process.execPath,
            [join(pkgRoot, 'bin', 'sn-credstore.js'), 'list'],
            headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: blobPath }),
        );
        expect(out).toContain('headlessfixture');
    });

    it('does not fall back to the OS keyring when the store is unreadable', async () => {
        // Silent fallback is the dangerous case: the SDK would then see null and
        // its next write would wipe the store. A directory at the store path cannot
        // be read by anyone, root included.
        const unreadable = join(dir, 'unreadable.json');
        await mkdir(unreadable, { recursive: true });
        const out = await runHeadless(
            process.execPath,
            [join(pkgRoot, 'bin', 'sn-credstore.js'), 'list'],
            headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: unreadable }),
        );
        expect(out).toMatch(/could not read/i);
        expect(out).not.toMatch(/No credentials stored/);
        expect(out).not.toContain('headlessfixture');
        expect(out).not.toContain('KEYRING_ENTRY_OPENED');
        if (!hasNowSdk) return;
        // Through the shim as the SDK uses it: an empty answer here ("No credentials
        // found") would be the silent fallback, and its next write would wipe the store.
        const wrapped = await runHeadless(process.execPath, [wrapper, 'auth', '--sdk', '--list'],
            headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: unreadable }));
        // The shim's read error, so a wrapper that failed to start cannot pass.
        expect(wrapped).toMatch(/could not read/i);
        expect(wrapped).not.toContain('No credentials found');
        expect(wrapped).not.toContain('headlessfixture');
        expect(wrapped).not.toContain('KEYRING_ENTRY_OPENED');
    });

    (hasNowSdk ? it : it.skip)(
        'the wrapper reads the store where stock now-sdk finds nothing',
        async () => {
            const sdkHomes = process.env.SN_CRED_STORE_TEST_SDK_HOMES?.split(':').filter(Boolean) ?? [];
            const candidates = sdkHomes.length === 0 ? [null] : sdkHomes;
            for (const sdkHome of candidates) {
                const env = headlessEnv({
                    SN_CRED_STORE: 'file',
                    SN_CRED_STORE_PATH: blobPath,
                    ...(sdkHome === null ? {} : { SN_SDK_HOME: sdkHome }),
                });
                const stock = sdkHome === null
                    ? await runHeadless('now-sdk', ['auth', '--list'], env)
                    : await runHeadless(process.execPath, [join(sdkHome, 'bin', 'index.js'), 'auth', '--list'], env);
                const wrapped = await runHeadless(process.execPath, [wrapper, 'auth', '--sdk', '--list'], env);

                expect(stock).not.toContain('headlessfixture');
                expect(wrapped).toContain('headlessfixture');
            }
        },
        90_000,
    );

    (hasNowSdk ? it : it.skip)(
        'the wrapper reports the same version as stock now-sdk',
        async () => {
            // Regression: rewriting argv[1] alone left yargs resolving --version
            // from OUR package.json, so the wrapper reported 0.1.0 rather than
            // the SDK's version.
            // Compare the version line only: keyctl injects its own
            // "Joined session keyring: N" line into the captured output.
            const versionOf = (out: string): string | undefined =>
                out.split('\n').map((l) => l.trim()).find((l) => /^\d+\.\d+\.\d+/.test(l));

            // Pin the file backend: since backend selection became eager, the
            // wrapper refuses at boot on hosts without systemd >= 256 unless a
            // usable store is configured — and this test is about version
            // reporting, not backend selection.
            const env = headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: blobPath });
            const stock = versionOf(await runHeadless('now-sdk', ['--version'], env));
            const wrapped = versionOf(await runHeadless(process.execPath, [wrapper, '--version'], env));

            expect(stock).toBeDefined();
            expect(wrapped).toBe(stock);
        },
        90_000,
    );

    it('the preload sets the marker that proves it ran', async () => {
        // Consumers can assert this to refuse starting on the broken keyring path.
        const { stdout } = await execFileAsync(
            process.execPath,
            ['--require', preload, '-e', 'process.stdout.write(String(process.env.NOW_SDK_KEYCHAIN_PATCHED))'],
            { env: headlessEnv({ SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: blobPath }), timeout: 30_000 },
        );
        expect(stdout.trim()).toBe('1');
    });

    it('SN_CRED_STORE_DISABLE genuinely disables the shim', async () => {
        const { stdout } = await execFileAsync(
            process.execPath,
            ['--require', preload, '-e', 'process.stdout.write(String(process.env.NOW_SDK_KEYCHAIN_PATCHED))'],
            {
                env: headlessEnv({ SN_CRED_STORE_DISABLE: '1', SN_CRED_STORE_PATH: blobPath }),
                timeout: 30_000,
            },
        );
        expect(stdout.trim()).toBe('undefined');
    });
});
