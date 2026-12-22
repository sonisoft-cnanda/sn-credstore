import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import {
    deleteAlias, FileStore, getClientCredentialAlias, invalidateClientToken, listAliases, loadConfig, resolveCredential, resolveDefaultAlias,
    runAuthCli, runCredstoreCli, setDefaultAlias, vaultFor,
} from '../../../src/index.js';
import { cmdAuth } from '../../../src/cli/commands/auth.js';
import type { KeyStore, OAuthCred } from '../../../src/types.js';

const origin = 'https://instance.example.invalid';
const clientGrant = Symbol.for('@sonisoft/sn-credstore.client-grant');
const now = 1_800_000_000;
const auth: OAuthCred = {
    type: 'oauth', instanceUrl: origin, token_type: 'Bearer', access_token: 'synthetic-old-access',
    refresh_token: 'synthetic-old-refresh', expires_at: now - 1,
};
const fixture: KeyStore = {
    saved: { alias: 'saved', isDefault: true, creds: auth },
    duplicate: { alias: 'duplicate', isDefault: false, creds: auth },
    basic: { alias: 'basic', isDefault: false, creds: {
        type: 'basic', instanceUrl: origin, username: 'fixture-user', password: 'synthetic-password',
    } },
};

let dir: string;
let blobPath: string;

beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'sn-resolve-fixture-'));
    blobPath = join(dir, 'credentials.json');
    jest.replaceProperty(process, 'env', Object.fromEntries(Object.entries(process.env).filter(([name]) =>
        !name.startsWith('SN_CRED_STORE_') && name !== 'SDK_OAUTH_APP_CLIENT_ID')));
    Object.assign(process.env, { SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: blobPath, XDG_CONFIG_HOME: dir });
    if ((await listAliases()).path !== blobPath) throw new Error('Sandbox redirection failed.');
    await writeFile(blobPath, JSON.stringify(fixture), { mode: 0o600 });
    jest.spyOn(Date, 'now').mockReturnValue(now * 1000);
    jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected fixture request'));
});

afterEach(async () => {
    jest.restoreAllMocks();
    await rm(dir, { recursive: true, force: true });
});

const renewed = { access_token: 'synthetic-new-access', refresh_token: 'synthetic-new-refresh', token_type: 'Bearer', expires_in: 3600 };

describe('native credential resolution', () => {
    it('resolves basic, explicit missing, and the current default alias without exchanging a token', async () => {
        await expect(resolveCredential('basic')).resolves.toEqual(fixture.basic!.creds);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
        for (const missing of ['unknown', 'constructor', '']) {
            await expect(resolveCredential(missing)).rejects.toMatchObject({ code: 'AUTH_ALIAS_NOT_FOUND' });
        }
        expect(fetch).not.toHaveBeenCalled();
    });

    it.each([
        ['empty refresh token', { refresh_token: '' }, 'AUTH_INVALID_GRANT'],
        ['missing refresh token', { refresh_token: undefined }, 'AUTH_INVALID_GRANT'],
        ['millisecond expiry', { expires_at: 1_800_000_000_000 }, 'STORE_CORRUPT'],
    ])('allows login to repair a selected alias with %s while keeping transfer strict', async (_label, fields, code) => {
        const broken = { ...auth, ...fields, extra: { legacy: true } };
        const store = { ...fixture, saved: { ...fixture.saved, creds: broken } };
        const original = JSON.stringify(store);
        await writeFile(blobPath, original);
        await expect(resolveCredential()).rejects.toMatchObject({ code, remediation: 'Sign in again for the selected alias.' });
        const vault = vaultFor(loadConfig());
        await expect(vault.readCredentialSnapshot()).rejects.toMatchObject({ code: 'STORE_CORRUPT' });
        await expect(vault.applyCredentialChanges([{ alias: 'basic', expected: fixture.basic!.creds, creds: fixture.basic!.creds }]))
            .rejects.toMatchObject({ code: 'STORE_CORRUPT' });
        const expected = await vault.readCredentialForLogin('saved');
        await expect(vault.saveCredentialForLogin({ alias: 'saved', expected, creds: { ...auth, refresh_token: '' } }))
            .rejects.toMatchObject({ code: 'STORE_CORRUPT' });
        expect(await readFile(blobPath, 'utf8')).toBe(original);
        await vault.saveCredentialForLogin({ alias: 'saved', expected, creds: fixture.basic!.creds });
        expect(JSON.parse(await readFile(blobPath, 'utf8'))).toEqual({ ...fixture, saved: { ...fixture.saved, creds: fixture.basic!.creds } });
        expect(fetch).not.toHaveBeenCalled();
    });

    it('detects a concurrent change to an unknown field on the malformed login', async () => {
        const broken = { ...auth, refresh_token: '', extra: { revision: 1 } };
        const store = { ...fixture, saved: { ...fixture.saved, creds: broken } };
        await writeFile(blobPath, JSON.stringify(store));
        const vault = vaultFor(loadConfig());
        const expected = await vault.readCredentialForLogin('saved');
        broken.extra.revision = 2;
        const peerUpdate = JSON.stringify(store);
        await vaultFor(loadConfig()).withTransaction(() => writeFile(blobPath, peerUpdate), 'concurrent-login');
        const failure: unknown = await vault.saveCredentialForLogin({ alias: 'saved', expected, creds: fixture.basic!.creds }).catch(error => error);
        expect(failure).toMatchObject({ code: 'CREDENTIAL_CONFLICT', aliases: ['saved'] });
        expect(String(failure)).not.toContain(auth.refresh_token);
        expect(await readFile(blobPath, 'utf8')).toBe(peerUpdate);
    });

    it('rejects corrupt alias metadata without exposing the raw store or writing quarantine files', async () => {
        const corrupt = 'broken fixture containing a private value';
        await writeFile(blobPath, corrupt);
        const failure: unknown = await listAliases().catch(error => error);
        expect(failure).toMatchObject({ code: 'STORE_CORRUPT', remediation: 'Preserve the store and inspect it with sn-credstore doctor.' });
        expect(String(failure)).not.toContain(corrupt);
        expect(await readFile(blobPath, 'utf8')).toBe(corrupt);
        expect(await readdir(dir)).toEqual(['credentials.json']);
    });

    it('leaves a valid refresh token unconsumed when an unrelated credential would block persistence', async () => {
        const unrelated = { alias: 'legacy', isDefault: false, creds: { ...auth, expires_at: (now + 3600) * 1000 } };
        const original = JSON.stringify({ ...fixture, legacy: unrelated });
        await writeFile(blobPath, original);
        await expect(resolveCredential('saved')).rejects.toMatchObject({
            code: 'STORE_CORRUPT', message: expect.stringContaining('alias "legacy" has an invalid expires_at field'),
        });
        expect(fetch).not.toHaveBeenCalled();
        expect(await readFile(blobPath, 'utf8')).toBe(original);
        expect((await readdir(dir)).filter(name => !name.endsWith('.lock.queue'))).toEqual(['credentials.json']);
    });

    it('refreshes the default credential once under contention and preserves all aliases', async () => {
        const mock = jest.mocked(fetch).mockImplementationOnce(async () => Response.json(renewed));
        process.env.SDK_OAUTH_APP_CLIENT_ID = 'fixture-public-client';
        const results = await Promise.all(Array.from({ length: 20 }, (_, index) => resolveCredential(index % 2 ? 'duplicate' : undefined)));
        expect(results.every(cred => cred.type === 'oauth' && cred.refresh_token === renewed.refresh_token)).toBe(true);
        expect(results.every(cred => !Object.hasOwn(cred, clientGrant))).toBe(true);
        expect(mock).toHaveBeenCalledTimes(1);
        const [url, options] = mock.mock.calls[0]!;
        expect(String(url)).toBe(`${origin}/oauth_token.do`);
        expect(options?.redirect).toBe('error');
        expect(Object.fromEntries(options?.body as URLSearchParams)).toEqual({
            grant_type: 'refresh_token', client_id: 'fixture-public-client', refresh_token: auth.refresh_token,
        });
        const stored = JSON.parse(await readFile(blobPath, 'utf8')) as KeyStore;
        expect(stored.saved!.isDefault).toBe(true);
        expect(stored.duplicate!.isDefault).toBe(false);
        expect(stored.basic).toEqual(fixture.basic);
        expect(stored.saved!.creds).toEqual(stored.duplicate!.creds);
    });

    it('persists a genuine rotation even when the new token has a shorter expiry', async () => {
        const current = { ...auth, expires_at: now + 900 };
        await writeFile(blobPath, JSON.stringify({
            ...fixture, saved: { ...fixture.saved, creds: current }, duplicate: { ...fixture.duplicate, creds: current },
        }));
        jest.mocked(fetch).mockResolvedValueOnce(Response.json({ ...renewed, expires_in: 600 }));
        const resolved = await resolveCredential('saved');
        const stored = JSON.parse(await readFile(blobPath, 'utf8')) as KeyStore;
        expect(resolved).toMatchObject({ refresh_token: renewed.refresh_token, expires_at: now + 600 });
        expect(stored.saved!.creds).toEqual(resolved);
        expect(stored.duplicate!.creds).toEqual(resolved);
        expect(stored.basic).toEqual(fixture.basic);
    });

    it('accepts a refresh response with the old refresh token omitted', async () => {
        jest.mocked(fetch).mockResolvedValueOnce(Response.json({ ...renewed, refresh_token: undefined }));
        await expect(resolveCredential()).resolves.toMatchObject({ refresh_token: auth.refresh_token, expires_at: now + 3600 });
    });

    it('rejects a saved bearer token with no refresh token even before expiry', async () => {
        const creds = { ...auth, refresh_token: '', expires_at: now + 3600 };
        await writeFile(blobPath, JSON.stringify({ ...fixture, saved: { ...fixture.saved, creds } }));
        await expect(resolveCredential()).rejects.toMatchObject({ code: 'AUTH_INVALID_GRANT' });
        expect(fetch).not.toHaveBeenCalled();
    });

    it.each([false, true])('pins the alias through a concurrent default change (reassigned origin: %s)', async changedOrigin => {
        let afterRead!: () => void;
        const optimisticRead = new Promise<void>(resolve => { afterRead = resolve; });
        const originalRead = FileStore.prototype.read;
        jest.spyOn(FileStore.prototype, 'read').mockImplementationOnce(async function (this: FileStore) {
            const result = await originalRead.call(this);
            afterRead();
            return result;
        });
        const fetchMock = jest.mocked(fetch).mockResolvedValueOnce(Response.json(renewed));
        let resolving!: ReturnType<typeof resolveCredential>;
        await vaultFor(loadConfig()).withTransaction(async () => {
            resolving = resolveCredential();
            await optimisticRead;
            const creds = fixture.saved!.creds;
            await writeFile(blobPath, JSON.stringify({
                ...fixture,
                saved: { ...fixture.saved, isDefault: false, creds: changedOrigin ? { ...creds, instanceUrl: 'https://other.invalid' } : creds },
                basic: { ...fixture.basic, isDefault: true },
            }));
        }, 'concurrent-fixture');
        if (changedOrigin) {
            await expect(resolving).rejects.toMatchObject({ code: 'CREDENTIAL_CONFLICT' });
            expect(fetchMock).not.toHaveBeenCalled();
        } else {
            await expect(resolving).resolves.toMatchObject({ type: 'oauth', instanceUrl: origin });
            expect(fetchMock).toHaveBeenCalledTimes(1);
        }
        await expect(resolveDefaultAlias()).resolves.toBe('basic');
    });

    it('recovers a persisted pending rotation before using an alias', async () => {
        const creds = { ...auth, refresh_token: renewed.refresh_token, expires_at: now + 3600 };
        const pending = `${blobPath}.pending-fixture`;
        await writeFile(pending, JSON.stringify({ version: 1, base: fixture, incoming: { ...fixture, saved: { ...fixture.saved, creds } }, allowRemovals: false }));
        await expect(resolveCredential()).resolves.toEqual(creds);
        await expect(readFile(pending)).rejects.toMatchObject({ code: 'ENOENT' });
        expect(fetch).not.toHaveBeenCalled();
    });

    it('classifies invalid grants without exposing server details or touching the stored login', async () => {
        jest.mocked(fetch).mockResolvedValueOnce(Response.json({ error: 'invalid_grant', error_description: auth.refresh_token }, { status: 400 }));
        const failure: unknown = await resolveCredential().catch(error => error);
        expect(failure).toMatchObject({ code: 'AUTH_INVALID_GRANT' });
        expect(failure).not.toHaveProperty('cause');
        expect(String(failure)).not.toContain(auth.refresh_token);
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
    });

    it('uses native CLI argument parsing and never enables SDK print mode', async () => {
        const out = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
        const err = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
        await expect(runAuthCli(['--list', '--json'])).resolves.toBe(0);
        expect(JSON.parse(String(out.mock.calls[0]![0])).path).toBe(blobPath);
        await expect(runAuthCli(['--print'])).resolves.toBe(2);
        await expect(runCredstoreCli(['list', '--json'])).resolves.toBe(0);
        expect(`${out.mock.calls}${err.mock.calls}`).not.toContain(auth.refresh_token);
    });

    it('keeps the default unchanged when native alias management is given a prototype name', async () => {
        for (const name of ['toString', 'constructor', '__proto__']) {
            await expect(setDefaultAlias(name)).resolves.toBe(false);
            await expect(deleteAlias(name)).resolves.toBe(false);
        }
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
    });

    it('reserves enough default lock wait for an OAuth token request and persistence', () => {
        expect(loadConfig().lockTimeoutMs).toBe(40_000);
    });
});

function machineConfig(): void {
    Object.assign(process.env, {
        SN_CRED_STORE_CLIENT_ALIAS: 'machine', SN_CRED_STORE_INSTANCE_URL: origin,
        SN_CRED_STORE_CLIENT_ID: 'fixture-client', SN_CRED_STORE_CLIENT_SECRET: `fixture-secret-${dir}`,
    });
}

describe('headless client credentials resolution', () => {
    beforeEach(machineConfig);

    it('does not open the backing vault, coalesces requests, and refreshes before expiry', async () => {
        process.env.SN_CRED_STORE = 'keyring';
        const mock = jest.mocked(fetch).mockImplementation(async () => Response.json({ ...renewed, token_type: 'bearer' }));
        expect(getClientCredentialAlias()).toEqual({ alias: 'machine', instanceUrl: origin, type: 'oauth', isDefault: false });
        const results = await Promise.all(Array.from({ length: 20 }, () => resolveCredential('machine')));
        expect(results.every(cred => cred.type === 'oauth' && cred.refresh_token === '' && cred.token_type === 'Bearer')).toBe(true);
        for (const cred of [...results, await resolveCredential('machine')]) {
            expect(Object.getOwnPropertyDescriptor(cred, clientGrant)).toMatchObject({ value: true, enumerable: true });
            expect(Object.getOwnPropertyDescriptor({ ...cred }, clientGrant)?.value).toBe(true);
            expect(Object.hasOwn(JSON.parse(JSON.stringify(cred)), clientGrant)).toBe(false);
        }
        expect(mock).toHaveBeenCalledTimes(1);
        const [url, options] = mock.mock.calls[0]!;
        expect(String(url)).toBe(`${origin}/oauth_token.do`);
        expect(options?.redirect).toBe('error');
        expect((options?.body as URLSearchParams).get('grant_type')).toBe('client_credentials');
        expect((options?.body as URLSearchParams).get('client_id')).toBe('fixture-client');
        expect((options?.body as URLSearchParams).get('client_secret') === process.env.SN_CRED_STORE_CLIENT_SECRET).toBe(true);
        jest.spyOn(Date, 'now').mockReturnValue((now + 3541) * 1000);
        await expect(resolveCredential('machine')).resolves.toMatchObject({ expires_at: now + 3541 + 3600 });
        expect(mock).toHaveBeenCalledTimes(2);
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
    });

    it('rereads a secret file and invalidates only the cached machine token that failed', async () => {
        const secretPath = join(dir, 'client-secret');
        delete process.env.SN_CRED_STORE_CLIENT_SECRET;
        process.env.SN_CRED_STORE_CLIENT_SECRET_FILE = secretPath;
        await writeFile(secretPath, 'fixture-one\r\n', { mode: 0o600 });
        const mock = jest.mocked(fetch)
            .mockResolvedValueOnce(Response.json({ ...renewed, access_token: 'synthetic-first-access' }))
            .mockResolvedValueOnce(Response.json(renewed))
            .mockResolvedValueOnce(Response.json(renewed));
        const first = await resolveCredential('machine') as OAuthCred;
        expect((mock.mock.calls[0]![1]?.body as URLSearchParams).get('client_secret') === 'fixture-one').toBe(true);
        await writeFile(secretPath, 'fixture-two', { mode: 0o600 });
        const second = await resolveCredential('machine') as OAuthCred;
        invalidateClientToken(first);
        expect(await resolveCredential('machine')).toEqual(second);
        expect(mock).toHaveBeenCalledTimes(2);
        invalidateClientToken(JSON.parse(JSON.stringify(second)) as OAuthCred);
        expect(await resolveCredential('machine')).toEqual(second);
        expect(mock).toHaveBeenCalledTimes(2);
        invalidateClientToken(second);
        await resolveCredential('machine');
        expect(mock).toHaveBeenCalledTimes(3);
    });

    it('fails a conflicting default and never falls back when an explicit client grant fails', async () => {
        process.env.SN_CRED_STORE_CLIENT_ALIAS = 'saved';
        await expect(resolveCredential()).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        await expect(resolveDefaultAlias()).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        jest.mocked(fetch).mockResolvedValueOnce(Response.json({ error: 'invalid_client', detail: process.env.SN_CRED_STORE_CLIENT_SECRET }, { status: 401 }));
        const failure: unknown = await resolveCredential('saved').catch(error => error);
        expect(failure).toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect(failure).not.toHaveProperty('cause');
        expect(String(failure)).not.toContain(process.env.SN_CRED_STORE_CLIENT_SECRET!);
        expect(fetch).toHaveBeenCalledTimes(1);
        await expect(resolveCredential('basic')).resolves.toEqual(fixture.basic!.creds);
    });

    it('rejects an explicit conflicting login alias before prompting or requesting credentials', async () => {
        jest.spyOn(process, 'stdin', 'get').mockImplementation(() => { throw new Error('Unexpected login prompt'); });
        await expect(cmdAuth(['--add', origin, '--alias', 'machine'], loadConfig())).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect(fetch).not.toHaveBeenCalled();
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
    });

    it('rejects a conflicting alias supplied interactively before asking for a password', async () => {
        const input = Object.assign(new PassThrough(), { isTTY: true, setRawMode: jest.fn() });
        jest.spyOn(process, 'stdin', 'get').mockReturnValue(input as unknown as typeof process.stdin);
        const output = jest.spyOn(process.stderr, 'write').mockImplementation(chunk => {
            if (String(chunk) === 'Alias: ') process.nextTick(() => input.write('machine\n'));
            return true;
        });
        await expect(cmdAuth(['--add', origin, '--type', 'basic'], loadConfig())).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect(output.mock.calls.some(([chunk]) => String(chunk).includes('Password:'))).toBe(false);
        expect(fetch).not.toHaveBeenCalled();
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
    });

    it('refuses to save an authenticated login or set a stored default under the client alias', async () => {
        process.env.SN_CRED_STORE_CLIENT_ALIAS = 'basic';
        const { creds } = fixture.basic!;
        await expect(vaultFor(loadConfig()).saveCredentialForLogin({ alias: 'basic', expected: creds, creds }))
            .rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        await expect(setDefaultAlias('basic')).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect((await readFile(blobPath, 'utf8')) === JSON.stringify(fixture)).toBe(true);
    });

    it.each([false, true])('refuses a conflicting first-import default (marked default: %s)', async isDefault => {
        await writeFile(blobPath, '{}');
        const source = { machine: { ...fixture.basic!, alias: 'machine', isDefault } };
        await expect(vaultFor(loadConfig()).importCredentialSnapshot(source)).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect(await readFile(blobPath, 'utf8')).toBe('{}');
    });

    it('imports a stored alias without changing the existing nonconflicting default', async () => {
        const source = { machine: { ...fixture.basic!, alias: 'machine', isDefault: true } };
        await expect(vaultFor(loadConfig()).importCredentialSnapshot(source)).resolves.toMatchObject({ imported: 1 });
        expect((await listAliases()).aliases.find(alias => alias.alias === 'machine')?.isDefault).toBe(false);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
    });

    it.each([false, true])('rejects deleting the default if the first survivor conflicts (extra alias: %s)', async extraAlias => {
        const stored = { saved: fixture.saved, machine: { ...fixture.basic, alias: 'machine' }, ...(extraAlias ? { basic: fixture.basic } : {}) };
        const original = JSON.stringify(stored);
        await writeFile(blobPath, original);
        const stderr = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);

        await expect(deleteAlias('saved')).rejects.toMatchObject({
            code: 'AUTH_CONFIG_INVALID', remediation: 'Delete the conflicting stored alias first, then retry.',
        });
        await expect(runAuthCli(['--delete', 'saved'])).resolves.toBe(1);
        expect(stderr.mock.calls.some(([chunk]) => String(chunk).includes('Delete the conflicting stored alias first'))).toBe(true);
        expect((await readFile(blobPath, 'utf8')) === original).toBe(true);
        expect((await readdir(dir)).some(name => name.includes('.pending-'))).toBe(false);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');

        await expect(deleteAlias('machine')).resolves.toBe(true);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
        await expect(deleteAlias('saved')).resolves.toBe(true);
        await expect(resolveDefaultAlias()).resolves.toBe(extraAlias ? 'basic' : undefined);
    });

    it('rejects a conflicting default elected by the removal merge without writing a sidecar', async () => {
        const machine = { ...fixture.basic, alias: 'machine' };
        const original = JSON.stringify({ saved: fixture.saved, machine });
        await writeFile(blobPath, original);
        const vault = vaultFor(loadConfig());

        await expect(vault.withTransaction(async () => {
            await vault.getPassword();
            await vault.setPassword(JSON.stringify({ machine }));
        }, 'merge-removal-fixture', true)).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect((await readFile(blobPath, 'utf8')) === original).toBe(true);
        expect((await readdir(dir)).some(name => name.includes('.pending-'))).toBe(false);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
    });

    it('can delete a stored default that already conflicts with the client alias', async () => {
        await writeFile(blobPath, JSON.stringify({
            machine: { ...fixture.basic, alias: 'machine', isDefault: true }, saved: { ...fixture.saved, isDefault: false },
        }));
        await expect(resolveDefaultAlias()).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        await expect(deleteAlias('machine')).resolves.toBe(true);
        await expect(resolveDefaultAlias()).resolves.toBe('saved');
    });

    it.each(['http://instance.example.invalid', `${origin}/path`, 'https://name:secret@instance.example.invalid', `${origin}/?token=fixture`])(
        'rejects unsafe endpoint configuration before making a request (%s)', async instanceUrl => {
            process.env.SN_CRED_STORE_INSTANCE_URL = instanceUrl;
            await expect(resolveCredential('machine')).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
            expect(fetch).not.toHaveBeenCalled();
        },
    );

    it('rejects missing or ambiguous secret sources and redirects without disclosing request data', async () => {
        process.env.SN_CRED_STORE_CLIENT_SECRET_FILE = join(dir, 'missing-secret');
        await expect(resolveCredential('machine')).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        delete process.env.SN_CRED_STORE_CLIENT_SECRET;
        await expect(resolveCredential('machine')).rejects.toMatchObject({ code: 'AUTH_CONFIG_INVALID' });
        expect(fetch).not.toHaveBeenCalled();
        delete process.env.SN_CRED_STORE_CLIENT_SECRET_FILE;
        machineConfig();
        jest.mocked(fetch).mockResolvedValueOnce(Response.redirect('https://fixture-redirect.example.invalid'));
        const failure: unknown = await resolveCredential('machine').catch(error => error);
        expect(failure).toMatchObject({ code: 'AUTH_TOKEN_REQUEST_FAILED' });
        expect(failure).not.toHaveProperty('cause');
        expect(fetch).toHaveBeenCalledTimes(1);
    });
});
