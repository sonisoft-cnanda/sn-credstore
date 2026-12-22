import { afterAll, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { verifyBasic } from '../../../src/cli/basic.js';

const dir = mkdtempSync(join(tmpdir(), 'native-auth-'));
const store = join(dir, 'credentials.json');
const mock = join(dir, 'offline.cjs');
const wrapper = resolve('bin/now-sdk-wrapped.cjs');
const direct = resolve('bin/sn-credstore.js');

function run(args: string[], mode = 'success', bin = wrapper) {
    const child = spawnSync(process.execPath, ['--require', mock, bin, 'auth', ...args], {
        env: {
            HOME: dir, SN_CRED_STORE: 'file', SN_CRED_STORE_PATH: store,
            SN_SDK_HOME: join(dir, 'missing'), MODE: mode, PATH: dir,
        },
        input: 'fixture only  \r\n', encoding: 'utf8', timeout: 10000,
    });
    if ((child.stdout + child.stderr).includes('fixture only')) throw new Error('Sensitive output detected');
    return { status: child.status, output: child.stdout + child.stderr };
}

const add = (name: string) => ['--add', 'demo', '--type', 'basic', '--alias', name, '--username', 'tester', '--password-stdin'];

beforeAll(() => {
    // These process tests execute both shipped builds, unlike the source-level Jest tests.
    const sourceRoot = resolve('src');
    const sources = readdirSync(sourceRoot, { recursive: true })
        .filter(path => path.endsWith('.ts') && !path.endsWith('.d.ts'));
    for (const path of sources) {
        const source = statSync(resolve(sourceRoot, path)).mtimeMs;
        const emitted = path.replace(/\.ts$/, '.js');
        for (const format of ['cjs', 'esm']) {
            const built = statSync(resolve('dist', format, emitted), { throwIfNoEntry: false });
            if (!built || built.mtimeMs < source) throw new Error('Run npm run build before testing native auth.');
        }
    }
    writeFileSync(mock, `
        const fs = require('node:fs');
        const assert = require('node:assert/strict');
        global.fetch = async (url, opts) => {
            assert.equal(opts.redirect, 'manual');
            assert.equal(opts.method, 'POST');
            if (url === 'https://demo.service-now.com/angular.do?sysparm_type=view_form.login') {
                assert.equal(opts.body.get('user_name'), 'tester');
                assert.ok(opts.body.get('user_password') === 'fixture only  ');
                if (process.env.MODE === 'race') {
                    const file = process.env.SN_CRED_STORE_PATH;
                    const data = JSON.parse(fs.readFileSync(file));
                    data.a.creds.username = 'concurrent';
                    fs.writeFileSync(file, JSON.stringify(data));
                }
                return Response.json({status: process.env.MODE === 'reject' ? 'error' : 'success'},
                    {headers:{'Set-Cookie':'test=one; Secure'}});
            }
            assert.equal(url, 'https://demo.service-now.com/angular.do?sysparm_type=get_user');
            assert.equal(opts.headers.Cookie, 'test=one');
            return new Response(null, { headers: { 'x-is-logged-in': String(process.env.MODE !== 'guest') } });
        };
    `);
    const result = run(['--list', '--json']);
    if (result.status !== 0 || JSON.parse(result.output).path !== store) throw new Error('Sandbox redirection failed.');
});
beforeEach(() => {
    rmSync(store, { force: true });
    if (run(add('a')).status !== 0) throw new Error('Unable to seed sandbox');
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('native auth without SDK resolution', () => {
    it('adds, switches and deletes aliases in the shared store', () => {
        expect(run(add('all')).status).toBe(1);
        expect(run(add('b'), 'success', direct).status).toBe(0);
        const list = () => JSON.parse(run(['--list', '--json']).output).credentials;
        expect(list()).toMatchObject([{ alias: 'a', isDefault: false }, { alias: 'b', isDefault: true }]);
        expect(run(['--use', 'a']).status).toBe(0);
        expect(list()[0].isDefault).toBe(true);
        expect(run(['--delete', 'b']).status).toBe(0);
        expect(list()).toMatchObject([{ alias: 'a', isDefault: true }]);
    });

    it('preserves the store on rejected login, guest response, invalid host and conflicting options', () => {
        const before = readFileSync(store);
        for (const mode of ['reject', 'guest']) expect(run(add('a'), mode).status).toBe(1);
        for (const host of ['http://demo', 'https://user@example.org', 'https://example.org/path']) {
            expect(run(['--add', host, ...add('a').slice(2)]).status).toBe(1);
        }
        expect(run(['--delete', 'all', '--list']).status).toBe(2);
        expect(run(['--delete', 'a', '--delete', 'all']).status).toBe(2);
        expect(run(['--password=fixture only']).status).toBe(2);
        expect(run(add('__proto__')).status).toBe(1);
        expect(readFileSync(store).equals(before)).toBe(true);
    });

    it('does not overwrite a concurrent change during sign-in', () => {
        expect(run(add('a'), 'race').status).toBe(1);
        expect(JSON.parse(run(['--list', '--json']).output).credentials[0].username).toBe('concurrent');
    });

    it.each([
        ['empty refresh token', { refresh_token: '' }],
        ['millisecond expiry', { expires_at: 1_800_000_000_000 }],
    ])('repairs a login with a legacy %s and keeps unrelated fields', (_label, fields) => {
        const initial = JSON.parse(readFileSync(store, 'utf8'));
        const creds = {
            type: 'oauth', instanceUrl: 'https://demo.service-now.com', token_type: 'Bearer',
            access_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_at: 1_800_000_000, ...fields,
        };
        const unrelated = { alias: 'other', isDefault: false, creds: { ...creds, extra: { preserved: true } }, source: 'legacy' };
        initial.a.creds = creds;
        initial.other = unrelated;
        writeFileSync(store, JSON.stringify(initial));

        expect(run(add('a')).status).toBe(0);
        const saved = JSON.parse(readFileSync(store, 'utf8'));
        expect(saved.a).toMatchObject({ alias: 'a', isDefault: true, creds: { type: 'basic', username: 'tester' } });
        expect(saved.other).toEqual(unrelated);
    });

    it('resolves the vendor only on an explicit SDK route', () => {
        expect(run(['--help']).output).toContain('Native ServiceNow');
        expect(run(['--sdk', '--help']).output).toContain('SN_SDK_HOME');
        expect(run(['--print']).output).toContain('SN_SDK_HOME');
    });

    it('checks MFA and uses the updated cookies for the final session check', async () => {
        const http = jest.spyOn(globalThis, 'fetch')
            .mockResolvedValueOnce(Response.json({status: 'mfa_code_required'}, {headers: {'set-cookie': 'test=one'}}))
            .mockResolvedValueOnce(Response.json({code: 200}, {headers: {'set-cookie': 'test=two'}}))
            .mockResolvedValueOnce(new Response(null, {status: 401, headers: {'x-usertoken-response': 'synthetic'}}));
        try {
            await verifyBasic({type: 'basic', instanceUrl: 'https://demo.invalid', username: 'tester', password: 'fixture'}, async () => '123456');
            expect(http.mock.calls[2]?.[1]?.headers).toEqual({ Cookie: 'test=two' });
        } finally { http.mockRestore(); }
    });
});
