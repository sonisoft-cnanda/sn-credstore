import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cmdBackend } from '../../../src/cli/commands/backend.js';
import { configDir, loadConfig } from '../../../src/config.js';
import { listAliases } from '../../../src/api.js';

let root: string;
let file: string;
let blob: string;
beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'sn-preference-'));
    jest.replaceProperty(process, 'env', { ...process.env, XDG_CONFIG_HOME: join(root, 'config'), XDG_STATE_HOME: join(root, 'state') });
    for (const key of ['SN_CRED_STORE','SN_CRED_STORE_PATH','SN_CRED_STORE_KEY']) delete process.env[key];
    file = join(root, 'config/sn-credstore/config.json');
    blob = join(root, 'state/sn-credstore/credentials.json');
    const sandbox = await listAliases({ ...loadConfig(), store: 'file' });
    if (sandbox.path !== blob || join(configDir(), 'config.json') !== file) throw new Error('Sandbox redirection failed.');
    jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
});
afterEach(async () => {
    jest.restoreAllMocks();
    await rm(root, {recursive: true, force: true});
});
const select = () => cmdBackend(['--set', 'file'], loadConfig());

describe('backend preference', () => {
    it('creates a private config for new users without creating a credential file', async () => {
        expect(await select()).toBe(0);
        expect(loadConfig().store).toBe('file');
        expect((await stat(file)).mode & 0o777).toBe(0o600);
        await expect(stat(blob)).rejects.toMatchObject({code:'ENOENT'});
    });
    it('matches an existing file while preserving unrelated settings and credential bytes', async () => {
        await mkdir(configDir(), {recursive:true});
        await mkdir(join(root,'state/sn-credstore'), {recursive:true});
        await writeFile(file, JSON.stringify({lockTimeoutMs: 8333}));
        await writeFile(blob, '{}\n');
        await select();
        expect(loadConfig()).toMatchObject({store:'file',lockTimeoutMs:8333});
        expect(await readFile(blob,'utf8')).toBe('{}\n');
    });
    it('refuses an encrypted envelope or a malformed store without changing the preference', async () => {
        await mkdir(join(root,'state/sn-credstore'), {recursive:true});
        for (const value of ['{"version":1,"ciphertext":"synthetic"}','{invalid']) {
            await writeFile(blob, value);
            await expect(select()).rejects.toThrow('cannot read');
            await expect(stat(file)).rejects.toMatchObject({code:'ENOENT'});
            expect(await readFile(blob,'utf8')).toBe(value);
        }
    });
    it('refuses environment overrides and preserves invalid settings', async () => {
        process.env.SN_CRED_STORE_PATH = blob;
        await expect(select()).rejects.toThrow('Unset');
        delete process.env.SN_CRED_STORE_PATH;
        await mkdir(configDir(), {recursive:true});
        await writeFile(file, '[]');
        await expect(select()).rejects.toThrow('Expected an object');
        expect(await readFile(file,'utf8')).toBe('[]');
    });
});
