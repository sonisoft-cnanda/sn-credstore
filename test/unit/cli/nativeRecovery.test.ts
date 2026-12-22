import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { listAliases, vaultFor } from '../../../src/api.js';
import { cmdAuth } from '../../../src/cli/commands/auth.js';
import { cmdImport } from '../../../src/cli/commands/import.js';
import type { ResolvedConfig } from '../../../src/config.js';
import type { KeyStore, StoredCredential } from '../../../src/types.js';

let dir: string;
let config: ResolvedConfig;
let pendingPath: string;
const entry = (alias: string, username = alias, isDefault = false): StoredCredential => ({
    alias, isDefault, creds: { type: 'basic', instanceUrl: 'https://example.invalid', username, password: 'fixture-password' },
});
const base: KeyStore = { selected: entry('selected', 'original', true), survivor: entry('survivor') };

beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'sn-native-recovery-'));
    const blobPath = join(dir, 'credentials.json');
    config = { store: 'file', blobPath, systemdKey: 'host', allowPlaintext: true, lockTimeoutMs: 250, disabled: false };
    if ((await listAliases(config)).path !== blobPath) throw new Error('Sandbox redirection failed.');
    pendingPath = `${blobPath}.pending-fixture`;
    await writeFile(blobPath, JSON.stringify(base), { mode: 0o600 });
    jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
});

afterEach(async () => {
    jest.restoreAllMocks();
    await rm(dir, { recursive: true, force: true });
});

function stdin(text: string): void {
    jest.spyOn(process, 'stdin', 'get').mockReturnValue(Readable.from([text]) as typeof process.stdin);
}

async function writePending(incoming: KeyStore): Promise<void> {
    await writeFile(pendingPath, JSON.stringify({ version: 1, base, incoming, allowRemovals: false }), { mode: 0o600 });
}

function login(onRequest: () => Promise<void> = async () => {}): Promise<number> {
    stdin('fixture-password\n');
    jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected fixture request')).mockImplementationOnce(async () => {
        await onRequest();
        return Response.json({ status: 'success' }, { headers: { 'set-cookie': 'fixture=session' } });
    }).mockResolvedValueOnce(new Response(null, { headers: { 'x-is-logged-in': 'true' } }));
    return cmdAuth(['--add', 'https://example.invalid', '--type', 'basic', '--alias', 'selected', '--username', 'login', '--password-stdin'], config);
}

async function aliases(): Promise<Array<[string, string | undefined, boolean]>> {
    return (await listAliases(config)).aliases.map(({ alias, username, isDefault }) => [alias, username, isDefault]);
}

describe('native authentication pending-write recovery', () => {
    it('recovers writes before capturing the credential for sign-in', async () => {
        const recovered = { ...base, selected: entry('selected', 'recovered', true), other: entry('other') };
        await writePending(recovered);
        let duringLogin: Awaited<ReturnType<typeof aliases>> | undefined;
        await expect(login(async () => { duringLogin = await aliases(); })).resolves.toBe(0);
        expect(duringLogin).toEqual([['other', 'other', false], ['selected', 'recovered', true], ['survivor', 'survivor', false]]);
        expect(await aliases()).toEqual([['other', 'other', false], ['selected', 'login', true], ['survivor', 'survivor', false]]);
        await expect(readFile(pendingPath)).rejects.toMatchObject({ code: 'ENOENT' });
    });

    it('recovers an unrelated write at commit while sign-in leaves the vault unlocked', async () => {
        await expect(login(() => vaultFor(config).withTransaction(() => writePending({
            ...base, other: entry('other'),
        }), 'concurrent-writer'))).resolves.toBe(0);
        expect(await aliases()).toEqual([['other', 'other', false], ['selected', 'login', true], ['survivor', 'survivor', false]]);
        await expect(readFile(pendingPath)).rejects.toMatchObject({ code: 'ENOENT' });
    });

    it('keeps the recovered selected credential when it conflicts with the login snapshot', async () => {
        await expect(login(() => writePending({ ...base, selected: entry('selected', 'concurrent', true) })))
            .rejects.toMatchObject({ code: 'CREDENTIAL_CONFLICT' });
        expect(await aliases()).toEqual([['selected', 'concurrent', true], ['survivor', 'survivor', false]]);
        await expect(readFile(pendingPath)).rejects.toMatchObject({ code: 'ENOENT' });
    });

    it('still refuses import while leaving the sidecar and the store intact', async () => {
        await writePending({ ...base, other: entry('other') });
        const prior = await readFile(pendingPath);
        stdin(JSON.stringify({ imported: entry('imported', 'imported', true) }));
        await expect(cmdImport(['--stdin'], config)).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE' });
        expect((await readFile(pendingPath)).equals(prior)).toBe(true);
        expect(await aliases()).toEqual([['selected', 'original', true], ['survivor', 'survivor', false]]);
    });
});
