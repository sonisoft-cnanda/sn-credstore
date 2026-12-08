import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { shimSwitchCheck } from '../../../src/cli/commands/doctor.js';
import { cmdList } from '../../../src/cli/commands/list.js';

/**
 * Recovery advice sends users to `now-sdk-x auth --add`, which saves to sn-credstore
 * only with the shim on. A bare `sn-credstore doctor` is never preloaded, so this row
 * is how they can see that SN_CRED_STORE_DISABLE is set.
 */
describe('doctor shim switch', () => {
    it('fails the row when SN_CRED_STORE_DISABLE is set, naming what now-sdk-x then does', () => {
        const check = shimSwitchCheck({ disabled: true });
        expect(check.ok).toBe(false);
        expect(check.detail).toContain('SN_CRED_STORE_DISABLE is set');
        expect(check.detail).toContain('plain now-sdk');
    });

    it('passes it otherwise', () => {
        expect(shimSwitchCheck({ disabled: false })).toEqual({
            name: 'shim switch',
            ok: true,
            detail: 'on (SN_CRED_STORE_DISABLE is not set)',
        });
    });
});

/** From 4.14 now-sdk's logins are in credentials.enc; the keyring copy is frozen. */
describe('list with an empty store', () => {
    let dir: string;
    const saved = process.env.SN_SDK_CREDENTIALS_DIR;

    beforeAll(async () => {
        dir = await mkdtemp(join(tmpdir(), 'sn-credstore-list-'));
    });
    afterAll(async () => {
        if (saved === undefined) delete process.env.SN_SDK_CREDENTIALS_DIR;
        else process.env.SN_SDK_CREDENTIALS_DIR = saved;
        await rm(dir, { recursive: true, force: true });
    });

    async function listOutput(sdkDir: string): Promise<string> {
        process.env.SN_SDK_CREDENTIALS_DIR = sdkDir;
        const config = { store: 'file', blobPath: join(dir, 'store.json'), systemdKey: 'host', allowPlaintext: true, lockTimeoutMs: 5000, disabled: false } as const;
        const written: string[] = [];
        const write = process.stdout.write;
        process.stdout.write = ((chunk: string) => { written.push(String(chunk)); return true; }) as typeof process.stdout.write;
        try {
            expect(await cmdList([], config)).toBe(0);
        } finally {
            process.stdout.write = write;
        }
        return written.join('');
    }

    it('suggests --from now-sdk when credentials.enc exists', async () => {
        const sdkDir = join(dir, 'with-file');
        await mkdir(sdkDir);
        await writeFile(join(sdkDir, 'credentials.enc'), '');
        const out = await listOutput(sdkDir);
        expect(out).toContain('sn-credstore import --from now-sdk');
        expect(out).not.toContain('--from keyring');
    });

    it('suggests --from keyring when it does not', async () => {
        const out = await listOutput(join(dir, 'absent'));
        expect(out).toContain('sn-credstore import --from keyring');
    });
});
