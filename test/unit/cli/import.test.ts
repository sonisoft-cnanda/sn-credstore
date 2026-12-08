import { describe, it, expect } from '@jest/globals';
import { cleanupAdvice } from '../../../src/cli/commands/import.js';

/**
 * `now-sdk auth --delete all` deletes the selected credentials.enc, the keyring key
 * and the keyring entry together from 4.14 on, so after a keyring import it must
 * never be advised: an empty SN_SDK_CREDENTIALS_DIR here does not prove no other
 * one shares the key. Where it is advised, the shim must be off, or the same
 * command resets the vault.
 */
describe('import cleanup advice', () => {
    const at = (exists: boolean): { exists: () => boolean; path: string } => ({ exists: () => exists, path: '/sandbox/.now-sdk/credentials.enc' });

    it.each([true, false])('never advises deleting after --from keyring (credentials.enc present: %s)', (exists) => {
        const advice = cleanupAdvice('keyring', at(exists));
        expect(advice).toContain('Leave it in place');
        expect(advice).not.toMatch(/To remove it|SN_CRED_STORE_DISABLE/);
        expect(advice.includes('/sandbox/.now-sdk/credentials.enc')).toBe(exists);
        expect(advice.includes('sn-credstore import --from now-sdk')).toBe(exists);
    });

    it('prints no runnable delete after a now-sdk import, only the warning and where removal is covered', () => {
        const advice = cleanupAdvice('now-sdk', at(true));
        // Every spelling can hit the wrong copy: the vault (shim on), another
        // directory, an older now-sdk on PATH, or a key whose deletion failed.
        expect(advice).not.toMatch(/SN_CRED_STORE_DISABLE=1|SN_SDK_CREDENTIALS_DIR=|run exactly/);
        expect(advice).toContain('Leave it in place. Do not remove it with `now-sdk auth --delete all`');
        expect(advice).toContain('that deletes this store instead');
        expect(advice).toContain('the OS-keyring key that every now-sdk credentials directory shares');
        expect(advice).toContain('"now-sdk\'s own copy"');
    });
});

describe('import source selection', () => {
    it('refuses --stdin together with --from, so the advice describes the store that was read', async () => {
        const { cmdImport } = await import('../../../src/cli/commands/import.js');
        const written: string[] = [];
        const write = process.stderr.write;
        process.stderr.write = ((chunk: string) => { written.push(String(chunk)); return true; }) as typeof process.stderr.write;
        try {
            expect(await cmdImport(['--stdin', '--from', 'now-sdk'], {} as never)).toBe(2);
            // A bare --from is a mistake too, not a silent stdin import.
            expect(await cmdImport(['--stdin', '--from'], {} as never)).toBe(2);
            // A repeated --from in either spelling: refused, not resolved to one of them.
            expect(await cmdImport(['--from=now-sdk', '--from', 'keyring', '--overwrite'], {} as never)).toBe(2);
            expect(await cmdImport(['--from', 'keyring', '--from', 'keyring'], {} as never)).toBe(2);
        } finally {
            process.stderr.write = write;
        }
        expect(written.join('')).toContain('specify one of');
    });
});
