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

    it('gives the now-sdk delete only with the shim switched off, and says what it takes', () => {
        const advice = cleanupAdvice('now-sdk', at(true));
        // With the shim installed the same command reaches the vault's reset.
        expect(advice).toContain("`SN_CRED_STORE_DISABLE=1 SN_SDK_CREDENTIALS_DIR='/sandbox/.now-sdk' now-sdk auth --delete all`");
        expect(advice.match(/now-sdk auth --delete all/g)).toHaveLength(1);
        expect(advice).toContain('it would delete this store instead');
        expect(advice).toContain('once nothing on this host needs');
        expect(advice).toContain('the keyring encryption key');
    });
});

it('quotes the directory as one shell word, whatever it contains', () => {
    const advice = cleanupAdvice('now-sdk', { exists: () => true, path: "/srv/it's here/credentials.enc" });
    expect(advice).toContain("SN_SDK_CREDENTIALS_DIR='/srv/it'\\''s here' now-sdk auth --delete all");
});

describe('import source selection', () => {
    it('refuses --stdin together with --from, so the advice describes the store that was read', async () => {
        const { cmdImport } = await import('../../../src/cli/commands/import.js');
        const written: string[] = [];
        const write = process.stderr.write;
        process.stderr.write = ((chunk: string) => { written.push(String(chunk)); return true; }) as typeof process.stderr.write;
        try {
            expect(await cmdImport(['--stdin', '--from', 'now-sdk'], {} as never)).toBe(2);
        } finally {
            process.stderr.write = write;
        }
        expect(written.join('')).toContain('specify one of');
    });
});
