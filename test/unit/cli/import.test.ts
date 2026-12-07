import { describe, it, expect } from '@jest/globals';
import { cleanupAdvice } from '../../../src/cli/commands/import.js';

/**
 * `now-sdk auth --delete all` deletes credentials.enc, its key and the keyring
 * entry together from 4.14 on, so after a keyring import it must never be advised:
 * an empty SN_SDK_CREDENTIALS_DIR here does not prove no other one shares the key.
 */
describe('import cleanup advice', () => {
    const at = (exists: boolean): { exists: () => boolean; path: string } => ({ exists: () => exists, path: '/sandbox/.now-sdk/credentials.enc' });

    it.each([true, false])('never advises deleting after --from keyring (credentials.enc present: %s)', (exists) => {
        const advice = cleanupAdvice('keyring', at(exists));
        expect(advice).toContain('Leave it in place');
        expect(advice).not.toMatch(/Remove it|run it only once/);
        expect(advice.includes('/sandbox/.now-sdk/credentials.enc')).toBe(exists);
        expect(advice.includes('sn-credstore import --from now-sdk')).toBe(exists);
    });

    it('states what deleting the now-sdk store takes with it', () => {
        const advice = cleanupAdvice('now-sdk', at(true));
        expect(advice).toContain('removes it together with its key and the OS keyring copy');
        expect(advice).toContain('only once nothing on this host needs');
    });
});
