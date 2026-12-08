import { describe, it, expect } from '@jest/globals';
import { KeyringStore } from '../../../src/store/KeyringStore.js';

describe('KeyringStore.delete', () => {
    it('refuses without opening the keyring, and does not advise `now-sdk auth --delete all`', async () => {
        // From now-sdk 4.14 that command also deletes credentials.enc and its key,
        // and with the shim on it resets this store instead.
        const failure = await new KeyringStore(1_000).delete().catch((error: { code: string; remediation: string }) => error);
        expect(failure).toMatchObject({ code: 'READ_ONLY_STORE' });
        expect((failure as { remediation: string }).remediation).toContain('leave it in place');
        expect((failure as { remediation: string }).remediation).toContain('"now-sdk\'s own copy"');
        expect((failure as { remediation: string }).remediation).not.toContain('--delete');
    });
});
