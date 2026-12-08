import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { createCipheriv, randomBytes } from 'node:crypto';
import { chmod, mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    NOW_SDK_KEY_ACCOUNT,
    NowSdkFileSource,
    decodeNowSdkCredentialsFile,
    nowSdkCredentialsPath,
} from '../../../src/store/NowSdkFileSource.js';
import type { SdkKeyringModule } from '../../../src/store/sdkKeyring.js';

/** The plaintext is the same keystore JSON the <= 4.13 keyring entry held. */
const KEYSTORE = JSON.stringify({
    fixture: {
        isDefault: true,
        alias: 'fixture',
        creds: { instanceUrl: 'https://fixture.invalid', type: 'basic', username: 'fixture', password: 'fabricated' },
    },
});

let dir: string;
let caseNumber = 0;

beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'sncs-now-sdk-'));
});

afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
});

// --- minimal CBOR encoder for exactly the shape cbor2 emits for the SDK ----------

function head(major: number, value: number): Buffer {
    if (value < 24) return Buffer.from([(major << 5) | value]);
    if (value < 0x100) return Buffer.from([(major << 5) | 24, value]);
    if (value < 0x10000) return Buffer.from([(major << 5) | 25, value >> 8, value & 0xff]);
    const out = Buffer.alloc(5);
    out[0] = (major << 5) | 26;
    out.writeUInt32BE(value, 1);
    return out;
}
const text = (s: string): Buffer => Buffer.concat([head(3, Buffer.byteLength(s)), Buffer.from(s)]);
const bytes = (b: Uint8Array): Buffer => Buffer.concat([head(2, b.length), b]);
function cborMap(fields: Array<[string, Buffer]>): Buffer {
    return Buffer.concat([head(5, fields.length), ...fields.flatMap(([k, v]) => [text(k), v])]);
}

/** Encrypt like the SDK's crypto.js: AES-256-GCM, 12-byte IV, tag appended to data. */
function encryptFile(key: Uint8Array, plaintext: string, version = 1): Buffer {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag()]);
    return cborMap([['version', head(0, version)], ['iv', bytes(iv)], ['data', bytes(data)]]);
}

/** A run-owned credentials dir, with or without a file in it. */
async function sdkDir(file?: Buffer): Promise<string> {
    const credentialsDir = join(dir, `case-${++caseNumber}`);
    await mkdir(credentialsDir);
    if (file !== undefined) await writeFile(join(credentialsDir, 'credentials.enc'), file, { mode: 0o600 });
    return credentialsDir;
}

/**
 * A fake @napi-rs/keyring that only knows the SDK's key entry. It has no write or
 * delete methods at all, so a reader that tried to change the keyring would throw.
 */
function fakeKeyring(secret: Uint8Array | null | Error): SdkKeyringModule & { opened: string[] } {
    const opened: string[] = [];
    class Entry {
        constructor(service: string, account: string) { opened.push(`${service}/${account}`); }
        getSecret(): number[] | null {
            if (secret instanceof Error) throw secret;
            return secret === null ? null : Array.from(secret);
        }
    }
    return { Entry: Entry as unknown as SdkKeyringModule['Entry'], opened };
}

/** Fails the test if the keyring is opened at all. */
const noKeyring: SdkKeyringModule = {
    Entry: class { constructor() { throw new Error('keyring opened'); } } as unknown as SdkKeyringModule['Entry'],
};

describe('nowSdkCredentialsPath', () => {
    it('follows SN_SDK_CREDENTIALS_DIR, and treats an empty value as unset like the SDK does', () => {
        expect(nowSdkCredentialsPath({ SN_SDK_CREDENTIALS_DIR: '/x/y' })).toBe('/x/y/credentials.enc');
        // now-sdk's spelling: forward slashes on every platform. It joins twice (home +
        // .now-sdk, then + credentials.enc), and the second join collapses the leading
        // `//` of a UNC home (\\server\share\home on Windows) to one slash.
        const sdkDefault = join(homedir(), '.now-sdk', 'credentials.enc').replaceAll('\\', '/').replace(/^\/\/+/, '/');
        expect(nowSdkCredentialsPath({ SN_SDK_CREDENTIALS_DIR: '' })).toBe(sdkDefault);
        expect(nowSdkCredentialsPath({})).toBe(sdkDefault);
    });

    // Expected values are pathe 1.1.2's own join (what now-sdk 4.14 uses), not node's.
    // The QA gate also compares against each SDK's credentialsFilePath().
    it.each([
        ['/srv/team\\west', '/srv/team/west/credentials.enc'],
        // A forward-slash UNC prefix collapses; a backslash one survives.
        ['//server/share/vault', '/server/share/vault/credentials.enc'],
        ['\\\\server\\share\\vault', '//server/share/vault/credentials.enc'],
        ['C:\\Users\\x\\.now-sdk', 'C:/Users/x/.now-sdk/credentials.enc'],
        ['c:/users/x', 'C:/users/x/credentials.enc'],
        ['profile', 'profile/credentials.enc'],
        ['./profile/', 'profile/credentials.enc'],
        ['/a//b/./c/../d', '/a/b/d/credentials.enc'],
    ])('spells SN_SDK_CREDENTIALS_DIR=%j as now-sdk does', (dir, expected) => {
        expect(nowSdkCredentialsPath({ SN_SDK_CREDENTIALS_DIR: dir })).toBe(expected);
    });
});

describe('NowSdkFileSource.keyringKeyExists', () => {
    it('answers from the shared key entry, whatever directory is selected, and only reads it', async () => {
        const empty = await sdkDir();
        const withKey = fakeKeyring(Buffer.from(randomBytes(32).toString('base64'), 'utf8'));
        await expect(new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: empty }, keyring: withKey }).keyringKeyExists()).resolves.toBe(true);
        expect(withKey.opened).toEqual(['ServiceNow/now-sdk-credentials-key']);
        await expect(new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: empty }, keyring: fakeKeyring(null) }).keyringKeyExists()).resolves.toBe(false);
    });

    it('throws, never answers false, when the keyring cannot be read', async () => {
        const locked = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: await sdkDir() }, keyring: fakeKeyring(new Error('locked collection')) });
        await expect(locked.keyringKeyExists()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE' });
    });
});

describe('NowSdkFileSource with the key in the OS keyring', () => {
    it('uses the promise API when the keyring has one, so a locked wallet times out', async () => {
        const key = randomBytes(32);
        const credentialsDir = await sdkDir(encryptFile(key, KEYSTORE));
        const asyncKeyring = (getSecret: () => Promise<Uint8Array | undefined>): SdkKeyringModule => ({
            Entry: noKeyring.Entry,
            AsyncEntry: class { getSecret = getSecret; } as unknown as SdkKeyringModule['AsyncEntry'],
        });
        const unlocked = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir },
            keyring: asyncKeyring(async () => Buffer.from(key.toString('base64'), 'utf8')) });
        await expect(unlocked.read()).resolves.toEqual({ blob: KEYSTORE });

        // A wallet waiting on its unlock prompt never answers; the read still ends.
        const locked = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, timeoutMs: 50,
            keyring: asyncKeyring(() => new Promise(() => {})) });
        await expect(locked.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('timed out') });

        const absent = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir },
            keyring: asyncKeyring(async () => undefined) });
        await expect(absent.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('not in the OS keyring') });
    });

    (process.getuid?.() === 0 ? it.skip : it)('treats a file it cannot look for as present, not missing', async () => {
        // The stale-keyring guard opens on exists() === false, so only ENOENT may say so.
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        await chmod(credentialsDir, 0o000);
        try {
            expect(new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: noKeyring }).exists()).toBe(true);
        } finally {
            await chmod(credentialsDir, 0o700);
        }
        expect(new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: join(credentialsDir, 'missing') }, keyring: noKeyring }).exists()).toBe(false);
    });

    it('reads a 4.14.2+ file (key stored as base64 text)', async () => {
        const key = randomBytes(32);
        const credentialsDir = await sdkDir(encryptFile(key, KEYSTORE));
        const keyring = fakeKeyring(Buffer.from(key.toString('base64'), 'utf8'));
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring });
        await expect(source.read()).resolves.toEqual({ blob: KEYSTORE });
        expect(keyring.opened).toEqual([`ServiceNow/${NOW_SDK_KEY_ACCOUNT}`]);
    });

    it('reads a 4.14.0 file (key stored as raw bytes)', async () => {
        const key = randomBytes(32);
        const credentialsDir = await sdkDir(encryptFile(key, KEYSTORE));
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: fakeKeyring(key) });
        await expect(source.read()).resolves.toEqual({ blob: KEYSTORE });
    });

    it('never modifies the file', async () => {
        const key = randomBytes(32);
        const file = encryptFile(key, KEYSTORE);
        const credentialsDir = await sdkDir(file);
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: fakeKeyring(key) });
        await source.read();
        await expect(source.read()).resolves.toEqual({ blob: KEYSTORE });
        expect(await readFile(join(credentialsDir, 'credentials.enc'))).toEqual(file);
    });

    it('reports no file as empty without opening the keyring', async () => {
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: await sdkDir() }, keyring: noKeyring });
        expect(source.exists()).toBe(false);
        await expect(source.read()).resolves.toEqual({ blob: null });
    });

    it('refuses, rather than reporting empty, when the file exists but its key does not', async () => {
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        for (const absent of [null, new Error('No matching entry found in secure storage')]) {
            const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: fakeKeyring(absent) });
            await expect(source.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('not in the OS keyring') });
        }
    });

    it('keeps a locked keyring distinct from a missing key', async () => {
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        const keyring = fakeKeyring(new Error('Platform secure storage failure: prompt dismissed'));
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring });
        await expect(source.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('OS keyring read failed') });
    });

    it('refuses a key the 4.14.0 binary-secret bug corrupted', async () => {
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        const mangled = Buffer.from('�'.repeat(20), 'utf8');
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: fakeKeyring(mangled) });
        await expect(source.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('malformed') });
        // The file may still be readable with an env key: never advice that leads to a reset.
        const failure = (await source.read().catch((error: unknown) => error)) as { remediation: string };
        expect(failure.remediation).not.toContain('auth --add');
        expect(failure.remediation).toContain('decline any reset');
    });

    it('reports the wrong key as a decrypt failure', async () => {
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir }, keyring: fakeKeyring(randomBytes(32)) });
        await expect(source.read()).rejects.toMatchObject({ code: 'STORE_DECRYPT_FAILED' });
    });
});

describe('NowSdkFileSource with SN_SDK_KEY_SOURCE=env', () => {
    it('reads with SN_SDK_ENCRYPTION_KEY and never opens the keyring', async () => {
        const key = randomBytes(32);
        const credentialsDir = await sdkDir(encryptFile(key, KEYSTORE));
        const source = new NowSdkFileSource({
            env: { SN_SDK_CREDENTIALS_DIR: credentialsDir, SN_SDK_KEY_SOURCE: 'env', SN_SDK_ENCRYPTION_KEY: ` ${key.toString('base64')}\n` },
            keyring: noKeyring,
        });
        await expect(source.read()).resolves.toEqual({ blob: KEYSTORE });
        expect(source.describe()).toContain('SN_SDK_ENCRYPTION_KEY');
    });

    it.each([
        ['empty', '', 'is empty'],
        ['not 32 bytes', randomBytes(16).toString('base64'), 'base64-encoded 32-byte'],
        ['not canonical base64', `${randomBytes(32).toString('base64').slice(0, -1)}!`, 'base64-encoded 32-byte'],
    ])('refuses an env key that is %s', async (_name, value, message) => {
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        const source = new NowSdkFileSource({
            env: { SN_SDK_CREDENTIALS_DIR: credentialsDir, SN_SDK_KEY_SOURCE: 'env', SN_SDK_ENCRYPTION_KEY: value },
            keyring: noKeyring,
        });
        await expect(source.read()).rejects.toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining(message) });
    });

    it('refuses an unknown key source without echoing it', async () => {
        // A CI configuration that assigned the key itself to the wrong variable.
        const misplacedKey = randomBytes(32).toString('base64');
        const credentialsDir = await sdkDir(encryptFile(randomBytes(32), KEYSTORE));
        const source = new NowSdkFileSource({ env: { SN_SDK_CREDENTIALS_DIR: credentialsDir, SN_SDK_KEY_SOURCE: misplacedKey }, keyring: noKeyring });
        const error = await source.read().then(() => undefined, (err: unknown) => err as { code: string; message: string; remediation: string });
        expect(error).toMatchObject({ code: 'STORE_UNAVAILABLE', message: expect.stringContaining('SN_SDK_KEY_SOURCE') });
        expect(`${error?.message} ${error?.remediation}`).not.toContain(misplacedKey);
    });
});

describe('decodeNowSdkCredentialsFile', () => {
    const iv = randomBytes(12);
    const data = randomBytes(40);

    it('accepts the fields in any order', () => {
        const file = cborMap([['data', bytes(data)], ['iv', bytes(iv)], ['version', head(0, 1)]]);
        const decoded = decodeNowSdkCredentialsFile(file);
        expect(decoded.version).toBe(1);
        expect(Buffer.from(decoded.iv)).toEqual(iv);
        expect(Buffer.from(decoded.data)).toEqual(data);
    });

    it('decodes long byte strings (two-byte lengths)', () => {
        const long = randomBytes(1000);
        const decoded = decodeNowSdkCredentialsFile(cborMap([['version', head(0, 1)], ['iv', bytes(iv)], ['data', bytes(long)]]));
        expect(Buffer.from(decoded.data)).toEqual(long);
    });

    it.each([
        ['empty', Buffer.alloc(0)],
        ['truncated', encryptFile(randomBytes(32), KEYSTORE).subarray(0, 30)],
        ['trailing bytes', Buffer.concat([encryptFile(randomBytes(32), KEYSTORE), Buffer.from([0])])],
        ['not a map', bytes(data)],
        ['a non-text key', Buffer.concat([head(5, 1), head(0, 1), head(0, 1)])],
        ['an unexpected value type', cborMap([['version', head(0, 1)], ['iv', text('not bytes')], ['data', bytes(data)]])],
        ['a short IV', cborMap([['version', head(0, 1)], ['iv', bytes(iv.subarray(0, 8))], ['data', bytes(data)]])],
        ['data shorter than the tag', cborMap([['version', head(0, 1)], ['iv', bytes(iv)], ['data', bytes(data.subarray(0, 15))]])],
        ['no version', cborMap([['iv', bytes(iv)], ['data', bytes(data)]])],
        ['plain JSON', Buffer.from(KEYSTORE)],
    ])('refuses %s as corrupt', (_name, file) => {
        expect(() => decodeNowSdkCredentialsFile(file)).toThrow(expect.objectContaining({ code: 'STORE_CORRUPT' }));
    });

    it('never sends a corrupt file straight to `now-sdk auth --add`, whose reset would delete it', () => {
        let remediation = '';
        try { decodeNowSdkCredentialsFile(Buffer.alloc(0)); } catch (error) { remediation = (error as { remediation: string }).remediation; }
        expect(remediation).toContain('decline any reset');
        // Moving it aside is unsafe too: a failed keyring read then mints a new shared key.
        expect(remediation).toContain('Do not delete or move the file');
        expect(remediation).toContain('`now-sdk-x auth --add <instance>`');
        expect(remediation).not.toMatch(/`now-sdk auth --add`|move it aside/);
        // now-sdk-x only saves to sn-credstore with the shim on, and `auth --add`
        // replaces an existing alias where import would skip it.
        expect(remediation).toContain('unset SN_CRED_STORE_DISABLE');
        expect(remediation).toContain('`sn-credstore doctor`');
        expect(remediation).toContain('Use an alias `sn-credstore list` does not show');
    });

    it('refuses a newer format version without calling it corrupt', () => {
        const file = cborMap([['version', head(0, 2)], ['iv', bytes(iv)], ['data', bytes(data)]]);
        expect(() => decodeNowSdkCredentialsFile(file)).toThrow(expect.objectContaining({ code: 'STORE_UNAVAILABLE' }));
    });
});
