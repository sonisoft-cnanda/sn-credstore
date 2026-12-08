/**
 * Read-only reader for the credential store @servicenow/sdk-cli >= 4.14 writes.
 *
 * 4.14 moved the SDK's credentials out of the keyring blob (KeyringStore) into
 * `<SN_SDK_CREDENTIALS_DIR || ~/.now-sdk>/credentials.enc`:
 *
 *   file  = CBOR map { version: 1, iv: bytes(12), data: bytes }
 *   data  = AES-256-GCM ciphertext || 16-byte auth tag
 *   plain = the SAME JSON keystore the <= 4.13 keyring entry held
 *   key   = 32 bytes, from the OS keyring (service `ServiceNow`, account
 *           `now-sdk-credentials-key`) or, with SN_SDK_KEY_SOURCE=env, from
 *           SN_SDK_ENCRYPTION_KEY (base64)
 *
 * The SDK migrates the keyring blob into this file on first read and then
 * leaves the keyring blob frozen, so after any 4.14 run the keyring copy can be
 * stale and this file is the one to import from.
 *
 * Deliberately a reimplementation rather than a call into the SDK's own
 * credential-store `read()`: that function has side effects we must never trigger
 * from an import — it migrates the keyring blob, and on a TTY it offers to reset
 * (delete) the stored credentials when the key cannot be read. This reader never
 * writes, deletes, migrates or prompts.
 *
 * Zero dependencies, so the CBOR decoder below handles exactly the shape the SDK
 * writes and refuses anything else.
 */
import { readFile } from 'node:fs/promises';
import { statSync } from 'node:fs';
import { sdkPathJoin } from './sdkPath.js';
import { homedir } from 'node:os';
import { createDecipheriv } from 'node:crypto';
import { StoreCorruptError, StoreDecryptError, StoreUnavailableError } from '../errors.js';
import { SDK_KEYRING_SERVICE, SdkKeyringModule, loadSdkKeyring, withKeyringTimeout } from './sdkKeyring.js';

/** The keyring account the SDK keeps its AES key under (key-provider.js). */
export const NOW_SDK_KEY_ACCOUNT = 'now-sdk-credentials-key';

const STORE_ID = 'now-sdk';
const FORMAT_VERSION = 1;
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const DEFAULT_TIMEOUT_MS = 15_000;

export interface NowSdkFileSourceOptions {
    /** Defaults to process.env. */
    env?: NodeJS.ProcessEnv;
    timeoutMs?: number;
    /** Tests inject a keyring; production resolves @napi-rs/keyring from the SDK tree. */
    keyring?: SdkKeyringModule;
}

/**
 * Where the SDK keeps credentials.enc, spelled exactly as now-sdk spells it, so the
 * file read here is the one now-sdk reads (and `auth --delete all` would delete).
 * `||`, as in the SDK: an empty dir variable means unset. See sdkPath.ts for why
 * node:path's join will not do.
 */
export function nowSdkCredentialsPath(env: NodeJS.ProcessEnv = process.env): string {
    return sdkPathJoin(env.SN_SDK_CREDENTIALS_DIR || sdkPathJoin(homedir(), '.now-sdk'), 'credentials.enc');
}

export interface NowSdkCredentialsFile {
    version: number;
    iv: Uint8Array;
    data: Uint8Array;
}

/**
 * Decode credentials.enc. Accepts only a CBOR map of text keys to unsigned
 * integers and byte strings — what cbor2 emits for the SDK's
 * `{ version, iv: Uint8Array, data: Uint8Array }` — and fails on anything else.
 */
export function decodeNowSdkCredentialsFile(file: Uint8Array, path = 'credentials.enc'): NowSdkCredentialsFile {
    const corrupt = (): never => {
        throw new StoreCorruptError(
            `${path} is truncated or not in the format now-sdk writes`,
            // Never back into now-sdk's own store: saving a login there reads this file and
            // offers a reset (deleting it, the shared key and the pre-4.14 copy), and with the
            // file moved aside a failed keyring read looks like no key, so now-sdk mints a new
            // shared key. now-sdk-x saves to sn-credstore and touches neither, but only with the
            // shim on, and `auth --add` overwrites an existing alias where import would skip it.
            'Do not delete or move the file, and decline any reset now-sdk offers: a reset deletes it, the keyring ' +
                'encryption key other directories\' files may share, and the pre-4.14 keyring copy. Check that ' +
                'SN_SDK_CREDENTIALS_DIR and SN_SDK_KEY_SOURCE match what now-sdk uses. To carry on without it, add ' +
                'the aliases to sn-credstore directly with `now-sdk-x auth --add <instance>`, which opens neither ' +
                'this file nor its key. First unset SN_CRED_STORE_DISABLE (`sn-credstore doctor` reports it): with it ' +
                'set, now-sdk-x runs plain now-sdk, which saves to this store. Use an alias `sn-credstore list` does ' +
                'not show, because `auth --add` replaces one that exists.',
            { storeId: STORE_ID },
        );
    };
    let pos = 0;
    const head = (): { major: number; value: number } => {
        if (pos >= file.length) corrupt();
        const byte = file[pos++]!;
        const major = byte >> 5;
        const info = byte & 0x1f;
        if (info < 24) return { major, value: info };
        const width = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0;
        if (width === 0 || pos + width > file.length) corrupt();
        let value = 0;
        for (let i = 0; i < width; i++) value = value * 256 + file[pos++]!;
        if (!Number.isSafeInteger(value)) corrupt();
        return { major, value };
    };
    const take = (length: number): Uint8Array => {
        if (pos + length > file.length) corrupt();
        const out = file.subarray(pos, pos + length);
        pos += length;
        return out;
    };

    const map = head();
    if (map.major !== 5) corrupt();
    const fields = new Map<string, number | Uint8Array>();
    for (let i = 0; i < map.value; i++) {
        const key = head();
        if (key.major !== 3) corrupt();
        const name = Buffer.from(take(key.value)).toString('utf8');
        const value = head();
        if (value.major === 0) fields.set(name, value.value);
        else if (value.major === 2) fields.set(name, take(value.value));
        else corrupt();
    }
    if (pos !== file.length) corrupt();

    const version = fields.get('version');
    const iv = fields.get('iv');
    const data = fields.get('data');
    if (typeof version !== 'number') corrupt();
    if (version !== FORMAT_VERSION) {
        throw new StoreUnavailableError(
            `${path} was written in now-sdk format version ${String(version)}; this reader supports ${FORMAT_VERSION}`,
            'A newer now-sdk wrote it. Upgrade @sonisoft/sn-credstore, then import again. The file was not modified.',
            { storeId: STORE_ID },
        );
    }
    if (!(iv instanceof Uint8Array) || iv.length !== IV_BYTES) corrupt();
    if (!(data instanceof Uint8Array) || data.length < TAG_BYTES) corrupt();
    return { version: version as number, iv: iv as Uint8Array, data: data as Uint8Array };
}

/** AES-256-GCM, tag appended to the ciphertext — the SDK's crypto.js. Throws on a wrong key. */
export function decryptNowSdkPayload(key: Uint8Array, payload: NowSdkCredentialsFile): string {
    const ciphertext = payload.data.subarray(0, payload.data.length - TAG_BYTES);
    const tag = payload.data.subarray(payload.data.length - TAG_BYTES);
    const decipher = createDecipheriv('aes-256-gcm', key, payload.iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/** Strict, as in the SDK: the value must round-trip exactly and decode to 32 bytes. */
function strictBase64Key(value: string): Uint8Array | null {
    const key = Buffer.from(value, 'base64');
    return key.length === KEY_BYTES && key.toString('base64') === value ? Uint8Array.from(key) : null;
}

function isNoEntry(err: unknown): boolean {
    return /no ?entry|no matching entry|not found/i.test(String((err as Error)?.message ?? err));
}

export class NowSdkFileSource {
    constructor(private readonly options: NowSdkFileSourceOptions = {}) {}

    private get env(): NodeJS.ProcessEnv {
        return this.options.env ?? process.env;
    }

    get path(): string {
        return nowSdkCredentialsPath(this.env);
    }

    /**
     * Cheap: no decryption, no keyring. Only a path confirmed absent counts as
     * missing: a directory this process cannot search hides the file without
     * proving it gone, and the stale-keyring guard must not open on that.
     */
    exists(): boolean {
        try {
            statSync(this.path);
            return true;
        } catch (err) {
            const code = (err as NodeJS.ErrnoException).code;
            return code !== 'ENOENT' && code !== 'ENOTDIR';
        }
    }

    describe(): string {
        const source = this.env.SN_SDK_KEY_SOURCE === 'env' ? 'key from SN_SDK_ENCRYPTION_KEY' : 'key from the OS keyring';
        return `now-sdk 4.14+ store (${this.path}, ${source}, read-only)`;
    }

    /**
     * The decrypted keystore JSON, or `{blob: null}` when there is no file.
     * Throws — never returns null — when a file exists but cannot be read.
     */
    async read(): Promise<{ blob: string | null }> {
        let raw: Buffer;
        try {
            raw = await readFile(this.path);
        } catch (err) {
            if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { blob: null };
            throw new StoreUnavailableError(`could not read ${this.path}: ${(err as Error).message}`,
                'Check the file permissions; it should be readable by its owner only (0600).', { storeId: STORE_ID, cause: err });
        }
        const payload = decodeNowSdkCredentialsFile(raw, this.path);
        const key = await this.key();
        try {
            return { blob: decryptNowSdkPayload(key, payload) };
        } catch (err) {
            throw new StoreDecryptError(
                `could not decrypt ${this.path} with the now-sdk encryption key`,
                'The key does not match the file, or the file is damaged. If now-sdk on this host runs with ' +
                    'SN_SDK_KEY_SOURCE=env, set the same SN_SDK_KEY_SOURCE and SN_SDK_ENCRYPTION_KEY for this command. ' +
                    'The file was not modified.',
                { storeId: STORE_ID, cause: err },
            );
        }
    }

    private async key(): Promise<Uint8Array> {
        const source = this.env.SN_SDK_KEY_SOURCE || 'keyring';
        if (source === 'env') {
            const value = this.env.SN_SDK_ENCRYPTION_KEY?.trim();
            if (!value) {
                throw new StoreUnavailableError(
                    `SN_SDK_KEY_SOURCE=env is set, but SN_SDK_ENCRYPTION_KEY is empty`,
                    `Set SN_SDK_ENCRYPTION_KEY to the key now-sdk encrypted ${this.path} with.`,
                    { storeId: STORE_ID },
                );
            }
            const key = strictBase64Key(value);
            if (key === null) {
                throw new StoreUnavailableError('SN_SDK_ENCRYPTION_KEY must be a base64-encoded 32-byte key',
                    'Use the same 44-character value now-sdk is given.', { storeId: STORE_ID });
            }
            return key;
        }
        if (source !== 'keyring') {
            // The value is not echoed: a CI setting that put the key itself here would
            // otherwise land in stderr and in `doctor --json`.
            throw new StoreUnavailableError('SN_SDK_KEY_SOURCE has an unrecognised value',
                'now-sdk accepts only "keyring" (the default) or "env".', { storeId: STORE_ID });
        }

        const stored = await this.keyringSecret();
        if (stored === null || stored === undefined) {
            throw new StoreUnavailableError(
                `${this.path} exists, but its encryption key is not in the OS keyring`,
                `now-sdk keeps the key in the keyring (service "${SDK_KEYRING_SERVICE}", account "${NOW_SDK_KEY_ACCOUNT}"). ` +
                    'Run this from the desktop session where now-sdk was used, or — if that now-sdk runs with ' +
                    'SN_SDK_KEY_SOURCE=env — set SN_SDK_KEY_SOURCE=env and SN_SDK_ENCRYPTION_KEY for this command too.',
                { storeId: STORE_ID },
            );
        }

        // 4.14.0 stored the raw 32 bytes; 4.14.2+ stores 44 bytes of base64 text,
        // because some Secret Service backends corrupt non-UTF-8 bytes. The lengths
        // differ, so the two can never be confused — the SDK reads both the same way.
        const bytes = Uint8Array.from(stored);
        if (bytes.length === KEY_BYTES) return bytes;
        const key = strictBase64Key(Buffer.from(bytes).toString('utf8'));
        if (key === null) {
            throw new StoreUnavailableError(
                'the now-sdk encryption key in the OS keyring is malformed',
                // Not "re-run now-sdk auth --add": in a shell missing the right key
                // source, now-sdk offers to reset a file the right key can still read.
                'If now-sdk on this host runs with SN_SDK_KEY_SOURCE=env, the file was written with that key: set the ' +
                    'same SN_SDK_KEY_SOURCE and SN_SDK_ENCRYPTION_KEY for this command. Otherwise some Linux Secret ' +
                    'Service backends corrupt binary secrets (the 4.14.0 bug) and the key is lost. Either way, leave ' +
                    `${this.path} in place and decline any reset now-sdk offers until you have checked.`,
                { storeId: STORE_ID },
            );
        }
        return key;
    }

    /**
     * Whether a now-sdk 4.14+ has saved its encryption key in the OS keyring. The
     * key is one entry shared by every SN_SDK_CREDENTIALS_DIR, so this is true
     * whichever directory that now-sdk migrated the pre-4.14 keyring copy into,
     * and stays true until `now-sdk auth --delete all`. Reads the keyring (it may
     * prompt) and throws, never answers false, when the keyring cannot be read.
     */
    async keyringKeyExists(): Promise<boolean> {
        const stored = await this.keyringSecret();
        return stored !== null && stored !== undefined && stored.length > 0;
    }

    /** The SDK key entry's bytes, or null when there is no entry. */
    private async keyringSecret(): Promise<ArrayLike<number> | null | undefined> {
        const { Entry, AsyncEntry } = this.options.keyring ?? loadSdkKeyring(STORE_ID);
        const readFailure = (err: unknown): null => {
            if (isNoEntry(err)) return null;
            // Not collapsed into "no key": a locked keyring is not an absent one.
            throw new StoreUnavailableError(
                `OS keyring read failed: ${(err as Error).message}`,
                'The keyring is unavailable or locked. Run the import from a desktop session where the wallet ' +
                    'can unlock.',
                { storeId: STORE_ID, cause: err },
            );
        };
        const timeoutMs = this.options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

        const asyncEntry = AsyncEntry === undefined ? undefined : new AsyncEntry(SDK_KEYRING_SERVICE, NOW_SDK_KEY_ACCOUNT);
        if (typeof asyncEntry?.getSecret === 'function') {
            // Off the event loop, so the timeout can actually fire on a locked wallet.
            return withKeyringTimeout('keyring read', timeoutMs, STORE_ID, () => asyncEntry.getSecret!().catch(readFailure));
        }
        const entry = new Entry(SDK_KEYRING_SERVICE, NOW_SDK_KEY_ACCOUNT);
        if (typeof entry.getSecret !== 'function') {
            throw new StoreUnavailableError('the @napi-rs/keyring found cannot read binary secrets',
                'Install @servicenow/sdk 4.14 or newer (npm i -g @servicenow/sdk), then import again.', { storeId: STORE_ID });
        }
        return withKeyringTimeout('keyring read', timeoutMs, STORE_ID, () => {
            try {
                return entry.getSecret!();
            } catch (err) {
                return readFailure(err);
            }
        });
    }
}
