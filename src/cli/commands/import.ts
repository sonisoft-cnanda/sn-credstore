/**
 * Migrate credentials into the store.
 *
 * Three sources:
 *   --from now-sdk : the store @servicenow/sdk >= 4.14 writes
 *                    (~/.now-sdk/credentials.enc, key in the OS keyring or
 *                    SN_SDK_ENCRYPTION_KEY). Usually a desktop session.
 *   --from keyring : the OS-keyring blob SDK releases up to 4.13 write. Must run
 *                    from a desktop session, because the wallet will prompt.
 *   --stdin        : a keystore JSON on stdin, for headless provisioning.
 *
 * Neither SDK copy is EVER modified or deleted here. They are the rollback path,
 * and removing them is a separate, explicit act.
 */
import { dirname } from 'node:path';
import { ResolvedConfig } from '../../config.js';
import { KeyringStore } from '../../store/KeyringStore.js';
import { NowSdkFileSource } from '../../store/NowSdkFileSource.js';
import { createStore } from '../../store/StoreFactory.js';
import { parseKeyStore, KeyStore } from '../../types.js';
import { vaultFor } from '../../api.js';
import { copyKeyStore } from '../../vault/transfer.js';
import { hasFlag, flagValue } from '../main.js';

function describeEntry(alias: string, entry: KeyStore[string]): string {
    const c = entry.creds;
    const detail =
        c.type === 'oauth'
            ? `expires ${new Date(c.expires_at * 1000).toISOString()}${
                  c.expires_at * 1000 < Date.now() ? ' (EXPIRED — will refresh on first use)' : ''
              }`
            : `username ${c.username}`;
    return `  ${entry.isDefault ? '*' : ' '} ${alias.padEnd(20)} ${c.type.padEnd(6)} ${c.instanceUrl}  [${detail}]`;
}

async function readStdin(): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
    return Buffer.concat(chunks).toString('utf8');
}

export async function cmdImport(argv: string[], config: ResolvedConfig): Promise<number> {
    const dryRun = hasFlag(argv, '--dry-run', '-n');
    const overwrite = hasFlag(argv, '--overwrite');
    const from = flagValue(argv, '--from');
    const fromStdin = hasFlag(argv, '--stdin');

    // Exactly one source: the cleanup advice below describes the store that was read.
    if (fromStdin ? from !== undefined : from !== 'keyring' && from !== 'now-sdk') {
        process.stderr.write('sn-credstore import: specify one of --from now-sdk, --from keyring, or --stdin\n');
        return 2;
    }

    // 1. Read the source.
    let sourceBlob: string | null;
    if (fromStdin) {
        sourceBlob = (await readStdin()).trim() || null;
    } else if (from === 'now-sdk') {
        const sdkStore = new NowSdkFileSource({ timeoutMs: 25_000 });
        process.stderr.write(`Reading ${sdkStore.describe()} — this may prompt for your wallet password.\n`);
        sourceBlob = (await sdkStore.read()).blob;
    } else {
        // A 4.14+ now-sdk migrates the keyring blob into credentials.enc on its
        // first run and never writes the keyring entry again. Importing the
        // keyring copy then would quietly bring in stale tokens and miss every
        // alias added since, so refuse unless asked explicitly.
        const sdkStore = new NowSdkFileSource({ timeoutMs: 25_000 });
        const allowStale = hasFlag(argv, '--allow-stale');
        const stale = (why: string): number => {
            process.stderr.write(
                `${why}: a now-sdk 4.14 or newer has taken over these credentials, and the OS keyring copy is no ` +
                    'longer updated.\nImport the current copy with: sn-credstore import --from now-sdk (with the ' +
                    'SN_SDK_CREDENTIALS_DIR that now-sdk uses)\nTo import the older keyring copy anyway, add --allow-stale.\n',
            );
            return 2;
        };
        if (sdkStore.exists() && !allowStale) return stale(`${sdkStore.path} exists`);
        process.stderr.write('Reading the OS keyring — this may prompt for your wallet password.\n');
        // The selected directory proves nothing about the others: the migration may
        // have gone to the default ~/.now-sdk or another SN_SDK_CREDENTIALS_DIR. The
        // key entry it saved is shared by all of them.
        if (!allowStale && await sdkStore.keyringKeyExists()) {
            return stale('now-sdk 4.14+ has saved its credential encryption key in the OS keyring');
        }
        const keyring = new KeyringStore(25_000);
        sourceBlob = (await keyring.read()).blob;
    }

    if (sourceBlob === null) {
        process.stderr.write('Nothing to import: the source is empty.\n');
        return 1;
    }

    const parsed = parseKeyStore(sourceBlob);
    let source: KeyStore;
    try { source = copyKeyStore(parsed); }
    catch {
        process.stderr.write('Nothing to import: the source is not a valid keystore.\n');
        return 1;
    }

    // 2. Report what we found, secrets never printed.
    const aliases = Object.keys(source);
    process.stdout.write(`Found ${aliases.length} credential(s):\n`);
    for (const alias of aliases) process.stdout.write(`${describeEntry(alias, source[alias]!)}\n`);

    if (dryRun) {
        process.stdout.write('\nDry run — nothing was written.\n');
        return 0;
    }

    const dest = createStore(config);
    const vault = vaultFor(config);
    const { imported, skipped, verified } = await vault.importCredentialSnapshot(source, overwrite);
    if (skipped.length > 0) {
        process.stdout.write(`\nSkipping ${skipped.length} alias(es) already present: ${skipped.join(', ')}\nUse --overwrite to replace them.\n`);
    }

    process.stdout.write(
        `\nImported ${imported} credential(s) into ${dest.describe()}\n` +
            `Verified ${Object.keys(verified).length} alias(es) readable.\n`,
    );
    if (from === 'keyring' || from === 'now-sdk') process.stdout.write(cleanupAdvice(from, new NowSdkFileSource()));
    return 0;
}

/**
 * What to say about the copy an import left behind.
 *
 * `now-sdk auth --delete all` is the only removal now-sdk offers. From 4.14 it
 * deletes the selected credentials.enc, the keyring encryption key AND the legacy
 * keyring entry together. That key is one entry shared by every
 * SN_SDK_CREDENTIALS_DIR, so an empty directory here does not prove nothing else
 * depends on it: after a keyring import the command is never recommended, only
 * warned about. And wherever the shim is installed (now-sdk-x, the preload in
 * NODE_OPTIONS, a `now-sdk` alias) the same command deletes THIS store, so the
 * advice spells out the shim's off switch. It also names the directory that was
 * read: run in a shell without the SN_SDK_CREDENTIALS_DIR the import was given,
 * it would delete a different file.
 */
/** One shell word, whatever the path contains. */
const shellQuote = (value: string): string => `'${value.replace(/'/g, `'\\''`)}'`;

export function cleanupAdvice(from: 'keyring' | 'now-sdk', sdkStore: Pick<NowSdkFileSource, 'exists' | 'path'>): string {
    if (from === 'now-sdk') {
        return 'The now-sdk store was left intact as a rollback path; a bare `now-sdk` (without now-sdk-x) keeps using it.\n' +
            'To remove it once nothing on this host needs now-sdk\'s own credentials, run exactly ' +
            `\`SN_CRED_STORE_DISABLE=1 SN_SDK_CREDENTIALS_DIR=${shellQuote(dirname(sdkStore.path))} now-sdk auth --delete all\`. ` +
            'It deletes that file, the OS keyring copy and the ' +
            'keyring encryption key (a key you supply in SN_SDK_ENCRYPTION_KEY is yours to discard). Never run it ' +
            'with sn-credstore active (now-sdk-x, or its preload in NODE_OPTIONS): it would delete this store instead.\n';
    }
    return 'The OS keyring copy was left intact as a rollback path; a bare `now-sdk` 4.13 or older keeps using it.\n' +
        'Leave it in place: with now-sdk 4.14 or newer, `now-sdk auth --delete all` also deletes the selected ' +
        'encrypted credentials file and the keyring encryption key' +
        (sdkStore.exists()
            ? `, and ${sdkStore.path} holds credentials this import did not copy. Import those with: ` +
              'sn-credstore import --from now-sdk\n'
            : '.\n');
}
