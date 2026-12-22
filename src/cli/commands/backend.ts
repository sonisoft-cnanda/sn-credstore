/**
 * Report the active backend and probe the alternatives.
 */
import { lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { acquireLock } from '../../lock/FileLock.js';
import { currentVersion, readFileVersioned, writeFileAtomic } from '../../store/atomicFile.js';
import { copyKeyStore } from '../../vault/transfer.js';
import { configDir, loadConfig, lockPathFor, ResolvedConfig } from '../../config.js';
import { createStore, probeAll } from '../../store/StoreFactory.js';
import { hasFlag } from '../main.js';

export async function cmdBackend(argv: string[], config: ResolvedConfig): Promise<number> {
    if (argv.some(arg => arg === '--set' || arg.startsWith('--set='))) {
        const target = argv[1];
        if (argv.length !== 2 || argv[0] !== '--set' || (target !== 'file' && target !== 'systemd-creds')) {
            process.stderr.write('Usage: backend --set file|systemd-creds\n');
            return 2;
        }
        await saveBackend(target);
        process.stdout.write(target === 'file'
            ? 'Selected file storage. Credentials are stored in plaintext with owner-only permissions.\n'
            : 'Selected encrypted systemd-creds storage.\n');
        return 0;
    }
    const json = hasFlag(argv, '--json');
    const active = createStore(config);
    const probes = await probeAll(config);

    if (json) {
        process.stdout.write(`${JSON.stringify({ active: active.id, config, probes }, null, 2)}\n`);
        return 0;
    }

    process.stdout.write(`Active backend: ${active.describe()}\n\n`);
    process.stdout.write('Available backends:\n');
    for (const p of probes) {
        const mark = p.id === active.id ? '*' : ' ';
        process.stdout.write(`${mark} ${p.id.padEnd(15)} ${p.available ? 'available' : 'unavailable'}`);
        if (p.error) process.stdout.write(`  (${p.error})`);
        process.stdout.write('\n');
    }
    process.stdout.write('\nSelect one with SN_CRED_STORE=<id>.\n');
    return 0;
}

/** Select the format of the existing store or initialize a preference for a new one. Never convert data. */
async function saveBackend(target: 'file' | 'systemd-creds'): Promise<void> {
    if (process.env.SN_CRED_STORE || process.env.SN_CRED_STORE_PATH || process.env.SN_CRED_STORE_KEY) {
        throw new Error('Unset SN_CRED_STORE, SN_CRED_STORE_PATH and SN_CRED_STORE_KEY before saving a persistent backend.');
    }
    const path = join(configDir(), 'config.json');
    const lock = await acquireLock(lockPathFor(path), { op: 'configure-backend' });
    try {
        const stat = await lstat(path).catch((err: NodeJS.ErrnoException) => {
            if (err.code !== 'ENOENT') throw err;
            return undefined;
        });
        if (stat && !stat.isFile()) throw new Error('The credential configuration must be a regular file.');
        const { content, version } = await readFileVersioned(path);
        let settings: unknown;
        try { settings = content === null ? {} : JSON.parse(content); }
        catch { throw new Error('Repair the invalid credential configuration before selecting a backend.'); }
        if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
            throw new Error('Expected an object in the credential configuration.');
        }
        const config = loadConfig();
        if (config.blobPath === path) throw new Error('The credential store and configuration must have distinct paths.');
        const backend = createStore({ ...config, store: target });
        if (!await backend.isAvailable()) throw new Error('The selected credential backend is unavailable on this host.');

        // A failed read or an incompatible file must never authorize changing the preference.
        const dataLock = await acquireLock(lockPathFor(config.blobPath), { op: 'check-backend' });
        try {
            try {
                const { blob } = await backend.read();
                if (blob !== null) copyKeyStore(JSON.parse(blob));
            } catch {
                throw new Error('The selected backend cannot read the existing credentials. No preference was changed. This command does not migrate data.');
            }
            if (await currentVersion(path) !== version) throw new Error('Credential configuration changed. Retry the selection.');
            await writeFileAtomic(path, JSON.stringify({ ...settings, store: target }, null, 2) + '\n');
        } finally {
            await dataLock.release();
        }
    } finally {
        await lock.release();
    }
}
