/**
 * Zero-dependency CLI.
 *
 * Hand-rolled argv parsing rather than yargs/commander so this package stays
 * installable standalone for the `now-sdk-x` wrapper without pulling a parser
 * (and its transitive tree) onto a machine that only needs credential storage.
 */
import { realpath } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { loadConfig } from '../config.js';
import { cmdImport } from './commands/import.js';
import { cmdList } from './commands/list.js';
import { cmdBackend } from './commands/backend.js';
import { cmdDoctor } from './commands/doctor.js';
import { cmdMigrate } from './commands/migrate.js';
import { cmdUse, cmdDelete, cmdShow } from './commands/aliases.js';
import { isCredentialStoreError } from '../errors.js';

const USAGE = `sn-credstore — headless-safe credential storage for the ServiceNow SDK

USAGE
  sn-credstore <command> [options]

COMMANDS
  auth --help                         Manage aliases directly without the SDK
  list [--json]                       List stored aliases (secrets masked)
  show <alias> [--reveal]             Show one alias; --reveal prints secrets
  use <alias>                         Set the default alias
  delete <alias> | --all              Remove an alias, or every alias
  import --from now-sdk [--dry-run]   Import from now-sdk 4.14+ (~/.now-sdk/credentials.enc)
  import --from keyring [--dry-run]   Import from the OS keyring (now-sdk up to 4.13)
                                      (refused once a 4.14+ store exists; --allow-stale)
  import --stdin                      Read a keystore JSON from stdin
  backend                             Show the active backend and probe others
  backend --set file|systemd-creds     Save a backend preference without moving credentials
  migrate --to <backend>              Convert the store between backends
  doctor [--json]                     Diagnose the store, shim and SDK copies
  preload-path                        Print the absolute path of preload.cjs

ENVIRONMENT
  SN_CRED_STORE            systemd-creds (default) | file | keyring | auto
  SN_CRED_STORE_PATH       Override the blob location
  SN_CRED_STORE_KEY        systemd-creds key: host (default) | tpm2 | host+tpm2
  SN_CRED_STORE_ALLOW_PLAINTEXT
                           Permit auto mode to fall back to the unencrypted
                           file store when systemd-creds is unusable
  SN_CRED_STORE_DEBUG      Verbose diagnostics on stderr
  SN_CRED_STORE_DISABLE    Disable the shim entirely (falls back to the keyring)
`;

export function hasFlag(argv: string[], ...names: string[]): boolean {
    return argv.some((a) => names.includes(a));
}

export function flagValue(argv: string[], name: string): string | undefined {
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    if (eq) return eq.slice(name.length + 1);
    const idx = argv.indexOf(name);
    if (idx >= 0 && argv[idx + 1] && !argv[idx + 1]!.startsWith('-')) return argv[idx + 1];
    return undefined;
}

/** SDK-style authentication arguments, without the leading auth command. */
export function runAuthCli(argv: string[]): Promise<number> {
    return main(['auth', ...argv]);
}

export async function main(argv: string[]): Promise<number> {
    const [command, ...rest] = argv;

    if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
        process.stdout.write(USAGE);
        return 0;
    }

    try {
        const config = loadConfig();
        switch (command) {
            case 'auth':
                return await (await import('./commands/auth.js')).cmdAuth(rest, config);
            case 'list':
                return await cmdList(rest, config);
            case 'show':
                return await cmdShow(rest, config);
            case 'use':
                return await cmdUse(rest, config);
            case 'delete':
                return await cmdDelete(rest, config);
            case 'import':
                return await cmdImport(rest, config);
            case 'backend':
                return await cmdBackend(rest, config);
            case 'doctor':
                return await cmdDoctor(rest, config);
            case 'migrate':
                return await cmdMigrate(rest, config);
            case 'preload-path': {
                // Resolve the package from the real launcher so both a standalone
                // symlink and a consumer's bundled installation find the preload.
                const launcher = resolve(process.argv[1] ?? 'package.json');
                const from = await realpath(launcher).catch(() => launcher);
                process.stdout.write(`${createRequire(from).resolve('@sonisoft/sn-credstore/preload')}\n`);
                return 0;
            }
            default:
                process.stderr.write(`sn-credstore: unknown command "${command}"\n\n${USAGE}`);
                return 2;
        }
    } catch (err) {
        // Typed errors carry remediation; that is the whole point of them.
        if (isCredentialStoreError(err)) {
            process.stderr.write(`${err.message}\n\nRemediation: ${err.remediation}\n`);
        } else {
            process.stderr.write(`sn-credstore: ${(err as Error).message}\n`);
        }
        return 1;
    }
}
