import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import { vaultFor } from '../../api.js';
import { assertUnshadowedAlias, type ResolvedConfig } from '../../config.js';
import type { Creds } from '../../types.js';
import { verifyBasic } from '../basic.js';
import { authorizeOAuth } from '../oauth.js';
import { cmdUse, cmdDelete } from './aliases.js';
import { cmdList } from './list.js';

const usage = `Native ServiceNow authentication (sn-credstore)
  now-sdk-x auth --add <instance or HTTPS origin> [--type oauth|basic] [--alias NAME]
                 [--username USER --password-stdin]
  now-sdk-x auth --list [--json]
  now-sdk-x auth --use NAME
  now-sdk-x auth --delete NAME  (all removes every alias)

Adding an alias replaces its credentials and makes it the default.
Use sn-credstore auth with the same options without installing the SDK.
For vendor options, use now-sdk-x auth --sdk ... (--print uses the SDK).
`;

async function prompt(message: string, hidden = false): Promise<string> {
    if (!process.stdin.isTTY) throw new Error('Interactive terminal required. For basic login supply --alias, --username and --password-stdin.');
    const output = hidden ? new Writable({ write(_chunk, _encoding, done) { done(); } }) : process.stderr;
    const rl = createInterface({ input: process.stdin, output, terminal: true });
    const controller = new AbortController();
    rl.once('SIGINT', () => controller.abort());
    rl.once('close', () => controller.abort());
    try {
        if (hidden) process.stderr.write(message);
        return await rl.question(hidden ? '' : message, { signal: controller.signal });
    } catch {
        throw new Error('Authentication cancelled.');
    } finally {
        rl.close();
        if (hidden) process.stderr.write('\n');
    }
}

const secret = (message: string) => prompt(message, true);

async function pipedPassword(): Promise<string> {
    if (process.stdin.isTTY) throw new Error('--password-stdin requires a pipe.');
    process.stdin.setEncoding('utf8');
    let password = '';
    for await (const chunk of process.stdin) password += chunk;
    return password.replace(/\r?\n$/, '');
}

function instanceOrigin(value: string): string {
    const host = /^[a-z\d][a-z\d-]*$/i.test(value) ? value + '.service-now.com' : value;
    const raw = host.includes('://') ? host : 'https://' + host;
    if (!/^https:\/\/[a-z\d.-]+(?::\d+)?\/?$/i.test(raw) || !URL.canParse(raw)) {
        throw new Error('Expected an instance name or HTTPS origin without a path or credentials.');
    }
    return new URL(raw).origin;
}

function checkAlias(alias: string): string {
    if (!alias.trim() || /^-|[\x00-\x1f\x7f]/.test(alias) || alias in Object.prototype || alias === 'prototype') {
        throw new Error('Invalid credential alias.');
    }
    return alias;
}

function checkLoginAlias(alias: string): string {
    checkAlias(alias);
    if (alias === 'all') throw new Error('The alias all is reserved for --delete all.');
    assertUnshadowedAlias(alias);
    return alias;
}

export async function cmdAuth(argv: string[], config: ResolvedConfig): Promise<number> {
    const options = {
        add: { type: 'string' }, type: { type: 'string' }, alias: { type: 'string' },
        username: { type: 'string' }, 'password-stdin': { type: 'boolean' },
        use: { type: 'string' }, delete: { type: 'string' }, list: { type: 'boolean' },
        json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
    } as const;
    const invalid = () => { process.stderr.write('Invalid authentication options.\n' + usage); return 2; };
    let args;
    try {
        const parsed = parseArgs({ args: argv, options, tokens: true });
        if (new Set(parsed.tokens.map(t => t.kind === 'option' && t.name)).size !== parsed.tokens.length) return invalid();
        args = parsed.values;
    } catch {
        // Parser exceptions can include a value accidentally supplied on the command line.
        return invalid();
    }
    if (args.help || !argv.length) { process.stdout.write(usage); return 0; }
    const stdin = args['password-stdin'];
    if ([args.list, args.use, args.delete, args.add].filter(v => v !== undefined).length !== 1 ||
        (args.json && !args.list) || (!args.add && [args.type, args.alias, args.username, stdin].some(v => v !== undefined))) return invalid();
    if (args.list) return cmdList(args.json ? ['--json'] : [], config);
    if (args.use !== undefined) return cmdUse([checkAlias(args.use)], config);
    if (args.delete !== undefined) return cmdDelete([args.delete === 'all' ? '--all' : checkAlias(args.delete)], config);
    if (!args.add) return invalid();

    const instanceUrl = instanceOrigin(args.add);
    const explicitAlias = args.alias === undefined ? undefined : checkLoginAlias(args.alias);
    const type = args.type ?? (stdin || args.username !== undefined ? 'basic' : (await prompt('Authentication type [oauth/basic] (oauth): ')).trim() || 'oauth');
    if ((type !== 'basic' && type !== 'oauth') || (type === 'oauth' && (stdin || args.username !== undefined))) return invalid();
    const alias = explicitAlias ?? checkLoginAlias((await prompt('Alias: ')).trim());
    const vault = vaultFor(config);
    const expected = await vault.readCredentialForLogin(alias);
    let creds: Creds;
    if (type === 'basic') {
        const username = args.username ?? ((await prompt('Username (admin): ')).trim() || 'admin');
        const password = stdin ? await pipedPassword() : await secret('Password: ');
        if (!username.trim() || !password) throw new Error('Username and password are required.');
        creds = { instanceUrl, type, username, password };
        await verifyBasic(creds, process.stdin.isTTY ? secret : undefined);
    } else {
        creds = await authorizeOAuth(instanceUrl, secret);
    }
    await vault.saveCredentialForLogin({ alias, expected, creds });
    process.stdout.write(`Saved "${alias}" for ${instanceUrl} as the default alias.\n`);
    return 0;
}
