# @sonisoft/sn-credstore

Headless-safe credential storage for the ServiceNow SDK.

Supported exact `@servicenow/sdk-cli` versions are `4.9.0`, `4.9.2`,
`4.10.1`, `4.11.0`, `4.11.2`, `4.12.0`, `4.12.1`, `4.12.2`, `4.13.0`, `4.13.3`,
`4.13.6`, `4.14.0`, `4.14.2`, `4.14.3`, `4.14.4`, and `4.15.0`. The shim intentionally
fails closed for unreviewed versions; `KNOWN_GOOD_VERSIONS` in
`src/shim/locateSdkCli.ts` is the audited source of truth.

Lets non-interactive sessions — SSH, `systemd` units, CI runners, AI agents —
share the OAuth credentials that the OS keyring cannot serve them, without
changing how `now-sdk` works for everyone else.

---

## The problem

`@servicenow/sdk-cli` stores credentials in the OS keyring — up to 4.13 the whole
credential blob, and from 4.14 the key that decrypts `~/.now-sdk/credentials.enc`.
A non-interactive session cannot unlock that keyring, **even running as the same
user**, so any agent, cron job or CI step that shells out to `now-sdk` fails.

It fails badly, too. The SDK's keychain wrapper is:

```js
async getPassword() { try { return this.getEntry().getPassword() } catch { return null } }
```

A locked keyring is swallowed and returned as `null`, which is indistinguishable
from "no credentials configured". So you get:

```
Default Credential has not been set
```

…and go looking for a missing alias that is in fact sitting right there.

### Why the SDK's own headless options don't cover it

- `SN_SDK_SESSION_BEARER_TOKEN` makes `getCredentials()` **throw by design**:
  *"Pre-authenticated sessions do not expose raw credentials."*
- `SN_SDK_NODE_ENV=SN_SDK_CI_INSTALL` returns real credentials but is **global,
  not per-alias** — `--auth <alias>` is ignored once set, so one process can only
  ever reach one instance.

---

## What this does

Patches `KeyChain.prototype` inside `@servicenow/sdk-cli` so credential reads and
writes go to a store that works without a desktop session. It also wraps the
reviewed SDK OAuth refresh boundary and credential mutations. For SDK commands the SDK still
selects aliases and negotiates OAuth; the store serializes refresh through durable
persistence. Read failures propagate with their actual cause instead of becoming
"no credentials".

Nex and the MCP server use the native credential store by default. To use this
store with the standalone SDK, run `now-sdk-x` or load the shim explicitly.

---

## Install

```bash
npm install -g @sonisoft/sn-credstore
```

### Migrate your existing credentials

Run this **from a desktop session on a TTY** — the wallet will prompt to unlock.
Which source to import from depends on the `now-sdk` you last logged in with:

```bash
sn-credstore doctor                            # what is where
# now-sdk 4.14 or newer (~/.now-sdk/credentials.enc exists):
sn-credstore import --from now-sdk --dry-run   # preview; secrets masked
sn-credstore import --from now-sdk             # migrate
# now-sdk 4.13 or older:
sn-credstore import --from keyring --dry-run
sn-credstore import --from keyring
```

Once any 4.14+ `now-sdk` has run, it copies the keyring blob into
`credentials.enc` and never updates the keyring blob again, so `--from keyring`
refuses (that copy can hold stale tokens and miss newer aliases) unless you pass
`--allow-stale`. It refuses when the selected `credentials.enc` exists, and also
when now-sdk's encryption key is in the OS keyring: that key is shared by every
`SN_SDK_CREDENTIALS_DIR`, so it shows a migration even into another directory. If your `now-sdk` runs with `SN_SDK_KEY_SOURCE=env`, set the same
`SN_SDK_KEY_SOURCE` and `SN_SDK_ENCRYPTION_KEY` for the import.

The SDK's copy is **left intact** as a rollback path, and nothing here removes it.

#### now-sdk's own copy

Leave it in place: a bare `now-sdk` (without `now-sdk-x`) keeps using it, and
sn-credstore never modifies or deletes it. Do not remove it with
`now-sdk auth --delete all`, and decline if now-sdk ever offers to reset its stored
credentials:

- Wherever the shim is installed (`now-sdk-x`, the preload in `NODE_OPTIONS`, a
  `now-sdk` alias), `auth --delete all` resets the sn-credstore store instead.
- Without the shim, from 4.14, the delete and the reset both remove the selected
  `credentials.enc`, the OS-keyring encryption key that every
  `SN_SDK_CREDENTIALS_DIR` shares (leaving any other directory's file unreadable)
  and the pre-4.14 keyring entry. now-sdk reports success even when a keyring
  deletion failed.

If `import --from now-sdk` cannot read the file, do not delete or move it either.
Check that `SN_SDK_CREDENTIALS_DIR` and `SN_SDK_KEY_SOURCE` match what now-sdk uses.
To carry on without it, add the aliases to sn-credstore directly with
`now-sdk-x auth --add <instance>`: native auth writes directly to the
selected sn-credstore backend without opening the SDK file or keyring key. Two checks first:

- `SN_CRED_STORE_DISABLE` must be unset in that shell. With it set, `now-sdk-x`
  runs plain now-sdk, which saves to its own store. `sn-credstore doctor` reports
  it on the `shim switch` row.
- Use an alias that `sn-credstore list` does not show. Unlike `import`, which skips
  an alias that exists unless given `--overwrite`, `auth --add` replaces it.

### Verify

```bash
# Simulate a headless session: no D-Bus, no display, a fresh session keyring.
env -u DBUS_SESSION_BUS_ADDRESS -u XDG_RUNTIME_DIR -u DISPLAY -u WAYLAND_DISPLAY \
  keyctl session - sh -c 'now-sdk auth --list; now-sdk-x auth --list'
```

Stock `now-sdk` reports no credentials. `now-sdk-x` lists them. That single
output is the proof of both the bug and the fix.

---

## Using it

### Managing aliases without an SDK installation

`now-sdk-x auth` and `sn-credstore auth` handle add, list, use and delete
directly. You can install sn-credstore by itself. A separate SDK upgrade
cannot block these operations. Both commands use the configured backend.

```bash
now-sdk-x auth --add dev12345 --alias dev --type oauth
now-sdk-x auth --add https://example.service-now.com --alias qa --type basic
now-sdk-x auth --list
now-sdk-x auth --use dev
now-sdk-x auth --delete qa
```

OAuth prints a browser link. Open it in a browser, such as on your workstation
when signing in over SSH. Sign in and paste the displayed code at the terminal's
hidden prompt. The default is the built-in SDK OAuth application. If your
instance requires a custom public OAuth application, set `SDK_OAUTH_APP_CLIENT_ID`
in the sign-in and refresh environments.
Basic login prompts for a username and password and, if requested, a TOTP
code. For unattended Basic login supply `--username USER --password-stdin`
and pipe the password on stdin. MFA requires a terminal.

Like the SDK, a successful add replaces an existing alias and selects it as
the default. Use a unique name to keep both. If another process changes the
same credentials during login, sign in again after checking the alias.
**`--delete all` removes every alias in the selected store.**

### Use a stored OAuth sign-in headlessly

Create a stored alias with `now-sdk-x auth --add <instance> --alias dev --type oauth`,
or sign in with the stock SDK and [import its stored credentials](#migrate-your-existing-credentials).
Both use the regular SDK OAuth grant. The initial sign-in requires a browser and
terminal. An import uses a sign-in you already completed.

Nex and the MCP server use sn-credstore by default. Leave
`SN_CRED_STORE_DISABLE` unset and give the headless process write access to the
same backend, vault path, and containing directory used during sign-in or import.
In Nex, select the alias with `--auth dev` or use the stored default. For MCP,
set `SN_AUTH_ALIAS=dev` or pass `dev` as the tool call's `instance` argument.

The process can refresh expired or nearly expired access tokens and persist
rotated refresh tokens without a browser, a client secret, or any
`SN_CRED_STORE_CLIENT_*` settings. Sign in again if the refresh token itself
expires or is revoked.

### Optional machine OAuth with client credentials

Use this grant for a ServiceNow service identity that can acquire tokens from its
own OAuth application. Configure the agent process with these variables and select
the machine alias explicitly when connecting.

| Variable | Value |
|---|---|
| `SN_CRED_STORE_CLIENT_ALIAS` | A dedicated alias, such as `automation` |
| `SN_CRED_STORE_INSTANCE_URL` | The HTTPS instance origin, such as `https://example.service-now.com` |
| `SN_CRED_STORE_CLIENT_ID` | The ServiceNow OAuth application client ID |
| `SN_CRED_STORE_CLIENT_SECRET` | The OAuth application secret, injected into the process environment by a secret manager such as Infisical |
| `SN_CRED_STORE_CLIENT_SECRET_FILE` | An absolute path to a file containing the secret, such as the path supplied by systemd `LoadCredential=` |

Supply exactly one secret source. The client secret and access token stay out of
the vault. Each process caches the access token in memory and acquires a fresh
one before expiry. Select the environment alias explicitly. Choose a distinct
name when adding a stored alias or selecting a stored default. Imports that
would assign a conflicting default fail before writing. The grant uses the
configured origin directly and refuses redirects from the token endpoint.

### Native library entry points

`resolveCredential(alias?)` returns a Basic or OAuth credential from the vault
and renews stored OAuth tokens under the vault lock. An omitted alias selects the
stored default. An explicit environment alias uses the headless grant. Keep the
returned credentials out of logs. `resolveDefaultAlias()` returns the selected
stored name, `listAliases()` returns stored metadata, and
`getClientCredentialAlias()` returns the headless alias metadata without opening
the vault. Long-running API clients can call `invalidateClientToken(credential)`
after an HTTP `401` to evict that machine token from the process cache.

Consumers can reuse the native CLI with `runAuthCli(['--list', '--json'])` or
`runCredstoreCli(['backend'])`. Both functions resolve to a command exit code.

### With `now-sdk`

Install `@servicenow/sdk` separately for SDK commands. Use
`now-sdk-x auth --sdk --add dev12345` to run the vendor login flow with
sn-credstore storage. `now-sdk-x auth --print` also uses the SDK and prints
sensitive material. For SDK commands the wrapper continues to enforce the
reviewed version list. Bare `now-sdk auth` uses the vendor store, as does
`now-sdk-x` with `SN_CRED_STORE_DISABLE=1`. The direct `sn-credstore auth`
command always uses sn-credstore.

```bash
now-sdk-x auth --sdk --list
now-sdk-x app install --auth dev206299
```

`now-sdk-x` is a separate binary on purpose. It does **not** overwrite the
npm-managed `now-sdk` symlink, because the next `npm i -g @servicenow/sdk` would
silently clobber it. To make it the default for your shell, either alias it or
put a `now-sdk` shim earlier on your `PATH`.

### With `nex` (`@sonisoft/now-sdk-ext-cli`)

Nex uses the bundled store by default. Select an alias with `--auth`, or omit
it to use the stored default.

```bash
nex aggregate count --table incident --auth dev206299
```

Set `SN_CRED_STORE_DISABLE=1` to use SDK credentials for instance connections.
`nex auth` continues to manage the bundled store. Nex accepts `--cred-store`
for compatibility with earlier releases.

### With the MCP server (`@sonisoft/now-sdk-ext-mcp`)

The MCP server uses the bundled store by default. Set `SN_AUTH_ALIAS` in the
server's `env` block or select a stored alias with the tool's `instance`
argument. Set `SN_CRED_STORE_DISABLE=1` in the server environment to use SDK
credentials.

```json
{
  "mcpServers": {
    "now-sdk-ext": {
      "command": "npx",
      "args": ["-y", "@sonisoft/now-sdk-ext-mcp"],
      "env": {
        "SN_AUTH_ALIAS": "dev206299"
      }
    }
  }
}
```

### From your own code

```js
// Applications that own their entry point — install before anything reads a credential.
import '@sonisoft/sn-credstore/register'
```

```js
// Or explicitly, e.g. behind your own flag.
import { installKeyChainShim } from '@sonisoft/sn-credstore'
installKeyChainShim()
```

Importing the package root has **no side effects**. Only `/register` or an
explicit call patches anything.

For CommonJS, or to install the shim before any of your own code runs:

```bash
NODE_OPTIONS="--require $(sn-credstore preload-path)" some-tool
```

---

## Commands

```
sn-credstore list [--json]                  List aliases (secrets never printed)
sn-credstore show <alias> [--reveal]        Show one alias; --reveal prints secrets
sn-credstore use <alias>                    Set the default alias
sn-credstore delete <alias> | --all         Remove an alias, or every alias
sn-credstore import --from now-sdk [--dry-run]  Import from now-sdk 4.14+ (credentials.enc)
sn-credstore import --from keyring [--dry-run]  Import from the OS keyring (now-sdk up to 4.13)
sn-credstore import --stdin                 Read a keystore JSON from stdin
sn-credstore backend                        Show the active backend, probe others
sn-credstore backend --set file|systemd-creds Save a backend preference
sn-credstore migrate --to <backend>         Convert between backends
sn-credstore doctor [--json]                Diagnose store, shim and SDK copies
sn-credstore preload-path                   Print the absolute path of preload.cjs
```

`nex auth list|use|delete|doctor` mirrors the common ones.

---

## Configuration

Precedence: environment variable → `$XDG_CONFIG_HOME/sn-credstore/config.json` →
default.

| Variable | Default | Meaning |
|---|---|---|
| `SN_CRED_STORE` | `auto` → `systemd-creds` | Backend: `systemd-creds`, `file`, `auto` |
| `SN_CRED_STORE_PATH` | `$XDG_STATE_HOME/sn-credstore/credentials.json` | Blob location |
| `SN_CRED_STORE_KEY` | `host` | systemd-creds key: `host`, `tpm2`, `host+tpm2` |
| `SN_CRED_STORE_ENABLE` | _(unset)_ | Compatibility setting from releases that required opt-in. Current Nex and MCP use the bundled store by default. |
| `SN_CRED_STORE_DISABLE` | _(unset)_ | Set to `1` to use SDK credentials for Nex and MCP instance connections or to disable the SDK shim. |
| `SN_CRED_STORE_ALLOW_PLAINTEXT` | _(unset)_ | Let `auto` fall back to the unencrypted file backend when `systemd-creds` is unusable |
| `SN_CRED_STORE_LOCK_TIMEOUT_MS` | `40000` | Write-lock timeout in milliseconds |
| `SN_CRED_STORE_DEBUG` | _(unset)_ | Verbose diagnostics on stderr |

### Backends

Use `sn-credstore backend --set file` or `sn-credstore backend --set systemd-creds`
to save a backend preference. The command refuses an `SN_CRED_STORE` environment
override or a change that needs to move existing credentials. Use
`sn-credstore migrate --to <backend>` to convert an existing store.

**`systemd-creds` (default).** Encrypts with `systemd-creds --user`, pinned to
`--with-key=host`. **Requires systemd >= 256** — both `--user` and the
`/run/systemd/io.systemd.Credentials` socket it relies on arrived in that
release, so on older hosts (e.g. Ubuntu 24.04 / current WSL images ship
systemd 255) the binary exists but every encrypt/decrypt fails. On such hosts
`auto` refuses with an error naming the version, unless
`SN_CRED_STORE_ALLOW_PLAINTEXT=1` (or `"allowPlaintext": true` in
`config.json`) permits falling back to the `file` backend.

Be clear about what this buys, because it is easy to overestimate. **On-host it
protects nothing**: `/run/systemd/io.systemd.Credentials` is mode `0666` and
`systemd-creds@.service` runs as root, so it is a root-run decryption oracle
available to any process with your uid — the same population that can read a
`0600` file. Its real value is **off-host**: a copied blob simply does not
decrypt, so backups, rsync'd home directories, VM snapshots and stray `git add`s
are inert.

It is bound to **uid + username + machine-id**, *not* to a session or process,
which is why many concurrent headless agents can all use it. Verified: 20
concurrent processes in a stripped session, 0 read failures, exactly 1 token
refresh, all aliases intact.

The corollary is that **blobs cannot move between machines**. A reimage,
machine-id change or container clone makes them permanently undecryptable. Treat
the store as a cache, not a system of record.

`--with-key=auto` and `tpm2` are deliberately not used: `auto` could silently
start producing TPM-bound blobs after a firmware update, and the next PCR change
(kernel update, Secure Boot toggle) would brick them.

**`file`.** A `0600` JSON file. Use it in containers without systemd:

```bash
export SN_CRED_STORE=file SN_CRED_STORE_ALLOW_PLAINTEXT=1
```

There is **no silent downgrade** from an encrypted backend to plaintext. If
`systemd-creds` is selected and unavailable you get an error naming the fallback,
not a quietly unencrypted file.

**`keyring`.** Read-only. Exists solely for `import --from keyring`. The now-sdk
4.14+ store is likewise only ever read, by `import --from now-sdk`; it is not a
backend.

### Switching backends

```bash
sn-credstore migrate --to systemd-creds
```

Reads through the current backend, writes through the target, then verifies by
reading back through the target before reporting success. A backup is kept —
a half-finished migration that has already overwritten the blob is unrecoverable.
Migrating `file` → `systemd-creds` warns that the backup is **plaintext**; delete
it once you have verified.

---

## Concurrency and safety

Every SDK write path is a read-modify-write seeded from that error-swallowing
read:

```js
const keyStore = (await getParsedCredentials()) ?? {}   // null on ANY failure
```

**One transient read failure followed by any write silently replaces the entire
multi-alias store with a single alias.** With the keyring this is nearly
unreachable; any store with real failure modes makes it routine — and it fires
unattended during OAuth refresh. Making that safe is most of what this package
does:

- **Clobber guard** — preserves aliases omitted without explicit deletion intent,
  while still saving valid additions and updates.
- **Three-way merge** — diffs incoming against the base that was handed out and
  re-reads current under the lock, so a concurrent refresh of a *different* alias
  is never lost.
- **Refresh transaction** — the selected credential enters the SDK's 15-minute
  refresh window, then one process locks, re-reads, refreshes and persists. Peers
  use the fresh token. Reading an expired *unused* alias reserves no lock.
  There is no timer that releases a lock while a refresh is still running.
- **Atomic writes** — temp → `fsync` → `rename` → `fsync` dir. Readers never see
  a partial blob. Ordinary reads take no lock; pending-update recovery does.
- **`setPassword` never throws** — its call site upstream has no `try`/`catch`.
  On repeated failure it writes a `.pending-*` sidecar and returns; the next read
  merges and clears it under the lock. Versioned sidecars retain the original
  baseline and explicit removal intent, preserving later default changes.
  Existing unversioned sidecars remain readable. Every file named
  `<store file>.pending-*` beside the store belongs to it (a full delete removes
  them all), so keep nothing else under that name.

**Honest limit:** if ServiceNow rotates refresh tokens on use, two genuinely
concurrent refreshes still invalidate one token. The transaction prevents the double
refresh and the merge prevents persisting the loser, but neither can help if a
*non-shimmed* `now-sdk` runs at the same time.

---

## Troubleshooting

```bash
sn-credstore doctor          # or: nex auth doctor
SN_CRED_STORE_DEBUG=1 <cmd>  # verbose, on stderr
```

**"No credentials found" but `sn-credstore list` shows the alias.** Check that
the process uses the same backend and vault path and that
`SN_CRED_STORE_DISABLE` is unset. For standalone SDK commands, use `now-sdk-x`
or check that your explicit preload sets `NOW_SDK_KEYCHAIN_PATCHED=1`.

**"encrypted credential storage is unavailable".** Either systemd is older
than 256 (`systemd-creds --user` does not exist there — Ubuntu 24.04 / WSL
ships 255) or `/run/systemd/io.systemd.Credentials` is missing (typically a
container). Set `SN_CRED_STORE_ALLOW_PLAINTEXT=1` to let `auto` fall back to
the file backend, or select it outright: `SN_CRED_STORE=file`.

**Decryption fails after a machine change.** Expected: blobs are bound to
uid + username + machine-id. Re-import from the SDK's store, or re-authenticate.

**Credentials diverge from a colleague's / an IDE's.** Any `now-sdk` running
without the shim still reads and writes its own store (the OS keyring up to 4.13,
`~/.now-sdk/credentials.enc` from 4.14). `doctor` reports both.

---

## Known limitations

- **Non-shimmed `now-sdk` diverges.** A colleague, an IDE extension, or a bare
  `npx @servicenow/sdk` still uses the SDK's own store.
- **Blobs are host-bound** under `systemd-creds`. Not portable, by design.
- **Refresh-token rotation** under true concurrency is mitigated, not eliminated.
- **Interactive OAuth sign-in needs a browser and terminal.** A saved OAuth
  alias can be imported or reused in a headless process and refreshes on use.

---

## Development

```bash
npm install
npm run build     # dual ESM + CJS
npm test
npm run lint
```

Zero runtime dependencies. `@napi-rs/keyring` is resolved lazily from the SDK's
own tree, only for `import --from keyring` and `import --from now-sdk` (the 4.14+
encryption key); `credentials.enc` is decoded and decrypted with `node:crypto`.

See [`CLAUDE.md`](./CLAUDE.md) for architecture and [`AGENTS.md`](./AGENTS.md)
for the rules that apply when an automated agent changes this code.

## ServiceNow SDK upgrades

New `@servicenow/sdk` releases are rolled through sn-credstore, core, the CLI and the MCP
server by a scheduled routine. Its runbook and scripts (`scripts/sdk-watch/`) are described in
[docs/SDK_UPGRADE_ROUTINE.md](docs/SDK_UPGRADE_ROUTINE.md).

## License

MIT

## OAuth refresh verification

Use `now-sdk-x`, Nex, or the MCP server with the same backend and vault path.
Plain `now-sdk` uses its own store and persists rotations there. An expired
access token normally refreshes on use. A revoked or expired refresh token
needs a new login.

Refresh contenders return `LOCK_TIMEOUT` when another operation still owns the
lock. Normal reads and auth listing do not wait on unrelated token expiry. A
failed store read never means an empty store, and valid additions are not dropped
just because their incoming blob omits other aliases.

Lock contenders use a local filesystem [bakery queue](https://lamport.azurewebsites.net/pubs/bakery.pdf) with unique owner tickets.
Only the winner touches the shared `.lock` path, including stale recovery. A
complete lock payload is published atomically. New locks identify the machine,
boot, PID namespace and process start time; live owners are never stolen by age.
The empty `.lock.queue` directory remains between operations. A legacy empty lock
gets a one-second grace period; unknown, corrupt nonempty or foreign-owner locks
fail with a diagnostic rather than risking concurrent refresh.

Use one local filesystem and one host/PID namespace for a store. Shared NFS stores,
clones with duplicated machine identity, and mixed lock-protocol versions are not
supported. Stop existing credential clients and upgrade **all** nex, MCP and
now-sdk-x installations sharing the store before restarting them. A live hung
owner must finish or be stopped; removing its lock is unsafe. Older lockfiles
without enough identity information may need inspection with all clients stopped.

The shim also patches the reviewed SDK's `OAuth.refreshAccessToken`: it persists
rotation while locked, updates the SDK's credential object, and suppresses the
SDK's redundant later write. This covers lazy credentials and a `getCredentials`
reference imported before shim installation. Compatibility tests pin the auth
source and exercise every allowlisted SDK version. The in-process alias lookup
retains 4096 credential fingerprints; recreate very old lazy credentials if their
fingerprint has been evicted.

After `npm run build`, the synthetic verification harness exercises the real SDK
without reading live credentials:

```bash
SN_SDK_HOME=../now-sdk-ext-core/node_modules/@servicenow/sdk NEX_TEST_BIN=../now-sdk-ext-cli/bin/run.js node scripts/verify-oauth-refresh.mjs
SN_SDK_HOME=../now-sdk-ext-core/node_modules/@servicenow/sdk node scripts/verify-auth-contention.mjs
node scripts/verify-lock-recovery.mjs
SN_CRED_STORE_TEST_DOCKER=playwright-server npm test -- --runInBand
```

Each harness creates and verifies its own store. They run 20 refresh clients, check
rotation/default/alias invariants, kill a writer during a partial write, and run real
now-sdk-x/nex queries against a local synthetic endpoint. A 35-second refresh
proves there is no premature lease release. Separate crash cases exercise a
chooser, a published lock, and a held lock with 20 processes and 40 writes each.
Docker coverage repeats those lock cases on Linux and is opt-in;
the container needs Node and no systemd credential service. No real token belongs
in these fixtures.

### Credential transfer API

`readCredentialSnapshot(config?)` returns a strictly validated deep copy of the
SDK keystore, **including passwords and tokens**. Keep snapshots out of logs.
An empty backend returns `{}`; malformed data or a mismatched backend fails.
Transfer APIs and CLI import never recover pending writes: unresolved sidecars fail with
recovery instructions, leaving the credential blob and sidecars unchanged.

`applyCredentialChanges(changes, config?)` accepts
`{ alias, expected: Creds | null, creds: Creds }` entries. `expected: null`
requires an absent alias; otherwise every credential field must match the
current store. All entries are checked under the vault lock before one atomic
write. A `CredentialConflictError` (`CREDENTIAL_CONFLICT`) contains only affected
aliases. Read a fresh snapshot and review replacements before retrying.
Validation, pending-recovery, and expected-credential failures leave the blob
unchanged. A write or verification error can occur after an atomic commit;
read a fresh snapshot and inspect the replacements before retrying.

Replacements preserve local defaults and unrelated aliases, including OAuth
grants with shorter expiry. New aliases use `isDefault: false`; select a default
explicitly with `setDefaultAlias`. No removals are supported. Inputs require
complete SDK fields, matching entry aliases, and safe object keys; duplicate
changes and prototype-related aliases are rejected. CLI import uses the same
lock and preserves existing defaults; the first import selects a source default
in the same atomic write (or the first alias if the source has none).

Legacy basic credentials may also contain `host`, which must be a nonempty
string exactly equal to `instanceUrl`. Transfers preserve this field; other
unknown fields remain invalid.
