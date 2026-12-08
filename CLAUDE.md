# sn-credstore

Headless-safe credential storage for the ServiceNow SDK (`@servicenow/sdk-cli`).
Zero runtime dependencies, dual ESM + CJS build.

**Read [`AGENTS.md`](./AGENTS.md) before changing anything.** This package holds
live OAuth credentials, and several of its invariants are not recoverable if
broken.

## Project Overview

`@servicenow/sdk-cli` stores credentials in the OS keyring (up to 4.13) or in
`~/.now-sdk/credentials.enc` under a key kept in the OS keyring (4.14+). Non-interactive
sessions cannot unlock it — even as the same user — and the SDK swallows the
failure and reports "Default Credential has not been set", which is
indistinguishable from having no credentials at all.

This package patches `KeyChain.prototype` so the blob lives somewhere a headless
process can reach, preserving the SDK's alias and OAuth protocol implementation. It also wraps
`OAuth.refreshAccessToken` and explicit credential mutations so refresh remains
locked through durable persistence.

## The seam

Two storage layouts, detected per `sdk-cli` copy by whether
`dist/auth/credential-store/index.js` exists next to the keychain
(`storageLayoutFor` in `src/shim/locateSdkCli.ts`). Both share one vault.

**keychain layout (up to 4.13).**
`node_modules/@servicenow/sdk-cli/dist/auth/keychain/index.js` — 43 lines of
CommonJS, three methods, hardcoded `service='ServiceNow'`, `account='now-sdk'`,
storing `JSON.stringify({[alias]: {isDefault, alias, creds}})`. The shim
redirects the three `KeyChain.prototype` methods to the vault.

**credential-store layout (4.14+).** `dist/auth/credential-store/index.js`
encrypts the same JSON with AES-256-GCM into `credentials.enc`; `KeyChain` gains an
account parameter and `getSecret`/`setSecret`, and now holds the *encryption key*
(account `now-sdk-credentials-key`). The shim replaces credential-store's four
exports (`read`, `write`, `hasStoredData`, `reset`) with vault-backed versions and
turns every `KeyChain` method into a `SHIM_PRECONDITION_FAILED` tripwire: only
credential-store reaches `KeyChain` in this layout, so a call landing there came
through an unreviewed path — and redirecting it would be destructive, because
`deletePassword` now deletes the key. credential-store/file-store's reader and
two mutators (`readEncryptedFile`, `writeEncryptedFileAtomic`,
`deleteEncryptedFile`) become tripwires too: a reference to the published
`reset`/`write` taken before the shim installed (an ESM import snapshots
CommonJS exports) would otherwise unlink `credentials.enc` before reaching the
KeyChain tripwire, and a captured `read` with `SN_SDK_KEY_SOURCE=env` would
decrypt the SDK's own copy without touching the keyring.

Installing sets `NOW_SDK_KEYCHAIN_PATCHED=1` (inherited by child processes) and
`globalThis[ACTIVE_SYMBOL]` (`Symbol.for('@sonisoft/sn-credstore.active')`, this
process only). Code deciding whether *this* process's SDK storage is the vault
must use the symbol: a child that runs the SDK natively inherits the variable. The credential-store source is
hash-checked (`REVIEWED_CREDENTIAL_STORE_HASHES`), and the auth hash must agree
with the layout on disk (`CREDENTIAL_STORE_AUTH_HASHES`).

In both layouts a captured delete (`removeCredentials('all')` reaching
`deletePassword` or `reset` outside the transaction wrapper) fails closed like
any other captured mutation. `--delete all` itself does not absorb pending
updates first: it is the recovery path for a store that cannot be read, and the
vault's `deletePassword` removes pending updates along with the blob.

The SDK's own 4.14+ store is never written or deleted by this package; only
`import --from now-sdk` (`src/store/NowSdkFileSource.ts`) reads it, without
migrating, prompting or resetting. Its path comes from `src/store/sdkPath.ts`, a port
of the `pathe` join now-sdk uses: do not swap in `node:path`, which names a different
file for some `SN_SDK_CREDENTIALS_DIR` values (backslashes, UNC prefixes, drive
letters). The QA gate's `sdk-path-<version>` step checks it against each SDK.

Two facts, established empirically, shape the whole design:

1. **The patch does not need to beat `dist/auth/index.js`'s module load.** That
   module does `const keyChain = new KeyChain(SERVICE)` at import time, but
   methods resolve through the prototype at *call* time and `_entry` is only
   constructed inside the method bodies we replace. So `@napi-rs/keyring`'s
   `Entry` is never constructed, and patching after the module loaded still
   works.
2. **There are 2–4 copies of `sdk-cli` in a typical tree** (repo-local, nested
   under core, global under `@servicenow/sdk`). A single `require.resolve`
   patches the wrong one about half the time. Hence the `Module._load` hook.

Patch `KeyChain.prototype` — **never** `exports.KeyChain` and never the instance.
Replacing the class export is a no-op once the singleton exists. The same holds
for credential-store: `auth/index.js` reaches it through `__importStar`, which
returns the module's own exports object, so replacing its function properties
takes effect at call time. OAuth and mutation
functions are separate reviewed seams: patch their module function properties.
`getRefreshedCredentials` calls `OAuth.refreshAccessToken` dynamically even when
an application captured `getCredentials` before shim installation. The wrapper
persists rotation, updates the passed credential object and returns undefined;
the SDK then returns that object without a second unlocked write. Keep the
published-package source hashes and behavior tests in `refresh.test.ts` current.

## Two axes, kept separate

- A **store** is *where the blob lives*: file, systemd-creds, keyring.
- A **provider** is *how a `Creds` is minted and renewed*: basic, OAuth code
  grant, client credentials.

Conflating these is how the abstraction rots. Keep them apart.

## Directory Structure

```
preload.cjs / src/register.ts     Side-effect entry points over installKeyChainShim()
src/index.ts                      Public API — NO side effects on import
src/api.ts                        Programmatic facade (shared with `nex auth`)
src/types.ts                      Creds, StoredCredential, KeyStore — mirror the SDK exactly
src/errors.ts                     Typed errors, each carrying .code + .remediation
src/redact.ts                     Blanks password/access_token/refresh_token/client_secret
src/config.ts                     XDG paths, backend precedence, env parsing
src/logger.ts

src/store/ICredentialStore.ts     Blob-level read/write with a CAS version token
src/store/FileStore.ts            0600 JSON
src/store/SystemdCredsStore.ts    DEFAULT — stdin/stdout only, --with-key=host
src/store/KeyringStore.ts         READ-ONLY; lazy @napi-rs/keyring from the SDK tree
src/store/StoreFactory.ts         Selection + probeAll() for doctor
src/store/atomicFile.ts           temp -> fsync -> rename -> fsync dir

src/lock/FileLock.ts              Bakery queue, atomic lock publication, owner-aware recovery
src/vault/CredentialVault.ts      Refresh transactions, protected merges, versioned sidecars
src/vault/merge.ts                Base-diff changeset, three-way apply, isDefault invariant

src/shim/locateSdkCli.ts          Shared by doctor and the wrapper
src/shim/patch.ts                 Module._load hook + require.cache sweep + eager resolve
src/cli/                          Zero-dep argv dispatch
bin/sn-credstore.js               CLI
bin/now-sdk-wrapped.cjs           `now-sdk-x` — in-process wrapper, no spawn
```

## Build & Test

```bash
npm run build      # clean + build:esm + build:cjs (stamps dist/cjs/package.json)
npm test
npm run lint       # tsc --noEmit
```

The CJS build exists solely so `preload.cjs` can be used with
`NODE_OPTIONS=--require`. All three consumer repos are ESM-only.

## Key Patterns

- **Errors carry remediation.** Every error class has `.code` and `.remediation`.
  Consumers surface `.remediation` verbatim; a bare message loses the only
  actionable part.
- **`ICredentialStore` is blob-level, not alias-level.** It maps 1:1 onto
  `KeyChain`, which preserves the SDK's own semantics for free.
- **Stores throw on failure.** `{blob: null}` means *genuinely empty*, never
  *"something went wrong"* — conflating the two is precisely the SDK bug this
  package exists to fix.
- **`setPassword` must never throw.** Its upstream call site has no `try`/`catch`.
  On repeated failure it writes a `.pending-*` sidecar and returns normally; the
  next read merges and clears it.
- **`expires_at` is UNIX seconds**, matching the SDK. A units slip gives either a
  refresh storm or silent 401s.
- **Never log a credential.** `redact.ts` exists because Node attaches
  stdout/stderr to `child_process` errors — and for `SystemdCredsStore`, stdout
  *is* the credential blob.
- **Backend selection never silently downgrades to plaintext.** If an encrypted
  backend was chosen and is unavailable, throw with remediation.

## The bug that dominates the design

Every SDK write path is a read-modify-write seeded from a read that swallows all
errors:

```js
const keyStore = (await getParsedCredentials()) ?? {}   // null on ANY failure
```

**One transient read failure followed by any write silently replaces the entire
multi-alias store with a single alias.** It affects `updateCredentials`,
`storeCredentials`, `updateDefaultCredential` and `removeCredentials`.

Compounding it: all agents share one `expires_at`, so they don't race randomly —
they stampede in lockstep inside the same 15-minute window
(`if (expiresIn > 15 * 60) return`).

The clobber guard, three-way merge, refresh transaction, atomic writes and in-process
cache are all load-bearing responses to this. They are not belt-and-braces.

## Consumer wiring

**Opt-in everywhere.** Installing this package changes nothing until asked.

| Consumer | How it opts in |
|---|---|
| `now-sdk-ext-cli` | `--cred-store` flag or `SN_CRED_STORE_ENABLE=1`; acted on in `bin/credstore-boot.js`, declared in `AuthenticatedCommand.baseFlags` |
| `now-sdk-ext-mcp` | `SN_CRED_STORE_ENABLE=1`; `src/common/credstore-boot.ts` |
| `now-sdk-ext-core` | Explicit `initCredentialStore()` from `PublicApi.ts` |
| `now-sdk` | The separate `now-sdk-x` binary |

The gate lives in each consumer's boot module, not in `installKeyChainShim()` —
`now-sdk-x` and `/register` are already explicit by virtue of being invoked, so
gating them again would just be a second switch to forget.

`nex`'s flag is read straight from `process.argv` because the shim must be
installed before `AuthenticatedCommand.init()` resolves credentials, which is
before oclif has parsed anything.

## Releasing & Publishing

**Publishing to npm uses a Trusted Publisher (OIDC), not an auth token.** npmjs is
phasing token-based publishing out, so nothing here should reintroduce one.

- The workflow needs `permissions: id-token: write`. Without it npm cannot mint
  the OIDC credential, and the failure reads like a missing token — which is the
  wrong thing to go looking for.
- The package must be registered as a trusted publisher on npmjs, bound to this
  repository and workflow file. Renaming `publish.yml` breaks that binding.
- `--provenance` works off the same OIDC identity.
- Do NOT add an `NPM_TOKEN`. If publishing fails, fix the trusted publisher
  configuration on npmjs.

The intended chain: merge to `main` → `release.yml` runs `semantic-release`
(conventional commits, angular preset), which bumps, tags and cuts a GitHub
release with `npmPublish: false` → that release fires `publish.yml`.

Step two fires **only** because `release.yml` runs semantic-release with
`RELEASE_TOKEN` rather than the default `GITHUB_TOKEN`. GitHub suppresses events
raised by `GITHUB_TOKEN` so a workflow cannot trigger further workflows. Since
`release.yml` falls back (`secrets.RELEASE_TOKEN || secrets.GITHUB_TOKEN`),
removing that secret would leave releases working while publishing silently
stopped.

`publish.yml` also accepts `workflow_dispatch` for backfill, dry runs, or
republishing a ref. It skips when the version already exists on npm, so
re-running is a no-op rather than an error.

Historical note: `1.0.0` was published by hand, before this chain existed.

## Conventions

- ES Modules; TypeScript strict; target ES2022
- 4-space indent, single quotes (this repo — the CLI repo uses 2-space)
- Zero runtime dependencies. Keep it that way: this is installed globally on
  hosts that only need credential storage.
- Comments explain *why*, especially where the obvious alternative is wrong.
