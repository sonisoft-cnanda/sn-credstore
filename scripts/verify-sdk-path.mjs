// QA gate: the file sn-credstore imports from must be the file now-sdk reads, writes
// and deletes. Compares nowSdkCredentialsPath() with the installed SDK's own
// credentialsFilePath() for SN_SDK_CREDENTIALS_DIR spellings on which node:path and
// now-sdk's pathe disagree (backslashes, UNC prefixes, drive letters, dot segments).
// Pure string comparison: nothing is read, written or decrypted, and no keyring is opened.
//
// Usage: SN_SDK_HOME=<prefix>/node_modules/@servicenow/sdk node scripts/verify-sdk-path.mjs
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { nowSdkCredentialsPath } from '../dist/esm/store/NowSdkFileSource.js';

const home = process.env.SN_SDK_HOME;
assert.ok(home, 'set SN_SDK_HOME to the installed @servicenow/sdk');
const sdkRequire = createRequire(join(home, 'package.json'));
// credentials.enc arrived in 4.14; an older SDK (still allowlisted) has no such file.
const sdkCliVersion = sdkRequire('@servicenow/sdk-cli/package.json').version;
const [major, minor] = sdkCliVersion.split('.').map(Number);
if (major < 4 || (major === 4 && minor < 14)) {
    console.log(`sdk-path: not applicable to sdk-cli ${sdkCliVersion} (no credentials.enc before 4.14)`);
    process.exit(0);
}
const fileStore = sdkRequire(sdkRequire.resolve('@servicenow/sdk-cli/dist/auth/credential-store/file-store.js'));
assert.equal(typeof fileStore.credentialsFilePath, 'function', 'this SDK does not export credentialsFilePath()');

const spellings = [
    undefined, '', '.', '/', 'profile', './profile/', '../up/../x', '/a//b/./c/../d',
    '/srv/team\\west', 'a\\..\\..\\b', '//server/share/vault', '\\\\server\\share\\vault', '//./pipe/x',
    '\\\\?\\C:\\x', 'C:\\Users\\x\\.now-sdk', 'c:/users/x', 'C:', 'C:rel', '/\\server', '\\/server',
];
for (const dir of spellings) {
    if (dir === undefined) delete process.env.SN_SDK_CREDENTIALS_DIR;
    else process.env.SN_SDK_CREDENTIALS_DIR = dir;
    assert.equal(nowSdkCredentialsPath(process.env), fileStore.credentialsFilePath(),
        `SN_SDK_CREDENTIALS_DIR=${JSON.stringify(dir)}: sn-credstore and now-sdk name different files`);
}
console.log(`sdk-path: ${spellings.length} SN_SDK_CREDENTIALS_DIR spellings name now-sdk's own file`);
