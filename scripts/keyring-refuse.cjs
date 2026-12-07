'use strict';
/**
 * Preloaded (NODE_OPTIONS="--require <this file>") into every QA child that runs
 * SDK code. @napi-rs/keyring resolves to a stub whose entries cannot be opened, so
 * no step of the gate can read, migrate or delete the developer's real keyring
 * entries, whatever the SDK version or a shim regression would otherwise do.
 * SDK 4.14.0 ignores SN_SDK_KEY_SOURCE=env, and without a fresh keyctl session
 * the login's kernel keyring stays reachable even with D-Bus stripped. To the SDK
 * this reads as the locked keyring of a headless session.
 */
const Module = require('node:module');
const load = Module._load;
Module._load = function (request, ...rest) {
    if (request === '@napi-rs/keyring') {
        const refuse = () => { throw new Error('OS keyring unavailable (QA stub)'); };
        return { Entry: class { constructor() { refuse(); } }, AsyncEntry: class { constructor() { refuse(); } } };
    }
    return load.call(this, request, ...rest);
};
