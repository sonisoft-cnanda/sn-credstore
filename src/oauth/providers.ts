import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { CredentialStoreError } from '../errors.js';
import type { OAuthCred } from '../types.js';
import { DEFAULT_SDK_CLIENT_ID, isToken, parseTokens, postTokenGrant, tokenFields } from './tokens.js';

const CLIENT_GRANT = Symbol.for('@sonisoft/sn-credstore.client-grant');

function httpsOrigin(value: string | undefined): string | undefined {
    if (!value || !/^https:\/\/[^\s@/?#\\]+\/?$/i.test(value)) return undefined;
    return URL.canParse(value) ? new URL(value).origin : undefined;
}

function configError(message: string): CredentialStoreError {
    return new CredentialStoreError('AUTH_CONFIG_INVALID', message,
        'Set SN_CRED_STORE_CLIENT_ALIAS, SN_CRED_STORE_INSTANCE_URL, SN_CRED_STORE_CLIENT_ID and exactly one of SN_CRED_STORE_CLIENT_SECRET or SN_CRED_STORE_CLIENT_SECRET_FILE.');
}

function invalidGrant(): CredentialStoreError {
    return new CredentialStoreError('AUTH_INVALID_GRANT', 'ServiceNow rejected the stored OAuth refresh token.',
        'Sign in again using auth --add for the selected alias.');
}

function failedRequest(message: string, remediation: string): CredentialStoreError {
    return new CredentialStoreError('AUTH_TOKEN_REQUEST_FAILED', message, remediation);
}

async function exchange(instanceUrl: string, form: Record<string, string>, fallbackRefresh: string, remediation: string): Promise<OAuthCred> {
    let response: Response;
    try {
        response = await postTokenGrant(instanceUrl, form);
    } catch {
        throw failedRequest('Could not reach the ServiceNow OAuth token endpoint.', remediation);
    }
    if (response.redirected || (response.status >= 300 && response.status < 400)) {
        throw failedRequest('The ServiceNow OAuth token endpoint returned a redirect.', remediation);
    }

    const data: unknown = await response.json().catch(() => undefined);
    if (form.grant_type === 'refresh_token' && tokenFields(data)?.error === 'invalid_grant') throw invalidGrant();
    if (form.grant_type === 'client_credentials' && [400, 401].includes(response.status)) {
        throw new CredentialStoreError('AUTH_CONFIG_INVALID', 'ServiceNow rejected the OAuth client credentials.', remediation);
    }
    if (!response.ok) {
        throw failedRequest(`ServiceNow rejected the OAuth token request (HTTP ${response.status}).`, remediation);
    }
    const tokens = parseTokens(data, instanceUrl, fallbackRefresh);
    if (!tokens) throw failedRequest('ServiceNow returned an invalid OAuth token response.', remediation);
    return tokens;
}

export async function refreshStoredOAuth(credential: OAuthCred): Promise<OAuthCred> {
    if (!isToken(credential.refresh_token)) throw invalidGrant();
    const remedy = 'Verify the instance URL and SDK_OAUTH_APP_CLIENT_ID used to sign in, then retry.';
    const origin = httpsOrigin(credential.instanceUrl);
    if (!origin) throw failedRequest('The stored OAuth instance URL is not an HTTPS origin.', remedy);
    const clientId = process.env.SDK_OAUTH_APP_CLIENT_ID ?? DEFAULT_SDK_CLIENT_ID;
    if (!isToken(clientId)) throw failedRequest('Invalid SDK_OAUTH_APP_CLIENT_ID for the stored OAuth alias.', remedy);
    const tokens = await exchange(origin, {
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: credential.refresh_token,
    }, credential.refresh_token, remedy);
    return { ...tokens, instanceUrl: credential.instanceUrl };
}

interface ClientConfig {
    alias: string;
    origin: string;
    clientId: string;
    secret?: string;
    secretFile?: string;
}

export function clientConfig(): ClientConfig | undefined {
    const {
        SN_CRED_STORE_CLIENT_ALIAS: alias,
        SN_CRED_STORE_INSTANCE_URL: instanceUrl,
        SN_CRED_STORE_CLIENT_ID: clientId,
        SN_CRED_STORE_CLIENT_SECRET: secret,
        SN_CRED_STORE_CLIENT_SECRET_FILE: secretFile,
    } = process.env;
    if ([alias, instanceUrl, clientId, secret, secretFile].every(value => value === undefined)) return undefined;

    if (!alias || alias.trim() !== alias || /^-|[\x00-\x1f\x7f]/.test(alias) || alias in Object.prototype || alias === 'all' || alias === 'prototype') {
        throw configError('Invalid or missing client credentials alias.');
    }
    const origin = httpsOrigin(instanceUrl);
    if (!origin || !isToken(clientId)) throw configError('Client credentials require an HTTPS instance origin and an OAuth app client ID.');
    if (secret === undefined ? !secretFile || !isAbsolute(secretFile) : secretFile !== undefined || !validSecret(secret)) {
        throw configError('Supply one client secret or an absolute path to a client secret file.');
    }
    return { alias, origin, clientId, secret, secretFile };
}

function validSecret(secret: string): boolean {
    return secret.trim().length > 0 && !/[^\x20-\x7e]/.test(secret);
}

async function readClientSecret(config: ClientConfig): Promise<string> {
    if (config.secret !== undefined) return config.secret;
    let secret: string;
    try {
        secret = (await readFile(config.secretFile!, 'utf8')).replace(/\r?\n$/, '');
    } catch {
        throw configError('Could not read the client secret file.');
    }
    if (!validSecret(secret)) throw configError('Invalid client secret file contents.');
    return secret;
}

interface ClientCache {
    key: string;
    pending?: Promise<OAuthCred>;
    token?: OAuthCred;
    refreshAt: number;
}

let clientCache: ClientCache | undefined;

export async function resolveClientOAuth(config: ClientConfig): Promise<OAuthCred> {
    const secret = await readClientSecret(config);
    // Do not retain the secret in the cache. Changing it invalidates the old grant.
    const key = createHash('sha256').update(JSON.stringify([config.alias, config.origin, config.clientId, secret])).digest('hex');
    if (clientCache?.key === key) {
        if (clientCache.pending) return { ...await clientCache.pending };
        if (clientCache.token && Date.now() < clientCache.refreshAt) return { ...clientCache.token };
    }

    const entry: ClientCache = { key, refreshAt: 0 };
    clientCache = entry;
    const remedy = 'Verify the ServiceNow OAuth app permits the client credentials grant and that its client ID and secret are current.';
    entry.pending = exchange(config.origin, {
        grant_type: 'client_credentials',
        client_id: config.clientId,
        client_secret: secret,
    }, '', remedy).then(token => ({ ...token, token_type: 'Bearer', refresh_token: '', [CLIENT_GRANT]: true }));
    try {
        const token = await entry.pending;
        entry.token = token;
        const expiry = token.expires_at * 1000;
        entry.refreshAt = expiry - Math.min(60_000, (expiry - Date.now()) / 10);
        return { ...entry.token };
    } catch (error) {
        if (clientCache === entry) clientCache = undefined;
        throw error;
    } finally {
        entry.pending = undefined;
    }
}

/** Evict only the cached machine token that received the HTTP 401. */
export function invalidateClientToken(credential: OAuthCred): void {
    const cached = clientCache?.token;
    if (Object.getOwnPropertyDescriptor(credential, CLIENT_GRANT)?.value === true &&
        cached?.instanceUrl === credential.instanceUrl && cached.access_token === credential.access_token) {
        clientCache = undefined;
    }
}
