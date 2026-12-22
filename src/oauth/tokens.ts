import type { OAuthCred } from '../types.js';
import { isPlausibleExpiresAtSeconds } from '../validate.js';

export const DEFAULT_SDK_CLIENT_ID = '543e5655f77746a28228c6009a599dfb';

export function isToken(value: unknown): value is string {
    return typeof value === 'string' && value.length > 0 && !/[^\x21-\x7e]/.test(value);
}

export function tokenFields(data: unknown): Record<string, unknown> | undefined {
    if (data === null || typeof data !== 'object' || Array.isArray(data)) return undefined;
    return data as Record<string, unknown>;
}

/** SDK-compatible token fields, with a caller-selected policy for absent refresh tokens. */
export function parseTokens(data: unknown, instanceUrl: string, fallbackRefresh?: string): OAuthCred | undefined {
    const fields = tokenFields(data);
    if (!fields || 'error' in fields) return undefined;

    const { access_token, token_type, expires_in } = fields;
    const refresh = fields.refresh_token === undefined ? fallbackRefresh : fields.refresh_token;
    const refresh_token = fallbackRefresh === '' && refresh === '' ? '' : isToken(refresh) ? refresh : undefined;
    if (!isToken(access_token) || refresh_token === undefined || typeof token_type !== 'string' || token_type.toLowerCase() !== 'bearer') {
        return undefined;
    }

    const now = Math.floor(Date.now() / 1000);
    const lifetime = typeof expires_in === 'string' && /^\d+$/.test(expires_in) ? Number(expires_in) : expires_in;
    const expires_at = typeof lifetime === 'number' ? now + lifetime : fields.expires_at;
    if (typeof expires_at !== 'number' || expires_at <= now || !isPlausibleExpiresAtSeconds(expires_at) ||
        (expires_in !== undefined && !Number.isSafeInteger(lifetime))) {
        return undefined;
    }

    return { type: 'oauth', instanceUrl, access_token, refresh_token, token_type, expires_at };
}

export function postTokenGrant(instanceUrl: string, fields: Record<string, string>): Promise<Response> {
    return fetch(new URL('/oauth_token.do', instanceUrl), {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
        headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields),
    });
}
