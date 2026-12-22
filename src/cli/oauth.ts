import { createHash, randomBytes } from 'node:crypto';
import type { OAuthCred } from '../types.js';
import { DEFAULT_SDK_CLIENT_ID, parseTokens, postTokenGrant } from '../oauth/tokens.js';

const REDIRECT_URI = '/sdk-oauth.do';

/** Authorize a ServiceNow instance using the code shown on its browser page. */
export async function authorizeOAuth(instanceUrl: string, promptSecret: (message: string) => Promise<string>): Promise<OAuthCred> {
    const clientId = process.env.SDK_OAUTH_APP_CLIENT_ID ?? DEFAULT_SDK_CLIENT_ID;
    if (!clientId.trim()) throw new Error('Set SDK_OAUTH_APP_CLIENT_ID to a ServiceNow OAuth app client ID or unset it.');

    const verifier = randomBytes(32).toString('base64url');
    const authorizationUrl = new URL('/oauth_auth.do', instanceUrl);
    authorizationUrl.search = new URLSearchParams({
        client_id: clientId,
        response_type: 'code',
        redirect_uri: REDIRECT_URI,
        state: randomBytes(32).toString('base64url'),
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
        scope: '',
    }).toString();

    // The ServiceNow page displays only the code. The verifier binds its exchange to this request.
    const code = (await promptSecret(`Open this URL in a browser to sign in to ServiceNow:\n${authorizationUrl.href}\n\nPaste the authorization code: `)).trim();
    if (!code) throw new Error('No OAuth authorization code was entered. Restart sign-in to get a new code.');

    let response: Response;
    try {
        response = await postTokenGrant(instanceUrl, {
            grant_type: 'authorization_code',
            client_id: clientId,
            redirect_uri: REDIRECT_URI,
            code,
            code_verifier: verifier,
        });
    } catch {
        throw new Error('Could not reach the ServiceNow OAuth token endpoint. Check that the instance is reachable at its HTTPS URL.');
    }
    if (!response.ok || response.redirected) {
        throw new Error(`ServiceNow rejected the OAuth code exchange (HTTP ${response.status}). Restart sign-in to get a new code.`);
    }

    let data: unknown;
    try {
        data = await response.json();
    } catch {
        throw new Error('ServiceNow returned an unreadable OAuth token response. Restart sign-in to try again.');
    }
    const tokens = parseTokens(data, instanceUrl);
    if (!tokens) throw new Error('ServiceNow returned an invalid OAuth token response. Check that the OAuth app issues access and refresh tokens.');
    return tokens;
}
