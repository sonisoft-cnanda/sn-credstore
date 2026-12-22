import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { createHash } from 'node:crypto';
import { authorizeOAuth } from '../../../src/cli/oauth.js';

const instanceUrl = 'https://fabricated-instance.example';
const now = 1_800_000_000;
const fabricatedCode = 'fabricated+code&other=value';
const tokenResponse = {
    access_token: 'fabricated-access',
    refresh_token: 'fabricated-refresh',
    token_type: 'Bearer',
    expires_in: 3600,
};

describe('native ServiceNow OAuth', () => {
    beforeEach(() => {
        jest.replaceProperty(process, 'env', { ...process.env });
        delete process.env.SDK_OAUTH_APP_CLIENT_ID;
        jest.spyOn(Date, 'now').mockReturnValue(now * 1000 + 500);
    });

    afterEach(() => {
        jest.restoreAllMocks();
    });

    it('prompts with the SDK authorization URL and exchanges the code using S256 PKCE', async () => {
        const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(tokenResponse));
        const prompt = jest.fn(async (_message: string) => ` ${fabricatedCode}\n`);

        await expect(authorizeOAuth(instanceUrl, prompt)).resolves.toEqual({
            type: 'oauth', instanceUrl, access_token: 'fabricated-access', refresh_token: 'fabricated-refresh',
            token_type: 'Bearer', expires_at: now + 3600,
        });

        expect(prompt).toHaveBeenCalledTimes(1);
        const browserUrl = new URL(prompt.mock.calls[0]![0].split('\n')[1]!);
        expect(browserUrl.origin + browserUrl.pathname).toBe(`${instanceUrl}/oauth_auth.do`);
        expect(Object.fromEntries(browserUrl.searchParams)).toEqual({
            client_id: '543e5655f77746a28228c6009a599dfb',
            response_type: 'code',
            redirect_uri: '/sdk-oauth.do',
            state: expect.stringMatching(/^[\w-]{43}$/),
            code_challenge: expect.stringMatching(/^[\w-]{43}$/),
            code_challenge_method: 'S256',
            scope: '',
        });

        expect(fetchMock).toHaveBeenCalledTimes(1);
        const [endpoint, options] = fetchMock.mock.calls[0]!;
        expect(String(endpoint)).toBe(`${instanceUrl}/oauth_token.do`);
        expect(options).toMatchObject({
            method: 'POST', redirect: 'error',
            headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
        });
        const body = options?.body as URLSearchParams;
        expect(Object.fromEntries(body)).toEqual({
            grant_type: 'authorization_code',
            client_id: '543e5655f77746a28228c6009a599dfb',
            redirect_uri: '/sdk-oauth.do',
            code: fabricatedCode,
            code_verifier: expect.stringMatching(/^[\w-]{43}$/),
        });
        const expectedChallenge = createHash('sha256').update(body.get('code_verifier')!).digest('base64url');
        expect(browserUrl.searchParams.get('code_challenge') === expectedChallenge).toBe(true);
    });

    it('uses the configured client ID in both requests and accepts a decimal expiry lifetime', async () => {
        process.env.SDK_OAUTH_APP_CLIENT_ID = 'fabricated-client-id';
        const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ ...tokenResponse, expires_in: '3600' }));
        const prompt = jest.fn(async (_message: string) => fabricatedCode);

        await expect(authorizeOAuth(instanceUrl, prompt)).resolves.toMatchObject({ expires_at: now + 3600 });
        const browserUrl = new URL(prompt.mock.calls[0]![0].split('\n')[1]!);
        expect(browserUrl.searchParams.get('client_id')).toBe('fabricated-client-id');
        expect((fetchMock.mock.calls[0]![1]?.body as URLSearchParams).get('client_id')).toBe('fabricated-client-id');
    });

    it('accepts a future absolute expiry when the server omits the lifetime', async () => {
        jest.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ ...tokenResponse, expires_in: undefined, expires_at: now + 3600 }));
        await expect(authorizeOAuth(instanceUrl, async () => fabricatedCode)).resolves.toMatchObject({ expires_at: now + 3600 });
    });

    it('aborts before exchange on blank input', async () => {
        const fetchMock = jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected fetch'));
        await expect(authorizeOAuth(instanceUrl, async () => ' \n')).rejects.toThrow('No OAuth authorization code');
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('does not expose details attached to a transport failure', async () => {
        jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error(fabricatedCode));
        await expect(authorizeOAuth(instanceUrl, async () => fabricatedCode)).rejects.toEqual(
            new Error('Could not reach the ServiceNow OAuth token endpoint. Check that the instance is reachable at its HTTPS URL.'),
        );
    });

    it.each([302, 400])('rejects HTTP %s without reading the response payload', async (status) => {
        const response = new Response(fabricatedCode, { status, headers: { location: 'https://other.example' } });
        jest.spyOn(globalThis, 'fetch').mockResolvedValue(response);
        await expect(authorizeOAuth(instanceUrl, async () => fabricatedCode)).rejects.toThrow(`HTTP ${status}`);
        expect(response.bodyUsed).toBe(false);
    });

    it('does not expose an unreadable response body', async () => {
        jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(fabricatedCode));
        await expect(authorizeOAuth(instanceUrl, async () => fabricatedCode)).rejects.toEqual(
            new Error('ServiceNow returned an unreadable OAuth token response. Restart sign-in to try again.'),
        );
    });

    it.each([
        ['an error payload', { ...tokenResponse, error: fabricatedCode }],
        ['a missing refresh token', { ...tokenResponse, refresh_token: undefined }],
        ['an empty access token', { ...tokenResponse, access_token: '' }],
        ['a token with a line break', { ...tokenResponse, access_token: 'fabricated\naccess' }],
        ['an unsupported token type', { ...tokenResponse, token_type: 'Basic' }],
        ['a missing expiry', { ...tokenResponse, expires_in: undefined }],
        ['an expired lifetime', { ...tokenResponse, expires_in: 0 }],
        ['a fractional lifetime', { ...tokenResponse, expires_in: 3600.5 }],
        ['an absolute expiry in milliseconds', { ...tokenResponse, expires_in: undefined, expires_at: (now + 3600) * 1000 }],
    ])('rejects %s without returning credential data', async (_label, response) => {
        jest.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(response));
        await expect(authorizeOAuth(instanceUrl, async () => fabricatedCode)).rejects.toEqual(
            new Error('ServiceNow returned an invalid OAuth token response. Check that the OAuth app issues access and refresh tokens.'),
        );
    });
});
