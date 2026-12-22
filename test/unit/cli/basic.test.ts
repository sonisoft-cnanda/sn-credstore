import { afterEach, describe, expect, it, jest } from '@jest/globals';
import { verifyBasic } from '../../../src/cli/basic.js';
import type { BasicCred } from '../../../src/types.js';

const creds: BasicCred = {
    type: 'basic', instanceUrl: 'https://fabricated-instance.example', username: 'fabricated-user', password: 'fabricated-password',
};

function mockRequests(...responses: Response[]) {
    const fetchMock = jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected login request'));
    for (const response of responses) fetchMock.mockResolvedValueOnce(response);
    return fetchMock;
}

function challenge(): Response {
    return Response.json({ status: 'mfa_code_required' }, { headers: { 'Set-Cookie': 'session=synthetic-initial; Secure' } });
}

function mfaResult(code: number, cookie: string): Response {
    return Response.json({ code }, { headers: { 'Set-Cookie': `session=${cookie}; Secure` } });
}

afterEach(() => jest.restoreAllMocks());

describe('native Basic login verification', () => {
    it('retries rejected TOTP codes, reuses updated cookies and checks the final session', async () => {
        const http = mockRequests(challenge(), mfaResult(400, 'synthetic-rejected'), mfaResult(200, 'synthetic-accepted'),
            new Response(null, { status: 401, headers: { 'x-usertoken-response': 'synthetic-token' } }));
        const prompt = jest.fn<() => Promise<string>>().mockResolvedValueOnce('123456').mockResolvedValueOnce('654321');

        await verifyBasic(creds, prompt);

        expect(prompt).toHaveBeenCalledTimes(2);
        expect(prompt).toHaveBeenLastCalledWith(expect.stringContaining('rejected'));
        expect(http).toHaveBeenCalledTimes(4);
        expect(http.mock.calls.map(([, options]) => options?.headers)).toEqual([
            { Cookie: '' }, { Cookie: 'session=synthetic-initial' },
            { Cookie: 'session=synthetic-rejected' }, { Cookie: 'session=synthetic-accepted' },
        ]);
        expect(http.mock.calls[3]?.[0]).toBe(`${creds.instanceUrl}/angular.do?sysparm_type=get_user`);
    });

    it('stops after three rejected TOTP codes', async () => {
        const http = mockRequests(challenge(), mfaResult(400, 'synthetic-one'), mfaResult(400, 'synthetic-two'), mfaResult(400, 'synthetic-three'));
        const prompt = jest.fn(async () => '123456');

        await expect(verifyBasic(creds, prompt)).rejects.toThrow('after 3 attempts');
        expect(prompt).toHaveBeenCalledTimes(3);
        expect(http).toHaveBeenCalledTimes(4);
    });

    it('tells a noninteractive caller that MFA requires a terminal', async () => {
        const http = mockRequests(challenge());

        await expect(verifyBasic(creds)).rejects.toThrow('Run the command in an interactive terminal');
        expect(http).toHaveBeenCalledTimes(1);
    });

    it('directs the user to change an expired password in ServiceNow', async () => {
        const http = mockRequests(challenge(), Response.json({ code: 307, redirect_to: 'LOGIN_CPW' }));
        const prompt = jest.fn(async () => '123456');

        await expect(verifyBasic(creds, prompt)).rejects.toThrow('Change the password in the instance');
        expect(prompt).toHaveBeenCalledTimes(1);
        expect(http).toHaveBeenCalledTimes(2);
    });

    it.each([
        ['a bad HTTP response with a TOTP rejection body', 400, { code: 400 }],
        ['an unauthorized MFA session', 200, { code: 401 }],
        ['an unrecognized MFA redirect result', 200, { code: 307, redirect_to: 'fabricated-target' }],
    ])('does not retry on %s', async (_label, status, data) => {
        const http = mockRequests(challenge(), Response.json(data, { status }));
        const prompt = jest.fn(async () => '123456');

        await expect(verifyBasic(creds, prompt)).rejects.toThrow('MFA');
        expect(prompt).toHaveBeenCalledTimes(1);
        expect(http).toHaveBeenCalledTimes(2);
    });

    it('rejects an HTTP redirect without following or displaying its destination', async () => {
        const http = mockRequests(Response.redirect('https://redirect.example/?token=fabricated', 307));

        await expect(verifyBasic(creds)).rejects.toThrow(/^ServiceNow redirected the login request\. Retry with the canonical HTTPS instance URL\.$/);
        expect(http).toHaveBeenCalledTimes(1);
        expect(http.mock.calls[0]?.[1]).toMatchObject({ redirect: 'manual' });
    });

    it.each([
        ['a guest session', { 'x-is-logged-in': 'false', 'x-usertoken-response': 'synthetic-token' }],
        ['a session with missing login evidence', {}],
    ])('rejects %s even after MFA succeeds', async (_label, headers) => {
        const http = mockRequests(challenge(), mfaResult(200, 'synthetic-accepted'), new Response(null, { headers }));

        await expect(verifyBasic(creds, async () => '123456')).rejects.toThrow('Could not verify an authenticated session');
        expect(http).toHaveBeenCalledTimes(3);
    });
});
