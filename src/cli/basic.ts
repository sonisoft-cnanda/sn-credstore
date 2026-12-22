import type { BasicCred } from '../types.js';

const MAX_MFA_ATTEMPTS = 3;

/** Verify the login before persisting it. Session cookies live only for this check. */
export async function verifyBasic(creds: BasicCred, promptSecret?: (message: string) => Promise<string>): Promise<void> {
    const cookies = new Map<string, string>();
    async function post(query: string, fields: Record<string, string>): Promise<Response> {
        let response: Response;
        try {
            response = await fetch(creds.instanceUrl + '/angular.do' + query, {
                method: 'POST',
                body: new URLSearchParams(fields),
                headers: { Cookie: Array.from(cookies, ([name, value]) => name + '=' + value).join('; ') },
                signal: AbortSignal.timeout(30_000),
                redirect: 'manual',
            });
        } catch {
            throw new Error('Cannot reach the login endpoint. Check the HTTPS instance URL and connection.');
        }
        if (response.status >= 300 && response.status < 400) {
            await response.body?.cancel().catch(() => {});
            throw new Error('ServiceNow redirected the login request. Retry with the canonical HTTPS instance URL.');
        }
        for (const header of response.headers.getSetCookie()) {
            const pair = header.split(';', 1)[0]!;
            const separator = pair.indexOf('=');
            if (separator > 0) cookies.set(pair.slice(0, separator), pair.slice(separator + 1));
        }
        return response;
    }

    const login = await post('?sysparm_type=view_form.login', {
        sysparm_type: 'login',
        'ni.nolog.user_password': 'true',
        user_name: creds.username,
        user_password: creds.password,
    });
    const result = await login.json().catch(() => null) as { status?: string } | null;
    if (!login.ok || !result?.status || result.status === 'error' || !cookies.size) {
        throw new Error('Basic login failed. Check the instance, username and password.');
    }
    if (result.status === 'mfa_code_required') {
        if (!promptSecret) throw new Error('ServiceNow requires an MFA code. Run the command in an interactive terminal to enter it.');
        for (let attempt = 1; attempt <= MAX_MFA_ATTEMPTS; attempt++) {
            const message = attempt === 1 ? 'MFA code: ' : 'MFA code rejected. Enter a new code: ';
            const code = (await promptSecret(message)).trim();
            if (!/^\d{6}$/.test(code)) throw new Error('A six-digit MFA code is required.');
            const mfa = await post('', {
                sysparm_type: 'api.login', sysparm_api: 'VALIDATE_MFA', sysparm_process: 'validate',
                sys_mfa_factor_validate: 'TOTP', txtResponse: code,
            });
            const verification = await mfa.json().catch(() => null) as { code?: number; redirect_to?: string } | null;
            // ServiceNow reports the MFA outcome in JSON on a successful HTTP response.
            if (mfa.ok && verification?.code === 200) break;
            if (mfa.ok && verification?.code === 307 && verification.redirect_to === 'LOGIN_CPW') {
                throw new Error('ServiceNow requires a password change. Change the password in the instance and run the command again.');
            }
            if (mfa.ok && verification?.code === 401) {
                throw new Error('The ServiceNow MFA session expired. Run the command again to start a new session.');
            }
            if (!mfa.ok || verification?.code !== 400) throw new Error('MFA verification failed. Check the instance and run the command again.');
            if (attempt === MAX_MFA_ATTEMPTS) throw new Error(`ServiceNow rejected the MFA code after ${MAX_MFA_ATTEMPTS} attempts.`);
        }
    }
    const check = await post('?sysparm_type=get_user', {});
    await check.body?.cancel();
    // A legacy instance can return 401 with a user token even after a successful login.
    const loggedIn = check.headers.get('x-is-logged-in');
    if ((!check.ok && check.status !== 401) || loggedIn === 'false' ||
        (loggedIn !== 'true' && !check.headers.get('x-usertoken-response'))) {
        throw new Error('Could not verify an authenticated session. Try OAuth or now-sdk-x auth --sdk.');
    }
}
