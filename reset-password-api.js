// Link parsing, Supabase Auth REST calls and the retry decisions for the reset page.
// No DOM access here, so node tests can run all of it.

/**
 * New links carry token_hash; old ones carry a ready access_token. Both use
 * the URL fragment, which browsers do not send to the web server.
 */
export function parseLink(hash) {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  if (params.get('type') !== 'recovery') return { kind: 'invalid' };
  const tokenHash = params.get('token_hash');
  if (tokenHash) return { kind: 'token', tokenHash };
  const accessToken = params.get('access_token');
  if (accessToken) return { kind: 'session', accessToken };
  return { kind: 'invalid' };
}

/**
 * `code` is a Supabase error code, or 'network', 'server', 'unknown' or
 * 'link_spent' (a 2xx verify reply without an access token).
 */
export class ApiError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export const REQUEST_TIMEOUT_MS = 20000;

export function createAuthApi({ url, key, fetch, timeoutMs = REQUEST_TIMEOUT_MS }) {
  const root = url.replace(/\/+$/, '');

  async function request(method, path, { accessToken, body, prefix = '/auth/v1' } = {}) {
    const headers = { apikey: key };
    if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
    if (body) headers['Content-Type'] = 'application/json';
    // AbortSignal.timeout is missing before Safari 16, so use a timer. A timeout
    // aborts the request and is handled like a lost connection. It also covers
    // reading the body, so the timer is cleared only once that is done.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let response;
      try {
        response = await fetch(root + prefix + path, {
          method,
          headers,
          body: body && JSON.stringify(body),
          signal: controller.signal,
        });
      } catch {
        throw new ApiError('network');
      }
      const data = await response.json().catch(() => null);
      if (response.ok) return data;
      if (response.status >= 500) throw new ApiError('server');
      // Any 429 is a rate limit, whatever the body says.
      if (response.status === 429) throw new ApiError('over_request_rate_limit');
      // The code step runs on the recovery session: a 401 there means the
      // session is gone, whatever the body says.
      if (response.status === 401 && (prefix !== '/auth/v1' || path.startsWith('/factors/'))) {
        throw new ApiError('unauthorized');
      }
      const code = [data && data.error_code, data && data.code]
        .find((c) => typeof c === 'string');
      // Supabase's leaked-password protection (HaveIBeenPwned) answers
      // weak_password with "pwned" among the reasons: give it its own text.
      const reasons = data && data.weak_password && data.weak_password.reasons;
      if (code === 'weak_password' && Array.isArray(reasons) && reasons.includes('pwned')) {
        throw new ApiError('password_pwned');
      }
      throw new ApiError(code === undefined ? 'unknown' : code);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    async verify(tokenHash) {
      const data = await request('POST', '/verify',
        { body: { type: 'recovery', token_hash: tokenHash } });
      // The reply was a success, so the token is used up even without a session.
      if (!data || !data.access_token) throw new ApiError('link_spent');
      return { accessToken: data.access_token, user: data.user };
    },
    getUser: (accessToken) => request('GET', '/user', { accessToken }),
    updatePassword: (accessToken, password) =>
      request('PUT', '/user', { accessToken, body: { password } }),
    signOutEverywhere: (accessToken) =>
      request('POST', '/logout?scope=global', { accessToken }),
    async challengeFactor(accessToken, factorId) {
      const data = await request('POST', `/factors/${encodeURIComponent(factorId)}/challenge`,
        { accessToken, body: {} });
      if (!data || typeof data.id !== 'string') throw new ApiError('unknown');
      return data.id;
    },
    async verifyFactor(accessToken, factorId, challengeId, code) {
      const data = await request('POST', `/factors/${encodeURIComponent(factorId)}/verify`,
        { accessToken, body: { challenge_id: challengeId, code } });
      // The aal2 session's token replaces the recovery one.
      if (!data || !data.access_token) throw new ApiError('unknown');
      return data.access_token;
    },
    // The mfa-recovery Edge Function (same project, so the CSP allows it).
    useRecoveryCode: (accessToken, code) =>
      request('POST', '/mfa-recovery', { accessToken, body: { code }, prefix: '/functions/v1' }),
  };
}

/** The id of the user's verified authenticator-app factor, or null. */
export function verifiedTotpFactorId(user) {
  const factors = user && Array.isArray(user.factors) ? user.factors : [];
  const factor = factors.find((f) => f && f.factor_type === 'totp' && f.status === 'verified');
  return factor ? factor.id : null;
}

export const MESSAGES = {
  network: 'Não foi possível falar com o serviço. Verifique a internet e tente novamente.',
  server: 'O serviço está indisponível. Tente novamente em instantes.',
  over_request_rate_limit: 'Muitas tentativas. Aguarde alguns minutos e tente novamente.',
  weak_password: 'A senha ainda não atende aos requisitos.',
  password_pwned: 'Essa senha apareceu em vazamentos de dados de outros sites. Escolha outra.',
  same_password: 'A nova senha deve ser diferente da atual.',
  unconfirmed: 'Não foi possível confirmar a troca. Sua senha pode já ter sido alterada: ' +
    'tente entrar com a nova senha ou envie novamente.',
  spent: 'O link pode ter sido usado na tentativa anterior, quando a conexão falhou. ' +
    'Peça um novo em "Esqueci minha senha" no aplicativo.',
  failed: 'Não foi possível redefinir a senha. Peça um novo link no aplicativo.',
  failedAfterUnconfirmed: 'Não foi possível concluir esta tentativa. Peça um novo link no aplicativo.',
  maybeChanged: 'Uma tentativa anterior pode ter alterado sua senha: tente entrar com ela.',
  newerLink: 'Você abriu um link mais novo. Para usá-lo, abra-o novamente a partir do email.',
  mfa_invalid: 'Código inválido.',
  recovery_rate_limited: 'Muitas tentativas. Tente de novo em uma hora.',
  session_expired: 'A sessão expirou. Peça um novo link em "Esqueci minha senha" no aplicativo.',
  mfa_failed: 'Não foi possível verificar o código. Tente novamente.',
  signOutFailed: 'Entre com a nova senha. Outros dispositivos podem continuar conectados: ' +
    'saia neles pelo aplicativo.',
};

// Opening a link: a 4xx without a readable code is no proof of a bad link.
const RETRY_MESSAGE = {
  network: MESSAGES.network,
  server: MESSAGES.server,
  unknown: MESSAGES.server,
  over_request_rate_limit: MESSAGES.over_request_rate_limit,
};
// The recovery session is gone: only a new link helps.
const SESSION_GONE = ['unauthorized', 'bad_jwt', 'session_not_found', 'session_expired'];
// A recovery code is 16 characters of this alphabet, in groups of four.
const RECOVERY_ALPHABET = /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{16}$/;
// The server may have acted even though we got no usable answer.
const UNKNOWN_OUTCOME = ['network', 'server', 'unknown'];

/**
 * Decides what the page shows after each call, remembering in memory only what
 * earlier failed attempts may have done on the server.
 */
export function createResetFlow(api) {
  // The token works once, so a lost or 5xx verify reply may have used it up.
  let verifyMayHaveRun = false;
  // Passwords sent in saves whose outcome is unknown.
  const unconfirmed = new Set();

  return {
    /** Resolves to `ready`, `retry` (stay on the confirm section) or `invalid`. */
    async open(link) {
      try {
        if (link.kind === 'token') {
          const { accessToken, user } = await api.verify(link.tokenHash);
          return { kind: 'ready', accessToken, user };
        }
        // GET /user is safe to repeat.
        return { kind: 'ready', accessToken: link.accessToken, user: await api.getUser(link.accessToken) };
      } catch (error) {
        const { code } = error;
        if (RETRY_MESSAGE[code]) {
          if (link.kind === 'token' && code !== 'over_request_rate_limit') verifyMayHaveRun = true;
          return { kind: 'retry', message: RETRY_MESSAGE[code] };
        }
        const spent = link.kind === 'token' && (code === 'link_spent' || verifyMayHaveRun);
        return { kind: 'invalid', message: spent ? MESSAGES.spent : null };
      }
    },

    /** Resolves to `ok` with the aal2 access token, or `error`. */
    async verifyCode(accessToken, factorId, code) {
      const clean = String(code).replace(/\s/g, '');
      if (!/^\d{6}$/.test(clean)) return { kind: 'error', message: MESSAGES.mfa_invalid };
      for (let attempt = 0; ; attempt += 1) {
        try {
          const challengeId = await api.challengeFactor(accessToken, factorId);
          return { kind: 'ok', accessToken: await api.verifyFactor(accessToken, factorId, challengeId, clean) };
        } catch (error) {
          const { code: c } = error;
          // A challenge lives a few minutes: a slow typist gets a fresh one.
          if (c === 'mfa_challenge_expired' && attempt === 0) continue;
          if (SESSION_GONE.includes(c)) return { kind: 'error', message: MESSAGES.session_expired };
          if (c === 'mfa_verification_failed' || c === 'mfa_verification_rejected') {
            return { kind: 'error', message: MESSAGES.mfa_invalid };
          }
          return { kind: 'error', message: RETRY_MESSAGE[c] || MESSAGES.mfa_failed };
        }
      }
    },

    /**
     * Resolves to `ok` (two-step is now off) or `error`. Every call counts
     * toward the function's 5 per hour, so nothing here retries.
     */
    async useRecoveryCode(accessToken, code) {
      // Every call counts toward the limit: a malformed code is not sent.
      const clean = String(code).replace(/[\s-]/g, '').toUpperCase();
      if (!RECOVERY_ALPHABET.test(clean)) return { kind: 'error', message: MESSAGES.mfa_invalid };
      try {
        await api.useRecoveryCode(accessToken, code);
        return { kind: 'ok' };
      } catch (error) {
        // 403 no_factor: two-step is already off, so the password can be saved.
        if (error.code === 'no_factor') return { kind: 'ok' };
        if (SESSION_GONE.includes(error.code)) {
          return { kind: 'error', message: MESSAGES.session_expired };
        }
        if (error.code === 'invalid_code') return { kind: 'error', message: MESSAGES.mfa_invalid };
        if (error.code === 'over_request_rate_limit') {
          return { kind: 'error', message: MESSAGES.recovery_rate_limited };
        }
        return { kind: 'error', message: RETRY_MESSAGE[error.code] || MESSAGES.mfa_failed };
      }
    },

    /** True when an earlier save may have changed the password. */
    hasUnconfirmed: () => unconfirmed.size > 0,

    /** Resolves to `done`, `unconfirmed` or `error`. */
    async save(accessToken, password) {
      try {
        await api.updatePassword(accessToken, password);
      } catch (error) {
        const { code } = error;
        if (code === 'same_password' && unconfirmed.has(password)) {
          // An earlier attempt with this password went through.
        } else if (UNKNOWN_OUTCOME.includes(code)) {
          unconfirmed.add(password);
          return { kind: 'unconfirmed', message: MESSAGES.unconfirmed };
        } else {
          const earlier = unconfirmed.size > 0;
          const text = MESSAGES[code] !== undefined ? MESSAGES[code]
            : earlier ? MESSAGES.failedAfterUnconfirmed : MESSAGES.failed;
          // An earlier attempt may have changed the password; say so unless the
          // answer itself ("same_password") already explains it.
          const note = earlier && code !== 'same_password';
          return { kind: 'error', message: note ? `${text} ${MESSAGES.maybeChanged}` : text };
        }
      }
      unconfirmed.clear();
      try {
        await api.signOutEverywhere(accessToken);
      } catch {
        return { kind: 'done', signOutFailed: true };
      }
      return { kind: 'done', signOutFailed: false };
    },
  };
}
