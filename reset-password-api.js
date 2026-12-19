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
  const base = `${url.replace(/\/+$/, '')}/auth/v1`;

  async function request(method, path, { accessToken, body } = {}) {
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
        response = await fetch(base + path, {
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
      const code = [data && data.error_code, data && data.code]
        .find((c) => typeof c === 'string');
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
  };
}

export const MESSAGES = {
  network: 'Não foi possível falar com o serviço. Verifique a internet e tente novamente.',
  server: 'O serviço está indisponível. Tente novamente em instantes.',
  over_request_rate_limit: 'Muitas tentativas. Aguarde alguns minutos e tente novamente.',
  weak_password: 'A senha ainda não atende aos requisitos.',
  same_password: 'A nova senha deve ser diferente da atual.',
  unconfirmed: 'Não foi possível confirmar a troca. Sua senha pode já ter sido alterada: ' +
    'tente entrar com a nova senha ou envie novamente.',
  spent: 'O link pode ter sido usado na tentativa anterior, quando a conexão falhou. ' +
    'Peça um novo em "Esqueci minha senha" no aplicativo.',
  failed: 'Não foi possível redefinir a senha. Peça um novo link no aplicativo.',
  failedAfterUnconfirmed: 'Não foi possível concluir esta tentativa. Peça um novo link no aplicativo.',
  maybeChanged: 'Uma tentativa anterior pode ter alterado sua senha: tente entrar com ela.',
  newerLink: 'Você abriu um link mais novo. Para usá-lo, abra-o novamente a partir do email.',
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
