import { evaluatePassword } from './password-policy.js';
import {
  MESSAGES, createAuthApi, createResetFlow, parseLink, verifiedTotpFactorId,
} from './reset-password-api.js';

const $ = (id) => document.getElementById(id);
const sections = ['loading', 'confirm', 'mfa', 'form', 'invalid', 'done'];
const REQUIREMENTS = ['length', 'lowercase', 'uppercase', 'digit', 'symbol', 'notCommon', 'notPersonal'];

function show(id, { focus = false } = {}) {
  sections.forEach((s) => { $(s).hidden = s !== id; });
  // Move focus to the heading so screen readers announce the new section.
  if (focus && $(`h1-${id}`)) $(`h1-${id}`).focus();
}
const setStatus = (text) => { $('status').textContent = text; };

let link = parseLink(window.location.hash);
// Remove the token from the address bar and the current history entry. The
// browser may still have recorded the original URL before this script ran.
window.history.replaceState(null, '', window.location.pathname);
let busy = false;
// A new link opened in this tab changes only the fragment, so load it afresh.
// While a link is being verified or a save is running, reloading would drop the
// reply (and the global sign-out that follows a save), so wait until it ends.
// The fragment stays in the address bar until then, and reloading keeps it.
let newLinkWaiting = false;
window.addEventListener('hashchange', () => {
  if (window.location.hash === '') return;
  if (busy) newLinkWaiting = true;
  else window.location.reload();
});

/** Keeps this page and clears the waiting link's token from the address bar. */
function dropWaitingLink() {
  newLinkWaiting = false;
  // The fragment is gone, so opening the same link again fires hashchange.
  window.history.replaceState(null, '', window.location.pathname);
}

/** Loads the link that arrived while busy. Returns true if the page reloads. */
function loadWaitingLink() {
  if (!newLinkWaiting) return false;
  newLinkWaiting = false;
  window.location.reload();
  return true;
}

const { supabaseUrl, supabaseKey } = document.body.dataset;
const flow = createResetFlow(createAuthApi({
  url: supabaseUrl,
  key: supabaseKey,
  fetch: window.fetch.bind(window),
}));

let accessToken = null;
let user = null;
let factorId = null;
let recoveryMode = false;

function failures() {
  const name = user && user.user_metadata && user.user_metadata.name;
  const email = user && user.email;
  return evaluatePassword($('password').value, {
    name: typeof name === 'string' ? name : '',
    email: typeof email === 'string' ? email : '',
  });
}

function refreshChecklist() {
  const failed = failures();
  const empty = $('password').value === '';
  for (const req of REQUIREMENTS) {
    const met = !empty && !failed.includes(req);
    $(`req-${req}`).classList.toggle('met', met);
    $(`state-${req}`).textContent = met ? ' atendido' : ' pendente';
  }
  $('length-error').textContent =
    failed.includes('maxLength') ? 'Senha longa demais: use uma mais curta.' : '';
}

function showAccount() {
  const email = user && typeof user.email === 'string' ? user.email : '';
  $('account').hidden = email === '';
  $('account-email').textContent = email;
  $('username').value = email;
}

function setRecoveryMode(on) {
  recoveryMode = on;
  $('mfa-label').textContent = on ? 'Código de recuperação' : 'Código do app autenticador';
  $('mfa-switch').textContent = on ? 'Usar o código do app autenticador' : 'Usar um código de recuperação';
  $('mfa-code').inputMode = on ? 'text' : 'numeric';
  const field = $('mfa-code');
  field.setAttribute('autocomplete', on ? 'off' : 'one-time-code');
  field.setAttribute('autocapitalize', on ? 'characters' : 'off');
  if (on) {
    field.setAttribute('autocorrect', 'off');
    field.setAttribute('spellcheck', 'false');
  } else {
    field.removeAttribute('autocorrect');
    field.removeAttribute('spellcheck');
  }
  field.removeAttribute('aria-invalid');
  $('mfa-code').value = '';
  $('mfa-recovery-note').hidden = !on;
  $('mfa-error').textContent = '';
}

/** The form, once the session may change the password. */
function showForm() {
  showAccount();
  show('form');
  $('password').focus();
}

async function submitCode(event) {
  event.preventDefault();
  if (busy) return;
  busy = true;
  $('mfa-submit').disabled = true;
  $('mfa-switch').disabled = true;
  $('mfa-error').textContent = '';
  $('mfa-code').removeAttribute('aria-invalid');
  setStatus('Verificando…');
  const code = $('mfa-code').value;
  const result = recoveryMode
    ? await flow.useRecoveryCode(accessToken, code)
    : await flow.verifyCode(accessToken, factorId, code);
  setStatus('');
  busy = false;
  $('mfa-submit').disabled = false;
  $('mfa-switch').disabled = false;
  if (loadWaitingLink()) return;
  if (result.kind === 'ok') {
    if (result.accessToken) accessToken = result.accessToken;
    factorId = null;
    showForm();
    return;
  }
  $('mfa-error').textContent = result.message;
  $('mfa-code').setAttribute('aria-invalid', 'true');
  $('mfa-code').focus();
}

/** Opens the form, or explains why it could not. */
async function start() {
  if (busy) return;
  busy = true;
  $('continue').disabled = true;
  $('confirm-error').textContent = '';
  setStatus('Verificando…');
  const result = await flow.open(link);
  setStatus('');
  busy = false;
  $('continue').disabled = false;
  // The old link is spent either way: go on to the new one.
  if (loadWaitingLink()) return;
  if (result.kind === 'ready') {
    ({ accessToken, user } = result);
    factorId = verifiedTotpFactorId(user);
    if (factorId) {
      setRecoveryMode(false);
      show('mfa');
      $('mfa-code').focus();
    } else {
      showForm();
    }
  } else if (result.kind === 'retry') {
    $('confirm-error').textContent = result.message;
    show('confirm');
    $('continue').focus();
  } else {
    if (result.message) $('invalid-message').textContent = result.message;
    show('invalid', { focus: true });
  }
}

/** Shows an error and returns focus to the submit button. */
function formError(message) {
  // Page checks run before any request, but an earlier unconfirmed save still matters.
  $('form-error').textContent = flow.hasUnconfirmed()
    ? `${message} ${MESSAGES.maybeChanged}` : message;
  $('submit').focus();
}

async function submit(event) {
  event.preventDefault();
  if (busy) return;
  const password = $('password').value;
  $('form-error').textContent = '';
  const failed = failures();
  if (failed.includes('maxLength')) {
    formError('Senha longa demais: use uma mais curta.');
    return;
  }
  if (failed.length > 0) {
    formError(MESSAGES.weak_password);
    return;
  }
  if (password !== $('password-confirm').value) {
    formError('As senhas não coincidem.');
    return;
  }

  busy = true;
  $('submit').disabled = true;
  setStatus('Salvando…');
  const result = await flow.save(accessToken, password);
  setStatus('');
  busy = false;
  $('submit').disabled = false;
  if (result.kind !== 'done') {
    // After an unconfirmed save, now or earlier, the user must read that the
    // password may have changed, so the page stays. Otherwise nothing was
    // saved and the new link can replace this page.
    const keep = result.kind === 'unconfirmed' || flow.hasUnconfirmed();
    if (!keep && loadWaitingLink()) return;
    // The flow's own messages already carry the "may have changed" note.
    let message = result.message;
    if (newLinkWaiting) {
      dropWaitingLink();
      message = `${message} ${MESSAGES.newerLink}`;
    }
    $('form-error').textContent = message;
    $('submit').focus();
    return;
  }
  if (result.signOutFailed) $('done-message').textContent = MESSAGES.signOutFailed;
  $('reset-form').reset();
  $('show').checked = false;
  $('password').type = 'password';
  $('password-confirm').type = 'password';
  accessToken = null;
  factorId = null;
  user = null;
  link = { kind: 'invalid' };
  showAccount();
  refreshChecklist();
  show('done', { focus: true });
  // The password is saved: keep this page and drop the new token from the bar.
  if (newLinkWaiting) dropWaitingLink();
}

$('password').addEventListener('input', refreshChecklist);
$('show').addEventListener('change', (event) => {
  const type = event.target.checked ? 'text' : 'password';
  $('password').type = type;
  $('password-confirm').type = type;
});
$('continue').addEventListener('click', start);
$('reset-form').addEventListener('submit', submit);
$('mfa-form').addEventListener('submit', submitCode);
$('mfa-switch').addEventListener('click', () => {
  setRecoveryMode(!recoveryMode);
  $('mfa-code').focus();
});

if (link.kind === 'token') {
  // Wait for a click so email scanners that open links don't use the token.
  show('confirm');
} else if (link.kind === 'session') {
  start();
} else {
  show('invalid');
}
