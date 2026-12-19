// Copy of lib/features/auth/password_policy.dart for the reset page.
// Both run the cases in test/fixtures/password_policy_cases.json, and a node
// test compares the lists with lib/features/auth/common_passwords.dart.
// No dependencies: the browser imports this file as it is.

export const SYMBOLS = '!@#$%^&*()_+-=[]{};\'\\:"|<>?,./`~';

export const COMMON_WORDS = new Set((
  'abc abcd abcde abcdef acesso admin administrador amor asdf asdfgh batman bemvindo ' +
  'brasil brazil changeme cofre cofree cofrinho corinthians cruzeiro deus dinheiro dragon ' +
  'familia flamengo fluminense football futebol gremio hello iloveyou internacional jesus ' +
  'letmein login master minhasenha monkey mudar mycofree naruto novasenha palmeiras pass ' +
  'passwd password pokemon princesa qwer qwert qwerty qwertyuiop santos saopaulo secret ' +
  'segredo senha senhaforte senhas shadow sunshine superman teamo test teste user usuario ' +
  'vasco welcome zxcvbnm janeiro fevereiro marco abril maio junho julho agosto setembro ' +
  'outubro novembro dezembro abcdefg abcdefgh asdfghjkl zxcvbn qwertyui trocar botafogo ' +
  'demo india root google zxcv asd qwe qaz qazwsx'
).split(' '));

export const COMMON_SEQUENCES = new Set((
  '1q2w3e 1q2w3e4r 1qaz2wsx 1qazwsx q1w2e3 q1w2e3r4 a123456 a1234567 a12345678 ' +
  'a123456789 aa123456 aa1234567 aa12345678 aa123456789 aa12345 aa112233 aa123123 ' +
  'a123456a zaq1wsx zaq2wsx zaq12wsx qaz2wsx 1qazqaz qaz1qaz qazxsw2 qazzaq1 ' +
  '1qazwsx3edc q2w3e4r q1w2e3r4t5 1q2w3e4r5t'
).split(' '));

const MIN_LENGTH = 8;
const MAX_BYTES = 72;
const MIN_PERSONAL_LENGTH = 4;

const LEET_SWAPS = {
  '@': 'a', '4': 'a', '0': 'o', '1': 'i', '!': 'i',
  '3': 'e', '$': 's', '5': 's', '7': 't',
};

const ACCENTS = {
  a: 'àáâãäå', c: 'ç', e: 'èéêë', i: 'ìíîï',
  n: 'ñ', o: 'òóôõö', u: 'ùúûü', y: 'ýÿ',
};

// Lowercase first, then remove combining marks, then fold accents.
function fold(s) {
  let out = s.toLowerCase().replace(/[\u0300-\u036f]/g, '');
  for (const [plain, accented] of Object.entries(ACCENTS)) {
    out = out.replace(new RegExp(`[${accented}]`, 'g'), plain);
  }
  return out;
}

// Per UTF-16 unit, so the result has the same length as the input.
const swap = (s, swaps) => s.split('').map((c) => (c in swaps ? swaps[c] : c)).join('');

function isCommon(password) {
  const folded = fold(password);
  const sequence = folded.replace(/[^a-z0-9]/g, '');
  if (COMMON_SEQUENCES.has(sequence)) return true;

  const first = folded.search(/[a-z]/);
  if (first < 0) return false;
  let last = folded.length - 1;
  while (!/[a-z]/.test(folded[last])) last--;
  const swapped = swap(folded, LEET_SWAPS);
  for (const word of COMMON_WORDS) {
    let i = swapped.indexOf(word);
    while (i >= 0) {
      if (i <= first && i + word.length - 1 >= last) return true;
      i = swapped.indexOf(word, i + 1);
    }
  }
  return false;
}

function isPersonal(password, name, email) {
  const folded = fold(password);
  const pieces = [
    ...fold(name).split(/[\s,.;()'’"\-]+/),
    fold(email).split('@')[0].trim(),
  ];
  return pieces.some((p) => [...p].length >= MIN_PERSONAL_LENGTH && folded.includes(p));
}

/** Returns the ids of the requirements the password fails. */
export function evaluatePassword(password, { name = '', email = '' } = {}) {
  const failures = [];
  if ([...password].length < MIN_LENGTH) failures.push('length');
  if (!/[a-z]/.test(password)) failures.push('lowercase');
  if (!/[A-Z]/.test(password)) failures.push('uppercase');
  if (!/[0-9]/.test(password)) failures.push('digit');
  if (!password.split('').some((c) => SYMBOLS.includes(c))) failures.push('symbol');
  if (isCommon(password)) failures.push('notCommon');
  if (isPersonal(password, name, email)) failures.push('notPersonal');
  if (new TextEncoder().encode(password).length > MAX_BYTES) failures.push('maxLength');
  return failures;
}
