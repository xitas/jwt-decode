'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline, byName } = require('./helpers.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

/* The text of each finding, in the order the page lists them. */
const texts = (d, ctx) => Checks.findings(d, ctx).map((f) => f.text);
const w = (header, payload) => texts({ header, payload });
const OK = { exp: 1780000000 };

const NO_ALG = 'The header has no "alg" value, so the signing algorithm is unknown.';
const NONE = 'This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.';
const NO_EXP = 'There is no "exp" claim, so this token never expires.';
const notNumber = (k, type) => 'The "' + k + '" claim should be a number of seconds, but it is ' + type + '.';
const millis = (k) => 'The "' + k + '" claim looks like milliseconds. JWT times are in seconds.';

test('every fixture gives the findings the page showed', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header) continue;
    const shown = Checks.findings(d, { key: c.key || '', keyEncoding: c.encoding || 'text', now: fixtures.fixedNow }).map((f) => f.level + ': ' + f.text);
    assert.deepStrictEqual(shown.length ? shown : ['No problems found.'], baseline[c.name].findings, c.name);
  }
});

test('findings are ordered by level, then by the order the checks run', () => {
  const f = Checks.findings({ header: {}, payload: { iat: 2e12 } }, {});
  assert.deepStrictEqual(f.map((x) => x.level), ['medium', 'medium', 'medium']);
  assert.deepStrictEqual(f.map((x) => x.id), ['no-alg', 'no-exp', 'time-milliseconds']);
  const g = Checks.findings({ header: { alg: 'none' }, payload: {} }, {});
  assert.deepStrictEqual(g.map((x) => x.id), ['alg-none', 'no-exp']);
  assert.deepStrictEqual(Checks.LEVELS, ['high', 'medium', 'info']);
  for (const x of f.concat(g)) assert.deepStrictEqual(Object.keys(x).sort(), ['id', 'level', 'text']);
});

test('no warnings for a normal token', () => {
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: 1780000000, nbf: 1770000000, iat: 1770000000 }), []);
});

test('missing or non-string alg', () => {
  for (const header of [{}, { alg: '' }, { alg: 5 }, { alg: null }, { alg: ['HS256'] }]) {
    assert.deepStrictEqual(w(header, OK), [NO_ALG], JSON.stringify(header));
  }
});

test('alg none, written exactly', () => {
  assert.deepStrictEqual(w({ alg: 'none' }, OK), [NONE]);
  assert.strictEqual(Checks.algorithm({ header: { alg: 'none' }, payload: OK })[0].status, undefined);
});

test('none in disguise: other letter case or spaces, shown in the status line too', () => {
  for (const alg of ['None', 'NONE', 'nOnE', 'nonE', ' none', 'none ', '\tNone\n']) {
    const f = Checks.algorithm({ header: { alg }, payload: OK });
    assert.deepStrictEqual(f.map((x) => [x.id, x.level, x.status]), [['none-disguised', 'high', true]], JSON.stringify(alg));
    assert.strictEqual(f[0].text, 'The algorithm is ' + JSON.stringify(alg) + ', a disguised "none". It is used to trick libraries into accepting a token with no signature.');
  }
  // Not none: other words, or none with letters around it.
  for (const alg of ['HS256', 'nonce', 'none1', 'n0ne', 'nones', 'no ne']) assert.deepStrictEqual(Checks.algorithm({ header: { alg }, payload: OK }), [], alg);
});

test('no exp claim', () => {
  assert.deepStrictEqual(w({ alg: 'HS256' }, {}), [NO_EXP]);
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: undefined }), [notNumber('exp', 'undefined')]);
});

test('time claims that are not numbers', () => {
  const cases = [['1780000000', 'string'], [null, 'object'], [{}, 'object'], [true, 'boolean'], [NaN, 'number'], [Infinity, 'number']];
  for (const k of ['exp', 'nbf', 'iat']) {
    for (const [v, type] of cases) {
      const warnings = w({ alg: 'HS256' }, { ...OK, [k]: v });
      assert.deepStrictEqual(warnings, [notNumber(k, type)], k + '=' + String(v));
    }
  }
});

test('time claims in milliseconds, above 1e11 only', () => {
  // Just this check: an nbf of 1e11 seconds is also after exp, which timeOrder reports.
  const tv = (payload) => Checks.timeValues({ header: { alg: 'HS256' }, payload }).map((f) => f.text);
  for (const k of ['exp', 'nbf', 'iat']) {
    assert.deepStrictEqual(tv({ ...OK, [k]: 1780000000000 }), [millis(k)], k);
    assert.deepStrictEqual(tv({ ...OK, [k]: 1e11 }), [], k + ' at 1e11');
    assert.deepStrictEqual(tv({ ...OK, [k]: 1e11 + 1 }), [millis(k)], k + ' just above 1e11');
  }
});

test('time claims too large to be exact are quoted as written', () => {
  const enc = (s) => Buffer.from(s).toString('base64url');
  const d = Jwt.decode(enc('{"alg":"HS256"}') + '.' + enc('{"exp":99999999999999999999,"iat":12345678901234567890}') + '.');
  assert.deepStrictEqual(texts(d), [
    'The "exp" claim, 99999999999999999999, is too large to be exact, so time checks read it as 100000000000000000000.',
    'The "iat" claim, 12345678901234567890, is too large to be exact, so time checks read it as 12345678901234567000.'
  ]);
  // Exactly 2^53 - 1 is still exact (and looks like milliseconds).
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: Number.MAX_SAFE_INTEGER }), [millis('exp')]);
  // Without the written text, the parsed value is quoted.
  assert.match(w({ alg: 'HS256' }, { exp: 1e20 })[0], /^The "exp" claim, 100000000000000000000, is too large/);
});

test('duplicate keys in the header or payload are named', () => {
  const enc = (s) => Buffer.from(s).toString('base64url');
  const warn = (h, p) => texts(Jwt.decode(enc(h) + '.' + enc(p) + '.'));
  assert.deepStrictEqual(warn('{"alg":"HS256","alg":"none"}', '{"exp":1780000000}').slice(0, 1),
    ["This token has two alg values, so it can't be verified safely. Different libraries would read different ones."]);
  assert.deepStrictEqual(warn('{"alg":"HS256","typ":"a","typ":"b"}', '{"exp":1780000000}'),
    ['The header has two typ values. Different libraries may read different ones.']);
  assert.deepStrictEqual(warn('{"alg":"HS256"}', '{"exp":1,"exp":2,"exp":3,"exp":4,"exp":5,"exp":6}').slice(0, 1),
    ['The payload has 6 exp values. Different libraries may read different ones.']);
  assert.deepStrictEqual(warn('{"alg":"HS256"}', '{"exp":1780000000,"user":{"role":"a","role":"admin"}}'),
    ['The payload has two user.role values. Different libraries may read different ones.']);
  assert.deepStrictEqual(warn('{"alg":"HS256"}', '{"exp":1780000000}'), []);
});

test('verifyRefusal: a repeated alg, kid, crit or b64 in the header refuses verification', () => {
  const enc = (s) => Buffer.from(s).toString('base64url');
  const refusal = (h, p = '{}') => Checks.verifyRefusal(Jwt.decode(enc(h) + '.' + enc(p) + '.'));
  assert.strictEqual(refusal('{"alg":"HS256","alg":"none"}'),
    "This token has two alg values, so it can't be verified safely. Different libraries would read different ones.");
  assert.strictEqual(refusal('{"alg":"HS256","alg":"HS256"}'), "This token has two alg values, so it can't be verified safely. Different libraries would read different ones.");
  assert.match(refusal('{"alg":"HS256","kid":"a","kid":"b","kid":"c"}'), /^This token has three kid values/);
  assert.match(refusal('{"alg":"HS256","crit":["x"],"crit":[]}'), /^This token has two crit values/);
  assert.match(refusal('{"alg":"HS256","b64":true,"b64":false}'), /^This token has two b64 values/);
  // Not refused: other repeated header fields, repeats inside nested objects, or in the payload.
  assert.strictEqual(refusal('{"alg":"HS256","typ":"JWT","typ":"JWT"}'), null);
  assert.strictEqual(refusal('{"alg":"HS256","x":{"alg":1,"alg":2}}'), null);
  assert.strictEqual(refusal('{"alg":"HS256"}', '{"alg":1,"alg":2}'), null);
  // Field names are case-sensitive in JWTs: "ALG" and "alg" are different fields.
  assert.strictEqual(refusal('{"alg":"HS256","ALG":"none"}'), null);
  assert.strictEqual(Checks.verifyRefusal({ header: { alg: 'HS256' }, payload: {} }), null);
  assert.deepStrictEqual(Checks.CRITICAL_FIELDS, ['alg', 'kid', 'crit', 'b64']);
});

test('secretStrength: shorter than the algorithm needs, exactly at each limit', () => {
  const ids = (alg, key, b64) => Checks.secretStrength({ header: { alg }, payload: OK }, { key, keyEncoding: b64 ? 'base64' : 'text' }).map((f) => f.id);
  for (const [alg, need] of [['HS256', 32], ['HS384', 48], ['HS512', 64]]) {
    assert.deepStrictEqual(ids(alg, 'k'.repeat(need - 1)), ['secret-short'], alg + ' one byte short');
    assert.deepStrictEqual(ids(alg, 'k'.repeat(need)), [], alg + ' exactly long enough');
    assert.deepStrictEqual(ids(alg, 'k'.repeat(need + 1)), [], alg + ' longer');
  }
  const f = Checks.secretStrength({ header: { alg: 'HS384' }, payload: OK }, { key: 'abc' })[0];
  assert.deepStrictEqual([f.level, f.text], ['high', 'The secret is 3 bytes long, but HS384 needs at least 48. A short secret can be found by trying many values offline.']);
  assert.match(Checks.secretStrength({ header: { alg: 'HS256' }, payload: OK }, { key: 'x' })[0].text, /^The secret is 1 byte long,/);
});

test('secretStrength: bytes, not characters, and Base64 secrets by their decoded length', () => {
  const ids = (key, b64) => Checks.secretStrength({ header: { alg: 'HS256' }, payload: OK }, { key, keyEncoding: b64 ? 'base64' : 'text' }).map((f) => f.id);
  assert.deepStrictEqual(ids('é'.repeat(16)), [], '16 two-byte characters are 32 bytes');
  assert.deepStrictEqual(ids('é'.repeat(15) + 'a'), ['secret-short'], '31 bytes');
  // As typed, spaces count; a Base64 secret counts the bytes it decodes to.
  assert.deepStrictEqual(ids(' '.repeat(31) + 'a'), []);
  assert.deepStrictEqual(ids(Buffer.alloc(32, 7).toString('base64'), true), []);
  assert.deepStrictEqual(ids(Buffer.alloc(31, 7).toString('base64'), true), ['secret-short']);
  assert.deepStrictEqual(ids(Buffer.alloc(31, 7).toString('base64'), false), [], 'unticked: the 44 characters are the secret');
  // A Base64 secret that does not decode is left to the verify box to explain.
  assert.deepStrictEqual(ids('not base64!', true), []);
});

test('secretStrength: well-known example secrets in any letter case', () => {
  const ids = (key) => Checks.secretStrength({ header: { alg: 'HS256' }, payload: OK }, { key }).map((f) => f.id);
  for (const key of ['secret', 'SECRET', ' Secret\n', 'your-256-bit-secret', 'changeme', 'password', 'demo-secret']) {
    assert.ok(ids(key).includes('secret-example'), JSON.stringify(key));
  }
  const long = 'your-256-bit-secret'.padEnd(40, 'x');
  assert.deepStrictEqual(ids(long), [], 'a longer value that only starts like an example');
  const f = Checks.secretStrength({ header: { alg: 'HS256' }, payload: OK }, { key: 'changeme' });
  assert.deepStrictEqual(f.map((x) => x.id), ['secret-example', 'secret-short']);
  assert.strictEqual(f[0].text, 'The secret is a well-known example value, so anyone could sign tokens with it.');
  assert.doesNotMatch(f.map((x) => x.text).join(' '), /changeme/, 'never repeats the secret');
});

test('secretStrength: only for HS tokens with a secret entered', () => {
  for (const alg of ['RS256', 'ES256', 'none', 'EdDSA', undefined]) {
    assert.deepStrictEqual(Checks.secretStrength({ header: { alg }, payload: OK }, { key: 'secret' }), [], String(alg));
  }
  for (const key of [undefined, '', '   ']) assert.deepStrictEqual(Checks.secretStrength({ header: { alg: 'HS256' }, payload: OK }, { key }), []);
});

test('keyConfusion: a public key (PEM or JWK) used as an HS secret', () => {
  const crypto = require('crypto');
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const hs = (key, alg = 'HS256') => Checks.keyConfusion({ header: { alg }, payload: OK }, { key });
  const keys = [
    rsa.publicKey.export({ type: 'spki', format: 'pem' }),
    rsa.publicKey.export({ type: 'pkcs1', format: 'pem' }),
    ec.publicKey.export({ type: 'spki', format: 'pem' }).toLowerCase(),
    byName('certificate').key,
    JSON.stringify(rsa.publicKey.export({ format: 'jwk' })),
    '  ' + JSON.stringify({ keys: [ec.publicKey.export({ format: 'jwk' })] }) + '\n'
  ];
  for (const key of keys) {
    const f = hs(key);
    assert.deepStrictEqual(f.map((x) => [x.id, x.level, x.status]), [['key-confusion', 'high', true]], key.slice(0, 40));
  }
  assert.match(hs(keys[0])[0].text, /^The secret looks like a public key\. .*\(an algorithm confusion attack\)\.$/);
  for (const alg of ['HS384', 'HS512']) assert.strictEqual(hs(keys[0], alg).length, 1, alg);
  // Not key confusion: ordinary secrets, JSON that is not a key, or a public key for an RS token.
  for (const key of ['correct horse battery staple', '{"a":1}', '{"KTY":"RSA"}', '{"keys":[]}', 'BEGIN PUBLIC KEY', '{not json']) {
    assert.deepStrictEqual(hs(key), [], key);
  }
  assert.deepStrictEqual(Checks.keyConfusion({ header: { alg: 'RS256' }, payload: OK }, { key: keys[0] }), []);
  assert.deepStrictEqual(Checks.keyConfusion({ header: { alg: 'HS256' }, payload: OK }, {}), []);
});

test('keyFields: jku and x5u are addresses the token chose, and nothing is fetched', () => {
  const f = Checks.keyFields({ header: { alg: 'RS256', jku: 'https://evil.example/keys.json', x5u: 'https://evil.example/cert.pem' }, payload: OK });
  assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['header-jku', 'medium'], ['header-x5u', 'medium']]);
  assert.strictEqual(f[0].text, 'The header gives a key set address (jku): "https://evil.example/keys.json". The token chose this address itself, so a server must only use it if it is on its own allow list. This page never fetches anything.');
  assert.match(f[1].text, /certificate address \(x5u\): "https:\/\/evil\.example\/cert\.pem"\..*This page never fetches anything\.$/);
  // Long or odd values are quoted safely and shortened.
  const long = Checks.keyFields({ header: { jku: 'https://x/' + 'a'.repeat(200) }, payload: OK })[0].text;
  assert.ok(long.length < 330);
  assert.match(long, /\.\.\."\. The token chose/);
  assert.match(Checks.keyFields({ header: { jku: 42 }, payload: OK })[0].text, /\(jku\): 42\./);
});

test('keyFields: jwk and x5c carry a key that proves nothing on its own', () => {
  const f = Checks.keyFields({ header: { alg: 'RS256', jwk: { kty: 'RSA' }, x5c: ['MIIB'] }, payload: OK });
  assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['header-jwk', 'medium'], ['header-x5c', 'medium']]);
  assert.match(f[0].text, /proves nothing on its own/);
  assert.match(f[1].text, /proves nothing unless the chain is checked/);
});

test('keyFields: kid is explained, and flagged when it holds attack characters', () => {
  const kid = (v) => Checks.keyFields({ header: { alg: 'HS256', kid: v }, payload: OK });
  assert.deepStrictEqual(kid('key-2024').map((x) => [x.id, x.level]), [['header-kid', 'info']]);
  assert.strictEqual(kid('key-2024')[0].text, 'The header names its key: kid "key-2024". The server picks its own key by this name. This page never fetches anything.');
  for (const v of ['../../dev/null', '..\\..\\x', "x' OR '1'='1", 'a"b', 'k;rm -rf', 'k|cat', '`id`', '$(id)', 'k%00', 'a\u0000b', 'a\nb', "1 -- comment"]) {
    const f = kid(v);
    assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['kid-injection', 'high']], JSON.stringify(v));
    assert.ok(!f[0].text.includes(v), 'does not repeat the value');
  }
  // Ordinary names, including slashes, dots and dashes on their own, are fine.
  for (const v of ['keys/2024/a', 'v1.2', 'a-b_c', '2024-06-01', '.well-known', '']) assert.deepStrictEqual(kid(v).map((x) => x.id), ['header-kid'], v);
  assert.deepStrictEqual(kid(5).map((x) => [x.id, x.level]), [['kid-not-string', 'medium']]);
  assert.match(kid(null)[0].text, /but it is null\.$/);
  assert.deepStrictEqual(Checks.keyFields({ header: { alg: 'HS256', KID: '../x' }, payload: OK }), [], 'field names are case-sensitive');
  assert.deepStrictEqual(Checks.keyFields({ header: { alg: 'HS256' }, payload: { kid: '../x', jku: 'x' } }), [], 'only the header counts');
});

test('critical: crit values are listed, and must be understood or the token rejected', () => {
  const crit = (h) => Checks.critical({ header: { alg: 'HS256', ...h }, payload: OK });
  const f = crit({ crit: ['exp-ext', 'http://example.com/x'] });
  assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['crit', 'medium']]);
  assert.strictEqual(f[0].text, 'The header marks these fields as critical (crit): "exp-ext", "http://example.com/x". A correct library must reject a token with critical fields it doesn\'t understand.');
  for (const bad of [[], 'exp-ext', ['a', 1], null, {}]) assert.deepStrictEqual(crit({ crit: bad }).map((x) => x.id), ['crit-invalid'], JSON.stringify(bad));
  assert.deepStrictEqual(crit({}), []);
  assert.deepStrictEqual(crit({ CRIT: ['x'] }), [], 'field names are case-sensitive');
});

test('critical: b64 false cannot be verified here; b64 true is ordinary', () => {
  const f = Checks.critical({ header: { alg: 'HS256', b64: false, crit: ['b64'] }, payload: OK });
  assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['crit', 'medium'], ['b64-false', 'medium']]);
  assert.strictEqual(f[1].text, "This token sets b64 to false, so its payload was signed without Base64URL encoding. This page can't verify such tokens.");
  assert.strictEqual(Checks.verifyUnsupported({ header: { b64: false } }), f[1].text);
  for (const b64 of [true, 'false', 0, null, undefined]) {
    assert.deepStrictEqual(Checks.critical({ header: { b64 }, payload: OK }), [], String(b64));
    assert.strictEqual(Checks.verifyUnsupported({ header: { b64 } }), null, String(b64));
  }
});

test('timeOrder: nbf after exp, and exp before iat, at the exact second', () => {
  const ids = (payload) => Checks.timeOrder({ header: {}, payload }, { now: 0 }).map((f) => f.id);
  assert.deepStrictEqual(ids({ nbf: 101, exp: 100 }), ['nbf-after-exp']);
  assert.deepStrictEqual(ids({ nbf: 100, exp: 100 }), [], 'equal is not after');
  assert.deepStrictEqual(ids({ iat: -1, exp: -2 }), ['exp-before-iat']);
  assert.deepStrictEqual(ids({ iat: -1, exp: -1 }), [], 'equal is not before');
  assert.strictEqual(Checks.timeOrder({ header: {}, payload: { nbf: 2, exp: 1 } }, { now: 0 })[0].text, 'The token becomes valid (nbf) only after it expires (exp), so it is never valid.');
  // Times that are not plain seconds are left out.
  assert.deepStrictEqual(ids({ nbf: '101', exp: 100 }), []);
  assert.deepStrictEqual(ids({ nbf: 2e12, exp: 100 }), [], 'milliseconds');
  assert.deepStrictEqual(ids({ nbf: 1e20, exp: 100 }), [], 'too large');
});

test('timeOrder: iat in the future, beyond the allowed clock difference', () => {
  const NOW_S = 1780315200;
  const at = (iat, skew) => Checks.timeOrder({ header: {}, payload: { iat } }, { now: NOW_S * 1000, skew });
  assert.deepStrictEqual(at(NOW_S).map((f) => f.id), [], 'issued exactly now');
  assert.deepStrictEqual(at(NOW_S + 1).map((f) => f.id), ['iat-future']);
  assert.strictEqual(at(NOW_S + 90)[0].text, 'The token says it was issued (iat) 1 minute after the time it is checked at.');
  assert.deepStrictEqual(at(NOW_S + 300, 300), [], 'exactly at the allowed difference');
  assert.deepStrictEqual(at(NOW_S + 301, 300).map((f) => f.id), ['iat-future']);
  assert.match(at(NOW_S + 301, 300)[0].text, /, beyond the allowed clock difference\.$/);
  assert.deepStrictEqual(at(NOW_S - 1000), []);
  // With no check time given, the current time is used.
  assert.deepStrictEqual(Checks.timeOrder({ header: {}, payload: { iat: Date.now() / 1000 + 3600 } }, {}).map((f) => f.id), ['iat-future']);
});

test('timeOrder: a lifetime of more than a year, from iat to exp', () => {
  const life = (seconds) => Checks.timeOrder({ header: {}, payload: { iat: 0, exp: seconds } }, { now: 0 });
  assert.strictEqual(Checks.LONG_LIFETIME, 365 * 86400);
  assert.deepStrictEqual(life(365 * 86400), [], 'exactly a year');
  assert.deepStrictEqual(life(365 * 86400 + 1).map((f) => [f.id, f.level]), [['long-lifetime', 'medium']]);
  assert.strictEqual(life(2 * 365 * 86400)[0].text, 'The token is valid for 2 years (from iat to exp). A long-lived token stays useful to anyone who steals it.');
  assert.match(life(400 * 86400)[0].text, /valid for 13 months/);
  // Needs both: no iat, or no exp, is not a lifetime.
  assert.deepStrictEqual(Checks.timeOrder({ header: {}, payload: { exp: 1e10 } }, { now: 0 }), []);
});

test('sensitiveData: secret-looking field names in any letter case, with their path, never the value', () => {
  const sd = (payload) => Checks.sensitiveData({ header: {}, payload });
  for (const key of ['password', 'Password', 'PASSWORD', 'db_password', 'userPassword', 'passwd', 'pwd', 'PWD', 'pass', 'secret', 'client_secret', 'Client-Secret',
    'api_key', 'apiKey', 'API-KEY', 'x-api-key', 'private_key', 'aws_access_key_id', 'ssn', 'SSN', 'social_security_number', 'credit_card', 'cardNumber', 'cvv', 'CVC', 'pin', 'refresh_token']) {
    const f = sd({ [key]: 'hunter2' });
    assert.deepStrictEqual(f.map((x) => [x.id, x.level]), [['payload-secret', 'high']], key);
    assert.strictEqual(f[0].text, 'The payload field ' + JSON.stringify(key) + ' looks like it holds a password, key or other secret. Anyone who has the token can read its payload: it is only encoded, not encrypted.');
    assert.ok(!f[0].text.includes('hunter2'));
  }
  assert.match(sd({ user: { profile: { Password: 'x' } } })[0].text, /field "user\.profile\.Password"/);
  assert.match(sd({ list: [{ api_key: 'x' }] })[0].text, /field "list\[0\]\.api_key"/);
  // Names that only contain the letters of a short word, and empty values, are fine.
  for (const key of ['classname', 'lessons', 'spinner', 'passenger', 'compass', 'sub', 'name', 'keyId', 'pins']) {
    assert.deepStrictEqual(sd({ [key]: 'x' }), [], key);
  }
  for (const v of [null, '', false, true]) assert.deepStrictEqual(sd({ password: v }), [], String(v));
  assert.strictEqual(sd({ password: 12345 }).length, 1);
  assert.strictEqual(sd({ password: { hash: 'x' } }).length, 1, 'an object under a secret name is flagged once');
});

test('sensitiveData: card numbers that pass the Luhn check, 13 to 19 digits', () => {
  const sd = (v) => Checks.sensitiveData({ header: {}, payload: { note: v } }).map((f) => f.id);
  for (const v of ['4111111111111111', '4111 1111 1111 1111', '4111-1111-1111-1111', '378282246310005', '6011111111111117', 4111111111111111, '4222222222222']) {
    assert.deepStrictEqual(sd(v), ['payload-card'], String(v));
  }
  assert.strictEqual(Checks.sensitiveData({ header: {}, payload: { a: { b: ['4111111111111111'] } } })[0].text,
    'The payload field "a.b[0]" holds what looks like a card number. Anyone who has the token can read its payload: it is only encoded, not encrypted.');
  // Fails Luhn, wrong length, or not just digits.
  for (const v of ['4111111111111112', '411111111111', '41111111111111111111', '4111x1111111111111', '1780000000', 'id-4111111111111111', 1780311600, 12.5]) {
    assert.deepStrictEqual(sd(v), [], String(v));
  }
  // Exactly 13 and 19 digits count, 12 and 20 do not, each with a valid checksum.
  const withCheckDigit = (body) => body + [...'0123456789'].find((c) => Checks.luhn(body + c));
  for (const [len, ok] of [[12, false], [13, true], [19, true], [20, false]]) {
    const n = withCheckDigit('4' + '1'.repeat(len - 2));
    assert.strictEqual(n.length, len);
    assert.ok(Checks.luhn(n));
    assert.strictEqual(Checks.looksLikeCard(n), ok, len + ' digits');
  }
  assert.ok(Checks.luhn('79927398713'));
  assert.ok(!Checks.luhn('79927398710'));
  assert.ok(!Checks.luhn(''));
});

/* A minimal RSA public key (SPKI PEM) whose modulus is exactly `bits` long; enough for size checks. */
function rsaPem(bits) {
  const tlv = (tag, body) => {
    const len = body.length;
    const head = len < 128 ? [len] : len < 256 ? [0x81, len] : [0x82, len >> 8, len & 255];
    return Buffer.concat([Buffer.from([tag, ...head]), body]);
  };
  const modulus = Buffer.alloc(Math.ceil(bits / 8), 0xff);
  modulus[0] = (1 << (((bits - 1) % 8) + 1)) - 1; // top bit exactly at position bits
  const rsaKey = tlv(0x30, Buffer.concat([tlv(0x02, Buffer.concat([Buffer.from([0]), modulus])), tlv(0x02, Buffer.from([1, 0, 1]))]));
  const algorithm = tlv(0x30, Buffer.concat([tlv(0x06, Buffer.from('2a864886f70d010101', 'hex')), Buffer.from([0x05, 0x00])]));
  const spki = tlv(0x30, Buffer.concat([algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), rsaKey]))]));
  return '-----BEGIN PUBLIC KEY-----\n' + spki.toString('base64').replace(/(.{64})/g, '$1\n') + '\n-----END PUBLIC KEY-----\n';
}

test('keyStrength: RSA keys under 2048 bits, exactly at the limit', () => {
  const ks = (alg, key) => Checks.keyStrength({ header: { alg }, payload: OK }, { key });
  assert.strictEqual(Checks.RSA_MIN_BITS, 2048);
  assert.deepStrictEqual(ks('RS256', rsaPem(2047)).map((f) => [f.id, f.level]), [['rsa-weak', 'high']]);
  assert.strictEqual(ks('RS256', rsaPem(1024))[0].text, 'The RSA key is 1024 bits. Keys under 2048 bits can be broken; use 2048 bits or more.');
  assert.deepStrictEqual(ks('PS512', rsaPem(1024)).map((f) => f.id), ['rsa-weak']);
  for (const bits of [2048, 2049, 4096]) assert.deepStrictEqual(ks('RS256', rsaPem(bits)), [], bits + ' bits');
});

test('keyStrength: an EC key on another curve than the ES algorithm uses', () => {
  const crypto = require('crypto');
  const ecPem = (curve) => crypto.generateKeyPairSync('ec', { namedCurve: curve }).publicKey.export({ type: 'spki', format: 'pem' });
  const ks = (alg, key) => Checks.keyStrength({ header: { alg }, payload: OK }, { key });
  const p256 = ecPem('P-256');
  const p384 = ecPem('P-384');
  assert.deepStrictEqual(ks('ES256', p256), []);
  assert.deepStrictEqual(ks('ES384', p384), []);
  assert.deepStrictEqual(ks('ES512', ecPem('P-521')), []);
  assert.deepStrictEqual(ks('ES256', p384).map((f) => [f.id, f.level]), [['ec-curve', 'high']]);
  assert.strictEqual(ks('ES256', p384)[0].text, 'The key is on curve P-384, but ES256 needs P-256. A correct library must reject it.');
  assert.match(ks('ES512', p256)[0].text, /curve P-256, but ES512 needs P-521/);
  assert.match(ks('ES256', ecPem('secp256k1'))[0].text, /curve secp256k1, but ES256 needs P-256/);
});

test('keyStrength: nothing for other algorithms, keys it cannot read, or key types the verify box rejects', () => {
  const ks = (alg, key) => Checks.keyStrength({ header: { alg }, payload: OK }, { key });
  assert.deepStrictEqual(ks('HS256', rsaPem(1024)), [], 'HS: see keyConfusion');
  assert.deepStrictEqual(ks('none', rsaPem(1024)), []);
  assert.deepStrictEqual(ks('RS256', ''), []);
  assert.deepStrictEqual(ks('RS256', 'not a key'), []);
  assert.deepStrictEqual(ks('RS256', '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----'), []);
  assert.deepStrictEqual(ks('ES256', rsaPem(1024)), [], 'an RSA key for ES: the verify box says it cannot be used');
});

test('findings that make a verified signature meaningless are flagged unsafeVerify', () => {
  assert.deepStrictEqual(Checks.UNSAFE_VERIFY, ['key-confusion', 'secret-example', 'secret-short', 'rsa-weak']);
  const hs = { header: { alg: 'HS256', kid: '../x' }, payload: { exp: 1780000000, password: 'x' } };
  const f = Checks.findings(hs, { key: 'secret', now: 0 });
  const flagged = f.filter((x) => x.unsafeVerify).map((x) => x.id).sort();
  assert.deepStrictEqual(flagged, ['secret-example', 'secret-short']);
  // Other High findings don't make the signature itself meaningless.
  for (const x of f) if (!Checks.UNSAFE_VERIFY.includes(x.id)) assert.strictEqual(x.unsafeVerify, undefined, x.id);
  assert.ok(Checks.findings(hs, { key: 'k'.repeat(32), now: 0 }).every((x) => !x.unsafeVerify));
});

test('several warnings come in a fixed order', () => {
  assert.deepStrictEqual(w({ alg: 'none' }, { nbf: 'soon', iat: 1780000000000 }), [NONE, NO_EXP, notNumber('nbf', 'string'), millis('iat')]);
  assert.deepStrictEqual(w({}, { exp: 2e12, nbf: 2e12, iat: 2e12 }), [NO_ALG, millis('exp'), millis('nbf'), millis('iat')]);
});
