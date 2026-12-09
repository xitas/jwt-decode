/*
 * Sample tokens and keys for the unit and browser tests.
 *
 * Keys are generated in memory each time build() runs and are never written
 * to the repository: only public data (claims, secrets made up for the tests,
 * and a public certificate) is committed.
 *
 * RS, PS and ES signatures therefore differ between runs. Cases signed with
 * those keys carry a `signature` field so recordings can mask it (see
 * tests/browser/capture.js). HS tokens use fixed test secrets, so they are
 * the same every run.
 *
 * All times are relative to FIXED_NOW, the moment the browser tests freeze
 * the page clock at, so "expires in ..." wording never changes between runs.
 */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const { makeCertificate } = require('./x509.js');
const path = require('path');

const FIXED_NOW = Date.UTC(2026, 5, 1, 12, 0, 0); // 2026-06-01T12:00:00Z
const NOW = Math.floor(FIXED_NOW / 1000);
const HOUR = 3600;
const DAY = 86400;

/* A self-signed certificate: public data only, made once with openssl. */
const CERTIFICATE = fs.readFileSync(path.join(__dirname, 'certificate.pem'), 'utf8');

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const part = (obj) => b64u(JSON.stringify(obj));

function sign(alg, input, key) {
  const bits = alg.slice(2);
  const hash = 'sha' + bits;
  const kind = alg.slice(0, 2);
  if (kind === 'HS') return crypto.createHmac(hash, key).update(input).digest();
  if (kind === 'RS') return crypto.sign(hash, Buffer.from(input), key);
  if (kind === 'PS') {
    return crypto.sign(hash, Buffer.from(input), {
      key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: Number(bits) / 8
    });
  }
  if (kind === 'ES') return crypto.sign(hash, Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' });
  if (alg === 'EdDSA') return crypto.sign(null, Buffer.from(input), key); // EdDSA signs the message itself
  throw new Error('unknown alg ' + alg);
}

function jwt(header, payload, key) {
  const input = part(header) + '.' + part(payload);
  if (!key) return input + '.';
  return input + '.' + b64u(sign(header.alg, input, key));
}

/* A token from JSON text exactly as written, for numbers that JSON.stringify would rewrite. */
function rawToken(header, payload, secret) {
  const input = b64u(header) + '.' + b64u(payload);
  return input + '.' + b64u(crypto.createHmac('sha256', secret).update(input).digest());
}

/* A case signed with a generated key: remember the signature so it can be masked. */
function random(name, token, key) {
  return { name, token, key, signature: token.split('.')[2] };
}

const pubPem = (k) => k.publicKey.export({ type: 'spki', format: 'pem' });

const claims = {
  iss: 'https://auth.example.com',
  sub: 'user_1234',
  aud: ['my-app', 'admin-api'],
  name: 'Test User',
  admin: false,
  score: 12.5,
  nickname: null,
  iat: NOW - HOUR,
  nbf: NOW - HOUR,
  exp: NOW + 2 * HOUR + 30 * 60,
  jti: 'id-0001'
};

// At least 32 bytes, as HS256 needs, so HS fixtures verify without findings.
const HS_SECRET = 'correct horse battery staple, and then some more';
// Too short for HS256: kept for the "Verified, but unsafe" case.
const SHORT_SECRET = 'correct horse battery staple';
const HS_SECRET_B64 = b64u(crypto.createHash('sha256').update('raw secret bytes').digest());
const HS_SECRET_HEX = crypto.createHash('sha384').update('raw hex secret').digest('hex');
const JWE = 'eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ';

/* Builds every case with freshly generated keys. Takes about a quarter of a second. */
function build() {
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaOther = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const p521 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-521' });
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const rsaWeak = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  const ed25519 = crypto.generateKeyPairSync('ed25519');
  const ed448 = crypto.generateKeyPairSync('ed448');

  const hs256 = jwt({ alg: 'HS256', typ: 'JWT' }, claims, HS_SECRET);
  const rs256 = jwt({ alg: 'RS256', typ: 'JWT', kid: 'rsa-1' }, claims, rsa.privateKey);
  const rs = (name, key) => random(name, rs256, key);

  const cases = [
    { name: 'hs256 valid', token: hs256, key: HS_SECRET },
    { name: 'hs512 valid with base64url secret', token: jwt({ alg: 'HS512', typ: 'JWT' }, claims, Buffer.from(HS_SECRET_B64, 'base64url')), key: HS_SECRET_B64, encoding: 'base64' },
    rs('rs256 valid', pubPem(rsa)),
    random('ps384 valid', jwt({ alg: 'PS384', typ: 'JWT' }, claims, rsa.privateKey), pubPem(rsa)),
    random('es256 valid', jwt({ alg: 'ES256', typ: 'JWT' }, claims, p256.privateKey), pubPem(p256)),
    random('es512 valid', jwt({ alg: 'ES512', typ: 'JWT' }, claims, p521.privateKey), pubPem(p521)),
    { name: 'expired', token: jwt({ alg: 'HS256', typ: 'JWT' }, { ...claims, iat: NOW - 3 * DAY, nbf: NOW - 3 * DAY, exp: NOW - 2 * DAY }, HS_SECRET), key: HS_SECRET },
    { name: 'not yet active', token: jwt({ alg: 'HS256', typ: 'JWT' }, { ...claims, nbf: NOW + 5 * DAY, exp: NOW + 40 * DAY }, HS_SECRET), key: HS_SECRET },
    { name: 'alg none', token: jwt({ alg: 'none', typ: 'JWT' }, claims, null), key: 'anything' },
    { name: 'none in disguise', token: jwt({ alg: 'NoNe', typ: 'JWT' }, claims, null), key: 'anything' },
    { name: 'times in milliseconds', token: jwt({ alg: 'HS256' }, { ...claims, iat: (NOW - HOUR) * 1000, nbf: (NOW - HOUR) * 1000, exp: (NOW + 3 * DAY) * 1000 }, HS_SECRET), key: HS_SECRET },
    { name: 'missing exp', token: jwt({ alg: 'HS256' }, { sub: 'user_1234', iat: NOW - 400 * DAY }, HS_SECRET), key: '' },
    { name: 'exp is a string', token: jwt({ alg: 'HS256' }, { sub: 'x', exp: String(NOW + HOUR) }, HS_SECRET) },
    { name: 'no alg in header', token: jwt({ typ: 'JWT' }, { sub: 'x', exp: NOW + 90 }, null) + 'c2ln' },
    { name: 'jwe five parts', token: JWE },
    { name: 'jwe rsa1_5 with zip and kid', token: [part({ alg: 'RSA1_5', enc: 'A128CBC-HS256', zip: 'DEF', kid: '../keys/old', jku: 'https://attacker.example/jwks.json' }), b64u(Buffer.alloc(256, 1)), b64u(Buffer.alloc(16, 2)), b64u(Buffer.alloc(1234, 3)), b64u(Buffer.alloc(16, 4))].join('.') },
    { name: 'jwe with a damaged part', token: [part({ alg: 'dir', enc: 'A256GCM' }), '', b64u(Buffer.alloc(12, 5)), 'not+base64', b64u(Buffer.alloc(16, 6))].join('.') },
    { name: 'jwe damaged header', token: ['eyJhbGciOiJSU0EtT0FFUCIs', 'a', 'b', 'c', 'd'].join('.') },
    { name: 'two parts', token: part({ alg: 'HS256' }) + '.' + part({ sub: 'x' }) },
    { name: 'bad base64url', token: 'eyJhbGciOiJIUzI1NiJ9!.' + part({ sub: 'x' }) + '.c2ln' },
    { name: 'invalid json', token: b64u('{"alg": "HS256",}') + '.' + part({ sub: 'x' }) + '.c2ln' },
    { name: 'payload is an array', token: part({ alg: 'HS256' }) + '.' + b64u('[1,2,3]') + '.c2ln' },
    { name: 'bad signature characters', token: part({ alg: 'HS256' }) + '.' + part({ sub: 'x' }) + '.ab+c' },
    { name: 'bearer prefix', token: 'Bearer ' + hs256, key: HS_SECRET },
    { name: 'split over lines', token: '  ' + hs256.slice(0, 40) + '\n' + hs256.slice(40, 120) + '\r\n\t' + hs256.slice(120) + '\n', key: HS_SECRET },
    { name: 'wrong secret', token: hs256, key: 'wrong secret' },
    { name: 'short secret', token: jwt({ alg: 'HS256', typ: 'JWT' }, claims, SHORT_SECRET), key: SHORT_SECRET },
    { name: 'secret not base64url', token: hs256, key: 'not base64!', encoding: 'base64' },
    { name: 'hs384 valid with hex secret', token: jwt({ alg: 'HS384' }, claims, Buffer.from(HS_SECRET_HEX, 'hex')), key: HS_SECRET_HEX.replace(/(..)/g, '$1 ').trim(), encoding: 'hex' },
    { name: 'secret not hex', token: hs256, key: '0x12zz', encoding: 'hex' },
    random('tampered payload', rs256.split('.')[0] + '.' + part({ ...claims, admin: true }) + '.' + rs256.split('.')[2], pubPem(rsa)),
    rs('wrong rsa key', pubPem(rsaOther)),
    rs('ec key for rs token', pubPem(p256)),
    rs('private key', rsa.privateKey.export({ type: 'pkcs8', format: 'pem' })),
    rs('certificate', CERTIFICATE), // an EC key, which can't check an RS token
    rs('certificate with the right key', makeCertificate(rsa, { subject: [['CN', 'auth.example.com'], ['O', 'Example'], ['C', 'US']], issuer: [['CN', 'Example CA'], ['C', 'US']] }).pem),
    rs('pkcs1 public key', rsa.publicKey.export({ type: 'pkcs1', format: 'pem' })),
    rs('not a pem key', 'just some text'),
    rs('broken pem body', '-----BEGIN PUBLIC KEY-----\nMIIB$$$\n-----END PUBLIC KEY-----'),
    rs('public key not entered', undefined),
    rs('key set picked by kid', JSON.stringify({ keys: [{ ...p256.publicKey.export({ format: 'jwk' }), kid: 'ec-1' }, { ...rsaOther.publicKey.export({ format: 'jwk' }), kid: 'rsa-0' }, { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'rsa-1' }] }, null, 2)),
    // The algorithm confusion attack: HS256 signed with the RSA public key as the secret.
    random('key confusion', jwt({ alg: 'HS256', typ: 'JWT' }, claims, pubPem(rsa)), pubPem(rsa)),
    { name: 'header key fields', token: jwt({ alg: 'HS256', typ: 'JWT', kid: '../../../../dev/null', jku: 'https://attacker.example/jwks.json', x5u: 'https://attacker.example/cert.pem', jwk: { kty: 'oct', k: 'AAAA' }, x5c: ['MIIBfake'] }, claims, HS_SECRET), key: HS_SECRET },
    { name: 'crit and b64 false', token: jwt({ alg: 'HS256', b64: false, crit: ['b64', 'exp-ext'] }, claims, HS_SECRET), key: HS_SECRET },
    { name: 'times contradict', token: jwt({ alg: 'HS256' }, { sub: 'x', iat: NOW + 2 * HOUR, nbf: NOW + 3 * DAY, exp: NOW + HOUR }, HS_SECRET) },
    { name: 'very long lifetime', token: jwt({ alg: 'HS256' }, { sub: 'x', iat: NOW - HOUR, exp: NOW + 3 * 365 * DAY }, HS_SECRET) },
    { name: 'readable secrets', token: jwt({ alg: 'HS256' }, { sub: 'x', exp: NOW + HOUR, Password: 'hunter2', billing: { card: '4111 1111 1111 1111' } }, HS_SECRET) },
    random('weak rsa key', jwt({ alg: 'RS256', typ: 'JWT' }, claims, rsaWeak.privateKey), pubPem(rsaWeak)),
    random('ec key on the wrong curve', jwt({ alg: 'ES256', typ: 'JWT' }, claims, p256.privateKey), pubPem(p384)),
    random('eddsa valid', jwt({ alg: 'EdDSA', typ: 'JWT' }, claims, ed25519.privateKey), pubPem(ed25519)),
    random('eddsa with a jwk', jwt({ alg: 'EdDSA', typ: 'JWT' }, claims, ed25519.privateKey), JSON.stringify(ed25519.publicKey.export({ format: 'jwk' }))),
    random('ed448 key', jwt({ alg: 'EdDSA', typ: 'JWT' }, claims, ed448.privateKey), pubPem(ed448)),
    { name: 'unsupported alg', token: jwt({ alg: 'ES256K' }, { sub: 'x', exp: NOW + 50 * DAY }, null) + 'c2ln', key: 'k' },
    { name: 'html in claims', token: jwt({ alg: 'HS256', typ: '<b>JWT</b>' }, { sub: '<img src=x onerror=alert(1)>', aud: '&amp; "quoted" \\ escaped', iss: 'a\u2028b', nested: { list: [1, -2.5e3, true, null, 'x'] }, exp: NOW + 10 }, HS_SECRET), key: HS_SECRET },
    { name: 'large numbers', token: rawToken('{"alg":"HS256"}', '{"sub":"x","id":12345678901234567890,"exp":99999999999999999999,"ratio":1.50,"big":2E+3,"tiny":-0.000001e-1}', HS_SECRET), key: HS_SECRET },
    { name: 'duplicate keys', token: rawToken('{"alg":"HS256","typ":"JWT","alg":"none"}', '{"sub":"x","exp":' + (NOW + HOUR) + ',"user":{"id":1,"id":2,"id":3},"exp":' + (NOW + 90 * DAY) + '}', HS_SECRET), key: HS_SECRET },
    { name: 'oidc and oauth claims', token: jwt({ alg: 'HS256', typ: 'JWT' }, { iss: 'https://login.example.com', sub: 'u-42', aud: ['app-1', 'api'], exp: NOW + 2 * HOUR, iat: NOW - HOUR, auth_time: NOW - 2 * HOUR, updated_at: NOW - 30 * DAY, email: 'ada@example.com', email_verified: true, given_name: 'Ada', amr: ['pwd', 'otp'], scope: 'openid profile  email', roles: ['admin', 'editor'], client_id: 'web-app', tenant: 'acme', features: { beta: true } }, HS_SECRET), key: HS_SECRET },
    { name: 'nested id_token', token: jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'outer', exp: NOW + HOUR, id_token: hs256, version: '1.2.3' }, HS_SECRET), key: HS_SECRET },
    { name: 'nested cty jwt', token: rawToken(JSON.stringify({ alg: 'HS256', cty: 'JWT' }), hs256, HS_SECRET), key: HS_SECRET },
    { name: 'unicode payload', token: jwt({ alg: 'HS256' }, { name: 'Zoë 日本 🚀', exp: NOW + 400 * DAY }, HS_SECRET), key: HS_SECRET },
    { name: 'whitespace only', token: '  \n\t ' }
  ];
  for (const c of cases) if (c.key === undefined) delete c.key;
  return { fixedNow: FIXED_NOW, cases };
}

/* Replace a random signature with a fixed marker everywhere it appears in a recording. */
function maskSignature(value, signature) {
  if (!signature) return value;
  return JSON.parse(JSON.stringify(value).split(signature).join('[signature]'));
}

module.exports = { FIXED_NOW, HS_SECRET, build, maskSignature, jwt, part, sign };
