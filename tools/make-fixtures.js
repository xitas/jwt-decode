#!/usr/bin/env node
/*
 * Generates tests/fixtures/cases.json: sample tokens and keys used by the
 * unit and browser tests. Run once and commit the output. Keys and signatures
 * are random, so re-running changes every token; only do that on purpose.
 *
 * All times are relative to FIXED_NOW, the moment the browser tests freeze
 * the page clock at, so "expires in ..." wording never changes between runs.
 *
 * The certificate case needs the openssl command line tool.
 *
 * Usage: node tools/make-fixtures.js
 */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const FIXED_NOW = Date.UTC(2026, 5, 1, 12, 0, 0); // 2026-06-01T12:00:00Z
const NOW = Math.floor(FIXED_NOW / 1000);
const HOUR = 3600;
const DAY = 86400;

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
  throw new Error('unknown alg ' + alg);
}

function jwt(header, payload, key) {
  const input = part(header) + '.' + part(payload);
  if (!key) return input + '.';
  return input + '.' + b64u(sign(header.alg, input, key));
}

const pubPem = (k) => k.publicKey.export({ type: 'spki', format: 'pem' });

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsaOther = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const p521 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-521' });

function makeCertificate() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jwt-fixtures-'));
  const keyFile = path.join(dir, 'key.pem');
  const certFile = path.join(dir, 'cert.pem');
  fs.writeFileSync(keyFile, p256.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  execFileSync('openssl', ['req', '-new', '-x509', '-key', keyFile, '-out', certFile,
    '-days', '3650', '-subj', '/CN=jwt-decode test'], { stdio: 'ignore' });
  const cert = fs.readFileSync(certFile, 'utf8');
  fs.rmSync(dir, { recursive: true, force: true });
  return cert;
}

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

const HS_SECRET = 'correct horse battery staple';
const HS_SECRET_B64 = b64u(crypto.createHash('sha256').update('raw secret bytes').digest());

const hs256 = jwt({ alg: 'HS256', typ: 'JWT' }, claims, HS_SECRET);
const rs256 = jwt({ alg: 'RS256', typ: 'JWT', kid: 'rsa-1' }, claims, rsa.privateKey);

const cases = [
  { name: 'hs256 valid', token: hs256, key: HS_SECRET },
  { name: 'hs512 valid with base64url secret', token: jwt({ alg: 'HS512', typ: 'JWT' }, claims, Buffer.from(HS_SECRET_B64, 'base64url')), key: HS_SECRET_B64, b64: true },
  { name: 'rs256 valid', token: rs256, key: pubPem(rsa) },
  { name: 'ps384 valid', token: jwt({ alg: 'PS384', typ: 'JWT' }, claims, rsa.privateKey), key: pubPem(rsa) },
  { name: 'es256 valid', token: jwt({ alg: 'ES256', typ: 'JWT' }, claims, p256.privateKey), key: pubPem(p256) },
  { name: 'es512 valid', token: jwt({ alg: 'ES512', typ: 'JWT' }, claims, p521.privateKey), key: pubPem(p521) },
  { name: 'expired', token: jwt({ alg: 'HS256', typ: 'JWT' }, { ...claims, iat: NOW - 3 * DAY, nbf: NOW - 3 * DAY, exp: NOW - 2 * DAY }, HS_SECRET), key: HS_SECRET },
  { name: 'not yet active', token: jwt({ alg: 'HS256', typ: 'JWT' }, { ...claims, nbf: NOW + 5 * DAY, exp: NOW + 40 * DAY }, HS_SECRET), key: HS_SECRET },
  { name: 'alg none', token: jwt({ alg: 'none', typ: 'JWT' }, claims, null), key: 'anything' },
  { name: 'times in milliseconds', token: jwt({ alg: 'HS256' }, { ...claims, iat: (NOW - HOUR) * 1000, nbf: (NOW - HOUR) * 1000, exp: (NOW + 3 * DAY) * 1000 }, HS_SECRET), key: HS_SECRET },
  { name: 'missing exp', token: jwt({ alg: 'HS256' }, { sub: 'user_1234', iat: NOW - 400 * DAY }, HS_SECRET), key: '' },
  { name: 'exp is a string', token: jwt({ alg: 'HS256' }, { sub: 'x', exp: String(NOW + HOUR) }, HS_SECRET) },
  { name: 'no alg in header', token: jwt({ typ: 'JWT' }, { sub: 'x', exp: NOW + 90 }, null) + 'c2ln' },
  { name: 'jwe five parts', token: 'eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ' },
  { name: 'two parts', token: part({ alg: 'HS256' }) + '.' + part({ sub: 'x' }) },
  { name: 'bad base64url', token: 'eyJhbGciOiJIUzI1NiJ9!.' + part({ sub: 'x' }) + '.c2ln' },
  { name: 'invalid json', token: b64u('{"alg": "HS256",}') + '.' + part({ sub: 'x' }) + '.c2ln' },
  { name: 'payload is an array', token: part({ alg: 'HS256' }) + '.' + b64u('[1,2,3]') + '.c2ln' },
  { name: 'bad signature characters', token: part({ alg: 'HS256' }) + '.' + part({ sub: 'x' }) + '.ab+c' },
  { name: 'bearer prefix', token: 'Bearer ' + hs256, key: HS_SECRET },
  { name: 'split over lines', token: '  ' + hs256.slice(0, 40) + '\n' + hs256.slice(40, 120) + '\r\n\t' + hs256.slice(120) + '\n', key: HS_SECRET },
  { name: 'wrong secret', token: hs256, key: 'wrong secret' },
  { name: 'secret not base64url', token: hs256, key: 'not base64!', b64: true },
  { name: 'tampered payload', token: rs256.split('.')[0] + '.' + part({ ...claims, admin: true }) + '.' + rs256.split('.')[2], key: pubPem(rsa) },
  { name: 'wrong rsa key', token: rs256, key: pubPem(rsaOther) },
  { name: 'ec key for rs token', token: rs256, key: pubPem(p256) },
  { name: 'private key', token: rs256, key: rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }) },
  { name: 'certificate', token: rs256, key: makeCertificate() },
  { name: 'pkcs1 public key', token: rs256, key: rsa.publicKey.export({ type: 'pkcs1', format: 'pem' }) },
  { name: 'not a pem key', token: rs256, key: 'just some text' },
  { name: 'broken pem body', token: rs256, key: '-----BEGIN PUBLIC KEY-----\nMIIB$$$\n-----END PUBLIC KEY-----' },
  { name: 'public key not entered', token: rs256 },
  { name: 'unsupported alg', token: jwt({ alg: 'EdDSA' }, { sub: 'x', exp: NOW + 50 * DAY }, null) + 'c2ln', key: 'k' },
  { name: 'html in claims', token: jwt({ alg: 'HS256', typ: '<b>JWT</b>' }, { sub: '<img src=x onerror=alert(1)>', aud: '&amp; "quoted" \\ escaped', iss: 'a b', nested: { list: [1, -2.5e3, true, null, 'x'] }, exp: NOW + 10 }, HS_SECRET), key: HS_SECRET },
  { name: 'unicode payload', token: jwt({ alg: 'HS256' }, { name: 'Zoë 日本 🚀', exp: NOW + 400 * DAY }, HS_SECRET), key: HS_SECRET },
  { name: 'whitespace only', token: '  \n\t ' }
];

const out = { fixedNow: FIXED_NOW, cases };
const file = path.join(__dirname, '..', 'tests', 'fixtures', 'cases.json');
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(out, null, 2) + '\n');
console.log('Wrote ' + cases.length + ' cases to ' + path.relative(process.cwd(), file));
