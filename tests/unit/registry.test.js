'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const Registry = load('registry.js');

const REQUIRED_CLAIMS = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti',
  'name', 'given_name', 'family_name', 'email', 'email_verified', 'phone_number', 'picture', 'locale', 'zoneinfo', 'updated_at', 'nonce', 'azp', 'auth_time', 'acr', 'amr', 'at_hash', 'c_hash', 'sid',
  'scope', 'scp', 'client_id', 'cnf', 'act', 'roles', 'groups', 'entitlements'];
const REQUIRED_HEADER = ['alg', 'typ', 'cty', 'kid', 'jku', 'jwk', 'x5u', 'x5c', 'x5t', 'x5t#S256', 'crit', 'b64', 'zip', 'enc'];

test('every entry has a label, a one-line description and its source', () => {
  for (const [map, names] of [[Registry.CLAIMS, REQUIRED_CLAIMS], [Registry.HEADER, REQUIRED_HEADER]]) {
    for (const n of names) assert.ok(map[n], 'missing ' + n);
    for (const [n, e] of Object.entries(map)) {
      assert.ok(typeof e.label === 'string' && e.label.length > 1, n + ' label');
      assert.ok(typeof e.text === 'string' && e.text.length > 15 && /\.$/.test(e.text) && !e.text.includes('\n'), n + ' text');
      assert.ok(typeof e.source === 'string' && e.source.length > 5, n + ' source');
      assert.ok(e.kind === undefined || ['time', 'list', 'spaces', 'boolean'].includes(e.kind), n + ' kind');
    }
  }
  for (const [n, e] of Object.entries(Registry.CLAIMS)) assert.ok(['registered', 'oidc', 'oauth'].includes(e.group), n);
  // The registered claims are exactly RFC 7519's seven.
  assert.deepStrictEqual(Object.keys(Registry.CLAIMS).filter((n) => Registry.CLAIMS[n].group === 'registered'), ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti']);
  assert.match(Registry.CLAIMS.exp.source, /RFC 7519/);
  assert.match(Registry.CLAIMS.email.source, /OpenID Connect/);
  assert.match(Registry.HEADER.alg.source, /RFC 7515/);
  assert.match(Registry.HEADER.zip.source, /RFC 7516/);
});

test('lookups only find names the registry has, never inherited ones', () => {
  assert.strictEqual(Registry.claim('exp').label, 'Expires');
  assert.strictEqual(Registry.header('x5t#S256').label, 'Certificate thumbprint (SHA-256)');
  for (const n of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'EXP', 'Exp', 'unknown']) {
    assert.strictEqual(Registry.claim(n), null, n);
    assert.strictEqual(Registry.header(n), null, n);
  }
});

test('time claims', () => {
  assert.deepStrictEqual(Registry.TIME_CLAIMS, ['exp', 'nbf', 'iat', 'updated_at', 'auth_time', 'toe']);
});

test('groupClaims: Registered in order, then OpenID Connect, OAuth and Other in written order', () => {
  const payload = { custom: 1, email: 'a@b', sub: 'x', roles: ['a'], iss: 'i', name: 'N', exp: 1, tenant: 't', scope: 'a b' };
  const groups = Registry.groupClaims(payload);
  assert.deepStrictEqual(groups.map((g) => [g.title, g.claims.map((c) => c.name)]), [
    ['Registered', ['iss', 'sub', 'exp']],
    ['OpenID Connect', ['email', 'name']],
    ['OAuth', ['roles', 'scope']],
    ['Other', ['custom', 'tenant']]
  ]);
  assert.strictEqual(groups[3].claims[0].entry, null, 'unknown names have no description');
  assert.deepStrictEqual(Registry.groupClaims({ x: 1 }).map((g) => g.title), ['Other'], 'empty groups are left out');
  assert.deepStrictEqual(Registry.groupClaims({}), []);
  // Names are case-sensitive: "EXP" is an unknown claim.
  assert.deepStrictEqual(Registry.groupClaims({ EXP: 1, constructor: 2 }).map((g) => [g.title, g.claims.map((c) => c.name)]), [['Other', ['EXP', 'constructor']]]);
});

test('asList: scope splits on spaces; list claims show arrays as lists', () => {
  assert.deepStrictEqual(Registry.asList('scope', 'openid  profile\temail '), ['openid', 'profile', 'email']);
  assert.strictEqual(Registry.asList('scope', '   '), null);
  assert.deepStrictEqual(Registry.asList('scope', ['read', 'write']), ['read', 'write']);
  assert.deepStrictEqual(Registry.asList('roles', ['admin', 'editor']), ['admin', 'editor']);
  assert.deepStrictEqual(Registry.asList('amr', ['pwd', 'otp']), ['pwd', 'otp']);
  assert.deepStrictEqual(Registry.asList('aud', ['a', 'b']), ['a', 'b']);
  assert.deepStrictEqual(Registry.asList('groups', [1, true, null]), ['1', 'true', 'null']);
  // Not lists: a single string for a list claim, nested objects, other claims, unknown names.
  assert.strictEqual(Registry.asList('roles', 'admin'), null);
  assert.strictEqual(Registry.asList('roles', [{ id: 1 }]), null);
  assert.strictEqual(Registry.asList('name', ['a', 'b']), null);
  assert.strictEqual(Registry.asList('custom', ['a']), null);
  assert.strictEqual(Registry.asList('scp', 'a b'), null, 'scp is not space-separated by definition');
});

test('every time claim reads as a date at a fixed clock, like exp', () => {
  const Claims = load('claims.js');
  const NOW = Date.UTC(2026, 5, 1, 12, 0, 0);
  for (const name of Registry.TIME_CLAIMS) {
    assert.strictEqual(Registry.claim(name).kind, 'time', name);
    const info = Claims.timeInfo(NOW / 1000 - 7200, NOW);
    assert.strictEqual(info.utc, '2026-06-01T10:00:00Z', name);
    assert.strictEqual(info.rel, '2 hours ago', name);
  }
  assert.ok(Registry.TIME_CLAIMS.includes('auth_time') && Registry.TIME_CLAIMS.includes('updated_at'));
});
