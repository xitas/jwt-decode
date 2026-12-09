/*
 * Short, plain descriptions of known claim and header names, with the spec
 * each one comes from. Used for the tooltips in the decoded JSON and the
 * claims table. Descriptions are written for this page, not quoted.
 * Global: Registry. Pure: no DOM access, loaded in Node by the unit tests.
 *
 * Each entry: { label, text, source, group?, kind? }.
 * group (claims only): "registered", "oidc" or "oauth".
 * kind: "time" (seconds since 1970), "list" (an array, or one value),
 * "spaces" (a space-separated list in one string) or "boolean".
 */
var Registry = (function () {
  'use strict';

  const JWT = 'RFC 7519 (JSON Web Token)';
  const OIDC = 'OpenID Connect Core 1.0';
  const OIDC_LOGOUT = 'OpenID Connect Back-Channel and Front-Channel Logout 1.0';
  const JWS = 'RFC 7515 (JSON Web Signature)';
  const JWE = 'RFC 7516 (JSON Web Encryption)';
  const JWA = 'RFC 7518 (JSON Web Algorithms)';

  const r = (label, text, source, kind) => ({ group: 'registered', label, text, source, kind });
  const o = (label, text, source, kind) => ({ group: 'oidc', label, text, source: source || OIDC, kind });
  const a = (label, text, source, kind) => ({ group: 'oauth', label, text, source, kind });

  /* Claims in the payload. The registered ones are listed in the order the claims table shows them. */
  const CLAIMS = {
    iss: r('Issuer', 'Who created and signed the token, usually a URL of the identity provider.', JWT),
    sub: r('Subject', 'Who or what the token is about, often a user ID. Unique within the issuer.', JWT),
    aud: r('Audience', 'Who the token is meant for. A recipient should reject a token that doesn\'t name it.', JWT, 'list'),
    exp: r('Expires', 'When the token stops being valid.', JWT, 'time'),
    nbf: r('Not valid before', 'When the token starts being valid.', JWT, 'time'),
    iat: r('Issued at', 'When the token was created.', JWT, 'time'),
    jti: r('Token ID', 'A unique ID for this token, which lets a recipient spot a token used twice.', JWT),

    name: o('Full name', 'The person\'s full name, ready to display.'),
    given_name: o('Given name', 'The person\'s given or first name.'),
    family_name: o('Family name', 'The person\'s surname or last name.'),
    middle_name: o('Middle name', 'The person\'s middle name.'),
    nickname: o('Nickname', 'A casual name the person goes by.'),
    preferred_username: o('Preferred username', 'The short name the person likes to be called, such as a handle. Not guaranteed unique.'),
    profile: o('Profile page', 'The address of the person\'s profile page.'),
    picture: o('Picture', 'The address of a picture of the person.'),
    website: o('Website', 'The address of the person\'s web page or blog.'),
    email: o('Email', 'The person\'s email address.'),
    email_verified: o('Email verified', 'Whether the identity provider has confirmed the person controls this email address.', OIDC, 'boolean'),
    gender: o('Gender', 'The person\'s gender, as they gave it.'),
    birthdate: o('Birth date', 'The person\'s date of birth, as YYYY-MM-DD or only the year.'),
    zoneinfo: o('Time zone', 'The person\'s time zone, such as Europe/Paris.'),
    locale: o('Locale', 'The person\'s language and region, such as en-US.'),
    phone_number: o('Phone number', 'The person\'s phone number.'),
    phone_number_verified: o('Phone verified', 'Whether the identity provider has confirmed the person controls this phone number.', OIDC, 'boolean'),
    address: o('Address', 'The person\'s postal address, as an object with parts such as street and country.'),
    updated_at: o('Updated at', 'When the person\'s profile was last changed.', OIDC, 'time'),
    nonce: o('Nonce', 'A random value from the login request, which the app checks to stop a login response being replayed.'),
    auth_time: o('Signed in at', 'When the person last actively signed in.', OIDC, 'time'),
    acr: o('Sign-in level', 'How strongly the person was authenticated, as a level the app and provider agree on.'),
    amr: o('Sign-in methods', 'How the person signed in, such as pwd for a password or otp for a one-time code.', OIDC, 'list'),
    azp: o('Authorized party', 'The client the token was issued to, when that differs from the audience.'),
    at_hash: o('Access token hash', 'Half of a hash of the access token issued with this ID token, so the two can be tied together.'),
    c_hash: o('Code hash', 'Half of a hash of the authorization code issued with this ID token.'),
    s_hash: o('State hash', 'Half of a hash of the state value from the login request.', 'Financial-grade API (FAPI) 1.0'),
    sid: o('Session ID', 'The identity provider\'s ID for the sign-in session, used to sign the person out everywhere.', OIDC_LOGOUT),
    sub_jwk: o('Subject key', 'The public key of a self-issued identity, which signed the token itself.', 'OpenID Connect Self-Issued OP'),

    scope: a('Scope', 'The permissions this token grants, as a space-separated list.', 'RFC 8693 (OAuth Token Exchange)', 'spaces'),
    scp: a('Scopes', 'The permissions this token grants. Used by some providers, such as Microsoft and Okta, instead of scope.', 'Common use, not registered', 'list'),
    client_id: a('Client', 'The OAuth client the token was issued to.', 'RFC 8693 (OAuth Token Exchange)'),
    cnf: a('Confirmation', 'Proof-of-possession: the key (or its thumbprint) the holder must prove it has, so a stolen token alone is not enough.', 'RFC 7800 (Proof-of-Possession Key Semantics)'),
    act: a('Actor', 'Who is acting on behalf of the subject, when one party uses a token for another.', 'RFC 8693 (OAuth Token Exchange)'),
    may_act: a('May act', 'Who is allowed to act on behalf of the subject.', 'RFC 8693 (OAuth Token Exchange)'),
    roles: a('Roles', 'The roles the subject has, used to decide what they may do.', 'RFC 9068 (JWT Access Tokens), from SCIM (RFC 7643)', 'list'),
    groups: a('Groups', 'The groups the subject belongs to.', 'RFC 9068 (JWT Access Tokens), from SCIM (RFC 7643)', 'list'),
    entitlements: a('Entitlements', 'Things the subject is entitled to, such as licences or products.', 'RFC 9068 (JWT Access Tokens), from SCIM (RFC 7643)', 'list'),
    authorization_details: a('Authorization details', 'Detailed, structured permissions, beyond what scope can say.', 'RFC 9396 (Rich Authorization Requests)'),
    events: a('Events', 'The security events this token reports, such as a sign-out, keyed by event type.', 'RFC 8417 (Security Event Token)'),
    toe: a('Time of event', 'When the reported security event happened.', 'RFC 8417 (Security Event Token)', 'time'),
    txn: a('Transaction', 'An ID that ties together tokens and events from one transaction.', 'RFC 8417 (Security Event Token)'),
    htm: a('HTTP method', 'In a DPoP proof: the HTTP method of the request it was made for.', 'RFC 9449 (DPoP)'),
    htu: a('HTTP address', 'In a DPoP proof: the address of the request it was made for.', 'RFC 9449 (DPoP)'),
    ath: a('Access token hash', 'In a DPoP proof: a hash of the access token sent with it.', 'RFC 9449 (DPoP)')
  };

  const h = (label, text, source) => ({ label, text, source });

  /* Fields in the header, of signed (JWS) and encrypted (JWE) tokens. */
  const HEADER = {
    alg: h('Algorithm', 'How the token is signed, or for an encrypted token, how its key is protected. "none" means not signed at all.', JWS),
    typ: h('Type', 'What kind of object this is, usually JWT.', JWS),
    cty: h('Content type', 'What the payload holds. "JWT" means the payload is itself another token.', JWS),
    kid: h('Key ID', 'Which key the issuer used, so the recipient can pick the matching one from its own keys.', JWS),
    jku: h('Key set address', 'An address of a set of public keys. The token chose it, so it must not be trusted on its own.', JWS),
    jwk: h('Embedded key', 'A public key carried inside the token. Anyone can embed a key, so it proves nothing on its own.', JWS),
    x5u: h('Certificate address', 'An address of an X.509 certificate chain. The token chose it, so it must not be trusted on its own.', JWS),
    x5c: h('Certificate chain', 'An X.509 certificate chain carried inside the token. It must be checked against a trusted certificate.', JWS),
    x5t: h('Certificate thumbprint', 'A SHA-1 thumbprint of the certificate that holds the key.', JWS),
    'x5t#S256': h('Certificate thumbprint (SHA-256)', 'A SHA-256 thumbprint of the certificate that holds the key.', JWS),
    crit: h('Critical fields', 'Header fields a recipient must understand, or else reject the token.', JWS),
    b64: h('Base64 payload', 'false means the payload is signed as raw bytes, not Base64URL text.', 'RFC 7797 (Unencoded Payload Option)'),
    enc: h('Content encryption', 'For an encrypted token: the algorithm that encrypts the contents, such as A256GCM.', JWE),
    zip: h('Compression', 'For an encrypted token: the contents were compressed before encryption, with DEF for DEFLATE.', JWE),
    epk: h('Ephemeral key', 'For an encrypted token using ECDH: the sender\'s one-time public key.', JWA),
    apu: h('Sender info', 'For an encrypted token using ECDH: information about the sender, mixed into the key.', JWA),
    apv: h('Recipient info', 'For an encrypted token using ECDH: information about the recipient, mixed into the key.', JWA),
    iv: h('Key wrap IV', 'For an encrypted token using AES-GCM key wrapping: the initialization vector.', JWA),
    tag: h('Key wrap tag', 'For an encrypted token using AES-GCM key wrapping: the authentication tag.', JWA),
    p2s: h('Password salt', 'For an encrypted token protected by a password: the salt.', JWA),
    p2c: h('Password iterations', 'For an encrypted token protected by a password: how many times the password is hashed.', JWA)
  };

  const GROUPS = [['registered', 'Registered'], ['oidc', 'OpenID Connect'], ['oauth', 'OAuth'], ['other', 'Other']];
  const has = (map, name) => Object.prototype.hasOwnProperty.call(map, name);

  const claim = (name) => (has(CLAIMS, name) ? CLAIMS[name] : null);
  const header = (name) => (has(HEADER, name) ? HEADER[name] : null);

  /*
   * The payload's claims in the claims table's groups:
   * [{ group, title, claims: [{ name, entry }] }], leaving out empty groups.
   * Registered claims come in their usual order; the rest in written order.
   */
  function groupClaims(payload) {
    const names = Object.keys(payload);
    const out = GROUPS.map(([group, title]) => ({ group, title, claims: [] }));
    const byGroup = Object.fromEntries(out.map((g) => [g.group, g]));
    const registered = Object.keys(CLAIMS).filter((n) => CLAIMS[n].group === 'registered');
    for (const n of registered) if (names.includes(n)) byGroup.registered.claims.push({ name: n, entry: CLAIMS[n] });
    for (const n of names) {
      const entry = claim(n);
      if (entry && entry.group === 'registered') continue;
      byGroup[entry ? entry.group : 'other'].claims.push({ name: n, entry });
    }
    return out.filter((g) => g.claims.length);
  }

  /*
   * A claim value as a list of strings, or null if it isn't shown as a list:
   * a space-separated string for "spaces" claims such as scope, and any
   * array of plain values for "list" claims such as roles.
   */
  function asList(name, value) {
    const entry = claim(name);
    if (!entry) return null;
    if (entry.kind === 'spaces' && typeof value === 'string') {
      const items = value.split(/\s+/).filter(Boolean);
      return items.length ? items : null;
    }
    if (Array.isArray(value) && (entry.kind === 'list' || entry.kind === 'spaces') && value.every((v) => v === null || typeof v !== 'object')) {
      return value.map(String);
    }
    return null;
  }

  /*
   * Tooltips for the known top-level keys from JsonText.layout, for
   * Highlight.json: a Map from each key's offset to { id, text }. kind is
   * "header" or "claim"; ids start with prefix and are unique per call.
   */
  function tooltips(keys, kind, prefix) {
    const lookup = kind === 'header' ? header : claim;
    const tips = new Map();
    keys.filter((k) => k.depth === 1).forEach((k, i) => {
      const e = lookup(k.name);
      if (e) tips.set(k.start, { id: prefix + i, text: e.label + ': ' + e.text + ' Source: ' + e.source + '.' });
    });
    return tips;
  }

  /* Names of the claims that are times, such as exp and auth_time. */
  const TIME_CLAIMS = Object.keys(CLAIMS).filter((n) => CLAIMS[n].kind === 'time');

  return { CLAIMS, HEADER, GROUPS, TIME_CLAIMS, claim, header, groupClaims, asList, tooltips };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Registry;
