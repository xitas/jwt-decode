/*
 * The page UI: reads the inputs, shows the results and wires up the buttons.
 * All decoding, checks and signature work is done by the other scripts.
 * No global. Needs: B64, Jwt, JsonText, Registry, Encode, Claims, Keys, Checks, Highlight, Verify, PwaView.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const UserError = B64.UserError;
  const isNum = Claims.isNum;

  const el = {
    token: $('token'), parts: $('parts'), partsOf: $('partsOf'), status: $('status'), findings: $('findings'),
    btnSample: $('btnSample'), sampleMenu: $('sampleMenu'), btnClear: $('btnClear'),
    headerOut: $('headerOut').querySelector('code'), payloadOut: $('payloadOut').querySelector('code'), sigOut: $('sigOut').querySelector('code'),
    sigMeta: $('sigMeta'), claimsPane: $('claimsPane'), claims: $('claims'),
    copyHeader: $('copyHeader'), copyPayload: $('copyPayload'), openPayload: $('openPayload'), crumbs: $('crumbs'),
    key: $('key'), keyLabel: $('keyLabel'), keyHint: $('keyHint'), encoding: $('secretEncoding'), encodingRow: $('encodingRow'),
    verifyAlg: $('verifyAlg'), verifyResult: $('verifyResult'), keyDetails: $('keyDetails'),
    skew: $('skew'), checkAt: $('checkAt'), checkNow: $('checkNow')
  };

  /*
   * The time every check uses: Check at if set, otherwise now, and the allowed
   * clock difference in seconds. Neither is saved anywhere.
   */
  const checkAtTime = () => (el.checkAt.value ? new Date(el.checkAt.value).getTime() : NaN);
  const checkTime = () => { const t = checkAtTime(); return isNaN(t) ? Date.now() : t; };
  const skew = () => Number(el.skew.value) || 0;
  const timeInfo = (seconds) => Claims.timeInfo(seconds, checkTime());
  const timeStatus = (payload) => Claims.timeStatus(payload, checkTime(), skew());

  /* ---------- Rendering ---------- */
  function placeholder(node, text) {
    node.innerHTML = '';
    const span = document.createElement('span');
    span.className = 'placeholder';
    span.textContent = text;
    node.appendChild(span);
  }

  /* alerts: findings too important to miss, shown under the message. */
  function setStatus(state, pill, text, alerts) {
    el.status.dataset.state = state;
    el.status.innerHTML = '<span class="pill"></span><span class="msg"></span>';
    el.status.querySelector('.pill').textContent = pill;
    el.status.querySelector('.msg').textContent = text;
    (alerts || []).forEach((f) => {
      const a = document.createElement('span');
      a.className = 'alert';
      a.textContent = f.text;
      el.status.appendChild(a);
    });
    if (alerts && alerts.length) el.status.dataset.alert = 'true';
    else delete el.status.dataset.alert;
  }

  /* Shows or hides the coloured parts, labelled with the open token's name ("Parts of: id_token"). */
  function showParts(visible) {
    el.parts.hidden = el.partsOf.hidden = !visible;
    el.partsOf.textContent = 'Parts of: ' + (stack.length ? stack[stack.length - 1].label : 'pasted token');
  }

  /*
   * The three parts differ by color and by underline style (see the legend).
   * A hidden label before each part names it for screen readers.
   */
  function renderParts(parts) {
    fillParts(el.parts, parts);
    showParts(true);
  }

  function fillParts(node, parts) {
    node.innerHTML = '';
    const cls = ['h', 'p', 'g'];
    const names = ['Header: ', 'Payload: ', 'Signature: '];
    parts.forEach((p, i) => {
      const name = document.createElement('span');
      name.className = 'sr-only';
      name.textContent = names[i];
      node.appendChild(name);
      const span = document.createElement('span');
      span.className = cls[i];
      span.textContent = p;
      node.appendChild(span);
      if (i < 2) {
        const dot = document.createElement('span');
        dot.className = 'dot';
        dot.textContent = '.';
        node.appendChild(dot);
      }
    });
  }

  /*
   * The claims table: every claim, grouped as Registered, OpenID Connect,
   * OAuth and Other (see Registry.groupClaims). Known claims show their
   * description; time claims are dates checked at the clock settings; list
   * claims such as scope and roles are lists. raw holds each top-level value
   * as written in the token (JsonText.topLevel), so numbers show every digit.
   */
  function renderClaims(payload, raw) {
    el.claims.innerHTML = '';
    const groups = Registry.groupClaims(payload);
    for (const g of groups) {
      const h = document.createElement('h3');
      h.className = 'claims-group';
      h.textContent = g.title;
      const dl = document.createElement('dl');
      dl.className = 'claims';
      for (const { name, entry } of g.claims) dl.append(...claimRow(name, entry, payload, raw));
      el.claims.append(h, dl);
    }
    el.claimsPane.hidden = groups.length === 0;
  }

  function claimRow(key, entry, payload, raw) {
    const v = payload[key];
    const dt = document.createElement('dt');
    if (entry) dt.textContent = entry.label;
    const code = document.createElement('code');
    code.textContent = key;
    dt.appendChild(code);

    const dd = document.createElement('dd');
    const isTime = entry && entry.kind === 'time';
    const list = Registry.asList(key, v);
    if (isTime && isNum(v) && timeInfo(v)) {
      const info = timeInfo(v);
      dd.appendChild(document.createTextNode(info.local));
      if (key === 'exp' || key === 'nbf') {
        const st = timeStatus(payload);
        if (key === 'exp' && st === 'expired') dd.appendChild(tag('Expired', 'bad'));
        else if (key === 'nbf' && st === 'notyet') dd.appendChild(tag('Not active yet', 'wait'));
      }
      const sub = document.createElement('span');
      sub.className = 'sub';
      sub.textContent = info.utc + ' · ' + info.rel;
      dd.appendChild(sub);
    } else if (list) {
      const ul = document.createElement('ul');
      ul.className = 'claim-list';
      for (const item of list) {
        const li = document.createElement('li');
        li.textContent = item;
        ul.appendChild(li);
      }
      dd.appendChild(ul);
    } else if (typeof v === 'number' && raw[key] !== undefined) {
      dd.textContent = raw[key];
      if (isTime && Claims.tooLarge(v)) dd.appendChild(tag('Too large to be exact', 'bad'));
    } else {
      dd.textContent = Array.isArray(v) ? v.join(', ') : (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
    }
    // A claim holding a token can be opened in place, up to the depth limit.
    if (Jwt.looksLikeToken(v) && Jwt.canOpenAt(stack.length)) {
      const open = document.createElement('button');
      open.type = 'button';
      open.className = 'small open-nested';
      open.textContent = 'Decode this token';
      open.setAttribute('aria-label', 'Decode the token in ' + key);
      open.addEventListener('click', () => openNested(key, v.trim()));
      dd.appendChild(open);
    }
    if (entry) {
      const about = document.createElement('span');
      about.className = 'about';
      about.textContent = entry.text;
      dd.appendChild(about);
    }
    return [dt, dd];
  }

  function tag(text, kind) {
    const s = document.createElement('span');
    s.className = 'tag ' + (kind || '');
    s.textContent = text;
    return s;
  }

  const LEVEL_NAMES = { high: 'High', medium: 'Medium', info: 'Info' };

  /* The Security checks list: each finding with its level as a word, or a note when there is nothing to show. */
  function renderFindings(list, emptyText, target) {
    const box = target || el.findings;
    box.innerHTML = '';
    if (!list.length) {
      const li = document.createElement('li');
      li.className = 'empty';
      li.textContent = emptyText;
      box.appendChild(li);
      return;
    }
    list.forEach((f) => {
      const li = document.createElement('li');
      li.dataset.level = f.level;
      const level = document.createElement('span');
      level.className = 'level';
      level.textContent = LEVEL_NAMES[f.level];
      const text = document.createElement('span');
      text.className = 'text';
      text.textContent = f.text;
      li.append(level, text);
      box.appendChild(li);
    });
  }

  /* Run every check on the current token and show the results. */
  function runChecks() {
    if (!cur) return;
    cur.findings = Checks.findings(cur, { key: el.key.value, keyEncoding: el.encoding.value, now: checkTime(), skew: skew() });
    renderFindings(cur.findings, 'No problems found.');
  }

  /* What the status says about the signature, by the result of the last check (see verify). */
  const SIG_TEXT = {
    unchecked: 'The signature is not checked unless you enter a key.',
    ok: 'The signature is verified with this key.',
    bad: 'The signature does not match this key.',
    failed: 'The signature could not be checked with this key.',
    none: 'This token has no signature.',
    unsupported: "Its signature can't be checked here.",
    refused: "Its signature can't be verified safely."
  };

  /*
   * The time state comes first (expired and not yet active keep their warning
   * pill); otherwise the pill says whether the signature was verified.
   */
  function renderStatus(d) {
    // An encrypted token: its contents, and so its times and signature, can't be read.
    if (d.jwe) { setStatus('jwe', 'Encrypted', JWE_TEXT, (d.findings || []).filter((f) => f.status)); return; }
    const st = timeStatus(d.payload);
    const p = d.payload;
    // Say when a token is checked at another moment than now.
    const at = isNaN(checkAtTime()) ? '' : 'Checked at ' + new Date(checkAtTime()).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) + ': ';
    const sig = SIG_TEXT[sigState];
    const alerts = (d.findings || []).filter((f) => f.status);
    if (st === 'expired') {
      const info = timeInfo(p.exp);
      setStatus('warn', 'Expired', at + 'This token expired ' + (info ? info.rel + ' (' + info.local + ')' : '') + '. ' + sig, alerts);
    } else if (st === 'notyet') {
      const info = timeInfo(p.nbf);
      setStatus('warn', 'Not active yet', at + 'This token becomes valid ' + (info ? info.rel + ' (' + info.local + ')' : '') + '. ' + sig, alerts);
    } else {
      const base = at + (isNum(p.exp) && timeInfo(p.exp) ? 'The token is well formed and expires ' + timeInfo(p.exp).rel + '.' : 'The token is well formed.');
      // A verified signature means nothing if anyone could have made it.
      const unsafe = sigState === 'ok' && (d.findings || []).some((f) => f.unsafeVerify);
      if (unsafe) setStatus('unsafe', 'Verified, but unsafe', base + ' The signature matches this key, but anyone could have made it: see Security checks.', alerts);
      else if (sigState === 'ok') setStatus('verified', 'Verified', base + ' ' + sig, alerts);
      else if (sigState === 'bad') setStatus('bad', 'Signature invalid', base + ' ' + sig, alerts);
      else setStatus('ok', 'Decoded', base + ' ' + sig, alerts);
    }
  }

  /* ---------- State ---------- */
  let cur = null;      // last successfully decoded token
  let sigState = 'unchecked'; // result of the last signature check, a key of SIG_TEXT
  let headerText = '';
  let payloadText = '';

  /*
   * Show the token in the box. Any unexpected failure while showing it resets
   * the whole display to the error state, so the previous token's status and
   * results can never stay on screen.
   */
  function update() {
    try {
      const d = Jwt.decode(openText());
      if (d.empty) showEmpty();
      else if (d.error) showError(d.error);
      else if (d.jwe) showJwe(d);
      else showToken(d);
    } catch (e) {
      showError('This token could not be read.');
    }
  }

  function showEmpty() {
    cur = null;
    showParts(false);
    renderFindings([], 'Decode a token to run the checks.');
    setStatus('empty', 'Ready', 'Paste a token on the left to begin.');
    placeholder(el.headerOut, 'The decoded header appears here.');
    placeholder(el.payloadOut, 'The decoded payload appears here.');
    placeholder(el.sigOut, 'The signature appears here.');
    el.sigMeta.textContent = '';
    el.claimsPane.hidden = true;
    headerText = payloadText = '';
    updateKeyUi();
    verify();
  }

  function showError(message) {
    cur = null;
    showParts(false);
    renderFindings([], 'Fix the token to run the checks.');
    setStatus('invalid', 'Invalid', message);
    placeholder(el.headerOut, 'Fix the token to see the header.');
    placeholder(el.payloadOut, 'Fix the token to see the payload.');
    placeholder(el.sigOut, '');
    el.sigMeta.textContent = '';
    el.claimsPane.hidden = true;
    headerText = payloadText = '';
    updateKeyUi();
    verify();
  }

  const JWE_TEXT = "This token is encrypted. Its contents can't be read without the recipient's private key, and this page never asks for one.";

  /*
   * An encrypted token (JWE): its protected header, with descriptions, and
   * the size of each encrypted part. Nothing else can be read, and no key is
   * asked for.
   */
  function showJwe(d) {
    cur = d;
    const header = JsonText.layout(JsonText.parse(d.json.header));
    headerText = header.text;
    payloadText = '';
    el.headerOut.innerHTML = Highlight.json(header.text, header.marks, Registry.tooltips(header.keys, 'header', 'tip-h-'));
    el.payloadOut.textContent = Jwt.jweSizesText(d.sizes);
    el.openPayload.hidden = true;
    placeholder(el.sigOut, 'An encrypted token has no signature here.');
    el.sigMeta.textContent = '';
    showParts(false);
    el.claimsPane.hidden = true;
    runChecks();
    sigState = 'unchecked';
    renderStatus(d);
    updateKeyUi();
    verify();
  }

  function showToken(d) {
    cur = d;
    // Show the JSON as written in the token, so every number keeps its digits
    // and repeated keys are shown (and marked) rather than silently dropped.
    const payloadTree = JsonText.parse(d.json.payload);
    d.raw = JsonText.topLevel(payloadTree);
    const header = JsonText.layout(JsonText.parse(d.json.header));
    const payload = JsonText.layout(payloadTree);
    headerText = header.text;
    payloadText = d.innerToken || payload.text;
    el.headerOut.innerHTML = Highlight.json(header.text, header.marks, Registry.tooltips(header.keys, 'header', 'tip-h-'));
    if (d.innerToken) el.payloadOut.textContent = d.innerToken; // cty "JWT": the payload is another token
    else el.payloadOut.innerHTML = Highlight.json(payload.text, payload.marks, Registry.tooltips(payload.keys, 'claim', 'tip-p-'));
    el.openPayload.hidden = !(d.innerToken && Jwt.canOpenAt(stack.length));

    if (d.parts[2]) {
      el.sigOut.textContent = d.parts[2];
      el.sigMeta.textContent = B64.toBytes(d.parts[2]).length + ' bytes';
    } else {
      placeholder(el.sigOut, 'This token has no signature.');
      el.sigMeta.textContent = 'empty';
    }

    renderParts(d.parts);
    renderClaims(d.payload, d.raw);
    runChecks();
    sigState = 'unchecked'; // until verify() below has checked this token
    renderStatus(d);
    updateKeyUi();
    verify();
  }

  /* Show every time-based result again: as time passes, or when the time settings change. */
  function refreshTimes() {
    if (!cur) return;
    renderClaims(cur.payload, cur.raw);
    runChecks();
    renderStatus(cur);
  }
  setInterval(refreshTimes, 30000);

  /* ---------- Signature check ---------- */
  /* Messages shown instead of a key box, for tokens whose signature cannot be checked here. */
  const NO_KEY = {
    encrypted: 'This token is encrypted, so it has no signature to check here.',
    none: 'This token has no signature.',
    unsupported: "Signature checks aren't available for this algorithm here."
  };

  /* With no token yet the box asks for a secret, the most common case. */
  const keyKind = () => (cur ? (cur.jwe ? 'encrypted' : Keys.kind(cur.header.alg)) : 'secret');

  function updateKeyUi() {
    const alg = cur && typeof cur.header.alg === 'string' ? cur.header.alg : '';
    el.verifyAlg.textContent = alg ? 'alg: ' + alg : '';
    const kind = keyKind();
    const isHmac = kind === 'secret';
    el.keyLabel.hidden = el.key.hidden = el.keyHint.hidden = kind in NO_KEY;
    el.keyLabel.textContent = isHmac ? 'Secret' : 'Public key (PEM or JWK)';
    el.key.placeholder = isHmac ? 'Enter the secret used to sign the token' : '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----';
    el.encodingRow.hidden = !(cur && isHmac);
    el.keyHint.textContent = isHmac
      ? 'As text, the secret is used exactly as typed, including spaces. An oct JWK works too.'
      : 'Paste the public key, never the private key: a PEM public key or certificate, a JWK, or a key set (JWKS).';
  }

  function setVerify(state, text) {
    el.verifyResult.dataset.state = state;
    el.verifyResult.textContent = text;
  }

  /* Only the latest check may show its result, in case an older one finishes later. */
  let verifyRun = 0;
  /* Show a check's result in the verify box and in the status line. */
  function showVerify(state, text, sig) {
    setVerify(state, text);
    sigState = sig;
    if (cur) renderStatus(cur);
  }

  /*
   * What was understood from the key box, under it: the key type, its size
   * or curve, where it came from, and its JWK thumbprint (RFC 7638), which
   * helps match a kid. For a key set, one line per key that fits. Nothing is
   * shown when the key can't be read: the verify result explains why.
   * Thumbprints are filled in when ready; a newer call wins.
   */
  let detailsRun = 0;
  let detailsFor = null;
  function renderKeyDetails() {
    // Nothing to redraw if the token, key and encoding are the same: redrawing
    // would close open boxes and lose keyboard focus.
    const what = [cur && cur.token, el.key.value, el.encoding.value].join('\u0000');
    if (what === detailsFor) return;
    detailsFor = what;
    const run = ++detailsRun;
    // Keep open conversion boxes open when the details are drawn again.
    const open = new Set(Array.from(el.keyDetails.querySelectorAll('details[open] > summary'), (s) => s.textContent));
    el.keyDetails.innerHTML = '';
    el.keyDetails.hidden = true;
    const kind = keyKind();
    if (!cur || !el.key.value.trim() || (kind !== 'public' && kind !== 'secret')) return;
    let read;
    try {
      read = kind === 'secret' && !Keys.isSecretJwk(el.key.value)
        ? { source: 'text', keys: [{ secret: Keys.secretBytes(el.key.value, el.encoding.value) }] }
        : Keys.readKey(el.key.value, cur.header.alg, cur.header.kid);
    } catch (e) {
      if (e instanceof UserError) return;
      throw e;
    }
    const line = (...parts) => {
      const p = document.createElement('p');
      p.append(...parts);
      el.keyDetails.appendChild(p);
      return p;
    };
    const set = read.source === 'jwks';
    if (set) line('Key set (JWKS) with ' + read.total + ' key' + (read.total === 1 ? '' : 's') + '. Used for this token:');
    read.keys.slice(0, 10).forEach((k) => {
      const summary = Keys.keySummary(k, set ? '' : read.source);
      line(set ? k.label.replace(/^the key/, 'The key').replace(/^key/, 'Key') + ': ' + summary + '.' : 'Understood: ' + summary + '.');
      if (k.cert) line(Keys.certificateSummary(k.cert));
      const jwk = Keys.publicJwk(k);
      if (!jwk) return;
      const value = document.createElement('code');
      value.className = 'thumbprint';
      value.dataset.random = '';   // differs for every generated key: masked in recordings
      value.dataset.pending = '';  // until the hash is ready
      value.textContent = '...';
      const p = line('JWK thumbprint (SHA-256): ', value);
      Verify.thumbprint(jwk).then((t) => {
        if (run !== detailsRun) return;
        value.textContent = t || 'not available';
        delete value.dataset.pending;
        // A kid is often the thumbprint itself.
        if (t && t === cur.header.kid) p.append(' This matches the token\'s kid.');
      });
    });
    // The same public key in the other format, to copy. Never secrets, never private keys.
    const single = read.keys.length === 1 ? read.keys[0] : null;
    for (const c of Keys.conversions(single, read.source)) {
      const box = document.createElement('details');
      box.className = 'convert';
      box.open = open.has(c.label);
      const summary = document.createElement('summary');
      summary.textContent = c.label;
      const pre = document.createElement('pre');
      pre.dataset.random = '';
      pre.textContent = c.text;
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'small';
      copy.textContent = 'Copy';
      copy.setAttribute('aria-label', 'Copy the public key ' + c.label.toLowerCase());
      copy.addEventListener('click', () => copyText(copy, c.text, pre));
      box.append(summary, pre, copy);
      el.keyDetails.appendChild(box);
    }
    el.keyDetails.hidden = false;
  }

  async function verify() {
    const run = ++verifyRun;
    runChecks(); // some checks look at the key, so run them again whenever it changes
    renderKeyDetails();
    if (!cur) { showVerify('idle', 'Decode a token first, then enter a key to check the signature.', 'unchecked'); return; }
    const refusal = Checks.verifyRefusal(cur);
    if (refusal) { showVerify('info', refusal, 'refused'); return; }
    const unsupported = Checks.verifyUnsupported(cur);
    if (unsupported) { showVerify('info', unsupported, 'unsupported'); return; }
    if (keyKind() in NO_KEY) { showVerify('info', NO_KEY[keyKind()], keyKind()); return; }
    if (!el.key.value.trim()) { showVerify('idle', 'Enter a key to check the signature.', 'unchecked'); return; }
    try {
      const r = await Verify.checkDetailed(cur, el.key.value, el.encoding.value);
      if (run !== verifyRun) return;
      showVerify(r.ok ? 'ok' : 'bad', Verify.resultText(r), r.ok ? 'ok' : 'bad');
    } catch (e) {
      if (run !== verifyRun) return;
      showVerify('info', e instanceof UserError ? e.message : 'The signature could not be checked.', 'failed');
    }
  }

  /* ---------- Nested tokens ---------- */
  /*
   * The tokens opened inside the pasted one, outermost first: { label, token }.
   * Empty when the pasted token itself is shown. Everything on the page (key
   * box, signature check, security checks) applies to the open token.
   */
  let stack = [];
  const openText = () => (stack.length ? stack[stack.length - 1].token : el.token.value);

  function openNested(label, token) {
    if (!Jwt.canOpenAt(stack.length)) return;
    stack.push({ label, token });
    update();
    renderCrumbs();
    el.crumbs.querySelector('[aria-current]').focus();
  }

  function closeTo(depth) {
    stack = stack.slice(0, depth);
    update();
    renderCrumbs();
    const target = el.crumbs.hidden ? el.token : el.crumbs.querySelector('[aria-current]');
    target.focus();
  }

  /* "Outer token › id_token › payload": earlier steps are buttons back to that token. */
  function renderCrumbs() {
    const ol = el.crumbs.querySelector('ol');
    ol.innerHTML = '';
    el.crumbs.hidden = stack.length === 0;
    const names = ['Outer token'].concat(stack.map((s) => s.label));
    names.forEach((name, i) => {
      const li = document.createElement('li');
      if (i < names.length - 1) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'small';
        b.textContent = name;
        b.addEventListener('click', () => closeTo(i));
        li.appendChild(b);
      } else {
        const here = document.createElement('span');
        here.textContent = name;
        here.setAttribute('aria-current', 'location');
        here.tabIndex = -1;
        li.appendChild(here);
      }
      ol.appendChild(li);
    });
  }

  /* Back to the pasted token, when it changes. */
  function resetNested() {
    if (!stack.length) return;
    stack = [];
    renderCrumbs();
  }

  /* ---------- Sample ---------- */
  async function loadSample(kind) {
    const sample = await Verify.makeSample(kind);
    resetNested();
    el.token.value = sample.token;
    el.key.value = sample.key;
    el.encoding.value = sample.encoding;
    sampleKey = { token: sample.token, key: sample.key, encoding: sample.encoding };
    update();
  }

  /*
   * The sample's key, while the key box still holds it as loaded. A different
   * token pasted, dropped or opened from a file clears it, so that token isn't
   * checked against the sample's secret ("Signature invalid"). A key the user
   * typed or changed is never cleared, and typing in the token box (say, to
   * change the sample and see the check fail) keeps the key.
   */
  let sampleKey = null;
  function dropSampleKey() {
    if (!sampleKey) return;
    if (el.token.value.trim() === sampleKey.token) return;
    if (el.key.value === sampleKey.key && el.encoding.value === sampleKey.encoding) el.key.value = '';
    sampleKey = null;
  }
  const keyTouched = () => { sampleKey = null; };

  /* ---------- Copy ---------- */
  /*
   * The button's own label is read once and kept, and each click cancels the
   * previous click's timer, so the button always returns to "Copy".
   */
  function copyText(btn, text, node) {
    if (!text) return;
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    const label = btn.dataset.label;
    const show = (msg, ms) => {
      clearTimeout(btn._labelTimer);
      btn.textContent = msg;
      btn._labelTimer = setTimeout(() => { btn.textContent = label; }, ms);
    };
    const done = () => show('Copied', 1500);
    /* Without clipboard access, select the text so the user can copy it by hand. */
    const fallback = () => {
      const r = document.createRange();
      r.selectNodeContents(node);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(r);
      show('Press Ctrl/Cmd + C', 2500);
    };
    try { navigator.clipboard.writeText(text).then(done, fallback); } catch (e) { fallback(); }
  }

  /* ---------- Events ---------- */
  let timer = null;
  el.token.addEventListener('input', (e) => {
    resetNested();
    if (e.inputType === 'insertFromPaste' || e.inputType === 'insertFromDrop') dropSampleKey();
    clearTimeout(timer);
    timer = setTimeout(update, 150);
  });
  el.openPayload.addEventListener('click', () => { if (cur && cur.innerToken) openNested('payload', cur.innerToken); });
  el.key.addEventListener('input', () => { keyTouched(); clearTimeout(el.key._t); el.key._t = setTimeout(verify, 200); });
  el.encoding.addEventListener('change', () => { keyTouched(); verify(); });
  el.skew.addEventListener('change', refreshTimes);
  el.checkAt.addEventListener('input', refreshTimes);
  el.checkNow.addEventListener('click', () => { el.checkAt.value = ''; refreshTimes(); });
  /* ---------- Tooltips ---------- */
  // Known keys show a tooltip on hover or keyboard focus (CSS). Escape hides
  // it until the pointer or focus leaves the key.
  // The tooltip is position: fixed, so put it under its key, inside the window,
  // or above the key when there is no room below.
  function placeTip(key) {
    const tip = document.getElementById(key.getAttribute('aria-describedby'));
    if (!tip) return;
    const r = key.getBoundingClientRect();
    const w = tip.offsetWidth;
    const h = tip.offsetHeight;
    tip.style.left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8)) + 'px';
    tip.style.top = (r.bottom + 6 + h > window.innerHeight ? Math.max(8, r.top - h - 6) : r.bottom + 6) + 'px';
  }
  const placeFrom = (e) => {
    const key = e.target.closest && e.target.closest('.tip');
    if (key) requestAnimationFrame(() => placeTip(key)); // after :hover or :focus has shown it
  };
  document.addEventListener('mouseover', placeFrom);
  document.addEventListener('focusin', placeFrom);
  // Scrolling hides an open tooltip rather than moving it along (moving it on scroll would lag, and
  // Firefox warns about it); it shows again on the next hover or focus.
  document.addEventListener('scroll', () => document.querySelectorAll('.tip:hover, .tip:focus').forEach((t) => t.classList.add('tip-closed')), true);
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('.tip:hover, .tip:focus').forEach((t) => t.classList.add('tip-closed'));
  });
  const reopen = (e) => { if (e.target.classList && e.target.classList.contains('tip')) e.target.classList.remove('tip-closed'); };
  document.addEventListener('focusout', reopen);
  document.addEventListener('mouseout', reopen);

  /* ---------- Sample menu ---------- */
  // A menu button: Enter, Space or a click opens it with focus on the first
  // item; arrow keys, Home and End move; Escape closes it; Tab or a click
  // elsewhere closes it too.
  const menuItems = () => Array.from(el.sampleMenu.querySelectorAll('[role="menuitem"]'));
  function openMenu() {
    el.sampleMenu.hidden = false;
    el.btnSample.setAttribute('aria-expanded', 'true');
    menuItems()[0].focus();
  }
  function closeMenu(focusButton) {
    if (el.sampleMenu.hidden) return;
    el.sampleMenu.hidden = true;
    el.btnSample.setAttribute('aria-expanded', 'false');
    if (focusButton) el.btnSample.focus();
  }
  el.btnSample.addEventListener('click', () => (el.sampleMenu.hidden ? openMenu() : closeMenu(false)));
  el.sampleMenu.addEventListener('click', (e) => {
    const item = e.target.closest('[data-sample]');
    if (!item) return;
    closeMenu(true);
    loadSample(item.dataset.sample);
  });
  el.sampleMenu.addEventListener('keydown', (e) => {
    const items = menuItems();
    const i = items.indexOf(document.activeElement);
    const go = (n) => { e.preventDefault(); items[(n + items.length) % items.length].focus(); };
    if (e.key === 'ArrowDown') go(i + 1);
    else if (e.key === 'ArrowUp') go(i - 1);
    else if (e.key === 'Home') go(0);
    else if (e.key === 'End') go(items.length - 1);
    else if (e.key === 'Escape') { e.preventDefault(); closeMenu(true); }
    else if (e.key === 'Tab') closeMenu(false);
  });
  document.addEventListener('click', (e) => { if (!e.target.closest('.menu')) closeMenu(false); });
  el.btnClear.addEventListener('click', () => { resetNested(); el.token.value = ''; el.key.value = ''; update(); el.token.focus(); });
  el.copyHeader.addEventListener('click', () => copyText(el.copyHeader, headerText, el.headerOut));
  el.copyPayload.addEventListener('click', () => copyText(el.copyPayload, payloadText, el.payloadOut));

  /* ---------- Mode switch ---------- */
  // Tabs: a click, or the arrow keys, Home and End on the focused tab.
  const tabs = Array.from(document.querySelectorAll('[role="tab"][data-mode]'));
  function setMode(mode, focus) {
    for (const t of tabs) {
      const on = t.dataset.mode === mode;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute('aria-controls')).hidden = !on;
      if (on && focus) t.focus();
    }
    if (mode === 'encode') startEncode();
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => setMode(t.dataset.mode));
    t.addEventListener('keydown', (e) => {
      const n = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (n === undefined) return;
      e.preventDefault();
      setMode(tabs[(n + tabs.length) % tabs.length].dataset.mode, true);
    });
  });

  /* ---------- Encode mode ---------- */
  /*
   * Builds a token from the Header and Payload text, live. The text is made
   * compact without being parsed into numbers (Encode.compact), so every
   * number stays exactly as typed. Secrets and private keys are only kept in
   * these boxes and variables while the page is open: never saved, never
   * sent, and cleared by Clear keys or when the page is closed.
   */
  const enc = {
    header: $('encHeader'), payload: $('encPayload'), headerMsg: $('encHeaderMsg'), payloadMsg: $('encPayloadMsg'),
    alg: $('encAlg'), edGroup: $('encEdGroup'), noneWarn: $('encNoneWarn'), clearKeys: $('encClearKeys'),
    secretBox: $('encSecretBox'), secret: $('encSecret'), secretEncoding: $('encSecretEncoding'), genSecret: $('encGenSecret'), secretWarn: $('encSecretWarn'),
    keyBox: $('encKeyBox'), key: $('encKey'), genKey: $('encGenKey'), kid: $('encKid'), keyInfo: $('encKeyInfo'), keyMsg: $('encKeyMsg'),
    parts: $('encParts'), result: $('encResult'), copy: $('encCopy'), open: $('encOpen'), findings: $('encFindings')
  };
  let encStarted = false;
  let encRun = 0;
  let encToken = '';
  let encTimer = null;     // a change being typed, made into a token shortly
  let encSignedFor = null; // what encToken was signed from: the same input keeps the same token
  let encCheckKey = { text: '', encoding: 'text' }; // the key Decode needs for this token: the secret, or the public PEM
  let generated = null;  // the last generated pair, while its private key is in the box
  let pubFor = null;     // { what, jwk, pem, thumb }: the public key of the key in the box

  const signingKind = (alg) => (Keys.signingNeeds(alg) || {}).kind;
  const nowSeconds = () => Math.floor(Date.now() / 1000);

  async function startEncode() {
    if (encStarted) return;
    encStarted = true;
    applyTemplate('blank');
    // EdDSA only where the browser can sign with Ed25519.
    if (!(await Verify.ed25519Supported())) {
      if (enc.alg.value === 'EdDSA') enc.alg.value = 'HS256';
      enc.edGroup.remove();
    }
  }

  /* Validates one editor: line and column for errors, and repeated keys. Returns true when it is a valid object. */
  function checkEditor(area, msg, name) {
    const r = Encode.check(area.value);
    if (!r.ok) {
      area.setAttribute('aria-invalid', 'true');
      msg.dataset.state = 'bad';
      delete msg.dataset.text;
      msg.textContent = 'Line ' + r.line + ', column ' + r.column + ': ' + r.message;
      return false;
    }
    area.removeAttribute('aria-invalid');
    const notes = JsonText.duplicates(JsonText.parse(area.value)).map((d) =>
      'The ' + name + ' has ' + d.count + ' ' + d.name + ' values. Different libraries may read different ones.');
    // A hand-edited alg: say so, and offer to choose it when this page can sign with it.
    let match = null;
    if (name === 'header') {
      const alg = JSON.parse(area.value).alg;
      if (alg !== enc.alg.value) {
        const supported = typeof alg === 'string' && Array.from(enc.alg.options).some((o) => o.value === alg);
        notes.push('The header\'s alg is ' + JSON.stringify(alg === undefined ? null : alg) + ', but the token is signed with ' + enc.alg.value + '.' +
          (supported || alg === undefined ? '' : ' This page can\'t sign with it.'));
        if (supported) match = alg;
      }
    }
    const text = notes.length ? notes.join(' ') : 'Valid JSON.';
    // Redrawn only when it changes, so a focused button stays focused.
    if (msg.dataset.text === text && msg.dataset.match === String(match)) return true;
    msg.dataset.text = text;
    msg.dataset.match = String(match);
    msg.dataset.state = notes.length ? 'warn' : 'ok';
    msg.textContent = text;
    if (match) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'small match-alg';
      b.textContent = 'Match the header';
      b.setAttribute('aria-label', 'Match the header: sign with ' + match);
      b.addEventListener('click', () => {
        enc.alg.value = match;
        enc.alg.focus(); // the button goes once the algorithm matches
        encode();
      });
      msg.append(' ', b);
    }
    return true;
  }

  function setEncResult(state, text) {
    enc.result.dataset.state = state;
    enc.result.textContent = text;
  }

  function setKeyMsg(text) {
    enc.keyMsg.hidden = !text;
    enc.keyMsg.dataset.state = text ? 'info' : 'idle';
    enc.keyMsg.textContent = text || '';
  }

  /* No token: the parts box says why, and Copy and Open are off. */
  function noToken(text) {
    encToken = '';
    encSignedFor = null;
    placeholder(enc.parts, 'The token appears here.');
    enc.copy.disabled = enc.open.disabled = true;
    setEncResult('idle', text);
    renderFindings([], 'Make a token to run the checks.', enc.findings);
  }

  /* The signing key from the boxes: { key, check } or { problem }. */
  function readSigningKey(alg) {
    const kind = signingKind(alg);
    if (kind === 'none') return { key: null, check: { text: '', encoding: 'text' } };
    if (kind === 'secret') {
      if (!enc.secret.value) return { problem: 'Enter a secret, or generate one.' };
      try {
        const secret = Keys.secretBytes(enc.secret.value, enc.secretEncoding.value);
        if (!secret.length) return { problem: 'Enter a secret, or generate one.' };
        return { key: { secret }, check: { text: enc.secret.value, encoding: enc.secretEncoding.value } };
      } catch (e) {
        if (e instanceof UserError) return { problem: e.message };
        throw e;
      }
    }
    try {
      return { key: Keys.readPrivateKey(enc.key.value, alg) };
    } catch (e) {
      if (e instanceof UserError) return { problem: e.message };
      throw e;
    }
  }

  /* The public key of the private key in the box, worked out once per key and algorithm. */
  async function publicOf(key, alg) {
    const what = enc.key.value + '\u0000' + alg;
    if (pubFor && pubFor.what === what) return pubFor;
    const jwk = await Verify.publicJwkOf(key, alg);
    const thumb = await Verify.thumbprint(jwk);
    pubFor = { what, jwk, thumb, pem: Keys.toPem(Keys.jwkToSpki(jwk), 'PUBLIC KEY') };
    return pubFor;
  }

  function showKindBoxes(alg) {
    const kind = signingKind(alg);
    enc.noneWarn.hidden = kind !== 'none';
    enc.secretBox.hidden = kind !== 'secret';
    enc.keyBox.hidden = kind === 'none' || kind === 'secret';
  }

  /* Short or well-known secrets, from the same checks Decode uses. */
  function renderSecretWarnings(alg) {
    const list = signingKind(alg) === 'secret'
      ? Checks.secretStrength({ header: { alg } }, { key: enc.secret.value, keyEncoding: enc.secretEncoding.value })
      : [];
    enc.secretWarn.hidden = !list.length;
    if (list.length) renderFindings(list, '', enc.secretWarn);
    else enc.secretWarn.innerHTML = '';
  }

  /*
   * What was understood from the private key, its thumbprint, and the keys to
   * copy: after generating, the private key as PEM and JWK; always the public
   * key as PEM, JWK and a one-key JWKS with kid set to the thumbprint.
   * Redrawn only when the key or algorithm change, so open boxes stay open.
   */
  let keyInfoFor = null;
  function renderEncKeyInfo(alg, info, pub) {
    const what = pub ? pub.what : '';
    if (what === keyInfoFor) return;
    keyInfoFor = what;
    const open = new Set(Array.from(enc.keyInfo.querySelectorAll('details[open] > summary'), (s) => s.textContent));
    enc.keyInfo.innerHTML = '';
    enc.keyInfo.hidden = !pub;
    if (!pub) return;
    const line = (...parts) => { const p = document.createElement('p'); p.append(...parts); enc.keyInfo.appendChild(p); };
    const kind = { RSA: 'RSA private key, ' + info.bits + ' bits', EC: 'EC private key on ' + info.curve, OKP: (info.curve || 'Ed25519') + ' private key' }[info.type];
    line('Understood: ' + kind + '.');
    const t = document.createElement('code');
    t.className = 'thumbprint';
    t.dataset.random = '';
    t.textContent = pub.thumb;
    line('JWK thumbprint (SHA-256): ', t);
    const outputs = [];
    if (generated && enc.key.value === generated.privatePem) {
      outputs.push(['Private key (PEM)', generated.privatePem], ['Private key (JWK)', JSON.stringify(generated.privateJwk, null, 2)]);
    }
    const kidJwk = Object.assign({}, pub.jwk, { kid: pub.thumb, use: 'sig', alg });
    outputs.push(['Public key (PEM)', pub.pem], ['Public key (JWK)', JSON.stringify(pub.jwk, null, 2)], ['Public key set (JWKS)', JSON.stringify({ keys: [kidJwk] }, null, 2)]);
    for (const [label, text] of outputs) {
      const box = document.createElement('details');
      box.className = 'convert';
      box.open = open.has(label);
      const summary = document.createElement('summary');
      summary.textContent = label;
      const pre = document.createElement('pre');
      pre.dataset.random = '';
      pre.textContent = text;
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'small';
      copy.textContent = 'Copy';
      copy.setAttribute('aria-label', label.replace(/^(.*) \((.*)\)$/, (m, what, form) => 'Copy the ' + what.toLowerCase() + ' as ' + form));
      copy.addEventListener('click', () => copyText(copy, text, pre));
      box.append(summary, pre, copy);
      enc.keyInfo.appendChild(box);
    }
  }

  /* Puts the kid from the key's thumbprint in the header, if asked, keeping the rest of the text. */
  function setKid(thumb) {
    if (!enc.kid.checked || !thumb || !Encode.check(enc.header.value).ok) return;
    if (JSON.parse(enc.header.value).kid === thumb) return;
    enc.header.value = Encode.setMember(enc.header.value, 'kid', JSON.stringify(thumb));
  }

  async function encode() {
    clearTimeout(encTimer); // a change typed earlier is included now
    const run = ++encRun;
    const alg = enc.alg.value;
    showKindBoxes(alg);
    renderSecretWarnings(alg);
    const read = readSigningKey(alg);
    const kind = signingKind(alg);
    const asymmetric = kind !== 'none' && kind !== 'secret';
    // The key box's own message: why the key can't be used, if it can't.
    const empty = kind === 'secret' ? !enc.secret.value : asymmetric && !enc.key.value.trim();
    setKeyMsg(read.problem && !empty ? read.problem : '');
    let pub = null;
    if (asymmetric && read.key) {
      try {
        pub = await publicOf(read.key, alg);
      } catch (e) {
        if (run !== encRun) return;
        if (!(e instanceof UserError)) throw e;
        read.problem = e.message;
        setKeyMsg(e.message);
      }
      if (run !== encRun) return;
      read.check = pub ? { text: pub.pem, encoding: 'text' } : null;
    }
    renderEncKeyInfo(alg, read.key && read.key.info, pub);
    if (pub) setKid(pub.thumb);

    const headerOk = checkEditor(enc.header, enc.headerMsg, 'header');
    const payloadOk = checkEditor(enc.payload, enc.payloadMsg, 'payload');
    if (!headerOk || !payloadOk) { noToken('Fix the JSON in the ' + (headerOk ? 'payload' : 'header') + ' to make a token.'); return; }
    if (read.problem) { noToken(read.problem); return; }
    // Signatures such as ECDSA differ every time, so the token is only signed
    // again when something it is made from has changed.
    const header = Encode.compact(enc.header.value);
    const payload = Encode.compact(enc.payload.value);
    const what = [header, payload, alg, kind === 'secret' ? enc.secret.value + '\u0000' + enc.secretEncoding.value : enc.key.value].join('\u0000');
    let token;
    try {
      token = what === encSignedFor ? encToken : await Verify.sign(header, payload, alg, read.key);
    } catch (e) {
      if (run !== encRun) return;
      if (!(e instanceof UserError)) throw e;
      noToken(e.message);
      return;
    }
    if (run !== encRun) return;
    encToken = token;
    encSignedFor = what;
    encCheckKey = read.check;
    fillParts(enc.parts, token.split('.'));
    enc.copy.disabled = enc.open.disabled = false;
    setEncResult(kind === 'none' ? 'info' : 'ok', kind === 'none' ? 'Made a token with no signature (alg none).' : 'Signed with ' + alg + '.');
    // The same checks as Decode, on the token as made.
    const d = Jwt.decode(token);
    renderFindings(d.error ? [] : Checks.findings(d, { key: encCheckKey.text, keyEncoding: encCheckKey.encoding, now: Date.now(), skew: 0 }), 'No problems found.', enc.findings);
  }

  const encodeSoon = () => { clearTimeout(encTimer); encTimer = setTimeout(encode, 150); };

  function applyTemplate(id) {
    const t = Encode.template(id, nowSeconds(), Verify.uuid());
    enc.header.value = Encode.setMember(t.header, 'alg', JSON.stringify(enc.alg.value));
    enc.payload.value = t.payload;
    encode();
  }

  /* Keys and secrets are forgotten: the boxes, the generated pair and the public key worked out from it. */
  function clearKeys() {
    enc.secret.value = '';
    enc.key.value = '';
    generated = null;
    pubFor = null;
  }

  enc.header.addEventListener('input', encodeSoon);
  enc.payload.addEventListener('input', encodeSoon);
  enc.secret.addEventListener('input', encodeSoon);
  enc.key.addEventListener('input', encodeSoon);
  enc.secretEncoding.addEventListener('change', encode);
  enc.kid.addEventListener('change', encode);
  enc.alg.addEventListener('change', () => {
    // The header's alg follows the choice.
    const next = Encode.setMember(enc.header.value, 'alg', JSON.stringify(enc.alg.value));
    if (next !== null) enc.header.value = next;
    encode();
  });
  document.querySelectorAll('[data-template]').forEach((b) => b.addEventListener('click', () => applyTemplate(b.dataset.template)));
  document.querySelectorAll('[data-helper]').forEach((b) => b.addEventListener('click', () => {
    const next = Encode.applyHelper(enc.payload.value, b.dataset.helper, nowSeconds(), Verify.uuid());
    if (next === null) { enc.payload.focus(); return; } // the payload's own message says what to fix
    enc.payload.value = next;
    encode();
  }));
  enc.genSecret.addEventListener('click', () => {
    enc.secret.value = Verify.generateSecret(enc.alg.value.startsWith('HS') ? enc.alg.value : 'HS256');
    enc.secretEncoding.value = 'base64';
    encode();
  });
  enc.genKey.addEventListener('click', async () => {
    const alg = enc.alg.value;
    enc.genKey.disabled = true;
    enc.genKey.textContent = 'Generating...';
    try {
      generated = await Verify.generateKeyPair(alg);
      enc.key.value = generated.privatePem;
    } catch (e) {
      setKeyMsg('A key pair could not be made for ' + alg + ' in this browser.');
      return;
    } finally {
      enc.genKey.disabled = false;
      enc.genKey.textContent = 'Generate a key pair';
    }
    await encode();
  });
  enc.clearKeys.addEventListener('click', async () => {
    clearKeys();
    await encode();
    setEncResult('idle', 'Keys cleared. ' + enc.result.textContent);
  });
  enc.copy.addEventListener('click', () => copyText(enc.copy, encToken, enc.parts));
  /* Decode gets the token and the key to check it: the public key, never the private one, or the secret. */
  enc.open.addEventListener('click', () => {
    if (!encToken) return;
    resetNested();
    el.token.value = encToken;
    el.key.value = encCheckKey.text;
    el.encoding.value = encCheckKey.encoding;
    setMode('decode');
    update();
    el.token.focus();
  });
  // Closing the tab forgets every key, also the one copied to Decode.
  window.addEventListener('pagehide', () => { clearKeys(); el.key.value = ''; });

  /* ---------- Start ---------- */
  loadSample().finally(() => document.documentElement.removeAttribute('data-starting'));
  // Before reloading into a new version, every token and key box is emptied: nothing is kept.
  PwaView.init({
    clearAll() {
      resetNested();
      clearKeys();
      el.token.value = el.key.value = '';
      enc.header.value = enc.payload.value = '';
    },
    setMode: (mode) => setMode(mode),
    // A file opened with the installed app: the same as pasting its text.
    openToken(text) {
      setMode('decode');
      resetNested();
      el.token.value = text;
      dropSampleKey();
      update();
      el.token.focus();
    }
  });
})();
