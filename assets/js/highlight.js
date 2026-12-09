/*
 * JSON syntax highlighting. This is the only place decoded token text is
 * turned into HTML: every piece of text is escaped, then wrapped in spans.
 * Global: Highlight. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Highlight = (function () {
  'use strict';

  const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  const DUP_TITLE = 'Duplicate key: different libraries may read different values';
  // Text outside attributes keeps its quotes, as before; only < > & need escaping there.
  const text = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  /*
   * text is pretty JSON (see JsonText.layout). marks are [start, end] offsets
   * of keys to mark as duplicates. tips maps a key's start offset to
   * { id, text }: that key becomes focusable and described by a tooltip with
   * this id and text, which the page shows on hover or focus. Returns escaped
   * HTML with highlight spans.
   */
  function json(source, marks, tips) {
    const dup = new Set((marks || []).map((m) => m[0]));
    const tip = tips || new Map();
    let out = '';
    let last = 0;
    TOKEN.lastIndex = 0;
    for (let m = TOKEN.exec(source); m; m = TOKEN.exec(source)) {
      const [whole, str, colon, bool] = m;
      out += text(source.slice(last, m.index));
      if (str && colon) {
        const t = tip.get(m.index);
        const cls = 'k' + (dup.has(m.index) ? ' dup' : '') + (t ? ' tip' : '');
        let attrs = ' class="' + cls + '"';
        if (dup.has(m.index)) attrs += ' title="' + DUP_TITLE + '"';
        if (t) attrs += ' tabindex="0" aria-describedby="' + escape(t.id) + '"';
        out += '<span' + attrs + '>' + text(str) + '</span>';
        if (t) out += '<span class="tooltip" role="tooltip" id="' + escape(t.id) + '">' + text(t.text) + '</span>';
        out += colon;
      } else if (str) out += '<span class="s">' + text(str) + '</span>';
      else if (bool) out += '<span class="b">' + whole + '</span>';
      else if (whole === 'null') out += '<span class="z">null</span>';
      else out += '<span class="n">' + whole + '</span>';
      last = TOKEN.lastIndex;
    }
    return out + text(source.slice(last));
  }

  return { escape: text, attr: escape, json };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Highlight;
