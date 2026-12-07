/*
 * JSON syntax highlighting. This is the only place decoded token text is
 * turned into HTML: every piece of text is escaped, then wrapped in spans.
 * Global: Highlight. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Highlight = (function () {
  'use strict';

  const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  const DUP_TITLE = 'Duplicate key: different libraries may read different values';

  /*
   * text is pretty JSON (see JsonText.layout). marks are [start, end] offsets
   * of keys to mark as duplicates. Returns escaped HTML with highlight spans.
   */
  function json(text, marks) {
    const dup = new Set((marks || []).map((m) => m[0]));
    let out = '';
    let last = 0;
    TOKEN.lastIndex = 0;
    for (let m = TOKEN.exec(text); m; m = TOKEN.exec(text)) {
      const [whole, str, colon, bool] = m;
      out += escape(text.slice(last, m.index));
      if (str && colon) {
        out += dup.has(m.index)
          ? '<span class="k dup" title="' + DUP_TITLE + '">' + escape(str) + '</span>' + colon
          : '<span class="k">' + escape(str) + '</span>' + colon;
      } else if (str) out += '<span class="s">' + escape(str) + '</span>';
      else if (bool) out += '<span class="b">' + whole + '</span>';
      else if (whole === 'null') out += '<span class="z">null</span>';
      else out += '<span class="n">' + whole + '</span>';
      last = TOKEN.lastIndex;
    }
    return out + escape(text.slice(last));
  }

  return { escape, json };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Highlight;
