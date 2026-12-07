/*
 * JSON syntax highlighting. This is the only place decoded token text is
 * turned into HTML: everything is escaped first, then wrapped in spans.
 * Global: Highlight. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Highlight = (function () {
  'use strict';

  const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

  /* text is JSON from JSON.stringify. Returns escaped HTML with highlight spans. */
  function json(text) {
    return escape(text).replace(TOKEN, (m, str, colon, bool) => {
      if (str) return colon ? '<span class="k">' + str + '</span>' + colon : '<span class="s">' + str + '</span>';
      if (bool) return '<span class="b">' + m + '</span>';
      if (m === 'null') return '<span class="z">null</span>';
      return '<span class="n">' + m + '</span>';
    });
  }

  return { escape, json };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Highlight;
