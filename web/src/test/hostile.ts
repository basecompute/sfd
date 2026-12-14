/** Hostile strings used by the rendering tests (unit and end-to-end). */
export const HOSTILE = {
  script: '<script>window.__pwned = true</script><img src=x onerror="window.__pwned=true">',
  javascriptUrl: 'javascript:window.__pwned=true',
  dataUrl: 'data:text/html,<script>alert(1)</script>',
  tabbedJavascriptUrl: 'java\tscript:alert(1)',
  bidiOverride: 'invoice\u202Etxt.exe',
  zeroWidth: 'host\u200B_042',
  lookalike: 'host_042\u200D',
  megabyte: 'A'.repeat(1_048_576),
  markdown: '[click me](javascript:alert(1)) **bold** <b>bold</b>',
} as const;
