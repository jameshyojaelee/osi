// Inline src/ into the self-contained pages in widgets/, which osi-cli embeds.
//   node mcp-apps/build.mjs           write the pages
//   node mcp-apps/build.mjs --check   fail if a page is out of date
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export const scriptCspHash = (script) =>
  `sha256-${crypto.createHash('sha256').update(`\n${script}\n`, 'utf8').digest('base64')}`;

export const cspForScript = (script) =>
  `default-src 'none'; script-src '${scriptCspHash(script)}'; style-src 'unsafe-inline'; img-src data: blob:; font-src 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; media-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'`;

export const CSP = "default-src 'none'; script-src 'sha256-";
export const WIDGETS = Object.freeze({
  'histology-inspector': 'Histology inspector',
  'batch-contact-sheet': 'Blinded contact sheet',
  'slide-reviewer': 'Slide reviewer',
  'fl-gating-studio': 'Fluorescence gating',
  'curve-inspector': 'Curve inspector',
  'studio-viewer': 'Studio viewer',
});
const ROUTER = 'studio-viewer';

const at = (path) => fileURLToPath(new URL(path, import.meta.url));
const read = (path) => fs.readFileSync(at(path), 'utf8').trim();

/** The five views, each in a function of its own, so that their names cannot clash. */
const allViews = () => `const VIEWS = {};\nconst VIEW_LOGIC = {};\n${Object.keys(WIDGETS).filter((name) => name !== ROUTER).map((name) =>
  `((startWidget) => {\n${read(`src/${name}.js`)}\nVIEW_LOGIC['${name}'] = Object.freeze(LOGIC);\n})((spec) => { VIEWS['${name}'] = spec; });`).join('\n\n')}\n\n`;

export function buildWidget(name) {
  const script = `(() => {\n'use strict';\n${read('src/shared.js')}\n\n${name === ROUTER ? allViews() : ''}${read(`src/${name}.js`)}\n\nglobalThis.osiWidgetLogic = Object.freeze(LOGIC);\n})();`;
  const style = read('src/style.css');
  if (/<\/(script|style)|<!--/i.test(script + style)) {
    throw new Error(`${name}: forbidden tag or comment opener inside inline block`);
  }
  const pageCsp = cspForScript(script);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${pageCsp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${WIDGETS[name]}</title>
<style>
${style}
</style>
</head>
<body>
<main id="app"></main>
<script>
${script}
</script>
</body>
</html>
`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const check = process.argv.includes('--check');
  for (const name of Object.keys(WIDGETS)) {
    const path = at(`widgets/${name}.html`);
    const html = buildWidget(name);
    if (!check) fs.writeFileSync(path, html);
    else if (!fs.existsSync(path) || fs.readFileSync(path, 'utf8') !== html) {
      console.error(`${name}.html is out of date. Run: node mcp-apps/build.mjs`);
      process.exitCode = 1;
    }
  }
}
