/**
 * Where the linked engine modules live. The apps bundle the engine's own source, so there is one implementation of
 * each calculation. A missing checkout stops the build; there is no fallback.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projects = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const root = (name, variable) => process.env[variable] ?? path.join(projects, name);

export const ENGINE_LINKS = {
  '@engine/sigcurve-nlreg': {
    app: 'sigcurve',
    root: root('SigCurve', 'SIGCURVE_ROOT'),
    source: 'packages/stat-core/src/nlreg/index.ts',
    versionFrom: 'packages/stat-core/package.json',
  },
  '@engine/pstash-thermodynamics': {
    app: 'pstash',
    root: root('pStash', 'PSTASH_ROOT'),
    source: 'packages/bio-core/src/thermodynamics/index.ts',
    versionFrom: 'packages/bio-core/package.json',
  },
};

export function engineVersion(link) {
  return JSON.parse(readFileSync(path.join(link.root, link.versionFrom), 'utf8')).version;
}

/** Settings shared by Vite and Vitest. */
export function engineConfig() {
  const alias = {};
  const define = {};
  for (const [name, link] of Object.entries(ENGINE_LINKS)) {
    const file = path.join(link.root, link.source);
    if (!existsSync(file)) {
      throw new Error(`${name} needs a checkout of ${link.app}: ${file} is missing. Set ${link.app.toUpperCase()}_ROOT if it is elsewhere`);
    }
    alias[name] = file;
    define[`__${link.app.toUpperCase()}_VERSION__`] = JSON.stringify(engineVersion(link));
  }
  return { resolve: { alias }, define };
}
