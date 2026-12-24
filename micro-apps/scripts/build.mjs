import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';
import { engineConfig } from '../engine-links.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const APPS_DIR = path.join(ROOT, 'apps');
const DIST_DIR = path.join(ROOT, 'dist');

function directorySize(dir) {
  let total = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    total += entry.isDirectory() ? directorySize(full) : statSync(full).size;
  }
  return total;
}

export async function buildAll() {
  const shared = engineConfig();
  const slugs = readdirSync(APPS_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  const summary = [];
  for (const slug of slugs) {
    const appDir = path.join(APPS_DIR, slug);
    const webOut = path.join(DIST_DIR, 'apps', slug);
    const workerOut = path.join(DIST_DIR, 'workers');

    // 1. Static production web bundle
    await build({
      configFile: false,
      root: appDir,
      base: './',
      logLevel: 'warn',
      resolve: shared.resolve,
      define: shared.define,
      build: {
        outDir: webOut,
        emptyOutDir: true,
        sourcemap: false,
        target: 'es2023',
      },
    });

    // 2. Self-contained Node ESM worker bundle for shims/js-host.mjs
    await build({
      configFile: false,
      root: appDir,
      logLevel: 'warn',
      resolve: shared.resolve,
      define: shared.define,
      build: {
        outDir: workerOut,
        emptyOutDir: false,
        sourcemap: false,
        target: 'node22',
        ssr: path.join(appDir, 'src/worker.ts'),
        rollupOptions: {
          external: [/^node:/],
          output: {
            format: 'es',
            entryFileNames: `${slug}.mjs`,
            codeSplitting: false,
          },
        },
      },
    });

    const webBytes = directorySize(webOut);
    const workerBytes = statSync(path.join(workerOut, `${slug}.mjs`)).size;
    summary.push({ slug, webBytes, workerBytes });
  }

  console.log('\nBuilt 5 Tier-B Micro-Apps:');
  for (const row of summary) {
    console.log(
      `  ${row.slug.padEnd(24)} web=${(row.webBytes / 1024).toFixed(1)} kB (${row.webBytes} B)  worker=${(row.workerBytes / 1024).toFixed(1)} kB (${row.workerBytes} B)`,
    );
  }
  return summary;
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  buildAll().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
