import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

const MICRO_APPS_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(MICRO_APPS_ROOT, '..');
const APPS_DIR = path.join(MICRO_APPS_ROOT, 'apps');
const PACKS_DIR = path.join(REPO_ROOT, 'packs');
const DIST_DIR = path.join(MICRO_APPS_ROOT, 'dist');

const EXPECTED_APPS = [
  'elisalab',
  'oligo-cloning-calc',
  'plate-layout-designer',
  'qpcr-abs-quant',
  'western-blot-quant',
];

const OKABE_ITO_HEX = new Set(['#E69F00', '#56B4E9', '#009E73', '#0072B2', '#D55E00', '#CC79A7']);

/** Forbidden patterns indicating duplicated Tier-A numerical solvers inside micro-apps. */
const FORBIDDEN_MATH_PATTERNS = [
  { name: 'Levenberg-Marquardt solver', regex: /\blevenberg|marquardt|dampingFactor|lambda\s*\*=\s*10/i },
  { name: 'Gauss-Newton / Jacobian solver', regex: /\bgaussNewton|computeJacobian|solveNormalEquations/i },
  { name: 'Inline 4PL/5PL curve equation', regex: /1\s*\+\s*Math\.pow\(\s*10\s*,\s*.*(?:ec50|hill)/i },
  { name: 'Duplicate SantaLucia NN table', regex: /NN_PARAMS_SANTALUCIA|OWCZARZY_2008_COEFFS/ },
];

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

function walkFiles(dir, exts) {
  if (!existsSync(dir)) return [];
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === 'tests') continue;
      results.push(...walkFiles(full, exts));
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      results.push(full);
    }
  }
  return results;
}

function hashDirectory(dir) {
  const hash = createHash('sha256');
  let sizeBytes = 0;
  const files = walkFiles(dir, ['']).sort();
  for (const file of files) {
    const rel = path.relative(dir, file);
    const bytes = readFileSync(file);
    sizeBytes += bytes.length;
    hash.update(rel);
    hash.update('\0');
    hash.update(bytes);
  }
  return { sha256: hash.digest('hex'), sizeBytes };
}

function gitCommit() {
  try {
    return execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'local';
  }
}

function main() {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  const osiAppSchema = JSON.parse(readFileSync(path.join(REPO_ROOT, 'schemas/osi-app.v2.schema.json'), 'utf8'));
  const registrySchema = JSON.parse(readFileSync(path.join(REPO_ROOT, 'schemas/registry.v2.schema.json'), 'utf8'));
  const plateSchema = JSON.parse(
    readFileSync(path.join(MICRO_APPS_ROOT, 'packages/plate-kit/schema/osi.plate.v1.schema.json'), 'utf8'),
  );

  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  const validateOsiApp = ajv.compile(osiAppSchema);
  const validateRegistryApp = ajv.compile({
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    ...registrySchema.properties.apps.items,
  });
  ajv.compile(plateSchema);

  // Load real shipped packs to verify engineOwner + delegated capability IDs
  const packCapabilities = new Map();
  for (const dir of readdirSync(PACKS_DIR, { withFileTypes: true })) {
    if (!dir.isDirectory()) continue;
    const manifestPath = path.join(PACKS_DIR, dir.name, 'osi-app.json');
    if (!existsSync(manifestPath)) continue;
    const pack = JSON.parse(readFileSync(manifestPath, 'utf8'));
    packCapabilities.set(
      pack.id,
      new Set((pack.capabilities ?? []).map((c) => c.id)),
    );
  }

  // Verify expected apps exist
  const discovered = readdirSync(APPS_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  for (const expected of EXPECTED_APPS) {
    if (!discovered.includes(expected)) fail(`Missing expected Tier-B micro-app directory: apps/${expected}`);
  }

  // Verify zero duplicate math implementations & canonical um_per_px across packages/ and apps/
  const sourceFiles = [
    ...walkFiles(path.join(MICRO_APPS_ROOT, 'packages'), ['.ts', '.tsx']),
    ...walkFiles(APPS_DIR, ['.ts', '.tsx']),
  ];
  for (const file of sourceFiles) {
    const content = readFileSync(file, 'utf8');
    const rel = path.relative(MICRO_APPS_ROOT, file);
    for (const rule of FORBIDDEN_MATH_PATTERNS) {
      if (rule.regex.test(content)) {
        fail(`${rel}: forbidden duplicate numerical math detected (${rule.name})`);
      }
    }
    if (/\bpx_per_um\b/.test(content)) {
      fail(`${rel}: uses forbidden non-canonical spatial unit px_per_um (must use um_per_px)`);
    }
  }

  const registryApps = [];
  const commit = gitCommit();

  for (const slug of discovered) {
    const appDir = path.join(APPS_DIR, slug);
    const manifestPath = path.join(appDir, 'osi-app.json');
    const pkgPath = path.join(appDir, 'package.json');
    const skillPath = path.join(appDir, 'SKILL.md');
    const methodPath = path.join(appDir, 'references/method.md');
    const lessonsPath = path.join(appDir, 'references/lessons.md');
    const workerPath = path.join(appDir, 'src/worker.ts');

    for (const [label, p] of [
      ['osi-app.json', manifestPath],
      ['package.json', pkgPath],
      ['SKILL.md', skillPath],
      ['references/method.md', methodPath],
      ['references/lessons.md', lessonsPath],
      ['src/worker.ts', workerPath],
    ]) {
      if (!existsSync(p) || statSync(p).size === 0) {
        fail(`${slug}: missing or empty required file ${label}`);
      }
    }
    if (!existsSync(manifestPath) || !existsSync(pkgPath)) continue;

    const manifestBytes = readFileSync(manifestPath);
    const manifest = JSON.parse(manifestBytes.toString('utf8'));
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));

    // 1. Strict JSON Schema validation against schemas/osi-app.v2.schema.json
    if (!validateOsiApp(manifest)) {
      for (const err of validateOsiApp.errors ?? []) {
        fail(`${slug}/osi-app.json schema error at ${err.instancePath || '/'}: ${err.message}`);
      }
    }

    // 2. Platform invariants
    if (manifest.id !== slug) fail(`${slug}: manifest.id (${manifest.id}) must equal folder name (${slug})`);
    if (manifest.tier !== 'B') fail(`${slug}: manifest.tier must be "B", got ${manifest.tier}`);
    if (manifest.runtime !== 'web-wasm') fail(`${slug}: manifest.runtime must be "web-wasm", got ${manifest.runtime}`);
    if (manifest.privacyFloor !== 'summary_only') {
      fail(`${slug}: manifest.privacyFloor must be "summary_only", got ${manifest.privacyFloor}`);
    }
    if ((manifest.permissions?.networkAllowlist?.length ?? 0) > 0) {
      fail(`${slug}: Tier-B micro-apps must have empty networkAllowlist`);
    }
    if (manifest.permissions?.subprocess !== false) {
      fail(`${slug}: Tier-B micro-apps must set permissions.subprocess = false`);
    }
    if (pkg.name !== `@openscienceinfra/${slug}`) {
      fail(`${slug}: package.json name must be @openscienceinfra/${slug}, got ${pkg.name}`);
    }
    if (manifest.v1Compat?.accentHex && !OKABE_ITO_HEX.has(manifest.v1Compat.accentHex.toUpperCase())) {
      fail(`${slug}: v1Compat.accentHex (${manifest.v1Compat.accentHex}) must use the Okabe-Ito 6-color palette`);
    }

    // 3. Engine ownership & delegated capability verification against packs/
    const delegated = pkg.osi?.delegatedCapabilities ?? [];
    if (pkg.osi?.engineOwner && pkg.osi.engineOwner !== manifest.engineOwner) {
      fail(`${slug}: package.json osi.engineOwner (${pkg.osi.engineOwner}) differs from osi-app.json (${manifest.engineOwner})`);
    }

    // Scan src/*.ts for capability: '<id>' references
    const appSources = walkFiles(path.join(appDir, 'src'), ['.ts', '.tsx']);
    const referencedCaps = new Set(delegated);
    for (const file of appSources) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(/capability:\s*['"]([a-z0-9-]+\.[a-z0-9_]+)['"]/g)) {
        referencedCaps.add(match[1]);
      }
    }

    if (manifest.engineOwner !== manifest.id) {
      const shippedCaps = packCapabilities.get(manifest.engineOwner);
      if (!shippedCaps) {
        fail(`${slug}: engineOwner "${manifest.engineOwner}" does not exist in packs/`);
      } else {
        if (referencedCaps.size === 0) {
          fail(`${slug}: delegates to engineOwner "${manifest.engineOwner}" but declares 0 delegated capabilities`);
        }
        for (const capId of referencedCaps) {
          if (!shippedCaps.has(capId)) {
            fail(`${slug}: delegated capability "${capId}" is not shipped by packs/${manifest.engineOwner}/osi-app.json`);
          }
        }
      }
    }

    // Verify every capability tool in osi-app.json is exported in src/worker.ts
    const workerSrc = readFileSync(workerPath, 'utf8');
    for (const cap of manifest.capabilities ?? []) {
      const toolPattern = new RegExp(`(?:async\\s+)?${cap.tool}\\s*\\(`);
      if (!toolPattern.test(workerSrc)) {
        fail(`${slug}: capability "${cap.id}" declares tool "${cap.tool}" not found in src/worker.ts`);
      }
    }

    // Build registry-fragment entry conforming to schemas/registry.v2.schema.json
    const webOutDir = path.join(DIST_DIR, 'apps', slug);
    const workerOutFile = path.join(DIST_DIR, 'workers', `${slug}.mjs`);
    const webArtifact = existsSync(webOutDir)
      ? hashDirectory(webOutDir)
      : { sha256: sha256(manifestBytes), sizeBytes: manifestBytes.length };
    const workerArtifact = existsSync(workerOutFile)
      ? { sha256: sha256(readFileSync(workerOutFile)), sizeBytes: statSync(workerOutFile).size }
      : null;

    const registryEntry = {
      id: manifest.id,
      version: manifest.version,
      tier: manifest.tier,
      discipline: manifest.discipline,
      engineOwner: manifest.engineOwner,
      runtime: manifest.runtime,
      description: pkg.description || manifest.v1Compat?.tagline || manifest.name,
      tags: ['tier-b', 'micro-app', manifest.discipline, manifest.engineOwner].filter(
        (v, idx, arr) => arr.indexOf(v) === idx,
      ),
      minHostVersion: '0.1.0',
      platforms: {
        web: {
          url: `https://registry.openscienceinfra.com/micro-apps/${manifest.id}/${manifest.version}/web.tar.gz`,
          sizeBytes: webArtifact.sizeBytes,
          sha256: webArtifact.sha256,
        },
        ...(workerArtifact
          ? {
              'node-worker': {
                url: `https://registry.openscienceinfra.com/micro-apps/${manifest.id}/${manifest.version}/worker.mjs`,
                sizeBytes: workerArtifact.sizeBytes,
                sha256: workerArtifact.sha256,
              },
            }
          : {}),
      },
      manifestSha256: sha256(manifestBytes),
      toolManifestSha256: sha256(JSON.stringify(manifest.capabilities)),
      provenance: {
        repo: 'OpenScienceInfra',
        commit,
      },
    };

    if (!validateRegistryApp(registryEntry)) {
      for (const err of validateRegistryApp.errors ?? []) {
        fail(`${slug} registry entry error at ${err.instancePath || '/'}: ${err.message}`);
      }
    }
    registryApps.push(registryEntry);
  }

  if (errors.length > 0) {
    console.error(`Validation failed with ${errors.length} error(s):`);
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }

  mkdirSync(DIST_DIR, { recursive: true });
  const fragment = {
    schemaVersion: 'registry.v2.fragment',
    generatedAtIso: new Date().toISOString(),
    apps: registryApps,
  };
  const outPath = path.join(DIST_DIR, 'registry-fragment.json');
  writeFileSync(outPath, `${JSON.stringify(fragment, null, 2)}\n`);

  console.log(`Validated ${registryApps.length} Tier-B micro-apps against osi-app.v2 and registry.v2 schemas (0 errors).`);
  console.log(`Zero duplicate numerical solvers detected across ${sourceFiles.length} source files.`);
  console.log(`Wrote ${path.relative(REPO_ROOT, outPath)}`);
}

main();
