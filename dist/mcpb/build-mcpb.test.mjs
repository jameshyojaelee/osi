import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  EXPECTED_DEFAULT_PRIVACY,
  EXPECTED_DEFAULT_VAULT,
  EXPECTED_PACKAGE_NAME,
  REQUIRED_META_MCP_TOOLS,
  buildMcpbBundle,
  computeSha256,
  parseZipEntries,
  validateManifest,
  validatePackageJson,
  verifyMcpbBundle,
} from './build-mcpb.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeTempDir(prefix = 'osi-mcpb-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function readCheckedInManifest() {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'manifest.json'), 'utf8'));
}

function readCheckedInPackage() {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
}

test('checked-in package.json and manifest.json satisfy all SPEC invariants', () => {
  const pkg = readCheckedInPackage();
  const pkgResult = validatePackageJson(pkg);
  assert.equal(pkgResult.valid, true, pkgResult.errors.join('; '));
  assert.equal(pkg.name, EXPECTED_PACKAGE_NAME);
  assert.equal(pkg.type, 'module');

  const manifest = readCheckedInManifest();
  const manifestResult = validateManifest(manifest);
  assert.equal(manifestResult.valid, true, manifestResult.errors.join('; '));

  assert.equal(manifest.name, 'openscienceinfra');
  assert.equal(manifest.server.mcp_config.command, 'openscienceinfra');
  assert.equal(manifest.server.mcp_config.args[0], 'mcp');
  assert.equal(manifest.server.mcp_config.args[1], '--stdio');
  assert.equal(manifest.user_config.vault_root.default, EXPECTED_DEFAULT_VAULT);
  assert.equal(manifest.user_config.privacy_tier.default, EXPECTED_DEFAULT_PRIVACY);
  assert.deepEqual(
    manifest.tools.map((t) => t.name),
    REQUIRED_META_MCP_TOOLS
  );
});

test('validateManifest rejects privacy, vault, command, tool, and exclusion violations', () => {
  const base = readCheckedInManifest();

  const badVault = structuredClone(base);
  badVault.user_config.vault_root.default = '~/Documents/OSI-Vault';
  const badVaultRes = validateManifest(badVault);
  assert.equal(badVaultRes.valid, false);
  assert.match(badVaultRes.errors.join('\n'), /OSI-Vault|Documents/);

  const badPrivacy = structuredClone(base);
  badPrivacy.user_config.privacy_tier.default = 'open_local_default';
  const badPrivacyRes = validateManifest(badPrivacy);
  assert.equal(badPrivacyRes.valid, false);
  assert.match(badPrivacyRes.errors.join('\n'), /summary_only/);

  const badArgs = structuredClone(base);
  badArgs.server.mcp_config.args = ['mcp', '--http'];
  const badArgsRes = validateManifest(badArgs);
  assert.equal(badArgsRes.valid, false);
  assert.match(badArgsRes.errors.join('\n'), /mcp --stdio/);

  const missingTool = structuredClone(base);
  missingTool.tools = missingTool.tools.filter((t) => t.name !== 'osi_install');
  const missingToolRes = validateManifest(missingTool);
  assert.equal(missingToolRes.valid, false);
  assert.match(missingToolRes.errors.join('\n'), /osi_install/);

  const excludedRef = structuredClone(base);
  excludedRef.description += ' /Users/alice/private-repo';
  const excludedRes = validateManifest(excludedRef);
  assert.equal(excludedRes.valid, false);
  assert.match(excludedRes.errors.join('\n'), /forbidden excluded repository/);
});

test('buildMcpbBundle creates byte-for-byte reproducible .mcpb archives and SHA-256 manifests', (t) => {
  const outA = makeTempDir('osi-mcpb-a-');
  const outB = makeTempDir('osi-mcpb-b-');
  t.after(() => {
    fs.rmSync(outA, { recursive: true, force: true });
    fs.rmSync(outB, { recursive: true, force: true });
  });

  const buildA = buildMcpbBundle({ sourceDir: __dirname, outDir: outA });
  const buildB = buildMcpbBundle({ sourceDir: __dirname, outDir: outB });

  const zipA = fs.readFileSync(buildA.bundlePath);
  const zipB = fs.readFileSync(buildB.bundlePath);
  assert.equal(Buffer.compare(zipA, zipB), 0, '.mcpb archive must be byte-for-byte reproducible');

  const shaA = fs.readFileSync(buildA.sha256FilePath, 'utf8');
  const shaB = fs.readFileSync(buildB.sha256FilePath, 'utf8');
  assert.equal(shaA, shaB);

  const checkA = fs.readFileSync(buildA.checksumsPath, 'utf8');
  const checkB = fs.readFileSync(buildB.checksumsPath, 'utf8');
  assert.equal(checkA, checkB);

  const verified = verifyMcpbBundle(outA);
  assert.equal(verified.verified, true);
  assert.equal(verified.bundleSha256, computeSha256(zipA));

  const entries = parseZipEntries(zipA);
  const entryPaths = entries.map((e) => e.path);
  assert.ok(entryPaths.includes('manifest.json'));
  assert.ok(entryPaths.includes('package.json'));
  assert.ok(entryPaths.includes('README.md'));
  assert.ok(entryPaths.includes('LICENSE'));

  const packedManifest = JSON.parse(
    entries.find((e) => e.path === 'manifest.json').data.toString('utf8')
  );
  assert.equal(packedManifest.name, 'openscienceinfra');
  assert.equal(packedManifest.user_config.vault_root.default, '~/OSI-Vault');
});

test('verifyMcpbBundle detects bundle tampering and supports optional binary inclusion', (t) => {
  const outDir = makeTempDir('osi-mcpb-tamper-');
  const binDir = makeTempDir('osi-mcpb-bin-');
  t.after(() => {
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
  });

  const dummyBin = path.join(binDir, 'openscienceinfra');
  fs.writeFileSync(dummyBin, '#!/bin/sh\necho stub\n', { mode: 0o755 });

  const built = buildMcpbBundle({
    sourceDir: __dirname,
    outDir,
    includeBinary: dummyBin,
  });

  const entries = parseZipEntries(fs.readFileSync(built.bundlePath));
  assert.ok(entries.some((e) => e.path === 'bin/openscienceinfra'));

  const verified = verifyMcpbBundle(outDir);
  assert.equal(verified.verified, true);

  // Tamper 1 byte inside the .mcpb archive
  const tampered = Buffer.from(fs.readFileSync(built.bundlePath));
  tampered[tampered.length - 1] ^= 0x01;
  fs.writeFileSync(built.bundlePath, tampered);

  assert.throws(() => verifyMcpbBundle(outDir), /SHA-256 mismatch/);
});

test('CLI validate-only, build, verify, and host unzip interoperability succeed', (t) => {
  const outDir = makeTempDir('osi-mcpb-cli-');
  t.after(() => fs.rmSync(outDir, { recursive: true, force: true }));

  const validateOut = execFileSync(
    process.execPath,
    [path.join(__dirname, 'build-mcpb.mjs'), '--validate-only'],
    { encoding: 'utf8' }
  );
  const validateJson = JSON.parse(validateOut);
  assert.equal(validateJson.ok, true);
  assert.equal(validateJson.package, '@openscienceinfra/mcpb');
  assert.equal(validateJson.defaultVault, '~/OSI-Vault');
  assert.equal(validateJson.defaultPrivacy, 'summary_only');
  assert.equal(validateJson.toolCount, 8);

  const buildOut = execFileSync(
    process.execPath,
    [path.join(__dirname, 'build-mcpb.mjs'), '--out', outDir],
    { encoding: 'utf8' }
  );
  const buildJson = JSON.parse(buildOut);
  assert.equal(buildJson.ok, true);
  assert.ok(fs.existsSync(buildJson.bundlePath));

  const verifyOut = execFileSync(
    process.execPath,
    [path.join(__dirname, 'build-mcpb.mjs'), '--verify', '--out', outDir],
    { encoding: 'utf8' }
  );
  const verifyJson = JSON.parse(verifyOut);
  assert.equal(verifyJson.ok, true);
  assert.equal(verifyJson.verified, true);

  // Check standard system `unzip -t` compatibility if installed on host
  try {
    execFileSync('unzip', ['-t', buildJson.bundlePath], { stdio: 'pipe' });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return;
    }
    throw err;
  }
});
