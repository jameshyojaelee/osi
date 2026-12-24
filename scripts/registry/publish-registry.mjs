#!/usr/bin/env node
/**
 * publish-registry.mjs
 *
 * Production-grade TUF Signed Registry & Cloudflare R2 Publisher for OpenScienceInfra
 * (`registry.openscienceinfra.com`).
 *
 * Interoperates 100% with:
 * - `crates/osi-core/src/tuf.rs` (`TufVerifier`, `RootMetadata`, `TargetsMetadata`, `SnapshotMetadata`, `TimestampMetadata`)
 * - `crates/osi-core/src/manifest.rs` (`parse_registry`, `Registry::verify`, `verify_ed25519`)
 * - `crates/osi-supervisor/src/store.rs` (`trusted_keys.json` format: `keyId -> [u8; 32]`)
 * - `OpenScienceInfra-iOS/apps/hub/src/lib/registryLoader.ts` (`verifySignedRegistry`)
 *
 * Zero external dependencies — pure Node.js `node:crypto` Ed25519 + SHA-256 + RFC 8785 JCS.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const OSI_TUF_SPEC_VERSION = 'osi-tuf.v1';
export const OSI_DETACHED_SIG_SCHEMA = 'osi-detached-sig.v1';
export const OSI_R2_UPLOAD_PLAN_SCHEMA = 'osi-r2-upload-plan.v1';
export const DEFAULT_REGISTRY_ORIGIN = 'https://registry.openscienceinfra.com';
export const DEFAULT_BUNDLES_ORIGIN = 'https://bundles.openscienceinfra.com';
export const DEFAULT_R2_BUCKET = 'osi-registry';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HARDCODED_DEV_SEEDS = ['osi-dev-ephemeral', 'osi-r2-bundles-dev'];
const SAFE_ROLE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// -------------------------------------------------------------------------------------------------
// RFC 8785 Canonical JSON & Crypto Primitives
// -------------------------------------------------------------------------------------------------

/**
 * RFC 8785 (JCS) canonical JSON serializer matching `osi-core::canonical::canonical_json`.
 * Rejects non-finite numbers (`NaN`, `±Infinity`), sorts keys by UTF-16 code units, drops `undefined`.
 */
export function canonicalJson(value) {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean' || kind === 'string') return JSON.stringify(value);
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Non-finite number cannot be serialized to RFC 8785 canonical JSON');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (kind === 'object') {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
  }
  throw new Error(`Unsupported value type for canonical JSON: ${kind}`);
}

/** Lowercase 64-char SHA-256 hex digest. */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/** Construct a Node.js Ed25519 PrivateKeyObject from a 32-byte seed hex string. */
function privateKeyFromSeedHex(seedHex) {
  const seed = Buffer.from(seedHex, 'hex');
  if (seed.length !== 32) {
    throw new Error('Ed25519 private seed must be 32 bytes (64 hex chars)');
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

/** Construct a Node.js Ed25519 PublicKeyObject from a 32-byte public key hex string. */
function publicKeyFromHex(pubkeyHex) {
  const raw = Buffer.from(pubkeyHex, 'hex');
  if (raw.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes (64 hex chars)');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

/** Derive a deterministic Ed25519 keypair from `(seed, keyId)` for reproducible dev/CI keygen. */
export function deriveEd25519Keypair(seed, keyId) {
  const seedBytes = crypto
    .createHash('sha256')
    .update(`osi-tuf-ed25519-v1:${seed}:${keyId}`)
    .digest();
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seedBytes]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  return {
    keyId,
    publicKeyHex: rawPub.toString('hex'),
    privateKeySeedHex: seedBytes.toString('hex'),
  };
}

/** Sign raw bytes with an Ed25519 32-byte seed, returning 128-char lowercase hex signature. */
export function signEd25519Hex(privateKeySeedHex, data) {
  const privateKey = privateKeyFromSeedHex(privateKeySeedHex);
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data);
  return crypto.sign(null, payload, privateKey).toString('hex');
}

/** Verify a 128-char hex Ed25519 signature over raw bytes. */
export function verifyEd25519Hex(publicKeyHex, data, sigHex) {
  if (!/^[0-9a-f]{64}$/i.test(publicKeyHex) || !/^[0-9a-f]{128}$/i.test(sigHex)) {
    return false;
  }
  try {
    const publicKey = publicKeyFromHex(publicKeyHex);
    const payload = Buffer.isBuffer(data) ? data : Buffer.from(data);
    return crypto.verify(null, payload, publicKey, Buffer.from(sigHex, 'hex'));
  } catch {
    return false;
  }
}

function pathExistsStrict(filePath) {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
}

/**
 * Atomically write a file via unique temp file in the same directory + `chmod` + `rename`.
 * When `strictMode` is set (e.g. `0o600` for private keys), guarantees final permissions even if
 * an older file existed with looser permissions.
 */
function writeFileAtomic(filePath, content, { mode = null, force = true } = {}) {
  if (!force && pathExistsStrict(filePath)) {
    throw new Error(`Refusing to overwrite existing file ${filePath}; pass --force to overwrite`);
  }
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`,
  );
  try {
    const writeOpts = mode !== null ? { mode, flag: 'wx' } : { flag: 'wx' };
    fs.writeFileSync(tmpPath, content, writeOpts);
    if (mode !== null) {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, filePath);
    if (mode !== null) {
      fs.chmodSync(filePath, mode);
    }
  } catch (err) {
    try {
      if (pathExistsStrict(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/** Return true if any key in `keyset` matches keys derived from known hardcoded dev seeds. */
export function isDerivedFromDevSeed(keyset) {
  if (!keyset || typeof keyset !== 'object' || !keyset.keys || typeof keyset.keys !== 'object') {
    return false;
  }
  for (const devSeed of HARDCODED_DEV_SEEDS) {
    for (const [keyId, kp] of Object.entries(keyset.keys)) {
      if (!kp || typeof kp !== 'object') continue;
      const derived = deriveEd25519Keypair(devSeed, keyId);
      if (
        (typeof kp.publicKeyHex === 'string' &&
          kp.publicKeyHex.toLowerCase() === derived.publicKeyHex.toLowerCase()) ||
        (typeof kp.privateKeySeedHex === 'string' &&
          kp.privateKeySeedHex.toLowerCase() === derived.privateKeySeedHex.toLowerCase())
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Validate that a keyset (and optional CLI `--keys-dir`) is safe for `--upload`.
 * Refuses missing `--keys-dir`, missing `keyset.private.json`, deterministic test keysets,
 * and keysets derived from hardcoded dev seeds.
 */
export function assertProductionUploadKeyset(keyset, { keysDir } = {}) {
  if (keysDir !== undefined) {
    if (!keysDir || typeof keysDir !== 'string') {
      throw new Error(
        'Refusing --upload: explicit --keys-dir pointing to a non-deterministic production keyset is required',
      );
    }
    const resolvedDir = path.resolve(keysDir);
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
      throw new Error(`Refusing --upload: --keys-dir does not exist: ${resolvedDir}`);
    }
    if (!fs.existsSync(privPath) || !fs.statSync(privPath).isFile()) {
      throw new Error(`Refusing --upload: keyset.private.json not found in ${resolvedDir}`);
    }
  }
  if (!keyset || typeof keyset !== 'object' || !keyset.keys || !keyset.roles) {
    throw new Error('Refusing --upload: invalid or missing TUF keyset');
  }
  if (keyset.deterministic === true) {
    throw new Error(
      'Refusing --upload: deterministic test keyset (deterministic: true) cannot be used for production uploads',
    );
  }
  if (isDerivedFromDevSeed(keyset)) {
    throw new Error(
      'Refusing --upload: keyset derived from hardcoded dev seed cannot be used for production uploads',
    );
  }
}

/**
 * Generate a complete TUF Ed25519 keyset (2-of-3 root, 2-of-3 targets, 1-of-1 snapshot, 1-of-1 timestamp).
 * Deterministic when `seed` is provided; cryptographically random when omitted.
 * Refuses to overwrite an existing `keyset.private.json` unless `force: true`.
 */
export function generateTufKeyset({ seed = null, outDir = null, force = false } = {}) {
  const masterSeed = seed ?? crypto.randomBytes(32).toString('hex');
  const keyIds = [
    'osi-root-1',
    'osi-root-2',
    'osi-root-3',
    'osi-targets-1',
    'osi-targets-2',
    'osi-targets-3',
    'osi-snapshot-1',
    'osi-timestamp-1',
  ];

  const keys = {};
  const publicKeys = {};
  for (const keyId of keyIds) {
    const kp = deriveEd25519Keypair(masterSeed, keyId);
    keys[keyId] = kp;
    publicKeys[keyId] = kp.publicKeyHex;
  }

  const keyset = {
    schemaVersion: 'osi-tuf-keyset.v1',
    deterministic: seed !== null,
    roles: {
      root: { keyIds: ['osi-root-1', 'osi-root-2', 'osi-root-3'], threshold: 2 },
      targets: { keyIds: ['osi-targets-1', 'osi-targets-2', 'osi-targets-3'], threshold: 2 },
      snapshot: { keyIds: ['osi-snapshot-1'], threshold: 1 },
      timestamp: { keyIds: ['osi-timestamp-1'], threshold: 1 },
    },
    keys,
  };

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    const privPath = path.join(outDir, 'keyset.private.json');
    if (!force && pathExistsStrict(privPath)) {
      throw new Error(
        `Refusing to overwrite existing keyset at ${privPath}; pass --force to overwrite`,
      );
    }
    writeFileAtomic(privPath, JSON.stringify(keyset, null, 2) + '\n', {
      mode: 0o600,
      force,
    });
    writeFileAtomic(
      path.join(outDir, 'keyset.public.json'),
      JSON.stringify(
        { schemaVersion: 'osi-tuf-public-keys.v1', roles: keyset.roles, keys: publicKeys },
        null,
        2,
      ) + '\n',
      { force: true },
    );
    writeFileAtomic(
      path.join(outDir, 'trusted_keys.json'),
      JSON.stringify(buildTrustedKeysByteMap(keyset), null, 2) + '\n',
      { force: true },
    );
  }

  return keyset;
}

/** Build `keyId -> number[32]` map compatible with `osi-supervisor` `trusted_keys.json`. */
export function buildTrustedKeysByteMap(keyset) {
  const map = {};
  for (const keyId of keyset.roles.targets.keyIds) {
    const hex = keyset.keys[keyId].publicKeyHex;
    map[keyId] = Array.from(Buffer.from(hex, 'hex'));
  }
  return map;
}

/** Sign a TUF metadata payload (RFC 8785 canonical JSON) with the given signing key records. */
export function signTufMetadata(signedPayload, signingKeys) {
  const canonicalBytes = Buffer.from(canonicalJson(signedPayload), 'utf8');
  const signatures = signingKeys.map((k) => ({
    keyId: k.keyId,
    sigHex: signEd25519Hex(k.privateKeySeedHex, canonicalBytes),
  }));
  return { signed: signedPayload, signatures };
}

/** Compute `RootMetadata::fingerprint()` matching `osi-core::tuf::RootMetadata::fingerprint`. */
export function computeRootFingerprint(rootSigned) {
  return sha256Hex(Buffer.from(canonicalJson(rootSigned), 'utf8'));
}

// -------------------------------------------------------------------------------------------------
// Pack & Micro-App Collection -> registry.v2
// -------------------------------------------------------------------------------------------------

function readGitCommit(dir) {
  try {
    return execFileSync('git', ['-C', dir, 'rev-parse', '--short=12', 'HEAD'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return 'local-dev';
  }
}

/**
 * Scan `packs/*` and build strict `registry.v2` app entries conforming to `schemas/registry.v2.schema.json`.
 */
export function collectPackAppEntries({
  packsDir,
  registryOrigin = DEFAULT_REGISTRY_ORIGIN,
  repoName = 'OpenScienceInfra',
  commit = null,
} = {}) {
  if (!packsDir || !fs.existsSync(packsDir)) return [];
  const origin = registryOrigin.replace(/\/+$/, '');
  const resolvedCommit = commit ?? readGitCommit(path.dirname(packsDir));
  const entries = [];

  const folders = fs
    .readdirSync(packsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && !d.name.startsWith('.'))
    .map((d) => d.name)
    .sort();

  for (const folder of folders) {
    const manifestPath = path.join(packsDir, folder, 'osi-app.json');
    if (!fs.existsSync(manifestPath)) continue;
    const rawManifest = fs.readFileSync(manifestPath);
    const manifest = JSON.parse(rawManifest.toString('utf8'));
    const schemasPath = path.join(packsDir, folder, 'schemas.json');
    const rawSchemas = fs.existsSync(schemasPath) ? fs.readFileSync(schemasPath) : rawManifest;

    const manifestSha256 = sha256Hex(rawManifest);
    const toolManifestSha256 = sha256Hex(rawSchemas);

    const description =
      manifest.v1Compat?.tagline ||
      manifest.capabilities?.[0]?.description ||
      `${manifest.name} (${manifest.discipline}) OSI pack`;

    const tagSet = new Set([
      `tier-${String(manifest.tier).toLowerCase()}`,
      manifest.discipline,
      manifest.runtime,
      manifest.engineOwner,
    ]);
    const tags = Array.from(tagSet).filter((t) => typeof t === 'string' && t.length > 0);

    entries.push({
      id: manifest.id,
      version: manifest.version,
      tier: manifest.tier,
      discipline: manifest.discipline,
      engineOwner: manifest.engineOwner,
      runtime: manifest.runtime,
      description,
      tags,
      minHostVersion: '0.1.0',
      platforms: {
        'pack-manifest': {
          url: `${origin}/packs/${manifest.id}/${manifest.version}/osi-app.json`,
          sizeBytes: rawManifest.length,
          sha256: manifestSha256,
        },
        'tool-schemas': {
          url: `${origin}/packs/${manifest.id}/${manifest.version}/schemas.json`,
          sizeBytes: rawSchemas.length,
          sha256: toolManifestSha256,
        },
      },
      manifestSha256,
      toolManifestSha256,
      provenance: {
        repo: repoName,
        commit: resolvedCommit,
      },
      revoked: false,
    });
  }
  return entries;
}

/**
 * Load `micro-apps/dist/registry-fragment.json` and sanitize each entry to strict `registry.v2` schema.
 */
export function loadMicroAppFragment(fragmentPath) {
  if (!fragmentPath || !fs.existsSync(fragmentPath)) return [];
  const doc = JSON.parse(fs.readFileSync(fragmentPath, 'utf8'));
  const apps = Array.isArray(doc.apps) ? doc.apps : [];
  return apps.map((app) => {
    const clean = {
      id: app.id,
      version: app.version,
      tier: app.tier,
      discipline: app.discipline,
      engineOwner: app.engineOwner,
      runtime: app.runtime,
      description: app.description,
      tags: Array.isArray(app.tags) ? app.tags : [],
      minHostVersion: app.minHostVersion ?? '0.1.0',
      platforms: app.platforms,
      manifestSha256: app.manifestSha256,
      toolManifestSha256: app.toolManifestSha256,
      ...(app.provenance ? { provenance: app.provenance } : {}),
      revoked: Boolean(app.revoked),
    };
    return clean;
  });
}

// -------------------------------------------------------------------------------------------------
// TUF Verification (Node parity with `osi-core::tuf::TufVerifier`)
// -------------------------------------------------------------------------------------------------

function verifyThresholdNode(payloadBytes, signatures, keysMap, roleSpec) {
  const authorized = new Set(roleSpec.keyIds);
  const seenIds = new Set();
  const seenPubs = new Set();

  for (const sig of signatures ?? []) {
    if (!authorized.has(sig.keyId)) continue;
    if (seenIds.has(sig.keyId)) continue;
    const pubHex = keysMap[sig.keyId];
    if (!pubHex || seenPubs.has(pubHex.toLowerCase())) continue;
    if (verifyEd25519Hex(pubHex, payloadBytes, sig.sigHex)) {
      seenIds.add(sig.keyId);
      seenPubs.add(pubHex.toLowerCase());
    }
  }
  if (seenPubs.size < roleSpec.threshold) {
    throw new Error(
      `Threshold verification failed: got ${seenPubs.size} distinct valid signatures, need ${roleSpec.threshold}`,
    );
  }
}

function delegationPrefixAllowsAppIdNode(prefix, appId) {
  if (
    !prefix ||
    prefix.startsWith('/') ||
    prefix.includes('\\') ||
    prefix.includes('..') ||
    !appId ||
    appId.startsWith('/') ||
    appId.includes('\\') ||
    appId.includes('..')
  ) {
    return false;
  }
  if (prefix.endsWith('/')) {
    const stem = prefix.slice(0, -1);
    if (!stem) return false;
    return appId === stem || appId.startsWith(`${stem}-`) || appId.startsWith(prefix);
  }
  return appId.startsWith(prefix);
}

function delegationPrefixAllowsNode(prefix, targetPath, appId) {
  if (
    !targetPath ||
    targetPath.startsWith('/') ||
    targetPath.endsWith('/') ||
    targetPath.includes('\\') ||
    targetPath.includes('..') ||
    targetPath.includes('//')
  ) {
    return false;
  }
  return delegationPrefixAllowsAppIdNode(prefix, appId) && targetPath.startsWith(prefix);
}

function parseDelegatedMetaPath(metaPath) {
  if (!metaPath || metaPath.startsWith('/') || metaPath.includes('\\') || metaPath.includes('..')) {
    throw new Error(`Unsafe delegated metadata path in snapshot.meta: ${metaPath}`);
  }
  const stripped = metaPath.startsWith('delegations/') ? metaPath.slice('delegations/'.length) : metaPath;
  if (!stripped.endsWith('.json')) {
    throw new Error(`Delegated metadata path in snapshot.meta must end with .json: ${metaPath}`);
  }
  const roleName = stripped.slice(0, -'.json'.length);
  if (!roleName || roleName.includes('/') || ['targets', 'root', 'snapshot', 'timestamp'].includes(roleName)) {
    throw new Error(`Invalid delegated role path in snapshot.meta: ${metaPath}`);
  }
  return roleName;
}

/**
 * Verify a complete TUF metadata bundle + `registry.json` + detached `registry.json.sig`
 * + any snapshot-pinned delegated targets metadata.
 */
export function verifyPublishedBundle({
  rootBytes,
  timestampBytes,
  snapshotBytes,
  targetsBytes,
  delegatedTargetsBytes = {},
  registryBytes,
  detachedSigBytes,
  nowIso = new Date().toISOString(),
  maxTimestampTtlSecs = 86_400,
}) {
  const nowMs = Date.parse(nowIso);
  if (Number.isNaN(nowMs)) throw new Error(`Invalid nowIso: ${nowIso}`);

  const root = JSON.parse(Buffer.from(rootBytes).toString('utf8'));
  const timestamp = JSON.parse(Buffer.from(timestampBytes).toString('utf8'));
  const snapshot = JSON.parse(Buffer.from(snapshotBytes).toString('utf8'));
  const targets = JSON.parse(Buffer.from(targetsBytes).toString('utf8'));

  // 1. Root self-signatures & expiry
  verifyThresholdNode(
    Buffer.from(canonicalJson(root.signed), 'utf8'),
    root.signatures,
    root.signed.keys,
    root.signed.roles.root,
  );
  if (nowMs > Date.parse(root.signed.expires)) throw new Error('Root metadata expired');

  // 2. Timestamp signatures, expiry & TTL cap
  verifyThresholdNode(
    Buffer.from(canonicalJson(timestamp.signed), 'utf8'),
    timestamp.signatures,
    root.signed.keys,
    root.signed.roles.timestamp,
  );
  const tsExpiresMs = Date.parse(timestamp.signed.expires);
  if (nowMs > tsExpiresMs) throw new Error('Timestamp metadata expired');
  if (maxTimestampTtlSecs !== null && tsExpiresMs - nowMs > maxTimestampTtlSecs * 1000) {
    throw new Error('Timestamp expiry exceeds maximum allowed TTL');
  }

  // 3. Snapshot pin, signatures & expiry
  const snapBuf = Buffer.from(snapshotBytes);
  if (
    snapshot.signed.version !== timestamp.signed.snapshot.version ||
    sha256Hex(snapBuf) !== timestamp.signed.snapshot.sha256 ||
    (timestamp.signed.snapshot.length !== undefined && snapBuf.length !== timestamp.signed.snapshot.length)
  ) {
    throw new Error('Snapshot metadata does not match timestamp pin');
  }
  verifyThresholdNode(
    Buffer.from(canonicalJson(snapshot.signed), 'utf8'),
    snapshot.signatures,
    root.signed.keys,
    root.signed.roles.snapshot,
  );
  if (nowMs > Date.parse(snapshot.signed.expires)) throw new Error('Snapshot metadata expired');

  // 4. Targets pin, signatures & expiry
  const targetsBuf = Buffer.from(targetsBytes);
  const targetsPin = snapshot.signed.meta['targets.json'];
  if (
    !targetsPin ||
    targets.signed.version !== targetsPin.version ||
    sha256Hex(targetsBuf) !== targetsPin.sha256 ||
    (targetsPin.length !== undefined && targetsBuf.length !== targetsPin.length)
  ) {
    throw new Error('Targets metadata does not match snapshot pin');
  }
  verifyThresholdNode(
    Buffer.from(canonicalJson(targets.signed), 'utf8'),
    targets.signatures,
    root.signed.keys,
    root.signed.roles.targets,
  );
  if (nowMs > Date.parse(targets.signed.expires)) throw new Error('Targets metadata expired');

  // 4b. Verify EVERY delegated metadata file pinned in snapshot.meta (completeness check)
  const suppliedDelegated = delegatedTargetsBytes ?? {};
  const verifiedDelegatedKeys = new Set();
  for (const [metaPath, pin] of Object.entries(snapshot.signed.meta)) {
    if (metaPath === 'targets.json') continue;
    const roleName = parseDelegatedMetaPath(metaPath);
    const rawDelegated = suppliedDelegated[roleName] ?? suppliedDelegated[metaPath];
    if (!rawDelegated) {
      throw new Error(`Snapshot-pinned delegated targets metadata missing from bundle: ${metaPath}`);
    }
    const delBuf = Buffer.from(rawDelegated);
    const delObj = JSON.parse(delBuf.toString('utf8'));
    if (
      delObj.signed.role !== roleName ||
      delObj.signed.version !== pin.version ||
      sha256Hex(delBuf) !== pin.sha256 ||
      (pin.length !== undefined && delBuf.length !== pin.length)
    ) {
      throw new Error(`Delegated targets metadata does not match snapshot pin: ${metaPath}`);
    }
    const roleDef = targets.signed.delegations?.roles?.find((r) => r.name === roleName);
    if (!roleDef) {
      throw new Error(`Delegated role not declared in targets.json: ${roleName}`);
    }
    verifyThresholdNode(
      Buffer.from(canonicalJson(delObj.signed), 'utf8'),
      delObj.signatures,
      targets.signed.delegations.keys,
      { keyIds: roleDef.keyIds, threshold: roleDef.threshold },
    );
    if (nowMs > Date.parse(delObj.signed.expires)) {
      throw new Error(`Delegated targets metadata expired: ${roleName}`);
    }
    for (const [tPath, entry] of Object.entries(delObj.signed.targets ?? {})) {
      if (!roleDef.prefixes.some((p) => delegationPrefixAllowsNode(p, tPath, entry.appId))) {
        throw new Error(`Delegated target violates prefix restriction: ${roleName} -> ${tPath}`);
      }
    }
    for (const rev of delObj.signed.revoked ?? []) {
      if (!roleDef.prefixes.some((p) => delegationPrefixAllowsAppIdNode(p, rev.appId))) {
        throw new Error(`Delegated revocation violates prefix restriction: ${roleName} -> ${rev.appId}`);
      }
    }
    verifiedDelegatedKeys.add(suppliedDelegated[roleName] ? roleName : metaPath);
  }
  for (const suppliedKey of Object.keys(suppliedDelegated)) {
    if (!verifiedDelegatedKeys.has(suppliedKey)) {
      throw new Error(`Delegated targets file is not pinned in snapshot metadata: ${suppliedKey}`);
    }
  }

  // 5. Verify registry.json inside targets.json + registry.v2 inline signing + detached registry.json.sig
  if (registryBytes) {
    const regBuf = Buffer.from(registryBytes);
    const regPin = targets.signed.targets['registry.json'];
    if (!regPin || regBuf.length !== regPin.length || sha256Hex(regBuf) !== regPin.sha256) {
      throw new Error('registry.json does not match TUF targets.json pin');
    }

    const regDoc = JSON.parse(regBuf.toString('utf8'));
    if (regDoc.schemaVersion !== 'registry.v2') {
      throw new Error(`Unexpected registry schemaVersion: ${regDoc.schemaVersion}`);
    }
    const registryTargetsPayload = Buffer.from(
      canonicalJson({
        targetsVersion: regDoc.signing.targetsVersion,
        expiresIso: regDoc.signing.expiresIso,
        apps: regDoc.apps,
      }),
      'utf8',
    );
    verifyThresholdNode(
      registryTargetsPayload,
      regDoc.signing.signatures,
      root.signed.keys,
      root.signed.roles.targets,
    );

    if (detachedSigBytes) {
      const detached = JSON.parse(Buffer.from(detachedSigBytes).toString('utf8'));
      if (
        detached.schemaVersion !== OSI_DETACHED_SIG_SCHEMA ||
        detached.length !== regBuf.length ||
        detached.sha256 !== sha256Hex(regBuf)
      ) {
        throw new Error('Detached registry.json.sig digest/length mismatch');
      }
      verifyThresholdNode(regBuf, detached.signatures, root.signed.keys, root.signed.roles.targets);
    }
  }

  return {
    ok: true,
    rootVersion: root.signed.version,
    rootFingerprint: computeRootFingerprint(root.signed),
    timestampVersion: timestamp.signed.version,
    snapshotVersion: snapshot.signed.version,
    targetsVersion: targets.signed.version,
    targetCount: Object.keys(targets.signed.targets).length,
    delegatedCount: verifiedDelegatedKeys.size,
  };
}

// -------------------------------------------------------------------------------------------------
// Registry + TUF Bundle Builder & R2 Upload Planner
// -------------------------------------------------------------------------------------------------

function addSecondsIso(baseIso, seconds) {
  const ms = Date.parse(baseIso);
  if (Number.isNaN(ms)) throw new Error(`Invalid base ISO timestamp: ${baseIso}`);
  return new Date(ms + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function normalizeUrlToTargetPath(url, fallback) {
  try {
    const parsed = new URL(url);
    const clean = parsed.pathname.replace(/^\/+/, '');
    return clean || fallback;
  } catch {
    return fallback;
  }
}

function selectAuthorizedSigners(keyset, roleSpec, trustedKeysMap, roleLabel) {
  const signers = [];
  const seenPubs = new Set();
  for (const keyId of roleSpec.keyIds) {
    const kp = keyset?.keys?.[keyId];
    const expectedPub = trustedKeysMap?.[keyId];
    if (!kp || !expectedPub) continue;
    if (kp.publicKeyHex.toLowerCase() !== expectedPub.toLowerCase()) continue;
    if (seenPubs.has(expectedPub.toLowerCase())) continue;
    seenPubs.add(expectedPub.toLowerCase());
    signers.push(kp);
    if (signers.length >= roleSpec.threshold) break;
  }
  if (signers.length < roleSpec.threshold) {
    throw new Error(
      `Active keyset lacks enough authorized keys for ${roleLabel} role (${signers.length}/${roleSpec.threshold}); use --rotate-root with old keys if changing root/role keys`,
    );
  }
  return signers;
}

function normalizeDelegations(delegations) {
  if (!delegations) return null;
  return {
    keys: { ...(delegations.keys ?? {}) },
    roles: (delegations.roles ?? []).map((role) => ({
      name: role.name,
      keyIds: [...role.keyIds],
      threshold: role.threshold,
      prefixes: [...role.prefixes],
      terminating: Boolean(role.terminating),
    })),
  };
}

/**
 * Build canonical `registry.json`, detached `registry.json.sig`, full TUF metadata
 * (`root.json`, `targets.json`, `snapshot.json`, `timestamp.json` + consistent-snapshot copies),
 * `trusted_keys.json`, and `r2-upload-manifest.json`.
 *
 * Root lifecycle guarantees:
 * - If an existing signed `root.json` exists in `outDir/tuf/root.json` (or `existingRootPath`)
 *   and `rotateRoot` is false, reuses that exact signed `root.json` byte-for-byte and keeps
 *   `tuf/<v>.root.json` immutable.
 * - When `rotateRoot: true`, increments `rootVersion` (`v -> v + 1`), signs with BOTH old and
 *   new root thresholds, writes `tuf/<v+1>.root.json`, and keeps `tuf/<v>.root.json` untouched.
 */
export function buildSignedRegistry({
  packsDir = path.join(REPO_ROOT, 'packs'),
  microAppsFragment = path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
  extraApps = [],
  keyset,
  oldKeyset = null,
  outDir,
  existingRootPath = null,
  rotateRoot = false,
  version = 1,
  rootVersion = 1,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  rootExpiryDays = 365,
  targetsExpiryDays = 90,
  snapshotExpiryDays = 7,
  timestampTtlHours = 24,
  revoked = [],
  delegations = null,
  delegatedTargets = null,
  registryOrigin = DEFAULT_REGISTRY_ORIGIN,
  r2Bucket = DEFAULT_R2_BUCKET,
} = {}) {
  if (!keyset) throw new Error('keyset is required');
  if (!outDir) throw new Error('outDir is required');
  if (!Number.isSafeInteger(version) || version < 1) {
    throw new Error(`version must be a positive integer, got ${version}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const tufDir = path.join(outDir, 'tuf');
  fs.mkdirSync(tufDir, { recursive: true });

  // 1. Collect & deduplicate apps from packs/ + micro-apps fragment + any caller-provided apps
  const packApps = packsDir ? collectPackAppEntries({ packsDir, registryOrigin }) : [];
  const microApps = microAppsFragment ? loadMicroAppFragment(microAppsFragment) : [];
  const combinedMap = new Map();
  for (const app of [...packApps, ...microApps, ...extraApps]) {
    const key = `${app.id}@${app.version}`;
    if (!combinedMap.has(key)) {
      combinedMap.set(key, app);
    }
  }

  // Apply revocations onto registry.v2 app entries as well
  const revokedList = revoked.map((r) =>
    typeof r === 'string'
      ? (() => {
          const [appId, appVersion] = r.split('@');
          return appVersion ? { appId, appVersion } : { appId };
        })()
      : r,
  );
  const isRevoked = (id, ver) =>
    revokedList.some((r) => r.appId === id && (!r.appVersion || r.appVersion === '*' || r.appVersion === ver));

  const apps = Array.from(combinedMap.values())
    .sort((a, b) => (a.id === b.id ? a.version.localeCompare(b.version) : a.id.localeCompare(b.id)))
    .map((app) => ({
      ...app,
      revoked: Boolean(app.revoked) || isRevoked(app.id, app.version),
    }));

  const targetsExpiresIso = addSecondsIso(nowIso, targetsExpiryDays * 86_400);
  const rootExpiresIso = addSecondsIso(nowIso, rootExpiryDays * 86_400);
  const snapshotExpiresIso = addSecondsIso(nowIso, snapshotExpiryDays * 86_400);
  const timestampExpiresIso = addSecondsIso(nowIso, timestampTtlHours * 3_600);

  // 2. Resolve TUF root.json: reuse existing root immutably, rotate v -> v+1, or bootstrap fresh root
  const defaultOutRootPath = path.join(tufDir, 'root.json');
  let resolvedExistingRootPath = null;
  if (existingRootPath) {
    resolvedExistingRootPath = path.resolve(existingRootPath);
    if (!fs.existsSync(resolvedExistingRootPath)) {
      throw new Error(`Existing root.json not found: ${resolvedExistingRootPath}`);
    }
  } else if (fs.existsSync(defaultOutRootPath)) {
    resolvedExistingRootPath = defaultOutRootPath;
  }

  const publicKeysMap = {};
  for (const [id, kp] of Object.entries(keyset.keys)) {
    publicKeysMap[id] = kp.publicKeyHex;
  }

  let rootSigned;
  let rootBytes;
  let effectiveRootVersion;
  let rootReused = false;
  let preservedOldRoot = null;

  if (rotateRoot) {
    if (!resolvedExistingRootPath) {
      throw new Error(
        'Cannot use --rotate-root without an existing root.json in --out-dir or --existing-root',
      );
    }
    const oldRootBytes = fs.readFileSync(resolvedExistingRootPath);
    const oldRootEnv = JSON.parse(oldRootBytes.toString('utf8'));
    verifyThresholdNode(
      Buffer.from(canonicalJson(oldRootEnv.signed), 'utf8'),
      oldRootEnv.signatures,
      oldRootEnv.signed.keys,
      oldRootEnv.signed.roles.root,
    );
    effectiveRootVersion = oldRootEnv.signed.version + 1;
    rootSigned = {
      specVersion: OSI_TUF_SPEC_VERSION,
      role: 'root',
      version: effectiveRootVersion,
      expires: rootExpiresIso,
      consistentSnapshot: true,
      keys: publicKeysMap,
      roles: {
        root: keyset.roles.root,
        targets: keyset.roles.targets,
        snapshot: keyset.roles.snapshot,
        timestamp: keyset.roles.timestamp,
      },
    };
    const oldSigners = selectAuthorizedSigners(
      oldKeyset ?? keyset,
      oldRootEnv.signed.roles.root,
      oldRootEnv.signed.keys,
      'previous root',
    );
    const newSigners = selectAuthorizedSigners(
      keyset,
      rootSigned.roles.root,
      rootSigned.keys,
      'new root',
    );
    const canonicalNewRootBytes = Buffer.from(canonicalJson(rootSigned), 'utf8');
    const signatures = [];
    const seenSigPairs = new Set();
    for (const signer of [...oldSigners, ...newSigners]) {
      const sigHex = signEd25519Hex(signer.privateKeySeedHex, canonicalNewRootBytes);
      const dedupeKey = `${signer.keyId}:${sigHex}`;
      if (!seenSigPairs.has(dedupeKey)) {
        seenSigPairs.add(dedupeKey);
        signatures.push({ keyId: signer.keyId, sigHex });
      }
    }
    const rotatedEnvelope = { signed: rootSigned, signatures };
    // Self-verify BOTH old and new thresholds
    verifyThresholdNode(
      canonicalNewRootBytes,
      rotatedEnvelope.signatures,
      oldRootEnv.signed.keys,
      oldRootEnv.signed.roles.root,
    );
    verifyThresholdNode(
      canonicalNewRootBytes,
      rotatedEnvelope.signatures,
      rootSigned.keys,
      rootSigned.roles.root,
    );
    rootBytes = Buffer.from(canonicalJson(rotatedEnvelope), 'utf8');
    preservedOldRoot = {
      version: oldRootEnv.signed.version,
      bytes: oldRootBytes,
    };
  } else if (resolvedExistingRootPath) {
    const existingRootBytes = fs.readFileSync(resolvedExistingRootPath);
    const existingRootEnv = JSON.parse(existingRootBytes.toString('utf8'));
    verifyThresholdNode(
      Buffer.from(canonicalJson(existingRootEnv.signed), 'utf8'),
      existingRootEnv.signatures,
      existingRootEnv.signed.keys,
      existingRootEnv.signed.roles.root,
    );
    if (Date.parse(nowIso) > Date.parse(existingRootEnv.signed.expires)) {
      throw new Error('Existing root.json is expired; pass --rotate-root to publish a fresh root');
    }
    rootSigned = existingRootEnv.signed;
    rootBytes = existingRootBytes;
    effectiveRootVersion = existingRootEnv.signed.version;
    rootReused = true;
  } else {
    if (!Number.isSafeInteger(rootVersion) || rootVersion < 1) {
      throw new Error(`rootVersion must be a positive integer, got ${rootVersion}`);
    }
    effectiveRootVersion = rootVersion;
    rootSigned = {
      specVersion: OSI_TUF_SPEC_VERSION,
      role: 'root',
      version: effectiveRootVersion,
      expires: rootExpiresIso,
      consistentSnapshot: true,
      keys: publicKeysMap,
      roles: {
        root: keyset.roles.root,
        targets: keyset.roles.targets,
        snapshot: keyset.roles.snapshot,
        timestamp: keyset.roles.timestamp,
      },
    };
    const rootSigners = selectAuthorizedSigners(
      keyset,
      rootSigned.roles.root,
      rootSigned.keys,
      'root',
    );
    const rootEnvelope = signTufMetadata(rootSigned, rootSigners);
    rootBytes = Buffer.from(canonicalJson(rootEnvelope), 'utf8');
  }

  const rootFingerprint = computeRootFingerprint(rootSigned);

  // Select authorized signers against the active (reused, rotated, or fresh) root
  const targetsSigners = selectAuthorizedSigners(
    keyset,
    rootSigned.roles.targets,
    rootSigned.keys,
    'targets',
  );
  const snapshotSigners = selectAuthorizedSigners(
    keyset,
    rootSigned.roles.snapshot,
    rootSigned.keys,
    'snapshot',
  );
  const timestampSigners = selectAuthorizedSigners(
    keyset,
    rootSigned.roles.timestamp,
    rootSigned.keys,
    'timestamp',
  );

  // 3. Sign registry.v2 (`{ targetsVersion, expiresIso, apps }` — exact bytes `osi-core::manifest::Registry::targets_bytes` checks)
  const registryTargetsPayload = Buffer.from(
    canonicalJson({ targetsVersion: version, expiresIso: targetsExpiresIso, apps }),
    'utf8',
  );
  const registryDoc = {
    schemaVersion: 'registry.v2',
    generatedAtIso: nowIso,
    signing: {
      targetsVersion: version,
      expiresIso: targetsExpiresIso,
      signatures: targetsSigners.map((k) => ({
        keyId: k.keyId,
        sigHex: signEd25519Hex(k.privateKeySeedHex, registryTargetsPayload),
      })),
    },
    apps,
  };
  const registryBytes = Buffer.from(canonicalJson(registryDoc), 'utf8');
  const registrySha256 = sha256Hex(registryBytes);

  // 4. Detached signature `registry.json.sig`
  const detachedSig = {
    schemaVersion: OSI_DETACHED_SIG_SCHEMA,
    file: 'registry.json',
    sha256: registrySha256,
    length: registryBytes.length,
    signatures: targetsSigners.map((k) => ({
      keyId: k.keyId,
      sigHex: signEd25519Hex(k.privateKeySeedHex, registryBytes),
    })),
  };
  const detachedSigBytes = Buffer.from(canonicalJson(detachedSig), 'utf8');

  // 5. TUF targets.json (pins `registry.json` + every app platform artifact + delegations + revocations)
  const targetEntries = {
    'registry.json': {
      length: registryBytes.length,
      sha256: registrySha256,
      appId: 'osi-registry',
      appVersion: `${version}.0.0`,
      tier: 'A',
    },
  };
  for (const app of apps) {
    for (const [platform, artifact] of Object.entries(app.platforms ?? {})) {
      const targetPath = normalizeUrlToTargetPath(
        artifact.url,
        `apps/${app.id}/${app.version}/${platform}`,
      );
      if (!targetEntries[targetPath]) {
        targetEntries[targetPath] = {
          length: artifact.sizeBytes,
          sha256: artifact.sha256,
          appId: app.id,
          appVersion: app.version,
          tier: app.tier,
        };
      }
    }
  }
  const normalizedDelegations = normalizeDelegations(delegations);
  const targetsSigned = {
    specVersion: OSI_TUF_SPEC_VERSION,
    role: 'targets',
    version,
    expires: targetsExpiresIso,
    targets: targetEntries,
    ...(normalizedDelegations ? { delegations: normalizedDelegations } : {}),
    revoked: revokedList,
  };
  const targetsEnvelope = signTufMetadata(targetsSigned, targetsSigners);
  const targetsBytes = Buffer.from(canonicalJson(targetsEnvelope), 'utf8');
  const targetsSha256 = sha256Hex(targetsBytes);

  // 5b. Normalize & pin every emitted delegated targets file into snapshot.meta
  const snapshotMeta = {
    'targets.json': {
      version,
      sha256: targetsSha256,
      length: targetsBytes.length,
    },
  };
  const delegatedFilesToWrite = [];
  const delegatedTargetsBytesForVerify = {};

  if (delegatedTargets && Object.keys(delegatedTargets).length > 0) {
    if (!normalizedDelegations) {
      throw new Error('delegatedTargets supplied without delegations definition');
    }
    const declaredRoles = new Set(normalizedDelegations.roles.map((r) => r.name));
    for (const [roleName, rawOrObj] of Object.entries(delegatedTargets)) {
      if (!SAFE_ROLE_NAME_RE.test(roleName) || !declaredRoles.has(roleName)) {
        throw new Error(`Undeclared or invalid delegated role name: ${roleName}`);
      }
      const delBytes = Buffer.isBuffer(rawOrObj)
        ? rawOrObj
        : rawOrObj instanceof Uint8Array
          ? Buffer.from(rawOrObj)
          : typeof rawOrObj === 'string'
            ? Buffer.from(rawOrObj, 'utf8')
            : Buffer.from(canonicalJson(rawOrObj), 'utf8');
      const parsedDel = JSON.parse(delBytes.toString('utf8'));
      if (parsedDel.signed?.role !== roleName) {
        throw new Error(
          `Delegated targets role mismatch for ${roleName}: got ${parsedDel.signed?.role}`,
        );
      }
      const delVersion = parsedDel.signed.version;
      if (!Number.isSafeInteger(delVersion) || delVersion < 1) {
        throw new Error(`Invalid delegated targets version for ${roleName}: ${delVersion}`);
      }
      const metaKey = `delegations/${roleName}.json`;
      snapshotMeta[metaKey] = {
        version: delVersion,
        sha256: sha256Hex(delBytes),
        length: delBytes.length,
      };
      delegatedTargetsBytesForVerify[roleName] = delBytes;
      delegatedFilesToWrite.push(
        {
          rel: `tuf/delegations/${roleName}.json`,
          bytes: delBytes,
          contentType: 'application/json',
          cacheControl: 'public, max-age=300, must-revalidate',
          immutable: false,
        },
        {
          rel: `tuf/delegations/${delVersion}.${roleName}.json`,
          bytes: delBytes,
          contentType: 'application/json',
          cacheControl: 'public, max-age=31536000, immutable',
          immutable: true,
        },
      );
    }
  }

  // 6. TUF snapshot.json (pins exact targets.json + every emitted delegated targets file)
  const snapshotSigned = {
    specVersion: OSI_TUF_SPEC_VERSION,
    role: 'snapshot',
    version,
    expires: snapshotExpiresIso,
    meta: snapshotMeta,
  };
  const snapshotEnvelope = signTufMetadata(snapshotSigned, snapshotSigners);
  const snapshotBytes = Buffer.from(canonicalJson(snapshotEnvelope), 'utf8');
  const snapshotSha256 = sha256Hex(snapshotBytes);

  // Read any existing timestamp.json version in outDir so timestamp.version stays strictly monotonic
  // even when publishing or rotating root after one or more --refresh-timestamp runs.
  let prevTimestampVersion = 0;
  const existingTimestampPath = path.join(tufDir, 'timestamp.json');
  if (fs.existsSync(existingTimestampPath)) {
    try {
      const existingTs = JSON.parse(fs.readFileSync(existingTimestampPath, 'utf8'));
      const v = existingTs?.signed?.version;
      if (Number.isSafeInteger(v) && v >= 1) {
        prevTimestampVersion = v;
      }
    } catch {
      // Ignore corrupt prior file; immutability check below will still guard versioned artifacts.
    }
  }
  const effectiveTimestampVersion = Math.max(version, prevTimestampVersion + 1);

  // 7. TUF timestamp.json (24h TTL freeze-attack protection, pins snapshot.json)
  const timestampSigned = {
    specVersion: OSI_TUF_SPEC_VERSION,
    role: 'timestamp',
    version: effectiveTimestampVersion,
    expires: timestampExpiresIso,
    snapshot: {
      version,
      sha256: snapshotSha256,
      length: snapshotBytes.length,
    },
  };
  const timestampEnvelope = signTufMetadata(timestampSigned, timestampSigners);
  const timestampBytes = Buffer.from(canonicalJson(timestampEnvelope), 'utf8');

  // 8. Self-verify before writing any outputs or upload plan
  const verification = verifyPublishedBundle({
    rootBytes,
    timestampBytes,
    snapshotBytes,
    targetsBytes,
    delegatedTargetsBytes: delegatedTargetsBytesForVerify,
    registryBytes,
    detachedSigBytes,
    nowIso,
    maxTimestampTtlSecs: timestampTtlHours * 3_600,
  });

  // 9. Preserve versioned root files immutably & write all artifacts cleanly
  if (preservedOldRoot) {
    const oldVersionedPath = path.join(tufDir, `${preservedOldRoot.version}.root.json`);
    if (fs.existsSync(oldVersionedPath)) {
      const onDisk = fs.readFileSync(oldVersionedPath);
      if (!onDisk.equals(preservedOldRoot.bytes)) {
        throw new Error(
          `Existing immutable ${preservedOldRoot.version}.root.json differs from rotated source root`,
        );
      }
    } else {
      fs.writeFileSync(oldVersionedPath, preservedOldRoot.bytes);
    }
  }

  const versionedRootRel = `tuf/${effectiveRootVersion}.root.json`;
  const versionedRootAbs = path.join(outDir, versionedRootRel);
  if (rootReused && fs.existsSync(versionedRootAbs)) {
    const existingVersioned = fs.readFileSync(versionedRootAbs);
    if (!existingVersioned.equals(rootBytes)) {
      throw new Error(
        `Refusing to mutate existing ${versionedRootRel} at same rootVersion=${effectiveRootVersion}`,
      );
    }
  }

  const filesToWrite = [
    { rel: 'registry.json', bytes: registryBytes, contentType: 'application/json', cacheControl: 'public, max-age=60, must-revalidate', immutable: false },
    { rel: 'registry.json.sig', bytes: detachedSigBytes, contentType: 'application/json', cacheControl: 'public, max-age=60, must-revalidate', immutable: false },
    { rel: 'tuf/root.json', bytes: rootBytes, contentType: 'application/json', cacheControl: 'public, max-age=300, must-revalidate', immutable: false, preserveIfEqual: rootReused },
    { rel: versionedRootRel, bytes: rootBytes, contentType: 'application/json', cacheControl: 'public, max-age=31536000, immutable', immutable: true, preserveIfEqual: rootReused },
    { rel: 'tuf/targets.json', bytes: targetsBytes, contentType: 'application/json', cacheControl: 'public, max-age=300, must-revalidate', immutable: false },
    { rel: `tuf/${version}.targets.json`, bytes: targetsBytes, contentType: 'application/json', cacheControl: 'public, max-age=31536000, immutable', immutable: true },
    ...delegatedFilesToWrite,
    { rel: 'tuf/snapshot.json', bytes: snapshotBytes, contentType: 'application/json', cacheControl: 'public, max-age=300, must-revalidate', immutable: false },
    { rel: `tuf/${version}.snapshot.json`, bytes: snapshotBytes, contentType: 'application/json', cacheControl: 'public, max-age=31536000, immutable', immutable: true },
    { rel: 'tuf/timestamp.json', bytes: timestampBytes, contentType: 'application/json', cacheControl: 'no-cache, max-age=0, must-revalidate', immutable: false },
  ];

  // Preflight immutability guard BEFORE writing any files: never overwrite any existing
  // versioned `<v>.*.json` metadata file with different bytes.
  for (const item of filesToWrite) {
    if (!item.immutable) continue;
    const absPath = path.join(outDir, item.rel);
    if (fs.existsSync(absPath)) {
      const existing = fs.readFileSync(absPath);
      if (!existing.equals(item.bytes)) {
        throw new Error(
          `Refusing to overwrite immutable versioned TUF file ${item.rel} with different bytes; bump --version`,
        );
      }
    }
  }

  const uploadObjects = [];
  for (const item of filesToWrite) {
    const absPath = path.join(outDir, item.rel);
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    if (
      !(
        (item.preserveIfEqual || item.immutable) &&
        fs.existsSync(absPath) &&
        fs.readFileSync(absPath).equals(item.bytes)
      )
    ) {
      fs.writeFileSync(absPath, item.bytes);
    }
    uploadObjects.push({
      key: item.rel,
      localPath: absPath,
      url: `${registryOrigin.replace(/\/+$/, '')}/${item.rel}`,
      contentType: item.contentType,
      cacheControl: item.cacheControl,
      immutable: item.immutable,
      sha256: sha256Hex(item.bytes),
      sizeBytes: item.bytes.length,
    });
  }

  // Write helper files for desktop host / institutional UpdateSiteConfig pinning
  const trustedFromRoot = {};
  for (const keyId of rootSigned.roles.targets.keyIds) {
    trustedFromRoot[keyId] = Array.from(Buffer.from(rootSigned.keys[keyId], 'hex'));
  }
  fs.writeFileSync(
    path.join(outDir, 'trusted_keys.json'),
    JSON.stringify(trustedFromRoot, null, 2) + '\n',
  );
  fs.writeFileSync(path.join(outDir, 'root.fingerprint.txt'), rootFingerprint + '\n');

  const keysetDeterministic = Boolean(keyset.deterministic) || isDerivedFromDevSeed(keyset);
  const uploadPlan = {
    schemaVersion: OSI_R2_UPLOAD_PLAN_SCHEMA,
    generatedAtIso: nowIso,
    bucket: r2Bucket,
    origin: registryOrigin.replace(/\/+$/, ''),
    dryRun: true,
    keysetDeterministic,
    rootVersion: effectiveRootVersion,
    rootReused,
    rootFingerprint,
    targetsVersion: version,
    appCount: apps.length,
    objects: uploadObjects,
  };
  const uploadPlanPath = path.join(outDir, 'r2-upload-manifest.json');
  fs.writeFileSync(uploadPlanPath, JSON.stringify(uploadPlan, null, 2) + '\n');

  return {
    outDir,
    uploadPlanPath,
    uploadPlan,
    verification,
    appCount: apps.length,
    rootVersion: effectiveRootVersion,
    rootReused,
    rootFingerprint,
  };
}

/**
 * Refresh ONLY `tuf/timestamp.json` (bumping `timestamp.version` and setting a fresh 24h `expires`)
 * while leaving `root.json`, `targets.json`, `snapshot.json`, `registry.json`, and all immutable
 * versioned files completely untouched.
 */
export function refreshTimestampMetadata({
  outDir,
  keyset,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  timestampTtlHours = 24,
  timestampVersion = null,
  registryOrigin = DEFAULT_REGISTRY_ORIGIN,
  r2Bucket = DEFAULT_R2_BUCKET,
} = {}) {
  if (!outDir) throw new Error('outDir is required');
  if (!keyset) throw new Error('keyset is required');

  const tufDir = path.join(outDir, 'tuf');
  const rootBytes = fs.readFileSync(path.join(tufDir, 'root.json'));
  const targetsBytes = fs.readFileSync(path.join(tufDir, 'targets.json'));
  const snapshotBytes = fs.readFileSync(path.join(tufDir, 'snapshot.json'));
  const prevTimestampBytes = fs.readFileSync(path.join(tufDir, 'timestamp.json'));
  const registryPath = path.join(outDir, 'registry.json');
  const detachedSigPath = path.join(outDir, 'registry.json.sig');
  const registryBytes = fs.existsSync(registryPath) ? fs.readFileSync(registryPath) : undefined;
  const detachedSigBytes = fs.existsSync(detachedSigPath) ? fs.readFileSync(detachedSigPath) : undefined;

  const rootEnv = JSON.parse(rootBytes.toString('utf8'));
  const snapshotEnv = JSON.parse(snapshotBytes.toString('utf8'));
  const prevTimestampEnv = JSON.parse(prevTimestampBytes.toString('utf8'));

  const prevVersion = prevTimestampEnv.signed.version;
  const nextVersion = timestampVersion ?? prevVersion + 1;
  if (!Number.isSafeInteger(nextVersion) || nextVersion <= prevVersion) {
    throw new Error(
      `Refreshed timestamp version (${nextVersion}) must strictly exceed previous version (${prevVersion})`,
    );
  }

  // Load any snapshot-pinned delegated targets files so verification covers the full bundle
  const delegatedTargetsBytes = {};
  for (const metaPath of Object.keys(snapshotEnv.signed.meta ?? {})) {
    if (metaPath === 'targets.json') continue;
    const roleName = parseDelegatedMetaPath(metaPath);
    const fullDelPath = path.join(tufDir, metaPath);
    if (fs.existsSync(fullDelPath)) {
      delegatedTargetsBytes[roleName] = fs.readFileSync(fullDelPath);
    }
  }

  const timestampSigners = selectAuthorizedSigners(
    keyset,
    rootEnv.signed.roles.timestamp,
    rootEnv.signed.keys,
    'timestamp',
  );
  const timestampExpiresIso = addSecondsIso(nowIso, timestampTtlHours * 3_600);
  const timestampSigned = {
    specVersion: OSI_TUF_SPEC_VERSION,
    role: 'timestamp',
    version: nextVersion,
    expires: timestampExpiresIso,
    snapshot: {
      version: snapshotEnv.signed.version,
      sha256: sha256Hex(snapshotBytes),
      length: snapshotBytes.length,
    },
  };
  const timestampEnvelope = signTufMetadata(timestampSigned, timestampSigners);
  const timestampBytes = Buffer.from(canonicalJson(timestampEnvelope), 'utf8');

  const verification = verifyPublishedBundle({
    rootBytes,
    timestampBytes,
    snapshotBytes,
    targetsBytes,
    delegatedTargetsBytes,
    registryBytes,
    detachedSigBytes,
    nowIso,
    maxTimestampTtlSecs: timestampTtlHours * 3_600,
  });

  const tsPath = path.join(tufDir, 'timestamp.json');
  writeFileAtomic(tsPath, timestampBytes, { force: true });

  const uploadObjects = [
    {
      key: 'tuf/timestamp.json',
      localPath: tsPath,
      url: `${registryOrigin.replace(/\/+$/, '')}/tuf/timestamp.json`,
      contentType: 'application/json',
      cacheControl: 'no-cache, max-age=0, must-revalidate',
      immutable: false,
      sha256: sha256Hex(timestampBytes),
      sizeBytes: timestampBytes.length,
    },
  ];

  const keysetDeterministic = Boolean(keyset.deterministic) || isDerivedFromDevSeed(keyset);
  const uploadPlan = {
    schemaVersion: OSI_R2_UPLOAD_PLAN_SCHEMA,
    generatedAtIso: nowIso,
    bucket: r2Bucket,
    origin: registryOrigin.replace(/\/+$/, ''),
    dryRun: true,
    keysetDeterministic,
    timestampOnlyRefresh: true,
    rootVersion: rootEnv.signed.version,
    rootFingerprint: verification.rootFingerprint,
    targetsVersion: verification.targetsVersion,
    timestampVersion: nextVersion,
    objects: uploadObjects,
  };
  const uploadPlanPath = path.join(outDir, 'r2-upload-manifest.json');
  fs.writeFileSync(uploadPlanPath, JSON.stringify(uploadPlan, null, 2) + '\n');

  return {
    outDir,
    uploadPlanPath,
    uploadPlan,
    verification,
    previousTimestampVersion: prevVersion,
    timestampVersion: nextVersion,
    rootFingerprint: verification.rootFingerprint,
  };
}

/**
 * Execute R2 upload plan using `wrangler r2 object put` (dry-run by default).
 * Safe without Cloudflare credentials in dry-run mode.
 */
export function executeR2UploadPlan(
  uploadPlan,
  {
    upload = false,
    env = process.env,
    execFileFn = execFileSync,
  } = {},
) {
  if (!upload) {
    return {
      dryRun: true,
      uploadedCount: 0,
      plannedCount: uploadPlan.objects.length,
      commands: uploadPlan.objects.map((obj) => [
        'wrangler',
        'r2',
        'object',
        'put',
        `${uploadPlan.bucket}/${obj.key}`,
        '--file',
        obj.localPath,
        '--content-type',
        obj.contentType,
        '--cache-control',
        obj.cacheControl,
        '--remote',
      ]),
    };
  }

  if (uploadPlan.keysetDeterministic === true) {
    throw new Error(
      'Cannot execute --upload with a deterministic or dev-seed keyset; supply a real keyset via --keys-dir',
    );
  }

  if (!env.CLOUDFLARE_API_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID) {
    throw new Error(
      'Cannot execute --upload without CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID environment variables',
    );
  }

  const commands = [];
  for (const obj of uploadPlan.objects) {
    const args = [
      'r2',
      'object',
      'put',
      `${uploadPlan.bucket}/${obj.key}`,
      '--file',
      obj.localPath,
      '--content-type',
      obj.contentType,
      '--cache-control',
      obj.cacheControl,
      '--remote',
    ];
    execFileFn('wrangler', args, { stdio: 'inherit', env });
    commands.push(['wrangler', ...args]);
  }
  return {
    dryRun: false,
    uploadedCount: commands.length,
    plannedCount: uploadPlan.objects.length,
    commands,
  };
}

// -------------------------------------------------------------------------------------------------
// CLI Entrypoint
// -------------------------------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith('--')) {
      opts[key] = next;
      i += 1;
    } else {
      opts[key] = true;
    }
  }
  return opts;
}

function resolveCliKeyset(opts) {
  const upload = Boolean(opts.upload);
  const keysDirOpt = typeof opts['keys-dir'] === 'string' ? opts['keys-dir'] : null;

  if (upload) {
    if (opts.seed !== undefined) {
      throw new Error('Refusing --upload: --seed cannot be used with production --upload');
    }
    if (!keysDirOpt) {
      throw new Error(
        'Refusing --upload: --keys-dir is required and must contain a non-deterministic keyset.private.json',
      );
    }
    const resolvedDir = path.resolve(keysDirOpt);
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    if (!fs.existsSync(privPath)) {
      throw new Error(`Refusing --upload: keyset.private.json not found in ${resolvedDir}`);
    }
    const loaded = JSON.parse(fs.readFileSync(privPath, 'utf8'));
    assertProductionUploadKeyset(loaded, { keysDir: resolvedDir });
    return loaded;
  }

  if (keysDirOpt) {
    const resolvedDir = path.resolve(keysDirOpt);
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    if (fs.existsSync(privPath)) {
      return JSON.parse(fs.readFileSync(privPath, 'utf8'));
    }
  }

  const seed = typeof opts.seed === 'string' ? opts.seed : 'osi-dev-ephemeral';
  return generateTufKeyset({
    seed,
    outDir: keysDirOpt ? path.resolve(keysDirOpt) : null,
    force: Boolean(opts.force),
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const opts = parseArgs(process.argv.slice(2));

    if (opts.keygen) {
      const keysDir = path.resolve(String(opts['keys-dir'] || path.join(REPO_ROOT, '.osi-keys')));
      const seed = typeof opts.seed === 'string' ? opts.seed : null;
      const keyset = generateTufKeyset({ seed, outDir: keysDir, force: Boolean(opts.force) });
      console.log(
        `[publish-registry] Generated ${Object.keys(keyset.keys).length} Ed25519 keys (${seed ? 'deterministic' : 'random'}) in ${keysDir}`,
      );
      process.exit(0);
    }

    if (opts.verify) {
      const dir = path.resolve(String(opts.dir || opts.verify));
      const snapObj = JSON.parse(fs.readFileSync(path.join(dir, 'tuf', 'snapshot.json'), 'utf8'));
      const delegatedTargetsBytes = {};
      for (const metaPath of Object.keys(snapObj.signed.meta ?? {})) {
        if (metaPath === 'targets.json') continue;
        const roleName = parseDelegatedMetaPath(metaPath);
        const delPath = path.join(dir, 'tuf', metaPath);
        if (fs.existsSync(delPath)) {
          delegatedTargetsBytes[roleName] = fs.readFileSync(delPath);
        }
      }
      const result = verifyPublishedBundle({
        rootBytes: fs.readFileSync(path.join(dir, 'tuf', 'root.json')),
        timestampBytes: fs.readFileSync(path.join(dir, 'tuf', 'timestamp.json')),
        snapshotBytes: fs.readFileSync(path.join(dir, 'tuf', 'snapshot.json')),
        targetsBytes: fs.readFileSync(path.join(dir, 'tuf', 'targets.json')),
        delegatedTargetsBytes,
        registryBytes: fs.readFileSync(path.join(dir, 'registry.json')),
        detachedSigBytes: fs.readFileSync(path.join(dir, 'registry.json.sig')),
        nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
      });
      console.log(JSON.stringify(result, null, 2));
      process.exit(0);
    }

    const outDir = path.resolve(String(opts['out-dir'] || path.join(REPO_ROOT, 'dist', 'registry')));
    const keyset = resolveCliKeyset(opts);

    if (opts['refresh-timestamp']) {
      const refreshed = refreshTimestampMetadata({
        outDir,
        keyset,
        nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
        timestampTtlHours: opts['timestamp-ttl-hours'] ? Number(opts['timestamp-ttl-hours']) : 24,
        timestampVersion: opts['timestamp-version'] ? Number(opts['timestamp-version']) : null,
        r2Bucket: typeof opts.bucket === 'string' ? opts.bucket : DEFAULT_R2_BUCKET,
      });
      const uploadResult = executeR2UploadPlan(refreshed.uploadPlan, { upload: Boolean(opts.upload) });
      console.log(
        `[publish-registry] Refreshed timestamp.json v${refreshed.previousTimestampVersion} -> v${refreshed.timestampVersion} (rootFp=${refreshed.rootFingerprint.slice(0, 12)}, dryRun=${uploadResult.dryRun}) -> ${outDir}`,
      );
      process.exit(0);
    }

    let oldKeyset = null;
    if (typeof opts['old-keys-dir'] === 'string') {
      const oldPrivPath = path.join(path.resolve(opts['old-keys-dir']), 'keyset.private.json');
      if (!fs.existsSync(oldPrivPath)) {
        throw new Error(`Old keyset not found at ${oldPrivPath}`);
      }
      oldKeyset = JSON.parse(fs.readFileSync(oldPrivPath, 'utf8'));
    }

    const revoked = typeof opts.revoked === 'string'
      ? opts.revoked.split(',').map((s) => s.trim()).filter(Boolean)
      : [];

    const result = buildSignedRegistry({
      packsDir: opts['packs-dir'] ? path.resolve(String(opts['packs-dir'])) : path.join(REPO_ROOT, 'packs'),
      microAppsFragment: opts['micro-apps-fragment']
        ? path.resolve(String(opts['micro-apps-fragment']))
        : path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
      keyset,
      oldKeyset,
      outDir,
      existingRootPath: typeof opts['existing-root'] === 'string' ? path.resolve(opts['existing-root']) : null,
      rotateRoot: Boolean(opts['rotate-root']),
      version: opts.version ? Number(opts.version) : 1,
      rootVersion: opts['root-version'] ? Number(opts['root-version']) : 1,
      nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
      timestampTtlHours: opts['timestamp-ttl-hours'] ? Number(opts['timestamp-ttl-hours']) : 24,
      revoked,
      r2Bucket: typeof opts.bucket === 'string' ? opts.bucket : DEFAULT_R2_BUCKET,
    });

    const uploadResult = executeR2UploadPlan(result.uploadPlan, { upload: Boolean(opts.upload) });
    console.log(
      `[publish-registry] Built & verified TUF registry v${result.verification.targetsVersion} (root v${result.rootVersion}, reused=${result.rootReused}, ${result.appCount} apps, ${uploadResult.plannedCount} R2 objects, rootFp=${result.rootFingerprint.slice(0, 12)}, dryRun=${uploadResult.dryRun}) -> ${outDir}`,
    );
  } catch (err) {
    console.error(`[publish-registry] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
