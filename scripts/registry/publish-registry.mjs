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
export const OSI_EXPIRY_CHECK_SCHEMA = 'osi-tuf-expiry-check.v1';
export const DEFAULT_REGISTRY_ORIGIN = 'https://registry.openscienceinfra.com';
export const DEFAULT_BUNDLES_ORIGIN = 'https://bundles.openscienceinfra.com';
export const DEFAULT_R2_BUCKET = 'osi-registry';
export const DEFAULT_MAX_TIMESTAMP_TTL_HOURS = 24;
export const DEFAULT_MAX_TIMESTAMP_TTL_SECS = DEFAULT_MAX_TIMESTAMP_TTL_HOURS * 3_600;

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HARDCODED_DEV_SEEDS = ['osi-dev-ephemeral', 'osi-r2-bundles-dev'];
const TUF_KEY_SLOTS = [
  'osi-root-1',
  'osi-root-2',
  'osi-root-3',
  'osi-targets-1',
  'osi-targets-2',
  'osi-targets-3',
  'osi-snapshot-1',
  'osi-timestamp-1',
];
const SAFE_ROLE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SAFE_APP_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SAFE_APP_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const SAFE_R2_BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const VALID_TIERS = new Set(['A', 'B', 'C']);
const STRICT_RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// -------------------------------------------------------------------------------------------------
// RFC 8785 Canonical JSON, Strict RFC 3339 Timestamps, Symlink-Safe FS & Crypto Primitives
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

function daysInMonthUtc(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/**
 * Strictly parse an RFC 3339 timestamp into epoch milliseconds.
 * Rejects non-RFC3339 strings, calendar rollovers (e.g. Feb 30), and `NaN` so `Date.parse(...)`
 * can never return `NaN` and silently bypass `>` expiry/TTL comparisons.
 */
export function parseStrictRfc3339Ms(value, label = 'timestamp') {
  if (typeof value !== 'string') {
    throw new Error(`Invalid RFC 3339 ${label}: expected string, got ${typeof value}`);
  }
  const m = STRICT_RFC3339_RE.exec(value);
  if (!m) {
    throw new Error(`Invalid RFC 3339 ${label}: ${JSON.stringify(value)}`);
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonthUtc(year, month) ||
    hour > 23 ||
    minute > 59 ||
    second > 60
  ) {
    throw new Error(`Out-of-range RFC 3339 calendar fields in ${label}: ${JSON.stringify(value)}`);
  }
  if (m[8] !== 'Z') {
    const offHour = Number(m[10]);
    const offMin = Number(m[11]);
    if (offHour > 23 || offMin > 59) {
      throw new Error(`Out-of-range RFC 3339 timezone offset in ${label}: ${JSON.stringify(value)}`);
    }
  }
  // Sub-millisecond fractional digits: normalize to 3 digits for Date.parse determinism
  const normalized =
    m[7] && m[7].length > 3
      ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.${m[7].slice(0, 3)}${m[8]}`
      : value;
  const ms = Date.parse(normalized);
  if (!Number.isFinite(ms)) {
    throw new Error(`Unparseable RFC 3339 ${label}: ${JSON.stringify(value)}`);
  }
  return ms;
}

/** Construct a Node.js Ed25519 PrivateKeyObject from a 32-byte seed hex string. */
function privateKeyFromSeedHex(seedHex) {
  if (typeof seedHex !== 'string' || !/^[0-9a-f]{64}$/i.test(seedHex)) {
    throw new Error('Ed25519 private seed must be 32 bytes (64 hex chars)');
  }
  const seed = Buffer.from(seedHex, 'hex');
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

/** Construct a Node.js Ed25519 PublicKeyObject from a 32-byte public key hex string. */
function publicKeyFromHex(pubkeyHex) {
  if (typeof pubkeyHex !== 'string' || !/^[0-9a-f]{64}$/i.test(pubkeyHex)) {
    throw new Error('Ed25519 public key must be 32 bytes (64 hex chars)');
  }
  const raw = Buffer.from(pubkeyHex, 'hex');
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

/** Derive a deterministic Ed25519 keypair from `(seed, slotOrKeyId)` for reproducible dev/CI keygen. */
export function deriveEd25519Keypair(seed, slotOrKeyId) {
  const seedBytes = crypto
    .createHash('sha256')
    .update(`osi-tuf-ed25519-v1:${seed}:${slotOrKeyId}`)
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
    keyId: slotOrKeyId,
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
  if (
    typeof publicKeyHex !== 'string' ||
    typeof sigHex !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(publicKeyHex) ||
    !/^[0-9a-f]{128}$/i.test(sigHex)
  ) {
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

function lstatIfExists(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function pathExistsStrict(filePath) {
  return lstatIfExists(filePath) !== null;
}

/**
 * Ensure `dirPath` exists and is a real directory (not a symlink), and ensure every relative
 * subdirectory created beneath `rootDir` is also non-symlinked.
 */
function ensureSafeDir(dirPath, { rootDir = null, mode = null } = {}) {
  const existing = lstatIfExists(dirPath);
  if (existing) {
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to traverse symlinked directory: ${dirPath}`);
    }
    if (!existing.isDirectory()) {
      throw new Error(`Expected directory but found non-directory: ${dirPath}`);
    }
  } else {
    if (rootDir) {
      ensureSafeDir(rootDir);
      const rel = path.relative(rootDir, dirPath);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        throw new Error(`Path escapes output root directory: ${dirPath}`);
      }
      let cur = rootDir;
      for (const seg of rel.split(path.sep).filter(Boolean)) {
        cur = path.join(cur, seg);
        const st = lstatIfExists(cur);
        if (st) {
          if (st.isSymbolicLink()) {
            throw new Error(`Refusing to traverse symlinked subdirectory: ${cur}`);
          }
          if (!st.isDirectory()) {
            throw new Error(`Expected directory but found non-directory: ${cur}`);
          }
        } else {
          fs.mkdirSync(cur, mode !== null ? { mode } : undefined);
        }
      }
    } else {
      fs.mkdirSync(dirPath, mode !== null ? { recursive: true, mode } : { recursive: true });
    }
  }
  if (mode !== null && process.platform !== 'win32') {
    fs.chmodSync(dirPath, mode);
  }
}

/**
 * Read a regular file strictly after verifying with `lstatSync` that neither the file nor any
 * intermediate directory beneath `rootDir` (if given) is a symlink.
 */
function readRegularFileStrict(filePath, { rootDir = null } = {}) {
  if (rootDir) {
    const rootStat = lstatIfExists(rootDir);
    if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error(`Unsafe or missing root directory: ${rootDir}`);
    }
    const rel = path.relative(rootDir, filePath);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new Error(`Path escapes root directory: ${filePath}`);
    }
    const parts = rel.split(path.sep).filter(Boolean);
    let cur = rootDir;
    for (let i = 0; i < parts.length - 1; i += 1) {
      cur = path.join(cur, parts[i]);
      const dirSt = lstatIfExists(cur);
      if (!dirSt || dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
        throw new Error(`Refusing symlink or non-directory ancestor: ${cur}`);
      }
    }
  }
  const st = lstatIfExists(filePath);
  if (!st) {
    throw new Error(`Required file not found: ${filePath}`);
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to read symlink: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Expected regular file: ${filePath}`);
  }
  const openFlags =
    fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new Error(`Opened descriptor is not a regular file: ${filePath}`);
    }
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Atomically write a file via unique temp file in the same non-symlinked directory + `chmod` + `rename`.
 * Rejects symlinked parent directories and symlinked destination paths so an attacker or stale link
 * inside `outDir` can NEVER redirect writes outside `outDir`.
 */
function writeFileAtomic(filePath, content, { mode = null, force = true, rootDir = null } = {}) {
  const dir = path.dirname(filePath);
  ensureSafeDir(dir, { rootDir });

  const existing = lstatIfExists(filePath);
  if (existing) {
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink target: ${filePath}`);
    }
    if (!existing.isFile()) {
      throw new Error(`Refusing to overwrite non-regular file: ${filePath}`);
    }
    if (!force) {
      throw new Error(`Refusing to overwrite existing file ${filePath}; pass --force to overwrite`);
    }
  }

  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`,
  );
  try {
    const writeOpts = mode !== null ? { mode, flag: 'wx' } : { flag: 'wx' };
    fs.writeFileSync(tmpPath, content, writeOpts);
    if (mode !== null && process.platform !== 'win32') {
      fs.chmodSync(tmpPath, mode);
    }
    // Re-check right before rename to minimize race window on platforms where rename replaces symlinks
    const preRename = lstatIfExists(filePath);
    if (preRename && preRename.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink target: ${filePath}`);
    }
    fs.renameSync(tmpPath, filePath);
    if (mode !== null && process.platform !== 'win32') {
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
    const knownPubs = new Set();
    const knownPrivs = new Set();
    for (const slot of TUF_KEY_SLOTS) {
      const derived = deriveEd25519Keypair(devSeed, slot);
      knownPubs.add(derived.publicKeyHex.toLowerCase());
      knownPrivs.add(derived.privateKeySeedHex.toLowerCase());
    }
    for (const [keyId, kp] of Object.entries(keyset.keys)) {
      if (!kp || typeof kp !== 'object') continue;
      const byKeyId = deriveEd25519Keypair(devSeed, keyId);
      const pub = typeof kp.publicKeyHex === 'string' ? kp.publicKeyHex.toLowerCase() : '';
      const priv =
        typeof kp.privateKeySeedHex === 'string' ? kp.privateKeySeedHex.toLowerCase() : '';
      if (
        (pub && (knownPubs.has(pub) || pub === byKeyId.publicKeyHex.toLowerCase())) ||
        (priv && (knownPrivs.has(priv) || priv === byKeyId.privateKeySeedHex.toLowerCase()))
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Validate that a keyset (and optional CLI `--keys-dir`) is safe for `--upload`.
 * Refuses missing `--keys-dir`, symlinked directories or private key files, group/world-accessible
 * permissions (`> 0600` on POSIX), deterministic test keysets, and hardcoded dev-seed keysets.
 */
export function assertProductionUploadKeyset(keyset, { keysDir } = {}) {
  if (keysDir !== undefined) {
    if (!keysDir || typeof keysDir !== 'string') {
      throw new Error(
        'Refusing --upload: explicit --keys-dir pointing to a non-deterministic production keyset is required',
      );
    }
    const resolvedDir = path.resolve(keysDir);
    const dirStat = lstatIfExists(resolvedDir);
    if (!dirStat) {
      throw new Error(`Refusing --upload: --keys-dir not found: ${resolvedDir}`);
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new Error(
        `Refusing --upload: --keys-dir must be a real non-symlinked directory: ${resolvedDir}`,
      );
    }
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    const privStat = lstatIfExists(privPath);
    if (!privStat) {
      throw new Error(`Refusing --upload: keyset.private.json not found in ${resolvedDir}`);
    }
    if (privStat.isSymbolicLink() || !privStat.isFile()) {
      throw new Error(
        `Refusing --upload: keyset.private.json must be a regular non-symlinked file: ${privPath}`,
      );
    }
    if (process.platform !== 'win32' && (privStat.mode & 0o077) !== 0) {
      const octal = (privStat.mode & 0o777).toString(8).padStart(4, '0');
      throw new Error(
        `Refusing --upload: keyset.private.json has unsafe group/world permissions (${octal}); chmod 0600 required`,
      );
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
 * Generate a complete TUF Ed25519 keyset (2-of-3 root, 2-of-3 targets, 1-of-1 snapshot, 1-of-1 timestamp)
 * with content-addressed unique `keyId`s (`<slot>-<12hex-pubkey-prefix>`) so key rotations never
 * collide on `keyId`.
 * Deterministic when `seed` is provided; cryptographically random when omitted.
 * Refuses to overwrite an existing `keyset.private.json` unless `force: true`.
 */
export function generateTufKeyset({ seed = null, outDir = null, force = false } = {}) {
  const masterSeed = seed ?? crypto.randomBytes(32).toString('hex');

  const keys = {};
  const publicKeys = {};
  const slotToKeyId = {};
  for (const slot of TUF_KEY_SLOTS) {
    const raw = deriveEd25519Keypair(masterSeed, slot);
    const keyId = `${slot}-${raw.publicKeyHex.slice(0, 12)}`;
    const kp = {
      keyId,
      publicKeyHex: raw.publicKeyHex,
      privateKeySeedHex: raw.privateKeySeedHex,
    };
    slotToKeyId[slot] = keyId;
    keys[keyId] = kp;
    publicKeys[keyId] = kp.publicKeyHex;
  }

  const keyset = {
    schemaVersion: 'osi-tuf-keyset.v1',
    deterministic: seed !== null,
    roles: {
      root: {
        keyIds: [slotToKeyId['osi-root-1'], slotToKeyId['osi-root-2'], slotToKeyId['osi-root-3']],
        threshold: 2,
      },
      targets: {
        keyIds: [
          slotToKeyId['osi-targets-1'],
          slotToKeyId['osi-targets-2'],
          slotToKeyId['osi-targets-3'],
        ],
        threshold: 2,
      },
      snapshot: { keyIds: [slotToKeyId['osi-snapshot-1']], threshold: 1 },
      timestamp: { keyIds: [slotToKeyId['osi-timestamp-1']], threshold: 1 },
    },
    keys,
  };

  if (outDir) {
    const resolvedOut = path.resolve(outDir);
    ensureSafeDir(resolvedOut, { mode: 0o700 });
    const privPath = path.join(resolvedOut, 'keyset.private.json');
    if (!force && pathExistsStrict(privPath)) {
      throw new Error(
        `Refusing to overwrite existing keyset at ${privPath}; pass --force to overwrite`,
      );
    }
    writeFileAtomic(privPath, JSON.stringify(keyset, null, 2) + '\n', {
      mode: 0o600,
      force,
      rootDir: resolvedOut,
    });
    writeFileAtomic(
      path.join(resolvedOut, 'keyset.public.json'),
      JSON.stringify(
        { schemaVersion: 'osi-tuf-public-keys.v1', roles: keyset.roles, keys: publicKeys },
        null,
        2,
      ) + '\n',
      { force: true, rootDir: resolvedOut },
    );
    writeFileAtomic(
      path.join(resolvedOut, 'trusted_keys.json'),
      JSON.stringify(buildTrustedKeysByteMap(keyset), null, 2) + '\n',
      { force: true, rootDir: resolvedOut },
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

function assertSafeAppSlugAndVersion(id, version, sourceLabel) {
  if (typeof id !== 'string' || !SAFE_APP_ID_RE.test(id) || id.includes('..')) {
    throw new Error(`Invalid app id in ${sourceLabel}: ${JSON.stringify(id)}`);
  }
  if (typeof version !== 'string' || !SAFE_APP_VERSION_RE.test(version) || version.includes('..')) {
    throw new Error(`Invalid app version for ${id} in ${sourceLabel}: ${JSON.stringify(version)}`);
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
  if (!packsDir) return [];
  const packsStat = lstatIfExists(packsDir);
  if (!packsStat) return [];
  if (packsStat.isSymbolicLink() || !packsStat.isDirectory()) {
    throw new Error(`Refusing symlinked or non-directory packsDir: ${packsDir}`);
  }
  const origin = registryOrigin.replace(/\/+$/, '');
  const resolvedCommit = commit ?? readGitCommit(path.dirname(packsDir));
  const entries = [];

  const dirEntries = fs.readdirSync(packsDir, { withFileTypes: true });
  const folders = [];
  for (const d of dirEntries) {
    if (d.name.startsWith('.')) continue;
    if (d.isSymbolicLink()) {
      throw new Error(`Refusing symlinked pack directory: ${path.join(packsDir, d.name)}`);
    }
    if (d.isDirectory()) {
      folders.push(d.name);
    }
  }
  folders.sort();

  for (const folder of folders) {
    const manifestPath = path.join(packsDir, folder, 'osi-app.json');
    const manifestStat = lstatIfExists(manifestPath);
    if (!manifestStat) continue;
    if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
      throw new Error(`Refusing symlinked or non-regular pack manifest: ${manifestPath}`);
    }
    const rawManifest = readRegularFileStrict(manifestPath);
    const manifest = JSON.parse(rawManifest.toString('utf8'));
    assertSafeAppSlugAndVersion(manifest.id, manifest.version, manifestPath);
    if (!VALID_TIERS.has(manifest.tier)) {
      throw new Error(`Invalid tier ${JSON.stringify(manifest.tier)} in ${manifestPath}`);
    }

    const schemasPath = path.join(packsDir, folder, 'schemas.json');
    const schemasStat = lstatIfExists(schemasPath);
    let rawSchemas = rawManifest;
    if (schemasStat) {
      if (schemasStat.isSymbolicLink() || !schemasStat.isFile()) {
        throw new Error(`Refusing symlinked or non-regular pack schemas.json: ${schemasPath}`);
      }
      rawSchemas = readRegularFileStrict(schemasPath);
    }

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
  if (!fragmentPath) return [];
  const st = lstatIfExists(fragmentPath);
  if (!st) return [];
  const raw = readRegularFileStrict(fragmentPath);
  const doc = JSON.parse(raw.toString('utf8'));
  const apps = Array.isArray(doc.apps) ? doc.apps : [];
  return apps.map((app) => {
    assertSafeAppSlugAndVersion(app.id, app.version, fragmentPath);
    if (!VALID_TIERS.has(app.tier)) {
      throw new Error(`Invalid tier ${JSON.stringify(app.tier)} for ${app.id} in ${fragmentPath}`);
    }
    return {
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
  });
}

// -------------------------------------------------------------------------------------------------
// TUF Verification (Node parity with `osi-core::tuf::TufVerifier`)
// -------------------------------------------------------------------------------------------------

function validateRoleSpecNode(roleSpec, keysMap, roleLabel = 'role') {
  if (!roleSpec || typeof roleSpec !== 'object') {
    throw new Error(`Missing or invalid TUF role specification for ${roleLabel}`);
  }
  if (!Array.isArray(roleSpec.keyIds) || roleSpec.keyIds.length === 0) {
    throw new Error(`TUF ${roleLabel} role must list at least one keyId`);
  }
  if (
    !Number.isSafeInteger(roleSpec.threshold) ||
    roleSpec.threshold < 1 ||
    roleSpec.threshold > roleSpec.keyIds.length
  ) {
    throw new Error(
      `Invalid TUF threshold for ${roleLabel}: threshold=${roleSpec.threshold}, keyIds=${roleSpec.keyIds.length}`,
    );
  }
  if (!keysMap || typeof keysMap !== 'object' || Array.isArray(keysMap)) {
    throw new Error(`Missing keys map for ${roleLabel}`);
  }
  const seenKeyIds = new Set();
  for (const keyId of roleSpec.keyIds) {
    if (typeof keyId !== 'string' || keyId.length === 0) {
      throw new Error(`Empty or non-string keyId in ${roleLabel} role`);
    }
    if (seenKeyIds.has(keyId)) {
      throw new Error(`Duplicate keyId ${keyId} in ${roleLabel} roleSpec`);
    }
    seenKeyIds.add(keyId);
    const pubHex = keysMap[keyId];
    if (typeof pubHex !== 'string' || !/^[0-9a-f]{64}$/i.test(pubHex)) {
      throw new Error(`Role ${roleLabel} references unknown or malformed public key: ${keyId}`);
    }
  }
}

function verifyThresholdNode(payloadBytes, signatures, keysMap, roleSpec, roleLabel = 'role') {
  validateRoleSpecNode(roleSpec, keysMap, roleLabel);
  if (!Array.isArray(signatures)) {
    throw new Error(`Signatures for ${roleLabel} must be an array`);
  }

  const authorized = new Set(roleSpec.keyIds);
  const seenIds = new Set();
  const seenPubs = new Set();

  for (const sig of signatures) {
    if (!sig || typeof sig !== 'object') continue;
    if (typeof sig.keyId !== 'string' || typeof sig.sigHex !== 'string') continue;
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
      `Threshold verification failed for ${roleLabel}: got ${seenPubs.size} distinct valid signatures, need ${roleSpec.threshold}`,
    );
  }
}

export function validateTargetPathNode(targetPath) {
  if (
    typeof targetPath !== 'string' ||
    targetPath.length === 0 ||
    targetPath.startsWith('/') ||
    targetPath.endsWith('/') ||
    targetPath.includes('\\') ||
    targetPath.includes('//') ||
    CONTROL_CHAR_RE.test(targetPath)
  ) {
    throw new Error(`Unsafe TUF target path: ${JSON.stringify(targetPath)}`);
  }
  for (const seg of targetPath.split('/')) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Unsafe TUF target path segment in: ${JSON.stringify(targetPath)}`);
    }
  }
}

function validateTargetEntryNode(targetPath, entry) {
  validateTargetPathNode(targetPath);
  if (!entry || typeof entry !== 'object') {
    throw new Error(`Invalid target entry for ${targetPath}`);
  }
  if (!Number.isSafeInteger(entry.length) || entry.length < 0) {
    throw new Error(`Invalid target length for ${targetPath}: ${entry.length}`);
  }
  if (typeof entry.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(entry.sha256)) {
    throw new Error(`Invalid lowercase SHA-256 for ${targetPath}: ${entry.sha256}`);
  }
  if (
    typeof entry.appId !== 'string' ||
    entry.appId.length === 0 ||
    CONTROL_CHAR_RE.test(entry.appId) ||
    typeof entry.appVersion !== 'string' ||
    entry.appVersion.length === 0 ||
    CONTROL_CHAR_RE.test(entry.appVersion)
  ) {
    throw new Error(`Invalid appId/appVersion in target ${targetPath}`);
  }
  if (!VALID_TIERS.has(entry.tier)) {
    throw new Error(`Invalid tier ${JSON.stringify(entry.tier)} in target ${targetPath}`);
  }
}

function validateSnapshotPinNode(pin, label) {
  if (!pin || typeof pin !== 'object') {
    throw new Error(`Missing snapshot pin for ${label}`);
  }
  if (!Number.isSafeInteger(pin.version) || pin.version < 1) {
    throw new Error(`Invalid pinned version for ${label}: ${pin.version}`);
  }
  if (typeof pin.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.sha256)) {
    throw new Error(`Invalid pinned SHA-256 for ${label}: ${pin.sha256}`);
  }
  if (pin.length !== undefined && (!Number.isSafeInteger(pin.length) || pin.length < 0)) {
    throw new Error(`Invalid pinned length for ${label}: ${pin.length}`);
  }
}

function validateTufEnvelopeHeader(env, expectedRole) {
  if (
    !env ||
    typeof env !== 'object' ||
    !env.signed ||
    typeof env.signed !== 'object' ||
    !Array.isArray(env.signatures)
  ) {
    throw new Error(`Malformed TUF envelope for ${expectedRole}`);
  }
  if (env.signed.specVersion !== OSI_TUF_SPEC_VERSION) {
    throw new Error(
      `Unsupported TUF specVersion for ${expectedRole}: ${JSON.stringify(env.signed.specVersion)}`,
    );
  }
  if (env.signed.role !== expectedRole) {
    throw new Error(
      `TUF role mismatch: expected ${JSON.stringify(expectedRole)}, got ${JSON.stringify(env.signed.role)}`,
    );
  }
  if (!Number.isSafeInteger(env.signed.version) || env.signed.version < 1) {
    throw new Error(`Invalid TUF version for ${expectedRole}: ${env.signed.version}`);
  }
  return parseStrictRfc3339Ms(env.signed.expires, `${expectedRole}.expires`);
}

export function delegationPrefixAllowsAppIdNode(prefix, appId) {
  if (
    typeof prefix !== 'string' ||
    typeof appId !== 'string' ||
    !prefix ||
    prefix.startsWith('/') ||
    prefix.includes('\\') ||
    prefix.includes('..') ||
    CONTROL_CHAR_RE.test(prefix) ||
    !appId ||
    appId.startsWith('/') ||
    appId.includes('\\') ||
    appId.includes('..') ||
    CONTROL_CHAR_RE.test(appId)
  ) {
    return false;
  }
  if (prefix.endsWith('/')) {
    const stem = prefix.slice(0, -1);
    if (!stem) return false;
    return appId === stem || appId.startsWith(`${stem}-`) || appId.startsWith(prefix);
  }
  if (prefix.endsWith('-') || prefix.endsWith('.') || prefix.endsWith('_')) {
    return appId.startsWith(prefix) && appId.length > prefix.length;
  }
  if (appId === prefix) return true;
  if (!appId.startsWith(prefix)) return false;
  const next = appId[prefix.length];
  return next === '-' || next === '.' || next === '/' || next === '_';
}

export function delegationPrefixAllowsNode(prefix, targetPath, appId) {
  try {
    validateTargetPathNode(targetPath);
  } catch {
    return false;
  }
  if (!delegationPrefixAllowsAppIdNode(prefix, appId)) {
    return false;
  }
  if (
    prefix.endsWith('/') ||
    prefix.endsWith('-') ||
    prefix.endsWith('.') ||
    prefix.endsWith('_')
  ) {
    return targetPath.startsWith(prefix) && targetPath.length > prefix.length;
  }
  if (targetPath === prefix) return true;
  if (!targetPath.startsWith(prefix)) return false;
  const next = targetPath[prefix.length];
  return next === '-' || next === '.' || next === '/' || next === '_';
}

function parseDelegatedMetaPath(metaPath) {
  if (
    typeof metaPath !== 'string' ||
    !metaPath ||
    metaPath.startsWith('/') ||
    metaPath.includes('\\') ||
    metaPath.includes('..') ||
    CONTROL_CHAR_RE.test(metaPath)
  ) {
    throw new Error(`Unsafe delegated metadata path in snapshot.meta: ${metaPath}`);
  }
  const stripped = metaPath.startsWith('delegations/')
    ? metaPath.slice('delegations/'.length)
    : metaPath;
  if (!stripped.endsWith('.json')) {
    throw new Error(`Delegated metadata path in snapshot.meta must end with .json: ${metaPath}`);
  }
  const roleName = stripped.slice(0, -'.json'.length);
  if (
    !roleName ||
    roleName.includes('/') ||
    !SAFE_ROLE_NAME_RE.test(roleName) ||
    ['targets', 'root', 'snapshot', 'timestamp'].includes(roleName)
  ) {
    throw new Error(`Invalid delegated role path in snapshot.meta: ${metaPath}`);
  }
  return roleName;
}

/**
 * Verify a complete TUF metadata bundle + `registry.json` + detached `registry.json.sig`
 * + any snapshot-pinned delegated targets metadata with full Rust `TufVerifier` parity.
 */
export function verifyPublishedBundle({
  rootBytes,
  timestampBytes,
  snapshotBytes,
  targetsBytes,
  delegatedTargetsBytes = {},
  registryBytes,
  detachedSigBytes,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  maxTimestampTtlSecs = DEFAULT_MAX_TIMESTAMP_TTL_SECS,
  checkExpiry = true,
}) {
  const nowMs = parseStrictRfc3339Ms(nowIso, 'nowIso');
  if (
    maxTimestampTtlSecs !== null &&
    (typeof maxTimestampTtlSecs !== 'number' ||
      !Number.isFinite(maxTimestampTtlSecs) ||
      maxTimestampTtlSecs <= 0)
  ) {
    throw new Error(`Invalid maxTimestampTtlSecs: ${maxTimestampTtlSecs}`);
  }

  const root = JSON.parse(Buffer.from(rootBytes).toString('utf8'));
  const timestamp = JSON.parse(Buffer.from(timestampBytes).toString('utf8'));
  const snapshot = JSON.parse(Buffer.from(snapshotBytes).toString('utf8'));
  const targets = JSON.parse(Buffer.from(targetsBytes).toString('utf8'));

  // 1. Root schema, role definitions, self-signatures & expiry
  const rootExpiresMs = validateTufEnvelopeHeader(root, 'root');
  if (root.signed.consistentSnapshot !== true) {
    throw new Error('Root metadata must enable consistentSnapshot: true');
  }
  if (!root.signed.roles || typeof root.signed.roles !== 'object') {
    throw new Error('Root metadata missing roles definition');
  }
  for (const rName of ['root', 'targets', 'snapshot', 'timestamp']) {
    validateRoleSpecNode(root.signed.roles[rName], root.signed.keys, rName);
  }
  verifyThresholdNode(
    Buffer.from(canonicalJson(root.signed), 'utf8'),
    root.signatures,
    root.signed.keys,
    root.signed.roles.root,
    'root',
  );
  if (checkExpiry && nowMs > rootExpiresMs) throw new Error('Root metadata expired');

  // 2. Timestamp schema, signatures, expiry & TTL cap
  const tsExpiresMs = validateTufEnvelopeHeader(timestamp, 'timestamp');
  validateSnapshotPinNode(timestamp.signed.snapshot, 'timestamp.snapshot');
  verifyThresholdNode(
    Buffer.from(canonicalJson(timestamp.signed), 'utf8'),
    timestamp.signatures,
    root.signed.keys,
    root.signed.roles.timestamp,
    'timestamp',
  );
  if (checkExpiry && nowMs > tsExpiresMs) throw new Error('Timestamp metadata expired');
  if (
    checkExpiry &&
    maxTimestampTtlSecs !== null &&
    tsExpiresMs - nowMs > maxTimestampTtlSecs * 1000
  ) {
    throw new Error('Timestamp expiry exceeds maximum allowed TTL');
  }

  // 3. Snapshot schema, pin, signatures & expiry
  const snapExpiresMs = validateTufEnvelopeHeader(snapshot, 'snapshot');
  if (!snapshot.signed.meta || typeof snapshot.signed.meta !== 'object' || Array.isArray(snapshot.signed.meta)) {
    throw new Error('Snapshot metadata missing meta map');
  }
  const snapBuf = Buffer.from(snapshotBytes);
  if (
    snapshot.signed.version !== timestamp.signed.snapshot.version ||
    sha256Hex(snapBuf) !== timestamp.signed.snapshot.sha256 ||
    (timestamp.signed.snapshot.length !== undefined &&
      snapBuf.length !== timestamp.signed.snapshot.length)
  ) {
    throw new Error('Snapshot metadata does not match timestamp pin');
  }
  verifyThresholdNode(
    Buffer.from(canonicalJson(snapshot.signed), 'utf8'),
    snapshot.signatures,
    root.signed.keys,
    root.signed.roles.snapshot,
    'snapshot',
  );
  if (checkExpiry && nowMs > snapExpiresMs) throw new Error('Snapshot metadata expired');

  // 4. Targets schema, pin, target entries, signatures & expiry
  const targetsExpiresMs = validateTufEnvelopeHeader(targets, 'targets');
  const targetsBuf = Buffer.from(targetsBytes);
  const targetsPin = snapshot.signed.meta['targets.json'];
  validateSnapshotPinNode(targetsPin, 'snapshot.meta[targets.json]');
  if (
    targets.signed.version !== targetsPin.version ||
    sha256Hex(targetsBuf) !== targetsPin.sha256 ||
    (targetsPin.length !== undefined && targetsBuf.length !== targetsPin.length)
  ) {
    throw new Error('Targets metadata does not match snapshot pin');
  }
  if (!targets.signed.targets || typeof targets.signed.targets !== 'object' || Array.isArray(targets.signed.targets)) {
    throw new Error('Targets metadata missing targets map');
  }
  for (const [tPath, entry] of Object.entries(targets.signed.targets)) {
    validateTargetEntryNode(tPath, entry);
  }
  if (targets.signed.delegations !== undefined) {
    const del = targets.signed.delegations;
    if (!del || typeof del !== 'object' || !Array.isArray(del.roles)) {
      throw new Error('Malformed targets.delegations definition');
    }
    const seenRoleNames = new Set();
    for (const r of del.roles) {
      if (
        !r ||
        typeof r.name !== 'string' ||
        !SAFE_ROLE_NAME_RE.test(r.name) ||
        ['root', 'targets', 'snapshot', 'timestamp'].includes(r.name)
      ) {
        throw new Error(`Invalid delegated role name: ${JSON.stringify(r?.name)}`);
      }
      if (seenRoleNames.has(r.name)) {
        throw new Error(`Duplicate delegated role declaration: ${r.name}`);
      }
      seenRoleNames.add(r.name);
      validateRoleSpecNode({ keyIds: r.keyIds, threshold: r.threshold }, del.keys, r.name);
      if (!Array.isArray(r.prefixes) || r.prefixes.length === 0) {
        throw new Error(`Delegated role ${r.name} must declare at least one prefix`);
      }
    }
  }
  verifyThresholdNode(
    Buffer.from(canonicalJson(targets.signed), 'utf8'),
    targets.signatures,
    root.signed.keys,
    root.signed.roles.targets,
    'targets',
  );
  if (checkExpiry && nowMs > targetsExpiresMs) throw new Error('Targets metadata expired');

  // 4b. Verify EVERY delegated metadata file pinned in snapshot.meta AND enforce uniqueness +
  //     completeness against `targets.signed.delegations.roles`.
  const suppliedDelegated = delegatedTargetsBytes ?? {};
  const verifiedDelegatedKeys = new Set();
  const seenDelegatedRoles = new Set();
  const delegatedExpiries = {};

  for (const [metaPath, pin] of Object.entries(snapshot.signed.meta)) {
    if (metaPath === 'targets.json') continue;
    validateSnapshotPinNode(pin, `snapshot.meta[${metaPath}]`);
    const roleName = parseDelegatedMetaPath(metaPath);
    if (seenDelegatedRoles.has(roleName)) {
      throw new Error(`Duplicate delegated role entry pinned in snapshot metadata: ${roleName}`);
    }
    seenDelegatedRoles.add(roleName);

    const hasByRole = Object.prototype.hasOwnProperty.call(suppliedDelegated, roleName);
    const hasByPath = Object.prototype.hasOwnProperty.call(suppliedDelegated, metaPath);
    const rawDelegated = hasByRole
      ? suppliedDelegated[roleName]
      : hasByPath
        ? suppliedDelegated[metaPath]
        : null;
    if (!rawDelegated) {
      throw new Error(`Snapshot-pinned delegated targets metadata missing from bundle: ${metaPath}`);
    }
    const delBuf = Buffer.from(rawDelegated);
    const delObj = JSON.parse(delBuf.toString('utf8'));
    const delExpiresMs = validateTufEnvelopeHeader(delObj, roleName);
    if (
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
      `delegated:${roleName}`,
    );
    if (checkExpiry && nowMs > delExpiresMs) {
      throw new Error(`Delegated targets metadata expired: ${roleName}`);
    }
    for (const [tPath, entry] of Object.entries(delObj.signed.targets ?? {})) {
      validateTargetEntryNode(tPath, entry);
      if (!roleDef.prefixes.some((p) => delegationPrefixAllowsNode(p, tPath, entry.appId))) {
        throw new Error(`Delegated target violates prefix restriction: ${roleName} -> ${tPath}`);
      }
    }
    for (const rev of delObj.signed.revoked ?? []) {
      if (
        !rev ||
        typeof rev.appId !== 'string' ||
        !roleDef.prefixes.some((p) => delegationPrefixAllowsAppIdNode(p, rev.appId))
      ) {
        throw new Error(
          `Delegated revocation violates prefix restriction: ${roleName} -> ${rev?.appId}`,
        );
      }
    }
    delegatedExpiries[roleName] = {
      version: delObj.signed.version,
      expires: delObj.signed.expires,
      expiresMs: delExpiresMs,
    };
    verifiedDelegatedKeys.add(hasByRole ? roleName : metaPath);
  }

  // Enforce completeness: every role declared in `targets.delegations.roles` MUST appear in `snapshot.meta`.
  for (const declared of targets.signed.delegations?.roles ?? []) {
    if (!seenDelegatedRoles.has(declared.name)) {
      throw new Error(`Declared delegated role missing from snapshot metadata: ${declared.name}`);
    }
  }

  for (const suppliedKey of Object.keys(suppliedDelegated)) {
    if (!verifiedDelegatedKeys.has(suppliedKey)) {
      throw new Error(`Delegated targets file is not pinned in snapshot metadata: ${suppliedKey}`);
    }
  }

  // 5. Verify registry.json inside targets.json + registry.v2 inline signing + detached registry.json.sig
  let registryExpiryInfo = null;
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
    if (
      !regDoc.signing ||
      typeof regDoc.signing !== 'object' ||
      regDoc.signing.targetsVersion !== targets.signed.version
    ) {
      throw new Error(
        `registry.json signing.targetsVersion (${regDoc.signing?.targetsVersion}) does not match TUF targets.version (${targets.signed.version})`,
      );
    }
    const regExpiresMs = parseStrictRfc3339Ms(
      regDoc.signing.expiresIso,
      'registry.signing.expiresIso',
    );
    if (checkExpiry && nowMs > regExpiresMs) {
      throw new Error('registry.json signing metadata expired');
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
      'registry.signing',
    );
    registryExpiryInfo = {
      version: regDoc.signing.targetsVersion,
      expires: regDoc.signing.expiresIso,
      expiresMs: regExpiresMs,
    };

    if (detachedSigBytes) {
      const detached = JSON.parse(Buffer.from(detachedSigBytes).toString('utf8'));
      if (
        detached.schemaVersion !== OSI_DETACHED_SIG_SCHEMA ||
        detached.file !== 'registry.json' ||
        detached.length !== regBuf.length ||
        detached.sha256 !== sha256Hex(regBuf)
      ) {
        throw new Error('Detached registry.json.sig schema/file/digest/length mismatch');
      }
      verifyThresholdNode(
        regBuf,
        detached.signatures,
        root.signed.keys,
        root.signed.roles.targets,
        'registry.json.sig',
      );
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
    delegatedCount: seenDelegatedRoles.size,
    expiries: {
      root: { version: root.signed.version, expires: root.signed.expires, expiresMs: rootExpiresMs },
      timestamp: {
        version: timestamp.signed.version,
        expires: timestamp.signed.expires,
        expiresMs: tsExpiresMs,
      },
      snapshot: {
        version: snapshot.signed.version,
        expires: snapshot.signed.expires,
        expiresMs: snapExpiresMs,
      },
      targets: {
        version: targets.signed.version,
        expires: targets.signed.expires,
        expiresMs: targetsExpiresMs,
      },
      delegated: delegatedExpiries,
      ...(registryExpiryInfo ? { registry: registryExpiryInfo } : {}),
    },
  };
}

/**
 * Verify an on-disk published registry directory, including symlink checks, cryptographic TUF
 * verification, consistent-snapshot immutable copies (`<v>.root.json`, `<v>.targets.json`,
 * `<v>.snapshot.json`, `delegations/<v>.<role>.json`), `root.fingerprint.txt`, and `trusted_keys.json`.
 */
export function verifyPublishedDirectory({
  dir,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  maxTimestampTtlSecs = DEFAULT_MAX_TIMESTAMP_TTL_SECS,
  checkExpiry = true,
}) {
  if (!dir) throw new Error('dir is required');
  const resolvedDir = path.resolve(dir);
  const rootBytes = readRegularFileStrict(path.join(resolvedDir, 'tuf', 'root.json'), {
    rootDir: resolvedDir,
  });
  const timestampBytes = readRegularFileStrict(path.join(resolvedDir, 'tuf', 'timestamp.json'), {
    rootDir: resolvedDir,
  });
  const snapshotBytes = readRegularFileStrict(path.join(resolvedDir, 'tuf', 'snapshot.json'), {
    rootDir: resolvedDir,
  });
  const targetsBytes = readRegularFileStrict(path.join(resolvedDir, 'tuf', 'targets.json'), {
    rootDir: resolvedDir,
  });
  const registryBytes = readRegularFileStrict(path.join(resolvedDir, 'registry.json'), {
    rootDir: resolvedDir,
  });
  const detachedSigBytes = readRegularFileStrict(path.join(resolvedDir, 'registry.json.sig'), {
    rootDir: resolvedDir,
  });

  const snapObj = JSON.parse(snapshotBytes.toString('utf8'));
  const delegatedTargetsBytes = {};
  for (const metaPath of Object.keys(snapObj?.signed?.meta ?? {})) {
    if (metaPath === 'targets.json') continue;
    const roleName = parseDelegatedMetaPath(metaPath);
    const delPath = path.join(resolvedDir, 'tuf', metaPath);
    if (pathExistsStrict(delPath)) {
      delegatedTargetsBytes[roleName] = readRegularFileStrict(delPath, { rootDir: resolvedDir });
    }
  }

  const verified = verifyPublishedBundle({
    rootBytes,
    timestampBytes,
    snapshotBytes,
    targetsBytes,
    delegatedTargetsBytes,
    registryBytes,
    detachedSigBytes,
    nowIso,
    maxTimestampTtlSecs,
    checkExpiry,
  });

  // Consistent-snapshot parity checks
  const consistentPairs = [
    [`tuf/${verified.rootVersion}.root.json`, rootBytes],
    [`tuf/${verified.targetsVersion}.targets.json`, targetsBytes],
    [`tuf/${verified.snapshotVersion}.snapshot.json`, snapshotBytes],
  ];
  for (const [roleName, info] of Object.entries(verified.expiries.delegated)) {
    consistentPairs.push([
      `tuf/delegations/${info.version}.${roleName}.json`,
      delegatedTargetsBytes[roleName],
    ]);
  }
  for (const [relPath, expectedBuf] of consistentPairs) {
    const verBuf = readRegularFileStrict(path.join(resolvedDir, relPath), { rootDir: resolvedDir });
    if (!verBuf.equals(expectedBuf)) {
      throw new Error(`Consistent-snapshot file ${relPath} differs from unversioned metadata`);
    }
  }

  // root.fingerprint.txt parity
  const fpText = readRegularFileStrict(path.join(resolvedDir, 'root.fingerprint.txt'), {
    rootDir: resolvedDir,
  })
    .toString('utf8')
    .trim();
  if (fpText !== verified.rootFingerprint) {
    throw new Error(
      `root.fingerprint.txt (${fpText}) does not match active root.json fingerprint (${verified.rootFingerprint})`,
    );
  }

  // trusted_keys.json parity against active root targets role
  const rootObj = JSON.parse(rootBytes.toString('utf8'));
  const expectedTrusted = {};
  for (const keyId of rootObj.signed.roles.targets.keyIds) {
    expectedTrusted[keyId] = Array.from(Buffer.from(rootObj.signed.keys[keyId], 'hex'));
  }
  const actualTrusted = JSON.parse(
    readRegularFileStrict(path.join(resolvedDir, 'trusted_keys.json'), {
      rootDir: resolvedDir,
    }).toString('utf8'),
  );
  if (canonicalJson(actualTrusted) !== canonicalJson(expectedTrusted)) {
    throw new Error('trusted_keys.json does not match active root.json targets keys');
  }

  return verified;
}

/**
 * Preflight expiry-horizon audit (`--check-expiry-days <N>`):
 * Cryptographically verifies the published bundle on disk and inspects remaining lifetime for
 * `root`, `targets`, `snapshot`, `timestamp`, all delegated roles, and `registry.json`.
 *
 * Note on `timestamp.json`: TUF freeze-protection caps `timestamp` TTL at 24h (`1` day). Therefore,
 * for multi-day ceremony checks (`minDays > 1`), `timestamp` is required to be currently valid
 * (`remainingMs >= 0`) unless `includeTimestampHorizon: true` is requested; when `minDays <= 1`
 * (sub-day heartbeat checks, e.g. `0.5` days = 12h), `timestamp` is checked against `minDays` too.
 */
export function checkBundleExpiryHorizon({
  dir,
  minDays = 14,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  includeTimestampHorizon = false,
} = {}) {
  if (typeof minDays !== 'number' || !Number.isFinite(minDays) || minDays < 0) {
    throw new Error(`minDays must be a finite non-negative number, got ${minDays}`);
  }
  const nowMs = parseStrictRfc3339Ms(nowIso, 'nowIso');
  const verified = verifyPublishedDirectory({
    dir,
    nowIso,
    maxTimestampTtlSecs: null,
    checkExpiry: false,
  });

  const entries = [
    { role: 'root', ...verified.expiries.root, isHeartbeat: false },
    { role: 'targets', ...verified.expiries.targets, isHeartbeat: false },
    { role: 'snapshot', ...verified.expiries.snapshot, isHeartbeat: false },
    { role: 'timestamp', ...verified.expiries.timestamp, isHeartbeat: true },
  ];
  for (const [roleName, info] of Object.entries(verified.expiries.delegated)) {
    entries.push({ role: `delegations/${roleName}`, ...info, isHeartbeat: false });
  }
  if (verified.expiries.registry) {
    entries.push({ role: 'registry.json', ...verified.expiries.registry, isHeartbeat: false });
  }

  const roles = [];
  const expiringRoles = [];
  for (const item of entries) {
    const remainingMs = item.expiresMs - nowMs;
    const remainingHours = Number((remainingMs / 3_600_000).toFixed(4));
    const remainingDays = Number((remainingMs / 86_400_000).toFixed(4));
    const requiredMinDays =
      item.isHeartbeat && !includeTimestampHorizon && minDays > 1 ? 0 : minDays;
    const requiredMinMs = requiredMinDays * 86_400_000;
    const expired = remainingMs < 0;
    const ok = !expired && remainingMs >= requiredMinMs;
    if (!ok) {
      expiringRoles.push(item.role);
    }
    roles.push({
      role: item.role,
      version: item.version,
      expires: item.expires,
      remainingHours,
      remainingDays,
      requiredMinDays,
      expired,
      ok,
    });
  }

  return {
    schemaVersion: OSI_EXPIRY_CHECK_SCHEMA,
    ok: expiringRoles.length === 0,
    minDays,
    nowIso,
    rootVersion: verified.rootVersion,
    rootFingerprint: verified.rootFingerprint,
    targetsVersion: verified.targetsVersion,
    snapshotVersion: verified.snapshotVersion,
    timestampVersion: verified.timestampVersion,
    expiringRoles,
    roles,
  };
}

// -------------------------------------------------------------------------------------------------
// Registry + TUF Bundle Builder & R2 Upload Planner
// -------------------------------------------------------------------------------------------------

function addSecondsIso(baseIso, seconds) {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) {
    throw new Error(`TTL/expiry duration must be a finite positive number of seconds, got ${seconds}`);
  }
  const ms = parseStrictRfc3339Ms(baseIso, 'baseIso');
  return new Date(ms + Math.round(seconds * 1000)).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function assertPositiveFiniteNumber(val, name) {
  if (typeof val !== 'number' || !Number.isFinite(val) || val <= 0) {
    throw new Error(`${name} must be a finite positive number, got ${val}`);
  }
}

function assertTimestampTtlHoursAllowed(timestampTtlHours, allowLongTimestampTtl) {
  assertPositiveFiniteNumber(timestampTtlHours, 'timestampTtlHours');
  if (!allowLongTimestampTtl && timestampTtlHours > DEFAULT_MAX_TIMESTAMP_TTL_HOURS) {
    throw new Error(
      `timestampTtlHours (${timestampTtlHours}) exceeds maximum ${DEFAULT_MAX_TIMESTAMP_TTL_HOURS}h TUF freeze-protection cap; pass allowLongTimestampTtl: true / --allow-long-timestamp-ttl to override`,
    );
  }
}

function normalizeUrlToTargetPath(url, fallback) {
  try {
    const parsed = new URL(url);
    const clean = decodeURIComponent(parsed.pathname).replace(/^\/+/, '');
    return clean || fallback;
  } catch {
    return fallback;
  }
}

function selectAuthorizedSigners(keyset, roleSpec, trustedKeysMap, roleLabel) {
  validateRoleSpecNode(roleSpec, trustedKeysMap, roleLabel);
  const signers = [];
  const seenPubs = new Set();
  for (const keyId of roleSpec.keyIds) {
    const kp = keyset?.keys?.[keyId];
    const expectedPub = trustedKeysMap?.[keyId];
    if (!kp || !expectedPub) continue;
    if (kp.publicKeyHex.toLowerCase() !== expectedPub.toLowerCase()) continue;
    if (seenPubs.has(expectedPub.toLowerCase())) continue;
    seenPubs.add(expectedPub.toLowerCase());
    signers.push({ ...kp, keyId });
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

function readExistingSignedVersionStrict(filePath, roleName, rootDir) {
  if (!pathExistsStrict(filePath)) return null;
  const raw = readRegularFileStrict(filePath, { rootDir });
  let parsed;
  try {
    parsed = JSON.parse(raw.toString('utf8'));
  } catch (err) {
    throw new Error(
      `Corrupt existing ${roleName} metadata at ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const v = parsed?.signed?.version;
  if (!Number.isSafeInteger(v) || v < 1) {
    throw new Error(`Invalid signed.version in existing ${roleName} metadata at ${filePath}: ${v}`);
  }
  return { version: v, bytes: raw, parsed };
}

/**
 * Build canonical `registry.json`, detached `registry.json.sig`, full TUF metadata
 * (`root.json`, `targets.json`, `snapshot.json`, `timestamp.json` + consistent-snapshot copies),
 * `trusted_keys.json`, and `r2-upload-manifest.json`.
 *
 * Root & version lifecycle guarantees:
 * - Rejects symlinked `outDir` / `tuf` / destination files and writes every file atomically.
 * - Enforces monotonic anti-rollback against existing `tuf/targets.json`, `tuf/snapshot.json`,
 *   and `tuf/timestamp.json` (failing closed if any prior file is corrupt).
 * - Enforces `timestampTtlHours <= 24` by default (matching Rust `TufVerifier::default()`).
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
  timestampTtlHours = DEFAULT_MAX_TIMESTAMP_TTL_HOURS,
  allowLongTimestampTtl = false,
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
  const nowMs = parseStrictRfc3339Ms(nowIso, 'nowIso');
  assertPositiveFiniteNumber(rootExpiryDays, 'rootExpiryDays');
  assertPositiveFiniteNumber(targetsExpiryDays, 'targetsExpiryDays');
  assertPositiveFiniteNumber(snapshotExpiryDays, 'snapshotExpiryDays');
  assertTimestampTtlHoursAllowed(timestampTtlHours, allowLongTimestampTtl);
  if (!SAFE_R2_BUCKET_RE.test(r2Bucket)) {
    throw new Error(`Invalid R2 bucket name: ${JSON.stringify(r2Bucket)}`);
  }

  const resolvedOutDir = path.resolve(outDir);
  ensureSafeDir(resolvedOutDir);
  const tufDir = path.join(resolvedOutDir, 'tuf');
  ensureSafeDir(tufDir, { rootDir: resolvedOutDir });

  // Monotonic anti-rollback preflight against existing targets.json, snapshot.json, timestamp.json
  const existingTargets = readExistingSignedVersionStrict(
    path.join(tufDir, 'targets.json'),
    'targets',
    resolvedOutDir,
  );
  if (existingTargets && version < existingTargets.version) {
    throw new Error(
      `Refusing targets version rollback: requested version=${version} < existing targets.version=${existingTargets.version}`,
    );
  }
  const existingSnapshot = readExistingSignedVersionStrict(
    path.join(tufDir, 'snapshot.json'),
    'snapshot',
    resolvedOutDir,
  );
  if (existingSnapshot && version < existingSnapshot.version) {
    throw new Error(
      `Refusing snapshot version rollback: requested version=${version} < existing snapshot.version=${existingSnapshot.version}`,
    );
  }
  const existingTimestamp = readExistingSignedVersionStrict(
    path.join(tufDir, 'timestamp.json'),
    'timestamp',
    resolvedOutDir,
  );
  const prevTimestampVersion = existingTimestamp ? existingTimestamp.version : 0;

  // 1. Collect & deduplicate apps from packs/ + micro-apps fragment + any caller-provided apps
  const packApps = packsDir ? collectPackAppEntries({ packsDir, registryOrigin }) : [];
  const microApps = microAppsFragment ? loadMicroAppFragment(microAppsFragment) : [];
  const combinedMap = new Map();
  for (const app of [...packApps, ...microApps, ...extraApps]) {
    assertSafeAppSlugAndVersion(app.id, app.version, 'extraApps/registry');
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
    revokedList.some(
      (r) => r.appId === id && (!r.appVersion || r.appVersion === '*' || r.appVersion === ver),
    );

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
  let existingRootInOutDir = false;
  if (existingRootPath) {
    resolvedExistingRootPath = path.resolve(existingRootPath);
    if (!pathExistsStrict(resolvedExistingRootPath)) {
      throw new Error(`Existing root.json not found: ${resolvedExistingRootPath}`);
    }
  } else if (pathExistsStrict(defaultOutRootPath)) {
    resolvedExistingRootPath = defaultOutRootPath;
    existingRootInOutDir = true;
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
    const oldRootBytes = readRegularFileStrict(resolvedExistingRootPath, {
      rootDir: existingRootInOutDir ? resolvedOutDir : null,
    });
    const oldRootEnv = JSON.parse(oldRootBytes.toString('utf8'));
    validateTufEnvelopeHeader(oldRootEnv, 'root');
    verifyThresholdNode(
      Buffer.from(canonicalJson(oldRootEnv.signed), 'utf8'),
      oldRootEnv.signatures,
      oldRootEnv.signed.keys,
      oldRootEnv.signed.roles.root,
      'previous root',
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
    verifyThresholdNode(
      canonicalNewRootBytes,
      rotatedEnvelope.signatures,
      oldRootEnv.signed.keys,
      oldRootEnv.signed.roles.root,
      'previous root',
    );
    verifyThresholdNode(
      canonicalNewRootBytes,
      rotatedEnvelope.signatures,
      rootSigned.keys,
      rootSigned.roles.root,
      'new root',
    );
    rootBytes = Buffer.from(canonicalJson(rotatedEnvelope), 'utf8');
    preservedOldRoot = {
      version: oldRootEnv.signed.version,
      bytes: oldRootBytes,
    };
  } else if (resolvedExistingRootPath) {
    const existingRootBytes = readRegularFileStrict(resolvedExistingRootPath, {
      rootDir: existingRootInOutDir ? resolvedOutDir : null,
    });
    const existingRootEnv = JSON.parse(existingRootBytes.toString('utf8'));
    const existingRootExpiresMs = validateTufEnvelopeHeader(existingRootEnv, 'root');
    verifyThresholdNode(
      Buffer.from(canonicalJson(existingRootEnv.signed), 'utf8'),
      existingRootEnv.signatures,
      existingRootEnv.signed.keys,
      existingRootEnv.signed.roles.root,
      'existing root',
    );
    if (nowMs > existingRootExpiresMs) {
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

  // 3. Sign registry.v2 (`{ targetsVersion, expiresIso, apps }`)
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
      validateTargetPathNode(targetPath);
      if (Object.prototype.hasOwnProperty.call(targetEntries, targetPath)) {
        throw new Error(
          `Duplicate targetPath collision in targets.json: ${targetPath} (${app.id}@${app.version})`,
        );
      }
      targetEntries[targetPath] = {
        length: artifact.sizeBytes,
        sha256: artifact.sha256,
        appId: app.id,
        appVersion: app.version,
        tier: app.tier,
      };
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

  // 5b. Normalize & pin every declared delegated targets file into snapshot.meta
  const snapshotMeta = {
    'targets.json': {
      version,
      sha256: targetsSha256,
      length: targetsBytes.length,
    },
  };
  const delegatedFilesToWrite = [];
  const delegatedTargetsBytesForVerify = {};

  if (delegatedTargets && Object.keys(delegatedTargets).length > 0 && !normalizedDelegations) {
    throw new Error('delegatedTargets supplied without delegations definition');
  }
  if (normalizedDelegations) {
    const declaredRoles = new Set(normalizedDelegations.roles.map((r) => r.name));
    const suppliedMap = delegatedTargets ?? {};
    for (const [roleName, rawOrObj] of Object.entries(suppliedMap)) {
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
      validateTufEnvelopeHeader(parsedDel, roleName);
      const delVersion = parsedDel.signed.version;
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
    for (const role of normalizedDelegations.roles) {
      if (!Object.prototype.hasOwnProperty.call(delegatedTargetsBytesForVerify, role.name)) {
        throw new Error(
          `Declared delegated role ${role.name} is missing its signed delegatedTargets metadata`,
        );
      }
    }
  }

  // 6. TUF snapshot.json (pins exact targets.json + every declared delegated targets file)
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
  const maxTimestampTtlSecs = allowLongTimestampTtl
    ? timestampTtlHours * 3_600
    : DEFAULT_MAX_TIMESTAMP_TTL_SECS;
  const verification = verifyPublishedBundle({
    rootBytes,
    timestampBytes,
    snapshotBytes,
    targetsBytes,
    delegatedTargetsBytes: delegatedTargetsBytesForVerify,
    registryBytes,
    detachedSigBytes,
    nowIso,
    maxTimestampTtlSecs,
  });

  // 9. Preserve versioned root files immutably & write all artifacts atomically without following symlinks
  if (preservedOldRoot) {
    const oldVersionedPath = path.join(tufDir, `${preservedOldRoot.version}.root.json`);
    if (pathExistsStrict(oldVersionedPath)) {
      const onDisk = readRegularFileStrict(oldVersionedPath, { rootDir: resolvedOutDir });
      if (!onDisk.equals(preservedOldRoot.bytes)) {
        throw new Error(
          `Existing immutable ${preservedOldRoot.version}.root.json differs from rotated source root`,
        );
      }
    } else {
      writeFileAtomic(oldVersionedPath, preservedOldRoot.bytes, {
        force: false,
        rootDir: resolvedOutDir,
      });
    }
  }

  const versionedRootRel = `tuf/${effectiveRootVersion}.root.json`;
  const versionedRootAbs = path.join(resolvedOutDir, versionedRootRel);
  if (rootReused && pathExistsStrict(versionedRootAbs)) {
    const existingVersioned = readRegularFileStrict(versionedRootAbs, { rootDir: resolvedOutDir });
    if (!existingVersioned.equals(rootBytes)) {
      throw new Error(
        `Refusing to mutate existing ${versionedRootRel} at same rootVersion=${effectiveRootVersion}`,
      );
    }
  }

  const filesToWrite = [
    {
      rel: 'registry.json',
      bytes: registryBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=60, must-revalidate',
      immutable: false,
    },
    {
      rel: 'registry.json.sig',
      bytes: detachedSigBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=60, must-revalidate',
      immutable: false,
    },
    {
      rel: 'tuf/root.json',
      bytes: rootBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=300, must-revalidate',
      immutable: false,
      preserveIfEqual: rootReused,
    },
    {
      rel: versionedRootRel,
      bytes: rootBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=31536000, immutable',
      immutable: true,
      preserveIfEqual: rootReused,
    },
    {
      rel: 'tuf/targets.json',
      bytes: targetsBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=300, must-revalidate',
      immutable: false,
    },
    {
      rel: `tuf/${version}.targets.json`,
      bytes: targetsBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=31536000, immutable',
      immutable: true,
    },
    ...delegatedFilesToWrite,
    {
      rel: 'tuf/snapshot.json',
      bytes: snapshotBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=300, must-revalidate',
      immutable: false,
    },
    {
      rel: `tuf/${version}.snapshot.json`,
      bytes: snapshotBytes,
      contentType: 'application/json',
      cacheControl: 'public, max-age=31536000, immutable',
      immutable: true,
    },
    {
      rel: 'tuf/timestamp.json',
      bytes: timestampBytes,
      contentType: 'application/json',
      cacheControl: 'no-cache, max-age=0, must-revalidate',
      immutable: false,
    },
  ];

  // Preflight immutability + symlink guard BEFORE writing any files
  for (const item of filesToWrite) {
    const absPath = path.join(resolvedOutDir, item.rel);
    const st = lstatIfExists(absPath);
    if (st) {
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(`Refusing to overwrite symlink or non-regular file: ${absPath}`);
      }
      if (item.immutable) {
        const existing = readRegularFileStrict(absPath, { rootDir: resolvedOutDir });
        if (!existing.equals(item.bytes)) {
          throw new Error(
            `Refusing to overwrite immutable versioned TUF file ${item.rel} with different bytes; bump --version`,
          );
        }
      }
    }
  }

  const uploadObjects = [];
  for (const item of filesToWrite) {
    const absPath = path.join(resolvedOutDir, item.rel);
    ensureSafeDir(path.dirname(absPath), { rootDir: resolvedOutDir });
    const skipIdentical =
      (item.preserveIfEqual || item.immutable) &&
      pathExistsStrict(absPath) &&
      readRegularFileStrict(absPath, { rootDir: resolvedOutDir }).equals(item.bytes);
    if (!skipIdentical) {
      writeFileAtomic(absPath, item.bytes, { force: true, rootDir: resolvedOutDir });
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

  // Write helper files atomically
  const trustedFromRoot = {};
  for (const keyId of rootSigned.roles.targets.keyIds) {
    trustedFromRoot[keyId] = Array.from(Buffer.from(rootSigned.keys[keyId], 'hex'));
  }
  writeFileAtomic(
    path.join(resolvedOutDir, 'trusted_keys.json'),
    JSON.stringify(trustedFromRoot, null, 2) + '\n',
    { force: true, rootDir: resolvedOutDir },
  );
  writeFileAtomic(path.join(resolvedOutDir, 'root.fingerprint.txt'), rootFingerprint + '\n', {
    force: true,
    rootDir: resolvedOutDir,
  });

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
  const uploadPlanPath = path.join(resolvedOutDir, 'r2-upload-manifest.json');
  writeFileAtomic(uploadPlanPath, JSON.stringify(uploadPlan, null, 2) + '\n', {
    force: true,
    rootDir: resolvedOutDir,
  });

  return {
    outDir: resolvedOutDir,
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
  timestampTtlHours = DEFAULT_MAX_TIMESTAMP_TTL_HOURS,
  allowLongTimestampTtl = false,
  timestampVersion = null,
  registryOrigin = DEFAULT_REGISTRY_ORIGIN,
  r2Bucket = DEFAULT_R2_BUCKET,
} = {}) {
  if (!outDir) throw new Error('outDir is required');
  if (!keyset) throw new Error('keyset is required');
  parseStrictRfc3339Ms(nowIso, 'nowIso');
  assertTimestampTtlHoursAllowed(timestampTtlHours, allowLongTimestampTtl);
  if (!SAFE_R2_BUCKET_RE.test(r2Bucket)) {
    throw new Error(`Invalid R2 bucket name: ${JSON.stringify(r2Bucket)}`);
  }

  const resolvedOutDir = path.resolve(outDir);
  ensureSafeDir(resolvedOutDir);
  const tufDir = path.join(resolvedOutDir, 'tuf');
  ensureSafeDir(tufDir, { rootDir: resolvedOutDir });

  const rootBytes = readRegularFileStrict(path.join(tufDir, 'root.json'), {
    rootDir: resolvedOutDir,
  });
  const targetsBytes = readRegularFileStrict(path.join(tufDir, 'targets.json'), {
    rootDir: resolvedOutDir,
  });
  const snapshotBytes = readRegularFileStrict(path.join(tufDir, 'snapshot.json'), {
    rootDir: resolvedOutDir,
  });
  const prevTimestampBytes = readRegularFileStrict(path.join(tufDir, 'timestamp.json'), {
    rootDir: resolvedOutDir,
  });
  const registryPath = path.join(resolvedOutDir, 'registry.json');
  const detachedSigPath = path.join(resolvedOutDir, 'registry.json.sig');
  const registryBytes = pathExistsStrict(registryPath)
    ? readRegularFileStrict(registryPath, { rootDir: resolvedOutDir })
    : undefined;
  const detachedSigBytes = pathExistsStrict(detachedSigPath)
    ? readRegularFileStrict(detachedSigPath, { rootDir: resolvedOutDir })
    : undefined;

  const rootEnv = JSON.parse(rootBytes.toString('utf8'));
  const snapshotEnv = JSON.parse(snapshotBytes.toString('utf8'));
  const prevTimestampEnv = JSON.parse(prevTimestampBytes.toString('utf8'));

  const prevVersion = prevTimestampEnv?.signed?.version;
  if (!Number.isSafeInteger(prevVersion) || prevVersion < 1) {
    throw new Error(`Corrupt previous timestamp.version: ${prevVersion}`);
  }
  const nextVersion = timestampVersion ?? prevVersion + 1;
  if (!Number.isSafeInteger(nextVersion) || nextVersion <= prevVersion) {
    throw new Error(
      `Refreshed timestamp version (${nextVersion}) must strictly exceed previous version (${prevVersion})`,
    );
  }

  const delegatedTargetsBytes = {};
  for (const metaPath of Object.keys(snapshotEnv.signed.meta ?? {})) {
    if (metaPath === 'targets.json') continue;
    const roleName = parseDelegatedMetaPath(metaPath);
    const fullDelPath = path.join(tufDir, metaPath);
    if (pathExistsStrict(fullDelPath)) {
      delegatedTargetsBytes[roleName] = readRegularFileStrict(fullDelPath, {
        rootDir: resolvedOutDir,
      });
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

  const maxTimestampTtlSecs = allowLongTimestampTtl
    ? timestampTtlHours * 3_600
    : DEFAULT_MAX_TIMESTAMP_TTL_SECS;
  const verification = verifyPublishedBundle({
    rootBytes,
    timestampBytes,
    snapshotBytes,
    targetsBytes,
    delegatedTargetsBytes,
    registryBytes,
    detachedSigBytes,
    nowIso,
    maxTimestampTtlSecs,
  });

  const tsPath = path.join(tufDir, 'timestamp.json');
  writeFileAtomic(tsPath, timestampBytes, { force: true, rootDir: resolvedOutDir });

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
  const uploadPlanPath = path.join(resolvedOutDir, 'r2-upload-manifest.json');
  writeFileAtomic(uploadPlanPath, JSON.stringify(uploadPlan, null, 2) + '\n', {
    force: true,
    rootDir: resolvedOutDir,
  });

  return {
    outDir: resolvedOutDir,
    uploadPlanPath,
    uploadPlan,
    verification,
    previousTimestampVersion: prevVersion,
    timestampVersion: nextVersion,
    rootFingerprint: verification.rootFingerprint,
  };
}

function validateR2UploadPlan(uploadPlan) {
  if (!uploadPlan || typeof uploadPlan !== 'object') {
    throw new Error('Missing or invalid R2 upload plan');
  }
  if (typeof uploadPlan.bucket !== 'string' || !SAFE_R2_BUCKET_RE.test(uploadPlan.bucket)) {
    throw new Error(`Invalid R2 bucket name in upload plan: ${JSON.stringify(uploadPlan.bucket)}`);
  }
  if (!Array.isArray(uploadPlan.objects)) {
    throw new Error('R2 upload plan objects must be an array');
  }
  for (const obj of uploadPlan.objects) {
    if (!obj || typeof obj !== 'object') {
      throw new Error('Invalid object entry in R2 upload plan');
    }
    validateTargetPathNode(obj.key);
    if (obj.key.startsWith('-')) {
      throw new Error(`Unsafe R2 object key starting with '-': ${obj.key}`);
    }
    for (const [field, val] of [
      ['localPath', obj.localPath],
      ['contentType', obj.contentType],
      ['cacheControl', obj.cacheControl],
    ]) {
      if (
        typeof val !== 'string' ||
        val.length === 0 ||
        val.startsWith('-') ||
        CONTROL_CHAR_RE.test(val)
      ) {
        throw new Error(`Unsafe R2 upload plan ${field}: ${JSON.stringify(val)}`);
      }
    }
  }
}

/**
 * Execute R2 upload plan using `wrangler r2 object put` (dry-run by default).
 * Validates `bucket` and every object `key` / CLI flag value against injection in both modes.
 */
export function executeR2UploadPlan(
  uploadPlan,
  { upload = false, env = process.env, execFileFn = execFileSync } = {},
) {
  validateR2UploadPlan(uploadPlan);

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

const STRICT_BOOLEAN_FLAGS = new Set([
  'keygen',
  'upload',
  'force',
  'rotate-root',
  'refresh-timestamp',
  'allow-long-timestamp-ttl',
  'check-timestamp-horizon',
]);

const VALUE_FLAGS = new Set([
  'keys-dir',
  'old-keys-dir',
  'seed',
  'dir',
  'out-dir',
  'packs-dir',
  'micro-apps-fragment',
  'existing-root',
  'version',
  'root-version',
  'timestamp-version',
  'timestamp-ttl-hours',
  'now-iso',
  'revoked',
  'bucket',
  'check-expiry-days',
]);

export function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
    const key = arg.slice(2);
    if (STRICT_BOOLEAN_FLAGS.has(key)) {
      opts[key] = true;
      continue;
    }
    if (key === 'verify') {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        opts.verify = next;
        i += 1;
      } else {
        opts.verify = true;
      }
      continue;
    }
    if (!VALUE_FLAGS.has(key)) {
      throw new Error(`Unknown CLI flag: --${key}`);
    }
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      throw new Error(`Flag --${key} requires a value`);
    }
    opts[key] = next;
    i += 1;
  }

  for (const intKey of ['version', 'root-version', 'timestamp-version']) {
    if (opts[intKey] !== undefined) {
      const n = Number(opts[intKey]);
      if (!Number.isSafeInteger(n) || n < 1) {
        throw new Error(`--${intKey} must be a positive integer, got ${JSON.stringify(opts[intKey])}`);
      }
      opts[intKey] = n;
    }
  }
  if (opts['timestamp-ttl-hours'] !== undefined) {
    const n = Number(opts['timestamp-ttl-hours']);
    if (!Number.isFinite(n) || n <= 0) {
      throw new Error(
        `--timestamp-ttl-hours must be a positive number, got ${JSON.stringify(opts['timestamp-ttl-hours'])}`,
      );
    }
    opts['timestamp-ttl-hours'] = n;
  }
  if (opts['check-expiry-days'] !== undefined) {
    const n = Number(opts['check-expiry-days']);
    if (!Number.isFinite(n) || n < 0) {
      throw new Error(
        `--check-expiry-days must be a non-negative number, got ${JSON.stringify(opts['check-expiry-days'])}`,
      );
    }
    opts['check-expiry-days'] = n;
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
    assertProductionUploadKeyset(
      { keys: {}, roles: {}, deterministic: false },
      { keysDir: resolvedDir },
    );
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    const loaded = JSON.parse(readRegularFileStrict(privPath).toString('utf8'));
    assertProductionUploadKeyset(loaded, { keysDir: resolvedDir });
    return loaded;
  }

  if (keysDirOpt) {
    const resolvedDir = path.resolve(keysDirOpt);
    const dirStat = lstatIfExists(resolvedDir);
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new Error(`--keys-dir not found or is a symlink: ${resolvedDir}`);
    }
    const privPath = path.join(resolvedDir, 'keyset.private.json');
    if (!pathExistsStrict(privPath)) {
      throw new Error(
        `keyset.private.json not found in ${resolvedDir}; generate keys explicitly with --keygen --keys-dir ${resolvedDir}`,
      );
    }
    return JSON.parse(readRegularFileStrict(privPath).toString('utf8'));
  }

  const seed = typeof opts.seed === 'string' ? opts.seed : 'osi-dev-ephemeral';
  return generateTufKeyset({
    seed,
    outDir: null,
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));

    if (opts.keygen) {
      const keysDir = path.resolve(String(opts['keys-dir'] || path.join(REPO_ROOT, '.osi-keys')));
      const seed = typeof opts.seed === 'string' ? opts.seed : null;
      const keyset = generateTufKeyset({ seed, outDir: keysDir, force: Boolean(opts.force) });
      console.log(
        `[publish-registry] Generated ${Object.keys(keyset.keys).length} Ed25519 keys (${seed ? 'deterministic' : 'random'}) in ${keysDir}`,
      );
      process.exit(0);
    }

    if (opts['check-expiry-days'] !== undefined) {
      const dir = path.resolve(
        String(opts.dir || opts['out-dir'] || path.join(REPO_ROOT, 'dist', 'registry')),
      );
      const report = checkBundleExpiryHorizon({
        dir,
        minDays: opts['check-expiry-days'],
        nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
        includeTimestampHorizon: Boolean(opts['check-timestamp-horizon']),
      });
      console.log(JSON.stringify(report, null, 2));
      process.exit(report.ok ? 0 : 1);
    }

    if (opts.verify) {
      const dir = path.resolve(
        String(
          opts.dir ||
            (typeof opts.verify === 'string' ? opts.verify : path.join(REPO_ROOT, 'dist', 'registry')),
        ),
      );
      const result = verifyPublishedDirectory({
        dir,
        nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
        maxTimestampTtlSecs: opts['allow-long-timestamp-ttl']
          ? null
          : DEFAULT_MAX_TIMESTAMP_TTL_SECS,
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
        timestampTtlHours: opts['timestamp-ttl-hours'] ?? DEFAULT_MAX_TIMESTAMP_TTL_HOURS,
        allowLongTimestampTtl: Boolean(opts['allow-long-timestamp-ttl']),
        timestampVersion: opts['timestamp-version'] ?? null,
        r2Bucket: typeof opts.bucket === 'string' ? opts.bucket : DEFAULT_R2_BUCKET,
      });
      const uploadResult = executeR2UploadPlan(refreshed.uploadPlan, {
        upload: Boolean(opts.upload),
      });
      console.log(
        `[publish-registry] Refreshed timestamp.json v${refreshed.previousTimestampVersion} -> v${refreshed.timestampVersion} (rootFp=${refreshed.rootFingerprint.slice(0, 12)}, dryRun=${uploadResult.dryRun}) -> ${outDir}`,
      );
      process.exit(0);
    }

    let oldKeyset = null;
    if (typeof opts['old-keys-dir'] === 'string') {
      const oldPrivPath = path.join(path.resolve(opts['old-keys-dir']), 'keyset.private.json');
      if (!pathExistsStrict(oldPrivPath)) {
        throw new Error(`Old keyset not found at ${oldPrivPath}`);
      }
      oldKeyset = JSON.parse(readRegularFileStrict(oldPrivPath).toString('utf8'));
    }

    const revoked =
      typeof opts.revoked === 'string'
        ? opts.revoked
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [];

    const result = buildSignedRegistry({
      packsDir: opts['packs-dir']
        ? path.resolve(String(opts['packs-dir']))
        : path.join(REPO_ROOT, 'packs'),
      microAppsFragment: opts['micro-apps-fragment']
        ? path.resolve(String(opts['micro-apps-fragment']))
        : path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
      keyset,
      oldKeyset,
      outDir,
      existingRootPath:
        typeof opts['existing-root'] === 'string' ? path.resolve(opts['existing-root']) : null,
      rotateRoot: Boolean(opts['rotate-root']),
      version: opts.version ?? 1,
      rootVersion: opts['root-version'] ?? 1,
      nowIso: typeof opts['now-iso'] === 'string' ? opts['now-iso'] : undefined,
      timestampTtlHours: opts['timestamp-ttl-hours'] ?? DEFAULT_MAX_TIMESTAMP_TTL_HOURS,
      allowLongTimestampTtl: Boolean(opts['allow-long-timestamp-ttl']),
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
