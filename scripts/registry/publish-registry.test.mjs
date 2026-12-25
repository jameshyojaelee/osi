import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  OSI_DETACHED_SIG_SCHEMA,
  OSI_EXPIRY_CHECK_SCHEMA,
  OSI_R2_UPLOAD_PLAN_SCHEMA,
  OSI_TUF_SPEC_VERSION,
  assertProductionUploadKeyset,
  buildSignedRegistry,
  canonicalJson,
  checkBundleExpiryHorizon,
  collectPackAppEntries,
  computeRootFingerprint,
  delegationPrefixAllowsAppIdNode,
  delegationPrefixAllowsNode,
  executeR2UploadPlan,
  generateTufKeyset,
  parseCliArgs,
  parseStrictRfc3339Ms,
  refreshTimestampMetadata,
  sha256Hex,
  signEd25519Hex,
  signTufMetadata,
  verifyEd25519Hex,
  verifyPublishedBundle,
  verifyPublishedDirectory,
} from './publish-registry.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'registry', 'publish-registry.mjs');

test('canonicalJson sorts keys per RFC 8785 and rejects non-finite numbers', () => {
  assert.equal(canonicalJson({ b: 1, a: { d: true, c: [3, -0, null] }, skip: undefined }), '{"a":{"c":[3,0,null],"d":true},"b":1}');
  assert.throws(() => canonicalJson({ x: Number.NaN }));
  assert.throws(() => canonicalJson({ x: Number.POSITIVE_INFINITY }));
});

test('generateTufKeyset --keygen is deterministic with seed and writes keyset files', () => {
  const dir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-keys-1-'));
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-keys-2-'));
  try {
    const k1 = generateTufKeyset({ seed: 'ci-seed-2026', outDir: dir1 });
    const k2 = generateTufKeyset({ seed: 'ci-seed-2026', outDir: dir2 });
    assert.deepEqual(k1, k2);
    assert.equal(k1.roles.root.threshold, 2);
    assert.equal(k1.roles.root.keyIds.length, 3);
    assert.equal(k1.roles.targets.threshold, 2);
    assert.equal(k1.roles.targets.keyIds.length, 3);

    const trusted = JSON.parse(fs.readFileSync(path.join(dir1, 'trusted_keys.json'), 'utf8'));
    assert.equal(Object.keys(trusted).length, 3);
    for (const bytes of Object.values(trusted)) {
      assert.equal(Array.isArray(bytes), true);
      assert.equal(bytes.length, 32);
    }

    // Ed25519 round-trip & unique content-addressed keyIds across distinct seeds/rotations (P1-TUF-1)
    const msg = Buffer.from('hello-osi-tuf');
    const targetsKeyId = k1.roles.targets.keyIds[0];
    assert.match(targetsKeyId, /^osi-targets-1-[0-9a-f]{12}$/);
    const kp = k1.keys[targetsKeyId];
    const sig = signEd25519Hex(kp.privateKeySeedHex, msg);
    assert.match(sig, /^[0-9a-f]{128}$/);
    assert.equal(verifyEd25519Hex(kp.publicKeyHex, msg, sig), true);
    assert.equal(verifyEd25519Hex(kp.publicKeyHex, Buffer.from('tampered'), sig), false);

    const kOther = generateTufKeyset({ seed: 'rotated-seed-2027' });
    const overlap = Object.keys(k1.keys).filter((id) => Object.prototype.hasOwnProperty.call(kOther.keys, id));
    assert.deepEqual(overlap, [], 'rotated keysets must have globally unique non-colliding keyIds');
  } finally {
    fs.rmSync(dir1, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});

test('buildSignedRegistry builds canonical registry.json, detached sig, full TUF metadata, and dry-run R2 plan from packs + micro-apps', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-reg-build-'));
  try {
    const keyset = generateTufKeyset({ seed: 'test-registry-seed' });
    const nowIso = '2026-12-23T12:00:00Z';
    const res = buildSignedRegistry({
      packsDir: path.join(REPO_ROOT, 'packs'),
      microAppsFragment: path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
      keyset,
      outDir,
      version: 3,
      nowIso,
      revoked: ['demo-tool@0.0.1'],
    });

    assert.equal(res.verification.ok, true);
    assert.equal(res.verification.targetsVersion, 3);
    // 8 packs + 5 micro-apps = 13 apps
    assert.ok(res.appCount >= 13, `expected >= 13 apps from packs + micro-apps, got ${res.appCount}`);

    // Verify all files exist
    const expectedFiles = [
      'registry.json',
      'registry.json.sig',
      'tuf/root.json',
      'tuf/1.root.json',
      'tuf/targets.json',
      'tuf/3.targets.json',
      'tuf/snapshot.json',
      'tuf/3.snapshot.json',
      'tuf/timestamp.json',
      'trusted_keys.json',
      'root.fingerprint.txt',
      'r2-upload-manifest.json',
    ];
    for (const rel of expectedFiles) {
      assert.equal(fs.existsSync(path.join(outDir, rel)), true, `missing ${rel}`);
    }

    const root = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/root.json'), 'utf8'));
    assert.equal(root.signed.specVersion, OSI_TUF_SPEC_VERSION);
    assert.equal(root.signed.consistentSnapshot, true);
    assert.equal(root.signatures.length, 2);
    assert.equal(computeRootFingerprint(root.signed), res.rootFingerprint);
    assert.equal(fs.readFileSync(path.join(outDir, 'root.fingerprint.txt'), 'utf8').trim(), res.rootFingerprint);

    const ts = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/timestamp.json'), 'utf8'));
    assert.equal(ts.signed.expires, '2026-12-24T12:00:00Z'); // Exact 24h TTL

    const targets = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/targets.json'), 'utf8'));
    assert.ok(targets.signed.targets['registry.json']);
    assert.deepEqual(targets.signed.revoked, [{ appId: 'demo-tool', appVersion: '0.0.1' }]);

    const detached = JSON.parse(fs.readFileSync(path.join(outDir, 'registry.json.sig'), 'utf8'));
    assert.equal(detached.schemaVersion, OSI_DETACHED_SIG_SCHEMA);
    assert.equal(detached.signatures.length, 2);

    const plan = JSON.parse(fs.readFileSync(path.join(outDir, 'r2-upload-manifest.json'), 'utf8'));
    assert.equal(plan.schemaVersion, OSI_R2_UPLOAD_PLAN_SCHEMA);
    assert.equal(plan.dryRun, true);
    assert.equal(plan.objects.length, 9);
    const tsObj = plan.objects.find((o) => o.key === 'tuf/timestamp.json');
    assert.equal(tsObj.immutable, false);
    assert.ok(tsObj.cacheControl.includes('no-cache'));
    const snapVerObj = plan.objects.find((o) => o.key === 'tuf/3.snapshot.json');
    assert.equal(snapVerObj.immutable, true);
    assert.ok(snapVerObj.cacheControl.includes('immutable'));

    // Dry-run upload execution requires zero credentials
    const dryRun = executeR2UploadPlan(plan, { upload: false, env: {} });
    assert.equal(dryRun.dryRun, true);
    assert.equal(dryRun.uploadedCount, 0);
    assert.equal(dryRun.plannedCount, 9);
    assert.equal(dryRun.commands[0][0], 'wrangler');

    // --upload with deterministic keyset plan refuses cleanly
    assert.throws(
      () =>
        executeR2UploadPlan(plan, {
          upload: true,
          env: { CLOUDFLARE_API_TOKEN: 'tok', CLOUDFLARE_ACCOUNT_ID: 'acc' },
        }),
      /deterministic/,
    );

    // Build with a real non-deterministic keyset to test --upload behavior
    const realOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-reg-real-'));
    try {
      const realKeyset = generateTufKeyset();
      const realRes = buildSignedRegistry({
        packsDir: path.join(REPO_ROOT, 'packs'),
        microAppsFragment: path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
        keyset: realKeyset,
        outDir: realOutDir,
        version: 3,
        nowIso,
      });

      // --upload without credentials refuses cleanly
      assert.throws(
        () => executeR2UploadPlan(realRes.uploadPlan, { upload: true, env: {} }),
        /CLOUDFLARE_API_TOKEN/,
      );

      // --upload with real non-deterministic keyset + credentials invokes injected wrangler executor
      const calls = [];
      const uploaded = executeR2UploadPlan(realRes.uploadPlan, {
        upload: true,
        env: { CLOUDFLARE_API_TOKEN: 'tok', CLOUDFLARE_ACCOUNT_ID: 'acc' },
        execFileFn: (bin, args) => calls.push([bin, ...args]),
      });
      assert.equal(uploaded.dryRun, false);
      assert.equal(uploaded.uploadedCount, 9);
      assert.equal(calls.length, 9);
    } finally {
      fs.rmSync(realOutDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('verifyPublishedBundle rejects tampered registry.json, duplicate keyId threshold bypass, and expired timestamp', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-reg-neg-'));
  try {
    const keyset = generateTufKeyset({ seed: 'neg-seed' });
    const nowIso = '2026-12-23T12:00:00Z';
    buildSignedRegistry({
      packsDir: path.join(REPO_ROOT, 'packs'),
      microAppsFragment: path.join(REPO_ROOT, 'micro-apps', 'dist', 'registry-fragment.json'),
      keyset,
      outDir,
      version: 1,
      nowIso,
    });

    const load = (rel) => fs.readFileSync(path.join(outDir, rel));
    const base = {
      rootBytes: load('tuf/root.json'),
      timestampBytes: load('tuf/timestamp.json'),
      snapshotBytes: load('tuf/snapshot.json'),
      targetsBytes: load('tuf/targets.json'),
      registryBytes: load('registry.json'),
      detachedSigBytes: load('registry.json.sig'),
      nowIso,
    };

    // Valid baseline
    assert.equal(verifyPublishedBundle(base).ok, true);

    // Expired timestamp (24h + 1s later)
    assert.throws(
      () => verifyPublishedBundle({ ...base, nowIso: '2026-12-24T12:00:01Z' }),
      /Timestamp metadata expired/,
    );

    // Tampered registry.json
    const tamperedReg = Buffer.from(base.registryBytes.toString('utf8').replace('SigCurve', 'EvilCurve'));
    assert.throws(
      () => verifyPublishedBundle({ ...base, registryBytes: tamperedReg }),
      /does not match TUF targets.json pin/,
    );

    // Duplicate keyId bypass on targets.json (re-pin in snapshot so signature check runs)
    const targetsObj = JSON.parse(base.targetsBytes.toString('utf8'));
    targetsObj.signatures = [targetsObj.signatures[0], targetsObj.signatures[0]];
    const dupTargetsBytes = Buffer.from(canonicalJson(targetsObj), 'utf8');
    const snapKeyId = keyset.roles.snapshot.keyIds[0];
    const tsKeyId = keyset.roles.timestamp.keyIds[0];
    const snapObj = JSON.parse(base.snapshotBytes.toString('utf8'));
    snapObj.signed.meta['targets.json'].sha256 = sha256Hex(dupTargetsBytes);
    snapObj.signed.meta['targets.json'].length = dupTargetsBytes.length;
    snapObj.signatures = [
      {
        keyId: snapKeyId,
        sigHex: signEd25519Hex(
          keyset.keys[snapKeyId].privateKeySeedHex,
          Buffer.from(canonicalJson(snapObj.signed), 'utf8'),
        ),
      },
    ];
    const reSnapBytes = Buffer.from(canonicalJson(snapObj), 'utf8');
    const tsObj = JSON.parse(base.timestampBytes.toString('utf8'));
    tsObj.signed.snapshot.sha256 = sha256Hex(reSnapBytes);
    tsObj.signed.snapshot.length = reSnapBytes.length;
    tsObj.signatures = [
      {
        keyId: tsKeyId,
        sigHex: signEd25519Hex(
          keyset.keys[tsKeyId].privateKeySeedHex,
          Buffer.from(canonicalJson(tsObj.signed), 'utf8'),
        ),
      },
    ];
    const reTsBytes = Buffer.from(canonicalJson(tsObj), 'utf8');

    assert.throws(
      () =>
        verifyPublishedBundle({
          ...base,
          targetsBytes: dupTargetsBytes,
          snapshotBytes: reSnapBytes,
          timestampBytes: reTsBytes,
        }),
      /Threshold verification failed/,
    );
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('keygen refuses overwrite without --force and enforces atomic 0600 permissions on private keyset', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-keygen-safe-'));
  try {
    const privPath = path.join(dir, 'keyset.private.json');
    const first = generateTufKeyset({ outDir: dir });
    assert.equal(first.deterministic, false);
    assert.equal(fs.statSync(privPath).mode & 0o777, 0o600);

    // Refuses overwrite without --force (both API and CLI)
    assert.throws(() => generateTufKeyset({ outDir: dir }), /Refusing to overwrite/);
    const cliRefuse = spawnSync('node', [SCRIPT_PATH, '--keygen', '--keys-dir', dir], {
      encoding: 'utf8',
    });
    assert.notEqual(cliRefuse.status, 0);
    assert.match(cliRefuse.stderr, /Refusing to overwrite/);

    // Simulate loose permissions on old file, then overwrite with --force: must end up strictly 0600!
    fs.chmodSync(privPath, 0o644);
    assert.equal(fs.statSync(privPath).mode & 0o777, 0o644);
    const cliForce = spawnSync('node', [SCRIPT_PATH, '--keygen', '--keys-dir', dir, '--force'], {
      encoding: 'utf8',
    });
    assert.equal(cliForce.status, 0, cliForce.stderr);
    assert.equal(fs.statSync(privPath).mode & 0o777, 0o600);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI --upload refuses missing --keys-dir, nonexistent dir, deterministic keyset, or hardcoded dev-seed keyset', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-upload-guard-'));
  try {
    const outDir = path.join(tmp, 'out');
    const env = {
      ...process.env,
      CLOUDFLARE_API_TOKEN: 'dummy-tok',
      CLOUDFLARE_ACCOUNT_ID: 'dummy-acc',
    };

    // 1. Omitted --keys-dir
    const noKeys = spawnSync('node', [SCRIPT_PATH, '--out-dir', outDir, '--upload'], {
      encoding: 'utf8',
      env,
    });
    assert.notEqual(noKeys.status, 0);
    assert.match(noKeys.stderr, /--keys-dir/);

    // 2. Nonexistent --keys-dir
    const missingDir = spawnSync(
      'node',
      [SCRIPT_PATH, '--out-dir', outDir, '--keys-dir', path.join(tmp, 'does-not-exist'), '--upload'],
      { encoding: 'utf8', env },
    );
    assert.notEqual(missingDir.status, 0);
    assert.match(missingDir.stderr, /not found/);

    // 3. Deterministic keyset (`deterministic: true`)
    const detDir = path.join(tmp, 'det-keys');
    generateTufKeyset({ seed: 'ci-seed', outDir: detDir });
    const detRun = spawnSync(
      'node',
      [SCRIPT_PATH, '--out-dir', outDir, '--keys-dir', detDir, '--upload'],
      { encoding: 'utf8', env },
    );
    assert.notEqual(detRun.status, 0);
    assert.match(detRun.stderr, /deterministic/i);

    // 4. Hardcoded dev-seed keyset with `deterministic` manually flipped to false (strict 0600 so we hit dev-seed check)
    const spoofDir = path.join(tmp, 'spoof-keys');
    const devKeys = generateTufKeyset({ seed: 'osi-dev-ephemeral', outDir: spoofDir });
    devKeys.deterministic = false;
    const spoofPrivPath = path.join(spoofDir, 'keyset.private.json');
    fs.writeFileSync(spoofPrivPath, JSON.stringify(devKeys, null, 2), { mode: 0o600 });
    fs.chmodSync(spoofPrivPath, 0o600);
    assert.throws(() => assertProductionUploadKeyset(devKeys), /hardcoded dev seed/i);
    const spoofRun = spawnSync(
      'node',
      [SCRIPT_PATH, '--out-dir', outDir, '--keys-dir', spoofDir, '--upload'],
      { encoding: 'utf8', env },
    );
    assert.notEqual(spoofRun.status, 0);
    assert.match(spoofRun.stderr, /hardcoded dev seed/i);

    // 5. World-readable (0644) non-deterministic private keyset MUST be rejected for --upload (P0-TUF-4)
    const looseDir = path.join(tmp, 'loose-keys');
    generateTufKeyset({ outDir: looseDir });
    fs.chmodSync(path.join(looseDir, 'keyset.private.json'), 0o644);
    const looseRun = spawnSync(
      'node',
      [SCRIPT_PATH, '--out-dir', outDir, '--keys-dir', looseDir, '--upload'],
      { encoding: 'utf8', env },
    );
    assert.notEqual(looseRun.status, 0);
    assert.match(looseRun.stderr, /0600|permissions/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('delegations serialize explicit terminating boolean and pin every delegated file in snapshot.meta', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-reg-deleg-'));
  try {
    const keyset = generateTufKeyset({ seed: 'deleg-root-seed' });
    const pubKeyset = generateTufKeyset({ seed: 'deleg-pub-a-seed' });
    const pubSigner = pubKeyset.keys[pubKeyset.roles.targets.keyIds[0]];
    const nowIso = '2026-12-23T12:00:00Z';

    const delegations = {
      keys: { 'pub-a-key': pubSigner.publicKeyHex },
      roles: [
        {
          name: 'publisher-a',
          keyIds: ['pub-a-key'],
          threshold: 1,
          prefixes: ['pub-a/'],
          // terminating intentionally omitted to verify explicit boolean false serialization
        },
      ],
    };

    const artifact = Buffer.from('pub-a-artifact-bytes');
    const delegatedSigned = {
      specVersion: OSI_TUF_SPEC_VERSION,
      role: 'publisher-a',
      version: 1,
      expires: '2027-03-23T12:00:00Z',
      targets: {
        'pub-a/tool/1.0.0/bundle.tar.gz': {
          length: artifact.length,
          sha256: sha256Hex(artifact),
          appId: 'pub-a-tool',
          appVersion: '1.0.0',
          tier: 'B',
        },
      },
      revoked: [],
    };
    const delegatedEnv = signTufMetadata(delegatedSigned, [
      { keyId: 'pub-a-key', privateKeySeedHex: pubSigner.privateKeySeedHex },
    ]);

    const res = buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset,
      outDir,
      version: 1,
      nowIso,
      delegations,
      delegatedTargets: { 'publisher-a': delegatedEnv },
    });

    assert.equal(res.verification.ok, true);
    assert.equal(res.verification.delegatedCount, 1);

    const targets = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/targets.json'), 'utf8'));
    assert.strictEqual(targets.signed.delegations.roles[0].terminating, false);

    const snapshot = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/snapshot.json'), 'utf8'));
    assert.ok(snapshot.signed.meta['delegations/publisher-a.json']);
    const delBytes = fs.readFileSync(path.join(outDir, 'tuf/delegations/publisher-a.json'));
    assert.equal(snapshot.signed.meta['delegations/publisher-a.json'].sha256, sha256Hex(delBytes));
    assert.equal(
      fs.existsSync(path.join(outDir, 'tuf/delegations/1.publisher-a.json')),
      true,
    );

    // Withholding snapshot-pinned delegated file MUST fail verification
    assert.throws(
      () =>
        verifyPublishedBundle({
          rootBytes: fs.readFileSync(path.join(outDir, 'tuf/root.json')),
          timestampBytes: fs.readFileSync(path.join(outDir, 'tuf/timestamp.json')),
          snapshotBytes: fs.readFileSync(path.join(outDir, 'tuf/snapshot.json')),
          targetsBytes: fs.readFileSync(path.join(outDir, 'tuf/targets.json')),
          delegatedTargetsBytes: {},
          registryBytes: fs.readFileSync(path.join(outDir, 'registry.json')),
          detachedSigBytes: fs.readFileSync(path.join(outDir, 'registry.json.sig')),
          nowIso,
        }),
      /missing from bundle/i,
    );
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('stable root reuse, --rotate-root, and --refresh-timestamp lifecycle', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-reg-lifecycle-'));
  try {
    const outDir = path.join(tmp, 'out');
    const k1 = generateTufKeyset();
    const k2 = generateTufKeyset();

    // Day 1: initial publish v1
    const day1 = buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset: k1,
      outDir,
      version: 1,
      nowIso: '2026-12-23T12:00:00Z',
    });
    assert.equal(day1.rootVersion, 1);
    assert.equal(day1.rootReused, false);
    const rootV1Bytes = fs.readFileSync(path.join(outDir, 'tuf/1.root.json'));

    // Day 2: republish v2 WITHOUT rotateRoot -> 1.root.json & root.json stay byte-for-byte identical
    const day2 = buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset: k1,
      outDir,
      version: 2,
      nowIso: '2026-12-24T10:00:00Z',
    });
    assert.equal(day2.rootVersion, 1);
    assert.equal(day2.rootReused, true);
    assert.equal(day2.rootFingerprint, day1.rootFingerprint);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/1.root.json')).equals(rootV1Bytes), true);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/root.json')).equals(rootV1Bytes), true);

    // Day 2.5: --refresh-timestamp bumps timestampVersion & 24h expires while leaving root/targets/snapshot untouched
    const preRefreshTargets = fs.readFileSync(path.join(outDir, 'tuf/targets.json'));
    const preRefreshSnap = fs.readFileSync(path.join(outDir, 'tuf/snapshot.json'));
    const refreshed = refreshTimestampMetadata({
      outDir,
      keyset: k1,
      nowIso: '2026-12-25T08:00:00Z',
    });
    assert.equal(refreshed.previousTimestampVersion, 2);
    assert.equal(refreshed.timestampVersion, 3);
    assert.equal(refreshed.uploadPlan.objects.length, 1);
    assert.equal(refreshed.uploadPlan.objects[0].key, 'tuf/timestamp.json');
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/root.json')).equals(rootV1Bytes), true);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/targets.json')).equals(preRefreshTargets), true);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/snapshot.json')).equals(preRefreshSnap), true);
    const refreshedTs = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/timestamp.json'), 'utf8'));
    assert.equal(refreshedTs.signed.version, 3);
    assert.equal(refreshedTs.signed.expires, '2026-12-26T08:00:00Z');

    // Day 3: --rotate-root with oldKeyset=k1 and new keyset=k2 writes 2.root.json while preserving 1.root.json untouched
    // Because timestamp was already refreshed to v3, publishing with --version 3 must auto-bump timestampVersion to 4!
    const day3 = buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset: k2,
      oldKeyset: k1,
      outDir,
      rotateRoot: true,
      version: 3,
      nowIso: '2026-12-26T06:00:00Z',
    });
    assert.equal(day3.rootVersion, 2);
    assert.equal(day3.verification.timestampVersion, 4);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/1.root.json')).equals(rootV1Bytes), true);
    const rootV2 = JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/2.root.json'), 'utf8'));
    assert.equal(rootV2.signed.version, 2);
    // Must carry signatures from BOTH old root threshold (2) and new root threshold (2)
    assert.ok(rootV2.signatures.length >= 4);

    // Refresh timestamp 3 times (v4 -> v5 -> v6 -> v7), then publish --version 4: timestamp must jump to v8!
    refreshTimestampMetadata({ outDir, keyset: k2, nowIso: '2026-12-26T12:00:00Z' });
    refreshTimestampMetadata({ outDir, keyset: k2, nowIso: '2026-12-26T18:00:00Z' });
    const ts7 = refreshTimestampMetadata({ outDir, keyset: k2, nowIso: '2026-12-27T00:00:00Z' });
    assert.equal(ts7.timestampVersion, 7);
    const day4 = buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset: k2,
      outDir,
      version: 4,
      nowIso: '2026-12-27T06:00:00Z',
    });
    assert.equal(day4.verification.targetsVersion, 4);
    assert.equal(day4.verification.snapshotVersion, 4);
    assert.equal(day4.verification.timestampVersion, 8);

    // Re-publishing with the same --version 4 and different timestamp/content must fail without mutating 4.targets.json
    const targetsV4Before = fs.readFileSync(path.join(outDir, 'tuf/4.targets.json'));
    const snapshotV4Before = fs.readFileSync(path.join(outDir, 'tuf/4.snapshot.json'));
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset: k2,
          outDir,
          version: 4,
          nowIso: '2026-12-27T07:00:00Z',
        }),
      /Refusing to overwrite immutable versioned TUF file/,
    );
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/4.targets.json')).equals(targetsV4Before), true);
    assert.equal(fs.readFileSync(path.join(outDir, 'tuf/4.snapshot.json')).equals(snapshotV4Before), true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('P0-TUF-1 & P0-TUF-2: strict RFC3339 expiry, threshold >= 1, duplicate/omitted snapshot delegation, and target hygiene', () => {
  assert.throws(() => parseStrictRfc3339Ms('NEVER-EXPIRES-INVALID'), /Invalid RFC 3339/);
  assert.throws(() => parseStrictRfc3339Ms('2026-02-30T00:00:00Z'), /Out-of-range/);
  assert.throws(() => parseStrictRfc3339Ms(''), /Invalid RFC 3339/);

  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-tuf-p0-12-'));
  try {
    const keyset = generateTufKeyset({ seed: 'p0-12-seed' });
    const pubKeyset = generateTufKeyset({ seed: 'p0-12-pub-seed' });
    const pubSigner = pubKeyset.keys[pubKeyset.roles.targets.keyIds[0]];
    const nowIso = '2026-12-25T12:00:00Z';

    const delegations = {
      keys: { 'pub-a-key': pubSigner.publicKeyHex },
      roles: [
        {
          name: 'publisher-a',
          keyIds: ['pub-a-key'],
          threshold: 1,
          prefixes: ['pub-a/'],
          terminating: false,
        },
      ],
    };
    const delEnv = signTufMetadata(
      {
        specVersion: OSI_TUF_SPEC_VERSION,
        role: 'publisher-a',
        version: 1,
        expires: '2027-03-25T12:00:00Z',
        targets: {},
        revoked: [{ appId: 'pub-a-compromised' }],
      },
      [{ keyId: 'pub-a-key', privateKeySeedHex: pubSigner.privateKeySeedHex }],
    );

    // Declaring a delegated role without supplying its signed metadata must fail at build time
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset,
          outDir,
          version: 1,
          nowIso,
          delegations,
          delegatedTargets: {},
        }),
      /missing its signed delegatedTargets/i,
    );

    buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset,
      outDir,
      version: 1,
      nowIso,
      delegations,
      delegatedTargets: { 'publisher-a': delEnv },
    });

    const load = (rel) => fs.readFileSync(path.join(outDir, rel));
    const base = {
      rootBytes: load('tuf/root.json'),
      timestampBytes: load('tuf/timestamp.json'),
      snapshotBytes: load('tuf/snapshot.json'),
      targetsBytes: load('tuf/targets.json'),
      delegatedTargetsBytes: { 'publisher-a': load('tuf/delegations/publisher-a.json') },
      registryBytes: load('registry.json'),
      detachedSigBytes: load('registry.json.sig'),
      nowIso,
    };
    assert.equal(verifyPublishedBundle(base).ok, true);

    const snapKey = keyset.keys[keyset.roles.snapshot.keyIds[0]];
    const tsKey = keyset.keys[keyset.roles.timestamp.keyIds[0]];
    const rePinSnapAndTs = (snapSignedObj, tsExpires = '2026-12-26T12:00:00Z') => {
      const snapEnv = signTufMetadata(snapSignedObj, [snapKey]);
      const snapBytes = Buffer.from(canonicalJson(snapEnv), 'utf8');
      const tsEnv = signTufMetadata(
        {
          specVersion: OSI_TUF_SPEC_VERSION,
          role: 'timestamp',
          version: 2,
          expires: tsExpires,
          snapshot: {
            version: snapSignedObj.version,
            sha256: sha256Hex(snapBytes),
            length: snapBytes.length,
          },
        },
        [tsKey],
      );
      return {
        snapshotBytes: snapBytes,
        timestampBytes: Buffer.from(canonicalJson(tsEnv), 'utf8'),
      };
    };

    // 1. Malformed expires ("NEVER-EXPIRES-INVALID") on timestamp AND root MUST throw Invalid RFC 3339
    const badExp = rePinSnapAndTs(
      JSON.parse(base.snapshotBytes.toString('utf8')).signed,
      'NEVER-EXPIRES-INVALID',
    );
    assert.throws(
      () =>
        verifyPublishedBundle({
          ...base,
          ...badExp,
          nowIso: '2026-12-25T13:00:00Z',
        }),
      /Invalid RFC 3339/,
    );
    const badRootExp = JSON.parse(base.rootBytes.toString('utf8'));
    badRootExp.signed.expires = 'NEVER-EXPIRES-INVALID';
    assert.throws(
      () =>
        verifyPublishedBundle({
          ...base,
          rootBytes: Buffer.from(canonicalJson(badRootExp), 'utf8'),
          nowIso: '2099-01-01T00:00:00Z',
        }),
      /Invalid RFC 3339/,
    );

    // 2. threshold: 0 with signatures: [] on root MUST throw
    const zeroThreshRoot = JSON.parse(base.rootBytes.toString('utf8'));
    zeroThreshRoot.signed.roles.root.threshold = 0;
    zeroThreshRoot.signatures = [];
    assert.throws(
      () =>
        verifyPublishedBundle({
          ...base,
          rootBytes: Buffer.from(canonicalJson(zeroThreshRoot), 'utf8'),
        }),
      /Invalid TUF threshold/,
    );

    // 3. Duplicate delegated role entries ("publisher-a.json" + "delegations/publisher-a.json") MUST throw
    const dupSnapSigned = JSON.parse(base.snapshotBytes.toString('utf8')).signed;
    dupSnapSigned.version = 2;
    dupSnapSigned.meta['publisher-a.json'] = {
      ...dupSnapSigned.meta['delegations/publisher-a.json'],
    };
    const dupRepinned = rePinSnapAndTs(dupSnapSigned);
    assert.throws(
      () => verifyPublishedBundle({ ...base, ...dupRepinned }),
      /Duplicate delegated role entry/,
    );

    // 4. Omitting declared delegated role from snapshot.meta MUST throw (P0-TUF-2)
    const strippedSnapSigned = JSON.parse(base.snapshotBytes.toString('utf8')).signed;
    strippedSnapSigned.version = 2;
    delete strippedSnapSigned.meta['delegations/publisher-a.json'];
    const strippedRepinned = rePinSnapAndTs(strippedSnapSigned);
    assert.throws(
      () =>
        verifyPublishedBundle({
          ...base,
          ...strippedRepinned,
          delegatedTargetsBytes: {},
        }),
      /Declared delegated role missing from snapshot metadata/,
    );
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('P0-TUF-3 & P0-TUF-4: anti-rollback, corrupt timestamp fail-closed, 24h TTL cap, and symlink overwrite protection', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-tuf-p0-34-'));
  try {
    const outDir = path.join(tmp, 'out');
    const keyset = generateTufKeyset({ seed: 'p0-34-seed' });
    const nowIso = '2026-12-25T12:00:00Z';

    // 1. > 24h timestamp TTL rejected by default
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset,
          outDir,
          version: 5,
          nowIso,
          timestampTtlHours: 8760,
        }),
      /exceeds maximum 24h/,
    );

    // Valid v5 build succeeds
    buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset,
      outDir,
      version: 5,
      nowIso,
    });

    // 2. Rollback v5 -> v3 MUST be rejected without mutating targets.json/snapshot.json
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset,
          outDir,
          version: 3,
          nowIso: '2026-12-25T13:00:00Z',
        }),
      /Refusing targets version rollback/,
    );
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(outDir, 'tuf/targets.json'), 'utf8')).signed.version,
      5,
    );

    // 3. Symlink victim inside outDir MUST be refused without overwriting victim file (P0-TUF-4)
    const victimPath = path.join(tmp, 'victim.txt');
    fs.writeFileSync(victimPath, 'SACRED-OUTSIDE-FILE');
    const regPath = path.join(outDir, 'registry.json');
    fs.unlinkSync(regPath);
    fs.symlinkSync(victimPath, regPath);
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset,
          outDir,
          version: 6,
          nowIso: '2026-12-25T14:00:00Z',
        }),
      /symlink/i,
    );
    assert.equal(fs.readFileSync(victimPath, 'utf8'), 'SACRED-OUTSIDE-FILE');
    fs.unlinkSync(regPath);

    // 4. Corrupt/truncated existing timestamp.json MUST fail closed instead of resetting version to 0
    fs.writeFileSync(path.join(outDir, 'tuf/timestamp.json'), '{truncated-corrupt');
    assert.throws(
      () =>
        buildSignedRegistry({
          packsDir: null,
          microAppsFragment: null,
          keyset,
          outDir,
          version: 6,
          nowIso: '2026-12-25T14:00:00Z',
        }),
      /Corrupt existing timestamp metadata/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('P1-TUF-2/3, P2-TUF-1/2 & --check-expiry-days preflight audit CLI and API', () => {
  // Delimited non-slash prefix enforcement
  assert.equal(delegationPrefixAllowsAppIdNode('pub', 'pub'), true);
  assert.equal(delegationPrefixAllowsAppIdNode('pub', 'pub-tool'), true);
  assert.equal(delegationPrefixAllowsAppIdNode('pub', 'public-core'), false);
  assert.equal(delegationPrefixAllowsNode('pub', 'public-core/1.0.0/a.tgz', 'public-core'), false);

  // CLI parser rejects boolean flag swallowing & NaN versions
  assert.throws(() => parseCliArgs(['--upload', 'unexpected-arg']), /Unexpected positional/);
  assert.throws(() => parseCliArgs(['--version', '0']), /positive integer/);
  assert.throws(() => parseCliArgs(['--unknown-flag']), /Unknown CLI flag/);

  // R2 upload plan rejects unsafe bucket names and flag-injection keys
  assert.throws(
    () => executeR2UploadPlan({ bucket: '--evil-flag', objects: [] }, { upload: false }),
    /Invalid R2 bucket name/,
  );
  assert.throws(
    () =>
      executeR2UploadPlan(
        {
          bucket: 'osi-registry',
          objects: [
            {
              key: '-bad-key.json',
              localPath: '/tmp/a.json',
              contentType: 'application/json',
              cacheControl: 'no-cache',
            },
          ],
        },
        { upload: false },
      ),
    /Unsafe R2 object key/,
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-tuf-expiry-'));
  try {
    // Missing keyset.private.json in --keys-dir (even without --upload) fails closed without writing dev keys
    const emptyKeysDir = path.join(tmp, 'empty-keys');
    fs.mkdirSync(emptyKeysDir);
    const noPrivRun = spawnSync(
      'node',
      [SCRIPT_PATH, '--keys-dir', emptyKeysDir, '--out-dir', path.join(tmp, 'never-built')],
      { encoding: 'utf8' },
    );
    assert.notEqual(noPrivRun.status, 0);
    assert.equal(fs.existsSync(path.join(emptyKeysDir, 'keyset.private.json')), false);

    // Symlinked pack manifest rejected by collectPackAppEntries
    const fakePacks = path.join(tmp, 'fake-packs');
    fs.mkdirSync(path.join(fakePacks, 'evil-pack'), { recursive: true });
    const outsideFile = path.join(tmp, 'outside.json');
    fs.writeFileSync(outsideFile, '{}');
    fs.symlinkSync(outsideFile, path.join(fakePacks, 'evil-pack', 'osi-app.json'));
    assert.throws(() => collectPackAppEntries({ packsDir: fakePacks }), /symlinked/i);

    // Build real bundle and run --verify + --check-expiry-days
    const outDir = path.join(tmp, 'bundle');
    const keyset = generateTufKeyset({ seed: 'expiry-horizon-seed' });
    const nowIso = '2026-12-25T12:00:00Z';
    buildSignedRegistry({
      packsDir: null,
      microAppsFragment: null,
      keyset,
      outDir,
      version: 2,
      nowIso,
    });

    // verifyPublishedDirectory succeeds on clean bundle
    assert.equal(verifyPublishedDirectory({ dir: outDir, nowIso }).ok, true);

    // --check-expiry-days 5 passes (snapshot=7d, targets=90d, root=365d, timestamp=24h valid)
    const ok5 = checkBundleExpiryHorizon({ dir: outDir, minDays: 5, nowIso });
    assert.equal(ok5.schemaVersion, OSI_EXPIRY_CHECK_SCHEMA);
    assert.equal(ok5.ok, true);
    assert.deepEqual(ok5.expiringRoles, []);

    const cliOk = spawnSync(
      'node',
      [SCRIPT_PATH, '--check-expiry-days', '5', '--dir', outDir, '--now-iso', nowIso],
      { encoding: 'utf8' },
    );
    assert.equal(cliOk.status, 0, cliOk.stderr);
    assert.equal(JSON.parse(cliOk.stdout).ok, true);

    // --check-expiry-days 8 flags snapshot (7d < 8d) and exits code 1
    const cliFail8 = spawnSync(
      'node',
      [SCRIPT_PATH, '--check-expiry-days', '8', '--dir', outDir, '--now-iso', nowIso],
      { encoding: 'utf8' },
    );
    assert.equal(cliFail8.status, 1);
    const parsedFail8 = JSON.parse(cliFail8.stdout);
    assert.equal(parsedFail8.ok, false);
    assert.deepEqual(parsedFail8.expiringRoles, ['snapshot']);

    // Sub-day check (--check-expiry-days 0.5 at +20h -> timestamp has 4h = 0.1667d left) exits code 1
    const failSubDay = checkBundleExpiryHorizon({
      dir: outDir,
      minDays: 0.5,
      nowIso: '2026-12-26T08:00:00Z',
    });
    assert.equal(failSubDay.ok, false);
    assert.deepEqual(failSubDay.expiringRoles, ['timestamp']);

    // Tampering consistent-snapshot 2.targets.json is caught by verifyPublishedDirectory / --verify
    fs.writeFileSync(path.join(outDir, 'tuf/2.targets.json'), '{"tampered":true}');
    assert.throws(
      () => verifyPublishedDirectory({ dir: outDir, nowIso }),
      /Consistent-snapshot file tuf\/2\.targets\.json differs/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
