//! Comprehensive tests for the pure-Rust TUF metadata engine (`osi_core::tuf`),
//! including cross-verification of a Node-signed TUF bundle from `scripts/registry/publish-registry.mjs`.

use ed25519_dalek::{Signer, SigningKey};
use osi_core::{
    ErrorCode::{PathTraversal, SignatureVerificationFailed},
    canonical::{canonical_json, sha256_hex},
    manifest::{TrustedKeys, parse_registry},
    tuf::{
        DEFAULT_TIMESTAMP_TTL_SECS, DelegatedRole, Delegations, DetachedSignature,
        OSI_DETACHED_SIG_SCHEMA, OSI_TUF_SPEC_VERSION, RevokedApp, RoleSpec, RootMetadata,
        RootRoles, SignedMetadata, SnapshotFileMeta, SnapshotMetadata, TargetEntry,
        TargetsMetadata, TimestampMetadata, TufCheckpoint, TufRawBundle, TufSignature, TufVerifier,
        TufVerifyOptions, UpdateSiteConfig, delegation_prefix_allows,
        delegation_prefix_allows_app_id, verify_root_rotation,
    },
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::Command,
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

fn make_key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn pub_hex(sk: &SigningKey) -> String {
    hex::encode(sk.verifying_key().to_bytes())
}

fn sign_meta<T: Serialize>(signed: T, signers: &[(&str, &SigningKey)]) -> SignedMetadata<T> {
    let payload = canonical_json(&signed).unwrap();
    let signatures = signers
        .iter()
        .map(|(id, sk)| TufSignature {
            key_id: (*id).into(),
            sig_hex: hex::encode(sk.sign(payload.as_bytes()).to_bytes()),
        })
        .collect();
    SignedMetadata { signed, signatures }
}

fn sign_bytes(data: &[u8], signers: &[(&str, &SigningKey)]) -> Vec<TufSignature> {
    signers
        .iter()
        .map(|(id, sk)| TufSignature {
            key_id: (*id).into(),
            sig_hex: hex::encode(sk.sign(data).to_bytes()),
        })
        .collect()
}

fn iso(dt: OffsetDateTime) -> String {
    dt.format(&Rfc3339).unwrap()
}

fn base_time() -> OffsetDateTime {
    OffsetDateTime::parse("2026-12-23T12:00:00Z", &Rfc3339).unwrap()
}

struct TestRepoKeys {
    r1: SigningKey,
    r2: SigningKey,
    r3: SigningKey,
    t1: SigningKey,
    t2: SigningKey,
    t3: SigningKey,
    snap: SigningKey,
    ts: SigningKey,
}

impl TestRepoKeys {
    fn new(offset: u8) -> Self {
        Self {
            r1: make_key(1 + offset),
            r2: make_key(2 + offset),
            r3: make_key(3 + offset),
            t1: make_key(11 + offset),
            t2: make_key(12 + offset),
            t3: make_key(13 + offset),
            snap: make_key(21 + offset),
            ts: make_key(31 + offset),
        }
    }

    fn root_metadata(&self, version: u64, expires: OffsetDateTime) -> RootMetadata {
        let mut keys = BTreeMap::new();
        keys.insert("r1".into(), pub_hex(&self.r1));
        keys.insert("r2".into(), pub_hex(&self.r2));
        keys.insert("r3".into(), pub_hex(&self.r3));
        keys.insert("t1".into(), pub_hex(&self.t1));
        keys.insert("t2".into(), pub_hex(&self.t2));
        keys.insert("t3".into(), pub_hex(&self.t3));
        keys.insert("snap".into(), pub_hex(&self.snap));
        keys.insert("ts".into(), pub_hex(&self.ts));

        RootMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "root".into(),
            version,
            expires: iso(expires),
            consistent_snapshot: true,
            keys,
            roles: RootRoles {
                root: RoleSpec {
                    key_ids: vec!["r1".into(), "r2".into(), "r3".into()],
                    threshold: 2,
                },
                targets: RoleSpec {
                    key_ids: vec!["t1".into(), "t2".into(), "t3".into()],
                    threshold: 2,
                },
                snapshot: RoleSpec {
                    key_ids: vec!["snap".into()],
                    threshold: 1,
                },
                timestamp: RoleSpec {
                    key_ids: vec!["ts".into()],
                    threshold: 1,
                },
            },
        }
    }
}

struct BuiltBundle {
    root_env: SignedMetadata<RootMetadata>,
    root_bytes: Vec<u8>,
    targets_bytes: Vec<u8>,
    snapshot_bytes: Vec<u8>,
    timestamp_bytes: Vec<u8>,
    delegated_bytes: BTreeMap<String, Vec<u8>>,
}

fn build_bundle(
    keys: &TestRepoKeys,
    now: OffsetDateTime,
    version: u64,
    targets_map: BTreeMap<String, TargetEntry>,
    delegations: Option<Delegations>,
    revoked: Vec<RevokedApp>,
    delegated_docs: BTreeMap<String, Vec<u8>>,
) -> BuiltBundle {
    let root_meta = keys.root_metadata(1, now + Duration::days(365));
    let root_env = sign_meta(root_meta, &[("r1", &keys.r1), ("r2", &keys.r2)]);
    let root_bytes = root_env.canonical_bytes().unwrap();

    let targets_meta = TargetsMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "targets".into(),
        version,
        expires: iso(now + Duration::days(30)),
        targets: targets_map,
        delegations,
        revoked,
    };
    let targets_env = sign_meta(targets_meta, &[("t1", &keys.t1), ("t2", &keys.t2)]);
    let targets_bytes = targets_env.canonical_bytes().unwrap();

    let mut snap_meta_map = BTreeMap::new();
    snap_meta_map.insert(
        "targets.json".into(),
        SnapshotFileMeta {
            version,
            sha256: sha256_hex(&targets_bytes),
            length: Some(targets_bytes.len() as u64),
        },
    );
    for (role_name, raw) in &delegated_docs {
        let parsed: SignedMetadata<TargetsMetadata> = serde_json::from_slice(raw).unwrap();
        snap_meta_map.insert(
            format!("{role_name}.json"),
            SnapshotFileMeta {
                version: parsed.signed.version,
                sha256: sha256_hex(raw),
                length: Some(raw.len() as u64),
            },
        );
    }

    let snapshot_meta = SnapshotMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "snapshot".into(),
        version,
        expires: iso(now + Duration::days(7)),
        meta: snap_meta_map,
    };
    let snapshot_env = sign_meta(snapshot_meta, &[("snap", &keys.snap)]);
    let snapshot_bytes = snapshot_env.canonical_bytes().unwrap();

    let timestamp_meta = TimestampMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "timestamp".into(),
        version,
        expires: iso(now + Duration::seconds(DEFAULT_TIMESTAMP_TTL_SECS)),
        snapshot: SnapshotFileMeta {
            version,
            sha256: sha256_hex(&snapshot_bytes),
            length: Some(snapshot_bytes.len() as u64),
        },
    };
    let timestamp_env = sign_meta(timestamp_meta, &[("ts", &keys.ts)]);
    let timestamp_bytes = timestamp_env.canonical_bytes().unwrap();

    BuiltBundle {
        root_env,
        root_bytes,
        targets_bytes,
        snapshot_bytes,
        timestamp_bytes,
        delegated_bytes: delegated_docs,
    }
}

fn default_targets(payload: &[u8]) -> BTreeMap<String, TargetEntry> {
    BTreeMap::from([(
        "sigcurve/0.3.2/bundle.tar.gz".into(),
        TargetEntry {
            length: payload.len() as u64,
            sha256: sha256_hex(payload),
            app_id: "sigcurve".into(),
            app_version: "0.3.2".into(),
            tier: "A".into(),
        },
    )])
}

#[test]
fn valid_2_of_3_verification_and_detached_signature() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let payload = b"sigcurve-wasm-bundle-bytes";
    let built = build_bundle(
        &keys,
        now,
        1,
        default_targets(payload),
        None,
        vec![],
        BTreeMap::new(),
    );

    let mut verifier = TufVerifier::from_root_bytes(&built.root_bytes)
        .unwrap()
        .with_max_timestamp_ttl_secs(DEFAULT_TIMESTAMP_TTL_SECS);
    let raw = TufRawBundle::new(
        &built.timestamp_bytes,
        &built.snapshot_bytes,
        &built.targets_bytes,
    );

    let (repo, checkpoint) = verifier.verify_bundle_at(&raw, None, now).unwrap();
    assert_eq!(checkpoint.root_version, 1);
    assert_eq!(checkpoint.targets_version, 1);

    let entry = repo
        .verify_app_install("sigcurve", "0.3.2", "sigcurve/0.3.2/bundle.tar.gz", payload)
        .unwrap();
    assert_eq!(entry.tier, "A");

    // Tampered artifact bytes fail
    assert_eq!(
        repo.verify_target("sigcurve/0.3.2/bundle.tar.gz", b"tampered")
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Detached signature with 2-of-3 targets keys succeeds, 1-of-3 fails
    let reg_bytes = br#"{"schemaVersion":"registry.v2","apps":[]}"#;
    let valid_detached = DetachedSignature {
        schema_version: OSI_DETACHED_SIG_SCHEMA.into(),
        file: "registry.json".into(),
        sha256: sha256_hex(reg_bytes),
        length: reg_bytes.len() as u64,
        signatures: sign_bytes(reg_bytes, &[("t1", &keys.t1), ("t3", &keys.t3)]),
    };
    verifier
        .verify_detached_signature(reg_bytes, &valid_detached)
        .unwrap();

    let one_sig_detached = DetachedSignature {
        signatures: sign_bytes(reg_bytes, &[("t1", &keys.t1)]),
        ..valid_detached
    };
    assert_eq!(
        verifier
            .verify_detached_signature(reg_bytes, &one_sig_detached)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn duplicate_key_threshold_bypass_and_1_of_3_are_rejected() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let payload = b"bundle";
    let built = build_bundle(
        &keys,
        now,
        1,
        default_targets(payload),
        None,
        vec![],
        BTreeMap::new(),
    );

    // Case 1: Duplicate keyId on targets (t1 submitted twice to spoof 2-of-3)
    let mut targets_env: SignedMetadata<TargetsMetadata> =
        serde_json::from_slice(&built.targets_bytes).unwrap();
    targets_env.signatures = vec![
        targets_env.signatures[0].clone(),
        targets_env.signatures[0].clone(),
    ];
    let dup_targets_bytes = targets_env.canonical_bytes().unwrap();

    // Re-pin snapshot & timestamp so we specifically test threshold verification on targets
    let snap_meta = SnapshotMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "snapshot".into(),
        version: 1,
        expires: iso(now + Duration::days(7)),
        meta: BTreeMap::from([(
            "targets.json".into(),
            SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&dup_targets_bytes),
                length: Some(dup_targets_bytes.len() as u64),
            },
        )]),
    };
    let snap_bytes = sign_meta(snap_meta, &[("snap", &keys.snap)])
        .canonical_bytes()
        .unwrap();
    let ts_meta = TimestampMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "timestamp".into(),
        version: 1,
        expires: iso(now + Duration::hours(24)),
        snapshot: SnapshotFileMeta {
            version: 1,
            sha256: sha256_hex(&snap_bytes),
            length: Some(snap_bytes.len() as u64),
        },
    };
    let ts_bytes = sign_meta(ts_meta, &[("ts", &keys.ts)])
        .canonical_bytes()
        .unwrap();

    let mut verifier = TufVerifier::new(built.root_env.clone()).unwrap();
    let dup_bundle = TufRawBundle::new(&ts_bytes, &snap_bytes, &dup_targets_bytes);
    assert_eq!(
        verifier.verify_bundle_at(&dup_bundle, None, now).unwrap_err().code,
        SignatureVerificationFailed
    );

    // Case 2: 1-of-3 signature on targets (only t1 signed)
    targets_env.signatures = vec![targets_env.signatures[0].clone()];
    let one_targets_bytes = targets_env.canonical_bytes().unwrap();
    let snap_meta_1 = SnapshotMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "snapshot".into(),
        version: 1,
        expires: iso(now + Duration::days(7)),
        meta: BTreeMap::from([(
            "targets.json".into(),
            SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&one_targets_bytes),
                length: Some(one_targets_bytes.len() as u64),
            },
        )]),
    };
    let snap_bytes_1 = sign_meta(snap_meta_1, &[("snap", &keys.snap)])
        .canonical_bytes()
        .unwrap();
    let ts_meta_1 = TimestampMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "timestamp".into(),
        version: 1,
        expires: iso(now + Duration::hours(24)),
        snapshot: SnapshotFileMeta {
            version: 1,
            sha256: sha256_hex(&snap_bytes_1),
            length: Some(snap_bytes_1.len() as u64),
        },
    };
    let ts_bytes_1 = sign_meta(ts_meta_1, &[("ts", &keys.ts)])
        .canonical_bytes()
        .unwrap();
    let one_bundle = TufRawBundle::new(&ts_bytes_1, &snap_bytes_1, &one_targets_bytes);
    assert_eq!(
        verifier.verify_bundle_at(&one_bundle, None, now).unwrap_err().code,
        SignatureVerificationFailed
    );

    // Case 3: Duplicate keyId on root (r1 submitted twice) fails TufVerifier::new
    let mut bad_root = built.root_env.clone();
    bad_root.signatures = vec![bad_root.signatures[0].clone(), bad_root.signatures[0].clone()];
    assert_eq!(
        TufVerifier::new(bad_root).unwrap_err().code,
        SignatureVerificationFailed
    );

    // Case 4: Two distinct keyIds aliasing the SAME Ed25519 public key cannot satisfy 2-of-2
    let mut alias_root = keys.root_metadata(1, now + Duration::days(365));
    alias_root.keys.insert("r1_alias".into(), pub_hex(&keys.r1));
    alias_root.roles.root = RoleSpec {
        key_ids: vec!["r1".into(), "r1_alias".into()],
        threshold: 2,
    };
    let alias_signed = sign_meta(alias_root, &[("r1", &keys.r1), ("r1_alias", &keys.r1)]);
    assert_eq!(
        TufVerifier::new(alias_signed).unwrap_err().code,
        SignatureVerificationFailed
    );

    // Case 5: Unauthorized role key (timestamp key signing targets) does not count toward threshold
    let mut wrong_role_targets: SignedMetadata<TargetsMetadata> =
        serde_json::from_slice(&built.targets_bytes).unwrap();
    let targets_payload = wrong_role_targets.signed_canonical_bytes().unwrap();
    wrong_role_targets.signatures = sign_bytes(&targets_payload, &[("t1", &keys.t1), ("ts", &keys.ts)]);
    let wrong_targets_bytes = wrong_role_targets.canonical_bytes().unwrap();
    let snap_meta_w = SnapshotMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "snapshot".into(),
        version: 1,
        expires: iso(now + Duration::days(7)),
        meta: BTreeMap::from([(
            "targets.json".into(),
            SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&wrong_targets_bytes),
                length: Some(wrong_targets_bytes.len() as u64),
            },
        )]),
    };
    let snap_bytes_w = sign_meta(snap_meta_w, &[("snap", &keys.snap)])
        .canonical_bytes()
        .unwrap();
    let ts_meta_w = TimestampMetadata {
        spec_version: OSI_TUF_SPEC_VERSION.into(),
        role: "timestamp".into(),
        version: 1,
        expires: iso(now + Duration::hours(24)),
        snapshot: SnapshotFileMeta {
            version: 1,
            sha256: sha256_hex(&snap_bytes_w),
            length: Some(snap_bytes_w.len() as u64),
        },
    };
    let ts_bytes_w = sign_meta(ts_meta_w, &[("ts", &keys.ts)])
        .canonical_bytes()
        .unwrap();
    assert_eq!(
        verifier
            .verify_bundle_at(&TufRawBundle::new(&ts_bytes_w, &snap_bytes_w, &wrong_targets_bytes), None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn expired_timestamp_snapshot_targets_and_root_are_rejected() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let built = build_bundle(
        &keys,
        now,
        1,
        default_targets(b"data"),
        None,
        vec![],
        BTreeMap::new(),
    );

    let mut verifier = TufVerifier::new(built.root_env.clone()).unwrap();
    let raw = TufRawBundle::new(
        &built.timestamp_bytes,
        &built.snapshot_bytes,
        &built.targets_bytes,
    );

    // Exact boundary `now == timestamp.expires` passes; 1 second later fails (freeze attack)
    verifier
        .verify_bundle_at(&raw, None, now + Duration::hours(24))
        .unwrap();
    assert_eq!(
        verifier
            .verify_bundle_at(&raw, None, now + Duration::hours(24) + Duration::seconds(1))
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Expired snapshot (even with fresh timestamp) fails
    let expired_snap = sign_meta(
        SnapshotMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "snapshot".into(),
            version: 1,
            expires: iso(now - Duration::seconds(1)),
            meta: BTreeMap::from([(
                "targets.json".into(),
                SnapshotFileMeta {
                    version: 1,
                    sha256: sha256_hex(&built.targets_bytes),
                    length: Some(built.targets_bytes.len() as u64),
                },
            )]),
        },
        &[("snap", &keys.snap)],
    )
    .canonical_bytes()
    .unwrap();
    let fresh_ts_for_exp_snap = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 1,
            expires: iso(now + Duration::hours(12)),
            snapshot: SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&expired_snap),
                length: Some(expired_snap.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();
    assert_eq!(
        verifier
            .verify_bundle_at(
                &TufRawBundle::new(&fresh_ts_for_exp_snap, &expired_snap, &built.targets_bytes),
                None,
                now
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Expired targets (even with fresh snapshot & timestamp) fails
    let expired_targets = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "targets".into(),
            version: 1,
            expires: iso(now - Duration::seconds(1)),
            targets: default_targets(b"data"),
            delegations: None,
            revoked: vec![],
        },
        &[("t1", &keys.t1), ("t2", &keys.t2)],
    )
    .canonical_bytes()
    .unwrap();
    let fresh_snap_for_exp_targets = sign_meta(
        SnapshotMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "snapshot".into(),
            version: 1,
            expires: iso(now + Duration::days(7)),
            meta: BTreeMap::from([(
                "targets.json".into(),
                SnapshotFileMeta {
                    version: 1,
                    sha256: sha256_hex(&expired_targets),
                    length: Some(expired_targets.len() as u64),
                },
            )]),
        },
        &[("snap", &keys.snap)],
    )
    .canonical_bytes()
    .unwrap();
    let fresh_ts_for_exp_targets = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 1,
            expires: iso(now + Duration::hours(12)),
            snapshot: SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&fresh_snap_for_exp_targets),
                length: Some(fresh_snap_for_exp_targets.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();
    assert_eq!(
        verifier
            .verify_bundle_at(
                &TufRawBundle::new(
                    &fresh_ts_for_exp_targets,
                    &fresh_snap_for_exp_targets,
                    &expired_targets
                ),
                None,
                now
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Expired root fails
    assert_eq!(
        verifier
            .verify_bundle_at(&raw, None, now + Duration::days(366))
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Excessive timestamp TTL rejected when max_timestamp_ttl_secs is configured
    let mut strict_ttl_verifier = TufVerifier::new(built.root_env.clone())
        .unwrap()
        .with_max_timestamp_ttl_secs(DEFAULT_TIMESTAMP_TTL_SECS);
    let long_ts = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 1,
            expires: iso(now + Duration::hours(48)),
            snapshot: SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&built.snapshot_bytes),
                length: Some(built.snapshot_bytes.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();
    assert_eq!(
        strict_ttl_verifier
            .verify_bundle_at(
                &TufRawBundle::new(&long_ts, &built.snapshot_bytes, &built.targets_bytes),
                None,
                now
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn version_rollback_equivocation_and_mix_and_match_are_rejected() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let v5 = build_bundle(
        &keys,
        now,
        5,
        default_targets(b"v5-data"),
        None,
        vec![],
        BTreeMap::new(),
    );
    let v4 = build_bundle(
        &keys,
        now,
        4,
        default_targets(b"v4-data"),
        None,
        vec![],
        BTreeMap::new(),
    );
    let v5_equivocation = build_bundle(
        &keys,
        now,
        5,
        default_targets(b"v5-DIFFERENT-data"),
        None,
        vec![],
        BTreeMap::new(),
    );
    let v6 = build_bundle(
        &keys,
        now,
        6,
        default_targets(b"v6-data"),
        None,
        vec![],
        BTreeMap::new(),
    );

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("tuf.checkpoint.json");
    let mut verifier = TufVerifier::new(v5.root_env.clone()).unwrap();

    // Persist v5 checkpoint
    verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(&v5.timestamp_bytes, &v5.snapshot_bytes, &v5.targets_bytes),
            &state_path,
            now,
        )
        .unwrap();

    // Re-verifying identical v5 succeeds
    verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(&v5.timestamp_bytes, &v5.snapshot_bytes, &v5.targets_bytes),
            &state_path,
            now,
        )
        .unwrap();

    // Rollback to v4 is rejected
    assert_eq!(
        verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(&v4.timestamp_bytes, &v4.snapshot_bytes, &v4.targets_bytes),
                &state_path,
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Same version v5 with different content (equivocation) is rejected
    assert_eq!(
        verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(
                    &v5_equivocation.timestamp_bytes,
                    &v5_equivocation.snapshot_bytes,
                    &v5_equivocation.targets_bytes
                ),
                &state_path,
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Mix-and-match: v6 timestamp paired with v5 snapshot fails
    assert_eq!(
        verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(&v6.timestamp_bytes, &v5.snapshot_bytes, &v5.targets_bytes),
                &state_path,
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Mix-and-match: v6 timestamp+snapshot paired with v5 targets fails
    assert_eq!(
        verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(&v6.timestamp_bytes, &v6.snapshot_bytes, &v5.targets_bytes),
                &state_path,
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Forward upgrade to v6 succeeds and advances checkpoint
    verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(&v6.timestamp_bytes, &v6.snapshot_bytes, &v6.targets_bytes),
            &state_path,
            now,
        )
        .unwrap();
    let persisted: TufCheckpoint =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(persisted.targets_version, 6);

    // Corrupted checkpoint file refuses replacement
    fs::write(&state_path, b"corrupted").unwrap();
    assert_eq!(
        verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(&v6.timestamp_bytes, &v6.snapshot_bytes, &v6.targets_bytes),
                &state_path,
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn chained_root_key_rotation_accepts_valid_and_rejects_tampered() {
    let keys_v1 = TestRepoKeys::new(0);
    let keys_v2 = TestRepoKeys::new(50);
    let keys_v3 = TestRepoKeys::new(100);
    let now = base_time();

    let root_v1_meta = keys_v1.root_metadata(1, now + Duration::days(365));
    let root_v1_env = sign_meta(
        root_v1_meta.clone(),
        &[("r1", &keys_v1.r1), ("r2", &keys_v1.r2)],
    );

    // Valid v1 -> v2 signed by BOTH old 2-of-3 AND new 2-of-3 (keyIds renamed in v2 to prove distinct key maps work)
    let mut root_v2_meta = keys_v2.root_metadata(2, now + Duration::days(365));
    root_v2_meta.keys.clear();
    root_v2_meta.keys.insert("r2_1".into(), pub_hex(&keys_v2.r1));
    root_v2_meta.keys.insert("r2_2".into(), pub_hex(&keys_v2.r2));
    root_v2_meta.keys.insert("r2_3".into(), pub_hex(&keys_v2.r3));
    root_v2_meta.keys.insert("t2_1".into(), pub_hex(&keys_v2.t1));
    root_v2_meta.keys.insert("t2_2".into(), pub_hex(&keys_v2.t2));
    root_v2_meta.keys.insert("t2_3".into(), pub_hex(&keys_v2.t3));
    root_v2_meta.keys.insert("snap2".into(), pub_hex(&keys_v2.snap));
    root_v2_meta.keys.insert("ts2".into(), pub_hex(&keys_v2.ts));
    root_v2_meta.roles = RootRoles {
        root: RoleSpec {
            key_ids: vec!["r2_1".into(), "r2_2".into(), "r2_3".into()],
            threshold: 2,
        },
        targets: RoleSpec {
            key_ids: vec!["t2_1".into(), "t2_2".into(), "t2_3".into()],
            threshold: 2,
        },
        snapshot: RoleSpec {
            key_ids: vec!["snap2".into()],
            threshold: 1,
        },
        timestamp: RoleSpec {
            key_ids: vec!["ts2".into()],
            threshold: 1,
        },
    };

    let valid_v2 = sign_meta(
        root_v2_meta.clone(),
        &[
            ("r1", &keys_v1.r1),
            ("r3", &keys_v1.r3),
            ("r2_1", &keys_v2.r1),
            ("r2_2", &keys_v2.r2),
        ],
    );
    let rotated = verify_root_rotation(&root_v1_meta, &valid_v2, now).unwrap();
    assert_eq!(rotated.version, 2);

    // Reject if ONLY new keys signed (attacker trying to replace root without old threshold)
    let only_new = sign_meta(
        root_v2_meta.clone(),
        &[("r2_1", &keys_v2.r1), ("r2_2", &keys_v2.r2)],
    );
    assert_eq!(
        verify_root_rotation(&root_v1_meta, &only_new, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Reject if ONLY old keys signed (missing new threshold)
    let only_old = sign_meta(
        root_v2_meta.clone(),
        &[("r1", &keys_v1.r1), ("r2", &keys_v1.r2)],
    );
    assert_eq!(
        verify_root_rotation(&root_v1_meta, &only_old, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Reject if version skips from 1 to 3
    let mut skipped_meta = root_v2_meta.clone();
    skipped_meta.version = 3;
    let skipped = sign_meta(
        skipped_meta,
        &[
            ("r1", &keys_v1.r1),
            ("r2", &keys_v1.r2),
            ("r2_1", &keys_v2.r1),
            ("r2_2", &keys_v2.r2),
        ],
    );
    assert_eq!(
        verify_root_rotation(&root_v1_meta, &skipped, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Multi-step chain v1 -> v2 (historically expired) -> v3 (fresh) succeeds via verify_root_chain
    let mut expired_v2_meta = root_v2_meta.clone();
    expired_v2_meta.expires = iso(now - Duration::days(1));
    let expired_v2_env = sign_meta(
        expired_v2_meta,
        &[
            ("r1", &keys_v1.r1),
            ("r2", &keys_v1.r2),
            ("r2_1", &keys_v2.r1),
            ("r2_2", &keys_v2.r2),
        ],
    );
    let mut root_v3_meta = keys_v3.root_metadata(3, now + Duration::days(365));
    root_v3_meta.keys.clear();
    root_v3_meta.keys.insert("r3_1".into(), pub_hex(&keys_v3.r1));
    root_v3_meta.keys.insert("r3_2".into(), pub_hex(&keys_v3.r2));
    root_v3_meta.keys.insert("r3_3".into(), pub_hex(&keys_v3.r3));
    root_v3_meta.keys.insert("t3_1".into(), pub_hex(&keys_v3.t1));
    root_v3_meta.keys.insert("t3_2".into(), pub_hex(&keys_v3.t2));
    root_v3_meta.keys.insert("t3_3".into(), pub_hex(&keys_v3.t3));
    root_v3_meta.keys.insert("snap3".into(), pub_hex(&keys_v3.snap));
    root_v3_meta.keys.insert("ts3".into(), pub_hex(&keys_v3.ts));
    root_v3_meta.roles = RootRoles {
        root: RoleSpec {
            key_ids: vec!["r3_1".into(), "r3_2".into(), "r3_3".into()],
            threshold: 2,
        },
        targets: RoleSpec {
            key_ids: vec!["t3_1".into(), "t3_2".into(), "t3_3".into()],
            threshold: 2,
        },
        snapshot: RoleSpec {
            key_ids: vec!["snap3".into()],
            threshold: 1,
        },
        timestamp: RoleSpec {
            key_ids: vec!["ts3".into()],
            threshold: 1,
        },
    };
    let v3_env = sign_meta(
        root_v3_meta,
        &[
            ("r2_1", &keys_v2.r1),
            ("r2_3", &keys_v2.r3),
            ("r3_1", &keys_v3.r1),
            ("r3_2", &keys_v3.r2),
        ],
    );

    let mut verifier = TufVerifier::new(root_v1_env).unwrap();
    verifier
        .verify_root_chain(&[expired_v2_env, v3_env], now)
        .unwrap();
    assert_eq!(verifier.root().version, 3);
}

#[test]
fn publisher_delegation_prefix_enforcement() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let pub_a_key = make_key(71);
    let pub_b_key = make_key(72);

    let delegations = Delegations {
        keys: BTreeMap::from([
            ("pub-a-key".into(), pub_hex(&pub_a_key)),
            ("pub-b-key".into(), pub_hex(&pub_b_key)),
        ]),
        roles: vec![
            DelegatedRole {
                name: "publisher-a".into(),
                key_ids: vec!["pub-a-key".into()],
                threshold: 1,
                prefixes: vec!["pub-a/".into()],
                terminating: false,
            },
            DelegatedRole {
                name: "publisher-b".into(),
                key_ids: vec!["pub-b-key".into()],
                threshold: 1,
                prefixes: vec!["pub-b/".into()],
                terminating: false,
            },
        ],
    };

    let tool_bytes = b"publisher-a-tool-artifact";
    let valid_pub_a = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::from([(
                "pub-a/assay/1.0.0/bundle.tar.gz".into(),
                TargetEntry {
                    length: tool_bytes.len() as u64,
                    sha256: sha256_hex(tool_bytes),
                    app_id: "pub-a-assay".into(),
                    app_version: "1.0.0".into(),
                    tier: "B".into(),
                },
            )]),
            delegations: None,
            revoked: vec![],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();

    let empty_pub_b = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-b".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::new(),
            delegations: None,
            revoked: vec![],
        },
        &[("pub-b-key", &pub_b_key)],
    )
    .canonical_bytes()
    .unwrap();

    // Valid delegation succeeds
    let built_ok = build_bundle(
        &keys,
        now,
        1,
        BTreeMap::new(),
        Some(delegations.clone()),
        vec![],
        BTreeMap::from([
            ("publisher-a".into(), valid_pub_a.clone()),
            ("publisher-b".into(), empty_pub_b.clone()),
        ]),
    );
    let mut verifier = TufVerifier::new(built_ok.root_env.clone()).unwrap();
    let raw_ok = TufRawBundle::new(
        &built_ok.timestamp_bytes,
        &built_ok.snapshot_bytes,
        &built_ok.targets_bytes,
    )
    .with_delegated("publisher-a", &built_ok.delegated_bytes["publisher-a"])
    .with_delegated("publisher-b", &built_ok.delegated_bytes["publisher-b"]);
    let (repo, _) = verifier.verify_bundle_at(&raw_ok, None, now).unwrap();
    repo.verify_app_install(
        "pub-a-assay",
        "1.0.0",
        "pub-a/assay/1.0.0/bundle.tar.gz",
        tool_bytes,
    )
    .unwrap();

    // Attack 1: Publisher A tries to sign Publisher B's path prefix ("pub-b/...")
    let evil_path_pub_a = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 2,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::from([(
                "pub-b/hijack/1.0.0/bundle.tar.gz".into(),
                TargetEntry {
                    length: tool_bytes.len() as u64,
                    sha256: sha256_hex(tool_bytes),
                    app_id: "pub-b-hijack".into(),
                    app_version: "1.0.0".into(),
                    tier: "B".into(),
                },
            )]),
            delegations: None,
            revoked: vec![],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();
    let built_evil_path = build_bundle(
        &keys,
        now,
        2,
        BTreeMap::new(),
        Some(delegations.clone()),
        vec![],
        BTreeMap::from([
            ("publisher-a".into(), evil_path_pub_a),
            ("publisher-b".into(), empty_pub_b.clone()),
        ]),
    );
    let raw_evil_path = TufRawBundle::new(
        &built_evil_path.timestamp_bytes,
        &built_evil_path.snapshot_bytes,
        &built_evil_path.targets_bytes,
    )
    .with_delegated("publisher-a", &built_evil_path.delegated_bytes["publisher-a"])
    .with_delegated("publisher-b", &built_evil_path.delegated_bytes["publisher-b"]);
    assert_eq!(
        verifier
            .verify_bundle_at(&raw_evil_path, None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Attack 2: Publisher A puts a target under "pub-a/" path but spoofs Publisher B's appId!
    let evil_appid_pub_a = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 3,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::from([(
                "pub-a/spoof/1.0.0/bundle.tar.gz".into(),
                TargetEntry {
                    length: tool_bytes.len() as u64,
                    sha256: sha256_hex(tool_bytes),
                    app_id: "pub-b-official".into(),
                    app_version: "1.0.0".into(),
                    tier: "B".into(),
                },
            )]),
            delegations: None,
            revoked: vec![],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();
    let built_evil_appid = build_bundle(
        &keys,
        now,
        3,
        BTreeMap::new(),
        Some(delegations.clone()),
        vec![],
        BTreeMap::from([
            ("publisher-a".into(), evil_appid_pub_a),
            ("publisher-b".into(), empty_pub_b),
        ]),
    );
    let raw_evil_appid = TufRawBundle::new(
        &built_evil_appid.timestamp_bytes,
        &built_evil_appid.snapshot_bytes,
        &built_evil_appid.targets_bytes,
    )
    .with_delegated("publisher-a", &built_evil_appid.delegated_bytes["publisher-a"])
    .with_delegated("publisher-b", &built_evil_appid.delegated_bytes["publisher-b"]);
    assert_eq!(
        verifier
            .verify_bundle_at(&raw_evil_appid, None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Attack 3: Publisher A signs a document claiming to be "publisher-b" using pub_a_key
    let cross_signed = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-b".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::from([(
                "pub-b/tool/1.0.0/bundle.tar.gz".into(),
                TargetEntry {
                    length: tool_bytes.len() as u64,
                    sha256: sha256_hex(tool_bytes),
                    app_id: "pub-b-tool".into(),
                    app_version: "1.0.0".into(),
                    tier: "B".into(),
                },
            )]),
            delegations: None,
            revoked: vec![],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();
    let built_cross = build_bundle(
        &keys,
        now,
        4,
        BTreeMap::new(),
        Some(delegations),
        vec![],
        BTreeMap::from([
            ("publisher-a".into(), valid_pub_a),
            ("publisher-b".into(), cross_signed),
        ]),
    );
    let raw_cross = TufRawBundle::new(
        &built_cross.timestamp_bytes,
        &built_cross.snapshot_bytes,
        &built_cross.targets_bytes,
    )
    .with_delegated("publisher-a", &built_cross.delegated_bytes["publisher-a"])
    .with_delegated("publisher-b", &built_cross.delegated_bytes["publisher-b"]);
    assert_eq!(
        verifier
            .verify_bundle_at(&raw_cross, None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn revocation_blocks_launch_and_install() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let bad_bytes = b"compromised-v1";
    let good_bytes = b"patched-v2";
    let wild_bytes = b"totally-revoked-app";

    let targets = BTreeMap::from([
        (
            "demo/1.0.0/bundle.tar.gz".into(),
            TargetEntry {
                length: bad_bytes.len() as u64,
                sha256: sha256_hex(bad_bytes),
                app_id: "demo".into(),
                app_version: "1.0.0".into(),
                tier: "B".into(),
            },
        ),
        (
            "demo/1.0.1/bundle.tar.gz".into(),
            TargetEntry {
                length: good_bytes.len() as u64,
                sha256: sha256_hex(good_bytes),
                app_id: "demo".into(),
                app_version: "1.0.1".into(),
                tier: "B".into(),
            },
        ),
        (
            "rogue/2.0.0/bundle.tar.gz".into(),
            TargetEntry {
                length: wild_bytes.len() as u64,
                sha256: sha256_hex(wild_bytes),
                app_id: "rogue".into(),
                app_version: "2.0.0".into(),
                tier: "C".into(),
            },
        ),
    ]);

    let revoked = vec![
        RevokedApp {
            app_id: "demo".into(),
            app_version: Some("1.0.0".into()),
            reason: Some("CVE-2026-0001".into()),
        },
        RevokedApp {
            app_id: "rogue".into(),
            app_version: None, // All versions revoked
            reason: Some("Compromised upstream publisher".into()),
        },
    ];

    let built = build_bundle(&keys, now, 1, targets, None, revoked, BTreeMap::new());
    let mut verifier = TufVerifier::new(built.root_env).unwrap();
    let (repo, _) = verifier
        .verify_bundle_at(
            &TufRawBundle::new(
                &built.timestamp_bytes,
                &built.snapshot_bytes,
                &built.targets_bytes,
            ),
            None,
            now,
        )
        .unwrap();

    // Revoked specific version blocked on launch & install
    assert!(repo.is_revoked("demo", "1.0.0"));
    assert_eq!(
        repo.check_launch_allowed("demo", "1.0.0").unwrap_err().code,
        SignatureVerificationFailed
    );
    assert_eq!(
        repo.verify_app_install("demo", "1.0.0", "demo/1.0.0/bundle.tar.gz", bad_bytes)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Patched version is allowed
    assert!(!repo.is_revoked("demo", "1.0.1"));
    repo.check_launch_allowed("demo", "1.0.1").unwrap();
    repo.verify_app_install("demo", "1.0.1", "demo/1.0.1/bundle.tar.gz", good_bytes)
        .unwrap();

    // Wildcard-revoked app blocked across any version
    assert!(repo.is_revoked("rogue", "2.0.0"));
    assert!(repo.is_revoked("rogue", "9.9.9"));
    assert_eq!(
        repo.verify_target("rogue/2.0.0/bundle.tar.gz", wild_bytes)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn institutional_private_update_site_pins_root_and_enforces_tiers() {
    let keys = TestRepoKeys::new(20);
    let now = base_time();
    let tier_a_bytes = b"tier-a-bundle";
    let tier_c_bytes = b"tier-c-bundle";
    let targets = BTreeMap::from([
        (
            "lab-assay/1.0.0/bundle.tar.gz".into(),
            TargetEntry {
                length: tier_a_bytes.len() as u64,
                sha256: sha256_hex(tier_a_bytes),
                app_id: "lab-assay".into(),
                app_version: "1.0.0".into(),
                tier: "A".into(),
            },
        ),
        (
            "lab-py/1.0.0/bundle.tar.gz".into(),
            TargetEntry {
                length: tier_c_bytes.len() as u64,
                sha256: sha256_hex(tier_c_bytes),
                app_id: "lab-py".into(),
                app_version: "1.0.0".into(),
                tier: "C".into(),
            },
        ),
    ]);

    let built = build_bundle(&keys, now, 1, targets, None, vec![], BTreeMap::new());
    let fp = built.root_env.signed.fingerprint().unwrap();

    // Wrong fingerprint is rejected
    let wrong_site = UpdateSiteConfig {
        url: "https://registry.example.org/osi".into(),
        pinned_root_fingerprint: "0".repeat(64),
        allow_tiers: vec!["A".into(), "B".into()],
    };
    assert_eq!(
        TufVerifier::for_update_site(wrong_site, built.root_env.clone())
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Non-HTTPS URL is rejected
    let http_site = UpdateSiteConfig {
        url: "http://registry.example.org/osi".into(),
        pinned_root_fingerprint: fp.clone(),
        allow_tiers: vec!["A".into()],
    };
    assert_eq!(
        TufVerifier::for_update_site(http_site, built.root_env.clone())
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Valid site allows Tier A, rejects Tier C
    let site = UpdateSiteConfig {
        url: "https://registry.example.org/osi".into(),
        pinned_root_fingerprint: fp,
        allow_tiers: vec!["A".into(), "B".into()],
    };
    let mut verifier = TufVerifier::for_update_site(site, built.root_env).unwrap();
    let (repo, _) = verifier
        .verify_bundle_at(
            &TufRawBundle::new(
                &built.timestamp_bytes,
                &built.snapshot_bytes,
                &built.targets_bytes,
            ),
            None,
            now,
        )
        .unwrap();
    repo.verify_target("lab-assay/1.0.0/bundle.tar.gz", tier_a_bytes)
        .unwrap();
    assert_eq!(
        repo.verify_target("lab-py/1.0.0/bundle.tar.gz", tier_c_bytes)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn cross_verify_node_signed_tuf_bundle_in_rust() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join("scripts/registry/publish-registry.mjs");
    assert!(script.is_file(), "missing {}", script.display());

    let out_dir = tempfile::tempdir().unwrap();
    let now_iso = "2026-12-23T12:00:00Z";
    let status = Command::new("node")
        .arg(&script)
        .args([
            "--seed",
            "rust-node-cross-verify-2026",
            "--out-dir",
            out_dir.path().to_str().unwrap(),
            "--version",
            "4",
            "--now-iso",
            now_iso,
            "--revoked",
            "demo-tool@0.0.1",
        ])
        .status()
        .expect("node must be available to run cross-verification");
    assert!(status.success(), "publish-registry.mjs failed");

    let root_bytes = fs::read(out_dir.path().join("tuf/root.json")).unwrap();
    let timestamp_bytes = fs::read(out_dir.path().join("tuf/timestamp.json")).unwrap();
    let snapshot_bytes = fs::read(out_dir.path().join("tuf/snapshot.json")).unwrap();
    let targets_bytes = fs::read(out_dir.path().join("tuf/targets.json")).unwrap();
    let registry_bytes = fs::read(out_dir.path().join("registry.json")).unwrap();
    let detached_bytes = fs::read(out_dir.path().join("registry.json.sig")).unwrap();
    let root_fp = fs::read_to_string(out_dir.path().join("root.fingerprint.txt"))
        .unwrap()
        .trim()
        .to_owned();
    let trusted_keys: TrustedKeys =
        serde_json::from_slice(&fs::read(out_dir.path().join("trusted_keys.json")).unwrap())
            .unwrap();

    // 1. Verify TUF bundle via UpdateSiteConfig pinning Node's root fingerprint
    let root_env: SignedMetadata<RootMetadata> = serde_json::from_slice(&root_bytes).unwrap();
    let site = UpdateSiteConfig {
        url: "https://registry.openscienceinfra.com".into(),
        pinned_root_fingerprint: root_fp,
        allow_tiers: vec!["A".into(), "B".into(), "C".into()],
    };
    let mut verifier = TufVerifier::for_update_site(site, root_env)
        .unwrap()
        .with_max_timestamp_ttl_secs(DEFAULT_TIMESTAMP_TTL_SECS);
    let now = OffsetDateTime::parse(now_iso, &Rfc3339).unwrap();
    let tuf_state = out_dir.path().join("tuf.state.json");
    let verified = verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(&timestamp_bytes, &snapshot_bytes, &targets_bytes),
            &tuf_state,
            now,
        )
        .unwrap();

    assert_eq!(verified.targets.version, 4);
    assert!(verified.is_revoked("demo-tool", "0.0.1"));
    assert_eq!(
        verified.check_launch_allowed("demo-tool", "0.0.1").unwrap_err().code,
        SignatureVerificationFailed
    );

    // 2. Verify registry.json against TUF targets.json pin
    verified
        .verify_target("registry.json", &registry_bytes)
        .unwrap();

    // 3. Verify detached registry.json.sig against TUF 2-of-3 targets keys
    let detached: DetachedSignature = serde_json::from_slice(&detached_bytes).unwrap();
    verifier
        .verify_detached_signature(&registry_bytes, &detached)
        .unwrap();

    // 4. Verify registry.json directly with osi_core::manifest::parse_registry + Registry::verify
    let registry = parse_registry(&registry_bytes).unwrap();
    assert_eq!(registry.targets_version(), 4);
    let reg_state = out_dir.path().join("manifest.state.json");
    let verified_manifest = registry.verify(&trusted_keys, &reg_state).unwrap();
    assert!(
        verified_manifest.apps().len() >= 13,
        "expected >= 13 apps from packs + micro-apps, got {}",
        verified_manifest.apps().len()
    );
    // Also verify verifier.targets_trusted_keys() matches trusted_keys.json identically
    assert_eq!(verifier.targets_trusted_keys().unwrap(), trusted_keys);
}

#[test]
fn delegated_revocation_enforces_authorized_prefix_confinement() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let pub_a_key = make_key(81);

    let delegations = Delegations {
        keys: BTreeMap::from([("pub-a-key".into(), pub_hex(&pub_a_key))]),
        roles: vec![DelegatedRole {
            name: "publisher-a".into(),
            key_ids: vec!["pub-a-key".into()],
            threshold: 1,
            prefixes: vec!["pub-a/".into()],
            terminating: false,
        }],
    };

    // 1. Authorized revocation inside `pub-a/` prefix succeeds and blocks launch/install
    let tool_bytes = b"pub-a-v1";
    let valid_rev_doc = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::from([(
                "pub-a/assay/1.0.0/bundle.tar.gz".into(),
                TargetEntry {
                    length: tool_bytes.len() as u64,
                    sha256: sha256_hex(tool_bytes),
                    app_id: "pub-a-assay".into(),
                    app_version: "1.0.0".into(),
                    tier: "B".into(),
                },
            )]),
            delegations: None,
            revoked: vec![RevokedApp {
                app_id: "pub-a-assay".into(),
                app_version: Some("1.0.0".into()),
                reason: Some("Buggy release".into()),
            }],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();

    let built_ok = build_bundle(
        &keys,
        now,
        1,
        BTreeMap::new(),
        Some(delegations.clone()),
        vec![],
        BTreeMap::from([("publisher-a".into(), valid_rev_doc)]),
    );
    let mut verifier = TufVerifier::new(built_ok.root_env.clone()).unwrap();
    let (repo, _) = verifier
        .verify_bundle_at(
            &TufRawBundle::new(
                &built_ok.timestamp_bytes,
                &built_ok.snapshot_bytes,
                &built_ok.targets_bytes,
            )
            .with_delegated("publisher-a", &built_ok.delegated_bytes["publisher-a"]),
            None,
            now,
        )
        .unwrap();
    assert!(repo.is_revoked("pub-a-assay", "1.0.0"));

    // 2. Unauthorized revocation of `pub-b-tool` OR `sigcurve` by `publisher-a` MUST fail
    for forbidden_app_id in ["pub-b-tool", "sigcurve", "pub-aa-spoof"] {
        let evil_rev_doc = sign_meta(
            TargetsMetadata {
                spec_version: OSI_TUF_SPEC_VERSION.into(),
                role: "publisher-a".into(),
                version: 2,
                expires: iso(now + Duration::days(30)),
                targets: BTreeMap::new(),
                delegations: None,
                revoked: vec![RevokedApp {
                    app_id: forbidden_app_id.into(),
                    app_version: None,
                    reason: Some("Cross-publisher DoS revocation attempt".into()),
                }],
            },
            &[("pub-a-key", &pub_a_key)],
        )
        .canonical_bytes()
        .unwrap();

        let built_evil = build_bundle(
            &keys,
            now,
            2,
            BTreeMap::new(),
            Some(delegations.clone()),
            vec![],
            BTreeMap::from([("publisher-a".into(), evil_rev_doc)]),
        );
        let raw_evil = TufRawBundle::new(
            &built_evil.timestamp_bytes,
            &built_evil.snapshot_bytes,
            &built_evil.targets_bytes,
        )
        .with_delegated("publisher-a", &built_evil.delegated_bytes["publisher-a"]);

        assert_eq!(
            verifier
                .verify_bundle_at(&raw_evil, None, now)
                .unwrap_err()
                .code,
            SignatureVerificationFailed,
            "expected SignatureVerificationFailed for forbidden revocation {forbidden_app_id}"
        );
    }
}

#[test]
fn snapshot_pinned_delegated_files_are_mandatory_completeness() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let pub_a_key = make_key(91);

    let delegations = Delegations {
        keys: BTreeMap::from([("pub-a-key".into(), pub_hex(&pub_a_key))]),
        roles: vec![DelegatedRole {
            name: "publisher-a".into(),
            key_ids: vec!["pub-a-key".into()],
            threshold: 1,
            prefixes: vec!["pub-a/".into()],
            terminating: false,
        }],
    };

    let pub_a_doc = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::new(),
            delegations: None,
            revoked: vec![RevokedApp {
                app_id: "pub-a-compromised".into(),
                app_version: None,
                reason: Some("Compromised key".into()),
            }],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();

    // Case 1: Pinned as `"publisher-a.json"` in snapshot.meta, withheld from bundle -> MUST FAIL
    let built = build_bundle(
        &keys,
        now,
        1,
        BTreeMap::new(),
        Some(delegations.clone()),
        vec![],
        BTreeMap::from([("publisher-a".into(), pub_a_doc.clone())]),
    );
    let mut verifier = TufVerifier::new(built.root_env.clone()).unwrap();
    let withheld_bundle = TufRawBundle::new(
        &built.timestamp_bytes,
        &built.snapshot_bytes,
        &built.targets_bytes,
    );
    assert_eq!(
        verifier
            .verify_bundle_at(&withheld_bundle, None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Case 2: Pinned as `"delegations/publisher-a.json"` in snapshot.meta, withheld -> MUST FAIL;
    // supplied -> succeeds and enforces the revocation.
    let targets_bytes = built.targets_bytes.clone();
    let snap_env = sign_meta(
        SnapshotMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "snapshot".into(),
            version: 2,
            expires: iso(now + Duration::days(7)),
            meta: BTreeMap::from([
                (
                    "targets.json".into(),
                    SnapshotFileMeta {
                        version: 1,
                        sha256: sha256_hex(&targets_bytes),
                        length: Some(targets_bytes.len() as u64),
                    },
                ),
                (
                    "delegations/publisher-a.json".into(),
                    SnapshotFileMeta {
                        version: 1,
                        sha256: sha256_hex(&pub_a_doc),
                        length: Some(pub_a_doc.len() as u64),
                    },
                ),
            ]),
        },
        &[("snap", &keys.snap)],
    )
    .canonical_bytes()
    .unwrap();
    let ts_env = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 2,
            expires: iso(now + Duration::hours(24)),
            snapshot: SnapshotFileMeta {
                version: 2,
                sha256: sha256_hex(&snap_env),
                length: Some(snap_env.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();

    // Withholding fails
    assert_eq!(
        verifier
            .verify_bundle_at(&TufRawBundle::new(&ts_env, &snap_env, &targets_bytes), None, now)
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Supplying succeeds and enforces revocation
    let (repo, _) = verifier
        .verify_bundle_at(
            &TufRawBundle::new(&ts_env, &snap_env, &targets_bytes)
                .with_delegated("publisher-a", &pub_a_doc),
            None,
            now,
        )
        .unwrap();
    assert!(repo.is_revoked("pub-a-compromised", "1.0.0"));
}

#[test]
fn timestamp_default_24h_ttl_and_equivocation_are_enforced() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    assert_eq!(
        TufVerifyOptions::default().max_timestamp_ttl_secs,
        Some(86_400)
    );

    let built = build_bundle(
        &keys,
        now,
        1,
        default_targets(b"payload"),
        None,
        vec![],
        BTreeMap::new(),
    );

    // 1. A 10-year timestamp MUST fail by default (without explicitly calling with_max_timestamp_ttl_secs)
    let ten_year_ts = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 1,
            expires: iso(now + Duration::days(3650)),
            snapshot: SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&built.snapshot_bytes),
                length: Some(built.snapshot_bytes.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();

    let mut default_verifier = TufVerifier::new(built.root_env.clone()).unwrap();
    assert_eq!(
        default_verifier
            .verify_bundle_at(
                &TufRawBundle::new(&ten_year_ts, &built.snapshot_bytes, &built.targets_bytes),
                None,
                now
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Callers can still explicitly relax max_timestamp_ttl_secs via TufVerifyOptions
    let mut relaxed_verifier = TufVerifier::new(built.root_env.clone())
        .unwrap()
        .with_options(TufVerifyOptions {
            max_timestamp_ttl_secs: None,
        });
    relaxed_verifier
        .verify_bundle_at(
            &TufRawBundle::new(&ten_year_ts, &built.snapshot_bytes, &built.targets_bytes),
            None,
            now,
        )
        .unwrap();

    // 2. Timestamp equivocation: same timestamp_version (1) with different canonical timestamp_sha256 MUST fail
    let (_, checkpoint) = default_verifier
        .verify_bundle_at(
            &TufRawBundle::new(
                &built.timestamp_bytes,
                &built.snapshot_bytes,
                &built.targets_bytes,
            ),
            None,
            now,
        )
        .unwrap();

    let equivocating_ts = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 1, // SAME version!
            expires: iso(now + Duration::hours(12)), // DIFFERENT expiry -> different canonical SHA-256!
            snapshot: SnapshotFileMeta {
                version: 1,
                sha256: sha256_hex(&built.snapshot_bytes),
                length: Some(built.snapshot_bytes.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();

    assert_eq!(
        default_verifier
            .verify_bundle_at(
                &TufRawBundle::new(
                    &equivocating_ts,
                    &built.snapshot_bytes,
                    &built.targets_bytes
                ),
                Some(&checkpoint),
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn day2_publish_reuses_root_immutably_and_passes_rust_verifier_with_checkpoint() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join("scripts/registry/publish-registry.mjs");
    let tmp = tempfile::tempdir().unwrap();
    let keys_dir = tmp.path().join("keys");
    let out_dir = tmp.path().join("out");

    // Generate real random keyset once
    let keygen_status = Command::new("node")
        .arg(&script)
        .args(["--keygen", "--keys-dir", keys_dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(keygen_status.success(), "keygen failed");

    // Day 1 publish (v1)
    let day1_iso = "2026-12-23T12:00:00Z";
    let day1_status = Command::new("node")
        .arg(&script)
        .args([
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--version",
            "1",
            "--now-iso",
            day1_iso,
        ])
        .status()
        .unwrap();
    assert!(day1_status.success(), "day-1 publish failed");

    let day1_root_bytes = fs::read(out_dir.join("tuf/1.root.json")).unwrap();
    let day1_fp = fs::read_to_string(out_dir.join("root.fingerprint.txt"))
        .unwrap()
        .trim()
        .to_owned();

    // Verify day 1 in Rust with pinned UpdateSiteConfig and persist day-1 TufCheckpoint
    let root_env: SignedMetadata<RootMetadata> = serde_json::from_slice(&day1_root_bytes).unwrap();
    let site = UpdateSiteConfig {
        url: "https://registry.openscienceinfra.com".into(),
        pinned_root_fingerprint: day1_fp.clone(),
        allow_tiers: vec!["A".into(), "B".into(), "C".into()],
    };
    let mut verifier = TufVerifier::for_update_site(site, root_env).unwrap();
    let state_path = tmp.path().join("client.tuf.checkpoint.json");
    let day1_now = OffsetDateTime::parse(day1_iso, &Rfc3339).unwrap();
    verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(
                &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
            ),
            &state_path,
            day1_now,
        )
        .unwrap();

    // Day 2 publish WITHOUT --rotate-root (v2)
    let day2_iso = "2026-12-24T10:00:00Z";
    let day2_status = Command::new("node")
        .arg(&script)
        .args([
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--version",
            "2",
            "--now-iso",
            day2_iso,
        ])
        .status()
        .unwrap();
    assert!(day2_status.success(), "day-2 publish failed");

    // 1.root.json and root.json MUST be byte-for-byte identical to day 1!
    let day2_versioned_root = fs::read(out_dir.join("tuf/1.root.json")).unwrap();
    let day2_current_root = fs::read(out_dir.join("tuf/root.json")).unwrap();
    assert_eq!(day2_versioned_root, day1_root_bytes);
    assert_eq!(day2_current_root, day1_root_bytes);
    assert_eq!(
        fs::read_to_string(out_dir.join("root.fingerprint.txt"))
            .unwrap()
            .trim(),
        day1_fp
    );

    // Day-2 bundle MUST pass Rust TufVerifier with the day-1 persisted checkpoint + pinned root!
    let day2_now = OffsetDateTime::parse(day2_iso, &Rfc3339).unwrap();
    let verified_day2 = verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(
                &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
            ),
            &state_path,
            day2_now,
        )
        .unwrap();
    assert_eq!(verified_day2.root.version, 1);
    assert_eq!(verified_day2.targets.version, 2);

    // Day 2.5 timestamp-only refresh keeps root/targets/snapshot byte-for-byte unchanged and passes Rust verifier
    let day2_targets_bytes = fs::read(out_dir.join("tuf/targets.json")).unwrap();
    let day2_snapshot_bytes = fs::read(out_dir.join("tuf/snapshot.json")).unwrap();
    let day25_iso = "2026-12-25T08:00:00Z";
    let refresh_status = Command::new("node")
        .arg(&script)
        .args([
            "--refresh-timestamp",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--now-iso",
            day25_iso,
        ])
        .status()
        .unwrap();
    assert!(refresh_status.success(), "timestamp refresh failed");
    assert_eq!(fs::read(out_dir.join("tuf/root.json")).unwrap(), day1_root_bytes);
    assert_eq!(
        fs::read(out_dir.join("tuf/targets.json")).unwrap(),
        day2_targets_bytes
    );
    assert_eq!(
        fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
        day2_snapshot_bytes
    );

    let day25_now = OffsetDateTime::parse(day25_iso, &Rfc3339).unwrap();
    let verified_day25 = verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(
                &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
            ),
            &state_path,
            day25_now,
        )
        .unwrap();
    assert_eq!(verified_day25.timestamp.version, 3);
    assert_eq!(verified_day25.targets.version, 2);

    // Day 3 root rotation (--rotate-root --version 3, even when timestamp is ALREADY at v3!)
    // must auto-bump timestamp.version to 4 so clients holding the post-refresh v3 checkpoint accept it!
    let keys_dir_v2 = tmp.path().join("keys-v2");
    assert!(
        Command::new("node")
            .arg(&script)
            .args(["--keygen", "--keys-dir", keys_dir_v2.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let day3_iso = "2026-12-26T06:00:00Z";
    assert!(
        Command::new("node")
            .arg(&script)
            .args([
                "--rotate-root",
                "--old-keys-dir",
                keys_dir.to_str().unwrap(),
                "--keys-dir",
                keys_dir_v2.to_str().unwrap(),
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--version",
                "3",
                "--now-iso",
                day3_iso,
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(out_dir.join("tuf/1.root.json")).unwrap(), day1_root_bytes);
    let root_v2_bytes = fs::read(out_dir.join("tuf/2.root.json")).unwrap();
    let day3_now = OffsetDateTime::parse(day3_iso, &Rfc3339).unwrap();
    let verified_day3 = verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(
                &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
            )
            .with_root_chain(vec![&root_v2_bytes]),
            &state_path,
            day3_now,
        )
        .unwrap();
    assert_eq!(verified_day3.root.version, 2);
    assert_eq!(verified_day3.targets.version, 3);
    assert_eq!(verified_day3.timestamp.version, 4);

    // Refresh timestamp 3 times (v4 -> v5 -> v6 -> v7), verify client checkpoint at v7,
    // then publish --version 4: timestamp must jump to v8 and pass Rust TufVerifier!
    for (idx, ts_iso) in [
        (5u64, "2026-12-26T12:00:00Z"),
        (6u64, "2026-12-26T18:00:00Z"),
        (7u64, "2026-12-27T00:00:00Z"),
    ] {
        assert!(
            Command::new("node")
                .arg(&script)
                .args([
                    "--refresh-timestamp",
                    "--keys-dir",
                    keys_dir_v2.to_str().unwrap(),
                    "--out-dir",
                    out_dir.to_str().unwrap(),
                    "--now-iso",
                    ts_iso,
                ])
                .status()
                .unwrap()
                .success()
        );
        let ts_now = OffsetDateTime::parse(ts_iso, &Rfc3339).unwrap();
        let ver_ts = verifier
            .verify_bundle_with_state_at(
                &TufRawBundle::new(
                    &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                    &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                    &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
                ),
                &state_path,
                ts_now,
            )
            .unwrap();
        assert_eq!(ver_ts.timestamp.version, idx);
    }

    let day4_iso = "2026-12-27T06:00:00Z";
    assert!(
        Command::new("node")
            .arg(&script)
            .args([
                "--keys-dir",
                keys_dir_v2.to_str().unwrap(),
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--version",
                "4",
                "--now-iso",
                day4_iso,
            ])
            .status()
            .unwrap()
            .success()
    );
    let day4_now = OffsetDateTime::parse(day4_iso, &Rfc3339).unwrap();
    let verified_day4 = verifier
        .verify_bundle_with_state_at(
            &TufRawBundle::new(
                &fs::read(out_dir.join("tuf/timestamp.json")).unwrap(),
                &fs::read(out_dir.join("tuf/snapshot.json")).unwrap(),
                &fs::read(out_dir.join("tuf/targets.json")).unwrap(),
            ),
            &state_path,
            day4_now,
        )
        .unwrap();
    assert_eq!(verified_day4.targets.version, 4);
    assert_eq!(verified_day4.snapshot.version, 4);
    assert_eq!(verified_day4.timestamp.version, 8);
}

#[test]
fn online_snapshot_cannot_omit_declared_delegation_or_equivocate_same_delegated_version() {
    let keys = TestRepoKeys::new(0);
    let now = base_time();
    let pub_a_key = make_key(95);

    let delegations = Delegations {
        keys: BTreeMap::from([("pub-a-key".into(), pub_hex(&pub_a_key))]),
        roles: vec![DelegatedRole {
            name: "publisher-a".into(),
            key_ids: vec!["pub-a-key".into()],
            threshold: 1,
            prefixes: vec!["pub-a/".into()],
            terminating: false,
        }],
    };

    let revoking_pub_a = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 1,
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::new(),
            delegations: None,
            revoked: vec![RevokedApp {
                app_id: "pub-a-tool".into(),
                app_version: Some("1.0.0".into()),
                reason: Some("Compromised release".into()),
            }],
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();

    let built_v1 = build_bundle(
        &keys,
        now,
        1,
        BTreeMap::new(),
        Some(delegations),
        vec![],
        BTreeMap::from([("publisher-a".into(), revoking_pub_a.clone())]),
    );

    let mut verifier = TufVerifier::new(built_v1.root_env.clone()).unwrap();
    let (repo_v1, checkpoint_v1) = verifier
        .verify_bundle_at(
            &TufRawBundle::new(
                &built_v1.timestamp_bytes,
                &built_v1.snapshot_bytes,
                &built_v1.targets_bytes,
            )
            .with_delegated("publisher-a", &revoking_pub_a),
            None,
            now,
        )
        .unwrap();
    assert!(repo_v1.is_revoked("pub-a-tool", "1.0.0"));
    assert_eq!(
        checkpoint_v1.delegated_sha256.get("publisher-a").map(String::as_str),
        Some(sha256_hex(&revoking_pub_a).as_str())
    );

    // Attack 1 (P0-TUF-2.1): Compromised online 1-of-1 `snapshot` + `timestamp` keys mint
    // snapshot v2 omitting `"delegations/publisher-a.json"` while keeping 2-of-3 `targets.json` v1!
    // Must be REJECTED both for cold-start clients (`None`) and stateful clients (`Some(&checkpoint_v1)`).
    let stripped_snap = sign_meta(
        SnapshotMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "snapshot".into(),
            version: 2,
            expires: iso(now + Duration::days(7)),
            meta: BTreeMap::from([(
                "targets.json".into(),
                SnapshotFileMeta {
                    version: 1,
                    sha256: sha256_hex(&built_v1.targets_bytes),
                    length: Some(built_v1.targets_bytes.len() as u64),
                },
            )]),
        },
        &[("snap", &keys.snap)],
    )
    .canonical_bytes()
    .unwrap();
    let stripped_ts = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 2,
            expires: iso(now + Duration::hours(24)),
            snapshot: SnapshotFileMeta {
                version: 2,
                sha256: sha256_hex(&stripped_snap),
                length: Some(stripped_snap.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();

    for prev in [None, Some(&checkpoint_v1)] {
        assert_eq!(
            verifier
                .verify_bundle_at(
                    &TufRawBundle::new(&stripped_ts, &stripped_snap, &built_v1.targets_bytes),
                    prev,
                    now
                )
                .unwrap_err()
                .code,
            SignatureVerificationFailed
        );
    }

    // Attack 2 (P0-TUF-2.2): Delegated publisher equivocates at SAME delegated version=1
    // (dropping the revocation without bumping version 1 -> 2), re-pinned in snapshot v2.
    let equivocating_pub_a = sign_meta(
        TargetsMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "publisher-a".into(),
            version: 1, // SAME version 1, different SHA-256!
            expires: iso(now + Duration::days(30)),
            targets: BTreeMap::new(),
            delegations: None,
            revoked: vec![], // Revocation silently removed at same version!
        },
        &[("pub-a-key", &pub_a_key)],
    )
    .canonical_bytes()
    .unwrap();

    let equiv_snap = sign_meta(
        SnapshotMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "snapshot".into(),
            version: 2,
            expires: iso(now + Duration::days(7)),
            meta: BTreeMap::from([
                (
                    "targets.json".into(),
                    SnapshotFileMeta {
                        version: 1,
                        sha256: sha256_hex(&built_v1.targets_bytes),
                        length: Some(built_v1.targets_bytes.len() as u64),
                    },
                ),
                (
                    "delegations/publisher-a.json".into(),
                    SnapshotFileMeta {
                        version: 1,
                        sha256: sha256_hex(&equivocating_pub_a),
                        length: Some(equivocating_pub_a.len() as u64),
                    },
                ),
            ]),
        },
        &[("snap", &keys.snap)],
    )
    .canonical_bytes()
    .unwrap();
    let equiv_ts = sign_meta(
        TimestampMetadata {
            spec_version: OSI_TUF_SPEC_VERSION.into(),
            role: "timestamp".into(),
            version: 2,
            expires: iso(now + Duration::hours(24)),
            snapshot: SnapshotFileMeta {
                version: 2,
                sha256: sha256_hex(&equiv_snap),
                length: Some(equiv_snap.len() as u64),
            },
        },
        &[("ts", &keys.ts)],
    )
    .canonical_bytes()
    .unwrap();

    assert_eq!(
        verifier
            .verify_bundle_at(
                &TufRawBundle::new(&equiv_ts, &equiv_snap, &built_v1.targets_bytes)
                    .with_delegated("publisher-a", &equivocating_pub_a),
                Some(&checkpoint_v1),
                now,
            )
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );
}

#[test]
fn registry_verify_enforces_2_of_3_distinct_threshold_and_rejects_symlink_state() {
    use serde_json::json;

    let sk1 = make_key(41);
    let sk2 = make_key(42);
    let sk3 = make_key(43);

    let trusted_3 = TrustedKeys::from([
        ("t1".into(), sk1.verifying_key().to_bytes()),
        ("t2".into(), sk2.verifying_key().to_bytes()),
        ("t3".into(), sk3.verifying_key().to_bytes()),
    ]);

    let expires = "2099-01-01T00:00:00Z";
    let apps = json!([]);
    let payload = canonical_json(&json!({
        "targetsVersion": 1,
        "expiresIso": expires,
        "apps": apps,
    }))
    .unwrap();

    let sig1 = hex::encode(sk1.sign(payload.as_bytes()).to_bytes());
    let sig2 = hex::encode(sk2.sign(payload.as_bytes()).to_bytes());

    let make_reg = |sigs: serde_json::Value| {
        parse_registry(
            json!({
                "schemaVersion": "registry.v2",
                "generatedAtIso": "2026-12-25T00:00:00Z",
                "signing": {
                    "targetsVersion": 1,
                    "expiresIso": expires,
                    "signatures": sigs,
                },
                "apps": apps,
            })
            .to_string(),
        )
        .unwrap()
    };

    let dir = tempfile::tempdir().unwrap();

    // 1-of-3 signature MUST be rejected when TrustedKeys has 3 keys!
    let reg_1_of_3 = make_reg(json!([{ "keyId": "t1", "sigHex": sig1 }]));
    assert_eq!(
        reg_1_of_3
            .verify(&trusted_3, &dir.path().join("s1.json"))
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Duplicate keyId [t1, t1] MUST be rejected!
    let reg_dup_id = make_reg(json!([
        { "keyId": "t1", "sigHex": sig1 },
        { "keyId": "t1", "sigHex": sig1 }
    ]));
    assert_eq!(
        reg_dup_id
            .verify(&trusted_3, &dir.path().join("s2.json"))
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Two distinct keyIds aliasing the SAME 32-byte Ed25519 public key MUST be rejected!
    let aliased_trusted = TrustedKeys::from([
        ("t1".into(), sk1.verifying_key().to_bytes()),
        ("t1_alias".into(), sk1.verifying_key().to_bytes()),
    ]);
    let reg_aliased = make_reg(json!([
        { "keyId": "t1", "sigHex": sig1 },
        { "keyId": "t1_alias", "sigHex": sig1 }
    ]));
    assert_eq!(
        reg_aliased
            .verify(&aliased_trusted, &dir.path().join("s3.json"))
            .unwrap_err()
            .code,
        SignatureVerificationFailed
    );

    // Genuine 2-of-3 distinct signatures succeed!
    let reg_2_of_3 = make_reg(json!([
        { "keyId": "t1", "sigHex": sig1 },
        { "keyId": "t2", "sigHex": sig2 }
    ]));
    reg_2_of_3
        .verify(&trusted_3, &dir.path().join("s4.json"))
        .unwrap();

    // Symlinked state or lock file MUST be rejected via O_NOFOLLOW / PathTraversal!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"do-not-touch").unwrap();

        let sym_state = dir.path().join("sym.state.json");
        symlink(&victim, &sym_state).unwrap();
        assert_eq!(
            reg_2_of_3.verify(&trusted_3, &sym_state).unwrap_err().code,
            PathTraversal
        );
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-touch");

        let sym_lock_base = dir.path().join("locktest.json");
        symlink(&victim, sym_lock_base.with_extension("lock")).unwrap();
        assert_eq!(
            reg_2_of_3
                .verify(&trusted_3, &sym_lock_base)
                .unwrap_err()
                .code,
            PathTraversal
        );
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-touch");
    }
}

#[test]
fn non_slash_delegation_prefix_requires_delimiter_boundary() {
    // Bare prefix "pub" must NOT authorize unrelated "public-core" or "publisher-b"
    assert!(delegation_prefix_allows_app_id("pub", "pub"));
    assert!(delegation_prefix_allows_app_id("pub", "pub-tool"));
    assert!(delegation_prefix_allows_app_id("pub", "pub.tool"));
    assert!(!delegation_prefix_allows_app_id("pub", "public-core"));
    assert!(!delegation_prefix_allows_app_id("pub", "publisher-b"));

    assert!(delegation_prefix_allows(
        "pub",
        "pub-tool/1.0.0/bundle.tar.gz",
        "pub-tool"
    ));
    assert!(!delegation_prefix_allows(
        "pub",
        "public-core/1.0.0/bundle.tar.gz",
        "public-core"
    ));

    // Delimited prefix "org.lab." requires non-empty suffix after delimiter
    assert!(delegation_prefix_allows_app_id("org.lab.", "org.lab.assay"));
    assert!(!delegation_prefix_allows_app_id("org.lab.", "org.lab."));
    assert!(!delegation_prefix_allows_app_id("org.lab.", "org.laboratory"));
}
