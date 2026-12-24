//! Signed app releases for tests. Also used by the CLI and Tauri plugin tests.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use osi_core::canonical::{canonical_json, sha256_hex};
use osi_core::manifest::TrustedKeys;
use osi_supervisor::{DynamicStore, OsiAppProtocolHandler, StorePackage, current_platform_key};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::{TempDir, tempdir};

pub const FAR: &str = "2099-01-01T00:00:00Z";
pub const INDEX_HTML: &str = "<!doctype html><script type=module src=/assets/app.js></script>";
pub const WASM: &[u8] = b"\0asm\x01\0\0\0";

/// One app version as a publisher would build it.
#[derive(Clone)]
pub struct Release {
    pub manifest: Value,
    pub manifest_bytes: Vec<u8>,
    pub tools: Vec<u8>,
    pub bundle: Vec<u8>,
}

pub fn pack(slug: &str, file: &str) -> Vec<u8> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read(repo.join("packs").join(slug).join(file)).unwrap()
}

impl Release {
    /// The real pack manifest of `slug`, changed by `edit`, with a small static web bundle.
    pub fn new(slug: &str, version: &str, edit: impl FnOnce(&mut Value)) -> Self {
        let mut manifest: Value = serde_json::from_slice(&pack(slug, "osi-app.json")).unwrap();
        manifest["version"] = version.into();
        edit(&mut manifest);
        let app_js = format!("export const app = '{slug} {version}';");
        Self {
            manifest_bytes: serde_json::to_vec(&manifest).unwrap(),
            manifest,
            tools: pack(slug, "schemas.json"),
            bundle: tar(&[
                ("index.html", INDEX_HTML.as_bytes()),
                ("assets/app.js", app_js.as_bytes()),
                ("assets/engine.wasm", WASM),
                ("assets/style.css", b"body{}"),
                ("assets/logo.svg", b"<svg/>"),
                ("assets/worker.mjs", b"0"),
                ("assets/a b.json", b"{}"),
                ("assets/logo.PNG", b"png"),
            ]),
        }
    }

    pub fn entry(&self) -> Value {
        let m = &self.manifest;
        json!({
            "id": m["id"], "version": m["version"], "tier": m["tier"],
            "discipline": m["discipline"], "engineOwner": m["engineOwner"],
            "runtime": m["runtime"], "description": m["name"], "tags": [],
            "minHostVersion": "0.1.0",
            "platforms": {current_platform_key(): {
                "url": "https://example.invalid/bundle.tar",
                "sizeBytes": self.bundle.len(),
                "sha256": sha256_hex(&self.bundle),
            }},
            "manifestSha256": sha256_hex(&self.manifest_bytes),
            "toolManifestSha256": sha256_hex(&self.tools),
        })
    }
}

pub fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, bytes) in files {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, *bytes).unwrap();
    }
    builder.into_inner().unwrap()
}

pub struct Fixture {
    pub home: TempDir,
    pub signer: SigningKey,
    pub keys: TrustedKeys,
    pub store: DynamicStore,
}

impl Fixture {
    pub fn new() -> Self {
        let home = tempdir().unwrap();
        let signer = SigningKey::from_bytes(&[7; 32]);
        let keys = TrustedKeys::from([("lab".into(), signer.verifying_key().to_bytes())]);
        let store = DynamicStore::new(home.path().join("osi")).unwrap();
        Self {
            home,
            signer,
            keys,
            store,
        }
    }

    pub fn osi_home(&self) -> PathBuf {
        self.home.path().join("osi").canonicalize().unwrap()
    }

    pub fn registry(&self, serial: u64, expires: &str, releases: &[&Release]) -> Vec<u8> {
        let apps: Vec<Value> = releases.iter().map(|r| r.entry()).collect();
        let signed =
            canonical_json(&json!({"targetsVersion": serial, "expiresIso": expires, "apps": apps}))
                .unwrap();
        serde_json::to_vec(&json!({
            "schemaVersion": "registry.v2",
            "generatedAtIso": "2026-12-23T00:00:00Z",
            "signing": {
                "targetsVersion": serial,
                "expiresIso": expires,
                "signatures": [{
                    "keyId": "lab",
                    "sigHex": hex::encode(self.signer.sign(signed.as_bytes()).to_bytes()),
                }],
            },
            "apps": apps,
        }))
        .unwrap()
    }

    pub fn package<'a>(&'a self, registry: &'a [u8], release: &'a Release) -> StorePackage<'a> {
        StorePackage {
            registry,
            trusted_keys: &self.keys,
            app_id: release.manifest["id"].as_str().unwrap(),
            version: release.manifest["version"].as_str().unwrap(),
            platform: current_platform_key(),
            bundle: &release.bundle,
            manifest: &release.manifest_bytes,
            tool_manifest: &release.tools,
        }
    }

    pub fn install(&self, serial: u64, release: &Release) {
        let registry = self.registry(serial, FAR, &[release]);
        self.store
            .install_app(&self.package(&registry, release), None)
            .unwrap();
    }

    pub fn active(&self, slug: &str) -> String {
        self.store.active_manifest(slug).unwrap().version
    }

    pub fn handler(&self) -> OsiAppProtocolHandler {
        OsiAppProtocolHandler::new(self.store.clone())
    }

    /// Write the registry, the pinned key and the downloads where the OSI home expects them.
    pub fn publish(&self, serial: u64, releases: &[&Release]) {
        let home = self.osi_home();
        fs::write(
            home.join("registry.v2.json"),
            self.registry(serial, FAR, releases),
        )
        .unwrap();
        fs::write(
            home.join("trusted_keys.json"),
            serde_json::to_vec(&self.keys).unwrap(),
        )
        .unwrap();
        for release in releases {
            let id = release.manifest["id"].as_str().unwrap();
            let version = release.manifest["version"].as_str().unwrap();
            let dir = home.join("cache").join(id).join(version);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("bundle.bin"), &release.bundle).unwrap();
            fs::write(dir.join("osi-app.json"), &release.manifest_bytes).unwrap();
            fs::write(dir.join("schemas.json"), &release.tools).unwrap();
        }
    }
}
