//! One vault entry point for the desktop Hub, the CLI and the mobile shell.
//!
//! The privacy policy is read again on every call, so an edit takes effect at once. There is no
//! setter for the policy or the vault root here: both are host decisions.

use osi_core::canonical::now_iso;
use osi_core::handoff::{self, AcceptedHandoff, HandoffEnvelope};
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_NOTES_CHARS: usize = 2048;
const REVIEW_DECISIONS: [&str; 4] = ["approved", "rejected", "needs_revision", "flagged"];
const DEFAULT_POLICY: &str = "tier: summary_only\n";

#[derive(Debug, Clone)]
pub struct VaultFacade {
    vault: Vault,
    policy: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewInput {
    pub artifact_id: String,
    pub decision: String,
    pub notes: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewReceipt {
    pub artifact_id: String,
    pub decision: String,
    pub reviewer_app: String,
    pub recorded_at_iso: String,
    /// Relative to the vault root, so a webview never learns the absolute path.
    pub path: String,
}

impl VaultFacade {
    /// Create a vault, or open the one that is there. Only a brand-new, empty root receives the
    /// `summary_only` default; an existing vault without a policy stays `strict_offline`.
    pub fn init(root: impl AsRef<Path>) -> Result<Self> {
        let vault = Vault::new(root)?;
        if fs::read_dir(vault.root())?.next().is_none() {
            let dir = vault.root().join(".osi");
            fs::create_dir(&dir)?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(dir.join("privacy.yaml"))?;
            file.write_all(DEFAULT_POLICY.as_bytes())?;
            file.sync_all()?;
        }
        Ok(Self::with_default_policy(vault))
    }

    /// Open an existing vault. A mistyped path is an error, not a new empty vault.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        if !root.as_ref().is_dir() {
            return Err(OsiError::new(ErrorCode::NotFound, "Vault not found"));
        }
        Ok(Self::with_default_policy(Vault::new(root)?))
    }

    /// `$OSI_PRIVACY_POLICY` replaces the vault's own policy file, as in `tauri-plugin-osi`.
    fn with_default_policy(vault: Vault) -> Self {
        let policy = std::env::var_os("OSI_PRIVACY_POLICY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| vault.root().join(".osi").join("privacy.yaml"));
        Self { vault, policy }
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Missing, unreadable or malformed policy means `strict_offline`.
    pub fn shield(&self) -> PrivacyShield {
        PrivacyShield::from_policy(&self.policy)
    }

    pub fn tier(&self) -> PrivacyTier {
        self.shield().tier
    }

    /// The same policy governs every project of the vault.
    pub fn project(&self, name: Option<&str>) -> Result<Self> {
        Ok(Self {
            vault: self.vault.project(name)?,
            policy: self.policy.clone(),
        })
    }

    pub fn init_project(&self, name: &str) -> Result<Self> {
        Ok(Self {
            vault: self.vault.init_project(name)?,
            policy: self.policy.clone(),
        })
    }

    /// Publish on behalf of `caller`. An app cannot send a handoff in another app's name.
    pub fn publish_handoff(
        &self,
        caller: &str,
        envelope: &HandoffEnvelope,
        payload: &[u8],
    ) -> Result<()> {
        if envelope.from_app != caller {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Handoff sender differs from the calling app",
            ));
        }
        handoff::publish_handoff(&self.vault, envelope, payload)
    }

    /// Verify and return the payload, then record that `consumer` took it.
    pub fn accept_handoff(&self, id: &str, consumer: &str) -> Result<AcceptedHandoff> {
        let accepted = handoff::accept_handoff(&self.vault, id, consumer)?;
        handoff::record_receipt(&self.vault, id, consumer)?;
        Ok(accepted)
    }

    /// Append a `review.v1` record. Earlier reviews of the artifact are kept.
    pub fn record_review(&self, reviewer_app: &str, input: &ReviewInput) -> Result<ReviewReceipt> {
        if !REVIEW_DECISIONS.contains(&input.decision.as_str()) {
            return Err(OsiError::invalid("Invalid review decision"));
        }
        let recorded_at_iso = now_iso();
        let mut review = json!({
            "schemaVersion": "review.v1",
            "artifactId": input.artifact_id,
            "decision": input.decision,
            "reviewerApp": reviewer_app,
            "recordedAtIso": recorded_at_iso,
        });
        if let Some(notes) = &input.notes {
            review["notes"] = Value::String(clean_notes(notes));
        }
        if let Some(metadata) = &input.metadata {
            if !metadata.is_object() {
                return Err(OsiError::invalid("Review metadata must be an object"));
            }
            review["metadata"] = metadata.clone();
        }
        let written = self.vault.save_review(&input.artifact_id, &review)?;
        let path = written
            .strip_prefix(self.vault.root())
            .map_err(|_| OsiError::invalid("Review was not stored in the vault"))?
            .to_string_lossy()
            .replace('\\', "/");
        Ok(ReviewReceipt {
            artifact_id: input.artifact_id.clone(),
            decision: input.decision.clone(),
            reviewer_app: reviewer_app.to_owned(),
            recorded_at_iso,
            path,
        })
    }
}

/// Drop control and text-direction characters, which can disguise what a note says.
fn clean_notes(notes: &str) -> String {
    notes
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(MAX_NOTES_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use osi_core::canonical::sha256_hex;
    use tempfile::tempdir;

    #[test]
    fn a_new_vault_is_summary_only_and_anything_unclear_is_strict_offline() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("OSI-Vault");
        let facade = VaultFacade::init(&root).unwrap();
        assert_eq!(facade.tier(), PrivacyTier::SummaryOnly);

        let policy = root.join(".osi/privacy.yaml");
        for broken in [
            "tier: [broken",
            "tier: relaxed\n",
            "",
            "tier: summary_only\nextra: 1\n",
        ] {
            fs::write(&policy, broken).unwrap();
            assert_eq!(facade.tier(), PrivacyTier::StrictOffline, "{broken:?}");
        }
        fs::remove_file(&policy).unwrap();
        assert_eq!(facade.tier(), PrivacyTier::StrictOffline);
        // Opening it again must not quietly put the default back.
        assert_eq!(
            VaultFacade::init(&root).unwrap().tier(),
            PrivacyTier::StrictOffline
        );
        assert_eq!(
            VaultFacade::open(&root).unwrap().tier(),
            PrivacyTier::StrictOffline
        );

        let missing = VaultFacade::open(tmp.path().join("typo")).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);
        assert!(!tmp.path().join("typo").exists());
    }

    #[test]
    fn a_handoff_travels_between_two_apps_under_their_own_names() {
        let tmp = tempdir().unwrap();
        let facade = VaultFacade::init(tmp.path().join("v")).unwrap();
        let project = facade.init_project("liver").unwrap();
        assert_eq!(project.tier(), PrivacyTier::SummaryOnly);

        let bytes = b"group,value\na,1\n";
        let envelope = HandoffEnvelope::new(
            "flowcyto",
            "sigcurve",
            "osi.table/1",
            "text/csv",
            "counts.csv",
            &sha256_hex(bytes),
            bytes,
        )
        .unwrap();
        let forged = project
            .publish_handoff("pstash", &envelope, bytes)
            .unwrap_err();
        assert_eq!(forged.code, ErrorCode::PrivacyDenied);
        project
            .publish_handoff("flowcyto", &envelope, bytes)
            .unwrap();

        let id = &envelope.handoff_id;
        let wrong = project.accept_handoff(id, "figsmith").unwrap_err();
        assert_eq!(wrong.code, ErrorCode::PrivacyDenied);
        assert_eq!(
            project.accept_handoff(id, "sigcurve").unwrap().payload,
            bytes
        );
        let receipts = project
            .vault()
            .root()
            .join(format!("Handoff/{id}/receipts"));
        assert!(receipts.join("sigcurve.json").is_file());
        assert!(!receipts.join("figsmith.json").exists());
    }

    #[test]
    fn reviews_are_appended_cleaned_and_validated() {
        let tmp = tempdir().unwrap();
        let facade = VaultFacade::init(tmp.path().join("v")).unwrap();
        let mut input = ReviewInput {
            artifact_id: "run-1".into(),
            decision: "approved".into(),
            notes: Some("fine\u{202e}\u{0007} by me".into()),
            metadata: Some(json!({"panel": "a"})),
        };
        let receipt = facade.record_review("figsmith", &input).unwrap();
        assert!(receipt.path.starts_with("Reviews/run-1/"));
        let saved: Value =
            serde_json::from_slice(&fs::read(facade.vault().root().join(&receipt.path)).unwrap())
                .unwrap();
        assert_eq!(saved["schemaVersion"], "review.v1");
        assert_eq!(saved["reviewerApp"], "figsmith");
        assert_eq!(saved["notes"], "fine by me");

        input.decision = "needs_revision".into();
        facade.record_review("figsmith", &input).unwrap();
        let reviews = facade.vault().root().join("Reviews/run-1");
        assert_eq!(fs::read_dir(reviews).unwrap().count(), 2);

        input.decision = "maybe".into();
        assert_eq!(
            facade.record_review("figsmith", &input).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        input.decision = "approved".into();
        input.artifact_id = "../escape".into();
        assert_eq!(
            facade.record_review("figsmith", &input).unwrap_err().code,
            ErrorCode::PathTraversal
        );
        input.artifact_id = "run-1".into();
        input.metadata = Some(json!("text"));
        assert!(facade.record_review("figsmith", &input).is_err());
    }
}
