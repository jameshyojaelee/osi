//! Permission diff and re-consent for app upgrades.
//!
//! Entries are compared as exact strings. A pattern that is narrower in meaning but spelled
//! differently counts as new, so the engine can ask once too often but never once too few.

use osi_core::canonical::canonical_sha256;
use osi_core::manifest::AppManifest;
use osi_core::privacy::PrivacyTier;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Everything an app may touch, as declared in its signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionSet {
    pub vault_read: BTreeSet<String>,
    pub vault_write: BTreeSet<String>,
    pub network_allowlist: BTreeSet<String>,
    pub subprocess: bool,
    pub privacy_floor: PrivacyTier,
}

impl PermissionSet {
    /// No access at all, which is what an app that is not installed yet has.
    pub fn none() -> Self {
        Self {
            vault_read: BTreeSet::new(),
            vault_write: BTreeSet::new(),
            network_allowlist: BTreeSet::new(),
            subprocess: false,
            privacy_floor: PrivacyTier::StrictOffline,
        }
    }

    pub fn from_manifest(manifest: &AppManifest) -> Result<Self> {
        let list = |key: &str| -> Result<BTreeSet<String>> {
            serde_json::from_value(manifest.permissions[key].clone())
                .map_err(|_| OsiError::invalid("Manifest permissions are malformed"))
        };
        Ok(Self {
            vault_read: list("vaultRead")?,
            vault_write: list("vaultWrite")?,
            network_allowlist: list("networkAllowlist")?,
            subprocess: manifest.permissions["subprocess"]
                .as_bool()
                .ok_or_else(|| OsiError::invalid("Manifest permissions are malformed"))?,
            privacy_floor: serde_json::from_value(Value::String(manifest.privacy_floor.clone()))
                .map_err(|_| OsiError::invalid("Manifest privacy floor is malformed"))?,
        })
    }
}

/// What changes between two permission sets. `diff_sha256` covers both complete sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionDiff {
    pub requires_reconsent: bool,
    pub added_vault_read: Vec<String>,
    pub added_vault_write: Vec<String>,
    pub added_network_allowlist: Vec<String>,
    pub removed_vault_read: Vec<String>,
    pub removed_vault_write: Vec<String>,
    pub removed_network_allowlist: Vec<String>,
    pub subprocess_escalated: bool,
    pub privacy_floor_relaxed: bool,
    /// One plain sentence per escalation, for the consent dialog.
    pub reasons: Vec<String>,
    pub diff_sha256: String,
}

pub fn diff_permissions(old: &PermissionSet, new: &PermissionSet) -> Result<PermissionDiff> {
    let only_in = |a: &BTreeSet<String>, b: &BTreeSet<String>| -> Vec<String> {
        a.difference(b).cloned().collect()
    };
    let added_vault_read = only_in(&new.vault_read, &old.vault_read);
    let added_vault_write = only_in(&new.vault_write, &old.vault_write);
    let added_network_allowlist = only_in(&new.network_allowlist, &old.network_allowlist);
    let subprocess_escalated = new.subprocess && !old.subprocess;
    // PrivacyTier orders from open to strict, so a lower floor is a relaxation.
    let privacy_floor_relaxed = new.privacy_floor < old.privacy_floor;

    let mut reasons = Vec::new();
    for (entries, what) in [
        (&added_vault_read, "Reads vault files"),
        (&added_vault_write, "Writes vault files"),
        (&added_network_allowlist, "Connects to"),
    ] {
        if !entries.is_empty() {
            reasons.push(format!("{what}: {}", entries.join(", ")));
        }
    }
    if subprocess_escalated {
        reasons.push("Starts other programs on this computer".into());
    }
    if privacy_floor_relaxed {
        reasons.push(format!(
            "Lowers its privacy floor from {} to {}",
            tier_name(old.privacy_floor),
            tier_name(new.privacy_floor)
        ));
    }

    Ok(PermissionDiff {
        requires_reconsent: !reasons.is_empty(),
        added_vault_read,
        added_vault_write,
        added_network_allowlist,
        removed_vault_read: only_in(&old.vault_read, &new.vault_read),
        removed_vault_write: only_in(&old.vault_write, &new.vault_write),
        removed_network_allowlist: only_in(&old.network_allowlist, &new.network_allowlist),
        subprocess_escalated,
        privacy_floor_relaxed,
        reasons,
        diff_sha256: canonical_sha256(&json!({
            "schema": "osi.permission-diff/1",
            "old": old,
            "new": new,
        }))?,
    })
}

fn tier_name(tier: PrivacyTier) -> &'static str {
    match tier {
        PrivacyTier::OpenLocalDefault => "open_local_default",
        PrivacyTier::SummaryOnly => "summary_only",
        PrivacyTier::StrictOffline => "strict_offline",
    }
}

/// A person's consent to one permission change of one upgrade. It fits nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpgradeConsentToken {
    pub app_id: String,
    pub old_version: String,
    pub new_version: String,
    pub diff_sha256: String,
}

impl UpgradeConsentToken {
    /// Call only after a person has seen the diff that `diff_sha256` identifies.
    pub fn new(app_id: &str, old_version: &str, new_version: &str, diff_sha256: &str) -> Self {
        Self {
            app_id: app_id.into(),
            old_version: old_version.into(),
            new_version: new_version.into(),
            diff_sha256: diff_sha256.into(),
        }
    }
}

/// Pass when nothing escalates or `token` matches this exact change.
pub fn check_consent(
    app_id: &str,
    old_version: &str,
    new_version: &str,
    diff: &PermissionDiff,
    token: Option<&UpgradeConsentToken>,
) -> Result<()> {
    if !diff.requires_reconsent {
        return Ok(());
    }
    let expected = UpgradeConsentToken::new(app_id, old_version, new_version, &diff.diff_sha256);
    if token == Some(&expected) {
        return Ok(());
    }
    Err(OsiError::new(
        ErrorCode::ApprovalRequired,
        "This version asks for new permissions; review the permission diff and consent to it",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> PermissionSet {
        PermissionSet {
            vault_read: ["Raw/**".to_owned()].into(),
            vault_write: ["Stats/**".to_owned()].into(),
            network_allowlist: BTreeSet::new(),
            subprocess: false,
            privacy_floor: PrivacyTier::StrictOffline,
        }
    }

    #[test]
    fn every_kind_of_escalation_requires_reconsent() {
        type Mutator = (&'static str, fn(&mut PermissionSet));
        let changes: [Mutator; 6] = [
            ("read", |p| p.vault_read.extend(["Imaging/**".into()])),
            ("write", |p| p.vault_write.extend(["Raw/**".into()])),
            ("network", |p| {
                p.network_allowlist.extend(["api.notion.com".into()])
            }),
            ("subprocess", |p| p.subprocess = true),
            ("floor one step", |p| {
                p.privacy_floor = PrivacyTier::SummaryOnly
            }),
            ("floor two steps", |p| {
                p.privacy_floor = PrivacyTier::OpenLocalDefault
            }),
        ];
        let mut hashes = BTreeSet::new();
        for (what, change) in changes {
            let mut new = base();
            change(&mut new);
            let diff = diff_permissions(&base(), &new).unwrap();
            assert!(diff.requires_reconsent, "{what}");
            assert_eq!(diff.reasons.len(), 1, "{what}");
            assert!(
                hashes.insert(diff.diff_sha256),
                "{what} must have its own hash"
            );

            // The opposite direction gives access up, so nobody is asked.
            let back = diff_permissions(&new, &base()).unwrap();
            assert!(!back.requires_reconsent, "{what} reversed");
        }
        let mut from_summary = base();
        from_summary.privacy_floor = PrivacyTier::SummaryOnly;
        let mut to_open = base();
        to_open.privacy_floor = PrivacyTier::OpenLocalDefault;
        assert!(
            diff_permissions(&from_summary, &to_open)
                .unwrap()
                .privacy_floor_relaxed
        );
        assert!(
            !diff_permissions(&base(), &base())
                .unwrap()
                .requires_reconsent
        );
    }

    #[test]
    fn a_swapped_entry_still_counts_as_new() {
        let mut old = base();
        old.network_allowlist = ["a.example.org".to_owned()].into();
        let mut new = base();
        new.network_allowlist = ["b.example.org".to_owned()].into();
        let diff = diff_permissions(&old, &new).unwrap();
        assert!(diff.requires_reconsent);
        assert_eq!(diff.added_network_allowlist, ["b.example.org"]);
        assert_eq!(diff.removed_network_allowlist, ["a.example.org"]);
    }

    #[test]
    fn the_hash_is_deterministic_and_independent_of_listing_order() {
        let mut a = base();
        let mut b = base();
        a.network_allowlist
            .extend(["x.org".to_owned(), "y.org".to_owned()]);
        b.network_allowlist
            .extend(["y.org".to_owned(), "x.org".to_owned()]);
        let hash = diff_permissions(&base(), &a).unwrap().diff_sha256;
        assert_eq!(hash, diff_permissions(&base(), &b).unwrap().diff_sha256);
        // Pinned: a changed encoding would silently invalidate consents given elsewhere.
        assert_eq!(
            diff_permissions(&PermissionSet::none(), &PermissionSet::none())
                .unwrap()
                .diff_sha256,
            osi_core::canonical::sha256_hex(concat!(
                r#"{"new":{"networkAllowlist":[],"privacyFloor":"strict_offline","subprocess":false,"vaultRead":[],"vaultWrite":[]},"#,
                r#""old":{"networkAllowlist":[],"privacyFloor":"strict_offline","subprocess":false,"vaultRead":[],"vaultWrite":[]},"#,
                r#""schema":"osi.permission-diff/1"}"#
            ))
        );
    }

    #[test]
    fn a_token_fits_only_the_change_it_was_given_for() {
        let mut new = base();
        new.subprocess = true;
        let diff = diff_permissions(&base(), &new).unwrap();
        let good = UpgradeConsentToken::new("sigcurve", "1.0.0", "1.1.0", &diff.diff_sha256);
        check_consent("sigcurve", "1.0.0", "1.1.0", &diff, Some(&good)).unwrap();

        let refused = |app: &str, old: &str, new: &str, token: Option<&UpgradeConsentToken>| {
            check_consent(app, old, new, &diff, token).unwrap_err().code
        };
        assert_eq!(
            refused("sigcurve", "1.0.0", "1.1.0", None),
            ErrorCode::ApprovalRequired
        );
        assert_eq!(
            refused("pstash", "1.0.0", "1.1.0", Some(&good)),
            ErrorCode::ApprovalRequired
        );
        assert_eq!(
            refused("sigcurve", "0.9.0", "1.1.0", Some(&good)),
            ErrorCode::ApprovalRequired
        );
        assert_eq!(
            refused("sigcurve", "1.0.0", "1.2.0", Some(&good)),
            ErrorCode::ApprovalRequired
        );
        let other = UpgradeConsentToken::new("sigcurve", "1.0.0", "1.1.0", &"0".repeat(64));
        assert_eq!(
            refused("sigcurve", "1.0.0", "1.1.0", Some(&other)),
            ErrorCode::ApprovalRequired
        );

        let same = diff_permissions(&base(), &base()).unwrap();
        check_consent("sigcurve", "1.0.0", "1.0.1", &same, None).unwrap();
    }
}
