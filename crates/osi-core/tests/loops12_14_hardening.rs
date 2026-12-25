//! Loops 12-14 adversarial regression tests for `osi-core` (`loop_13_rev-platform.md`).

use osi_core::canonical::{canonical_json, sha256_hex};
use osi_core::design::validate_design;
use osi_core::envelope::Calibration;
use osi_core::handoff::{HandoffEnvelope, publish_handoff, record_receipt};
use osi_core::privacy::{PrivacyShield, PrivacyTier, neutralize_csv};
use osi_core::svg_firewall::{png_crc32, sanitize_png, sanitize_svg};
use osi_core::vault::{MachineRoots, Vault};
use osi_core::ErrorCode;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

fn make_png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = png_crc32(&out[4..]);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

#[test]
fn p0_13_1_sanitize_png_rejects_decompression_bomb_before_decoding() {
    let mut bomb = Vec::from(&b"\x89PNG\r\n\x1a\n"[..]);
    // 65535 x 65535 RGBA8 = 17.1 GB uncompressed, must be refused at IHDR before decoding
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    bomb.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr));
    bomb.extend_from_slice(&make_png_chunk(b"IDAT", &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]));
    bomb.extend_from_slice(&make_png_chunk(b"IEND", &[]));

    let err = sanitize_png(&bomb, 16 * 1024 * 1024).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn p1_13_5_svg_firewall_blocks_unknown_jpeg_markers_and_allows_css_comments_and_gradient_href() {
    // Valid SVG with CSS comments + gradient href inheritance passes cleanly with 0 dropped visuals
    let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="50">
      <defs>
        <linearGradient id="g1"><stop offset="0%" stop-color="#0072B2"/></linearGradient>
        <linearGradient id="g2" href="#g1"/>
      </defs>
      <style>/* figure palette */ .bar { fill: #0072B2; }</style>
      <rect class="bar" width="10" height="10"/>
    </svg>"##;
    let out = sanitize_svg(svg).unwrap();
    assert!(
        out.dropped_visuals.is_empty(),
        "valid CSS comment & gradient href must not be dropped: {:?}",
        out.dropped_visuals
    );
    assert!(out.clean.contains("xlink:href=\"#g1\""));

    // JPEG containing reserved 0xF0 marker must be rejected by embedded image firewall
    let mut evil_jpg = vec![0xff, 0xd8];
    // 0xF0 reserved marker carrying hidden payload
    evil_jpg.extend_from_slice(&[0xff, 0xf0, 0x00, 0x06, b'P', b'H', b'I', b'!']);
    // Minimal SOF0 + SOS + EOI
    evil_jpg.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
    evil_jpg.extend_from_slice(&[0xff, 0xda, 0x00, 0x08, 1, 1, 0, 0, 63, 0, 0x00]);
    evil_jpg.extend_from_slice(&[0xff, 0xd9]);
    let b64 = base64_encode(&evil_jpg);
    let svg_jpg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/jpeg;base64,{b64}" width="1" height="1"/></svg>"#
    );
    let sanitized = sanitize_svg(svg_jpg).unwrap();
    assert!(
        sanitized.dropped_visuals.contains(&"image".to_owned()),
        "JPEG with unknown 0xF0 marker must be dropped: {:?}",
        sanitized.dropped_visuals
    );
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[cfg(unix)]
#[test]
fn p1_13_1_and_2_fifo_policy_roots_and_immutable_receipt() {
    let dir = tempdir().unwrap();
    let fifo = dir.path().join("policy.fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());

    // Must not hang on FIFO
    assert_eq!(PrivacyShield::from_policy(&fifo).tier, PrivacyTier::StrictOffline);
    assert!(MachineRoots::load(&fifo).is_err());

    // record_receipt keeps first receipt bytes atomically
    let vault = Vault::new(dir.path().join("vault")).unwrap();
    let payload = b"col\n1\n";
    let mut env = HandoffEnvelope::new(
        "flowcyto",
        "sigcurve",
        "osi.table/1",
        "text/csv",
        "table.csv",
        &sha256_hex(payload),
        payload,
    )
    .unwrap();
    env.label = "Clean label".into();
    let id = env.handoff_id.clone();
    publish_handoff(&vault, &env, payload).unwrap();
    let p1 = record_receipt(&vault, &id, "sigcurve").unwrap();
    let first_bytes = fs::read(&p1).unwrap();
    let p2 = record_receipt(&vault, &id, "sigcurve").unwrap();
    assert_eq!(p1, p2);
    assert_eq!(fs::read(&p2).unwrap(), first_bytes);
}

#[test]
fn p1_13_3_handoff_has_absolute_catches_non_whitespace_delimiters() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path().join("vault")).unwrap();
    let payload = b"a\n1\n";
    for bad_label in [
        "src=/Users/clinician/Patient_MRN123.svs",
        "(/Users/clinician/data.fcs)",
        "'/Users/clinician/data.tif'",
        "path:file:///etc/passwd",
        "dir=~/private",
    ] {
        let mut env = HandoffEnvelope::new(
            "flowcyto",
            "sigcurve",
            "osi.table/1",
            "text/csv",
            "table.csv",
            &sha256_hex(payload),
            payload,
        )
        .unwrap();
        env.label = bad_label.into();
        assert!(
            publish_handoff(&vault, &env, payload).is_err(),
            "expected path leak rejection for {bad_label:?}"
        );
    }
}

#[test]
fn p1_13_4_design_rejects_n1_pseudoreplication_and_excludes_exclusion_reason() {
    // N=1 per condition (even with many subsamples) must fail inferential validation
    let n1 = json!({
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s3", "unitId": "m2", "condition": "tx", "role": "test"},
            {"sampleId": "s4", "unitId": "m2", "condition": "tx", "role": "test"}
        ]
    });
    assert!(validate_design(&n1, true).is_err());

    // Sample with exclusionReason must NOT count toward biological_n()
    let excl = json!({
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m2", "condition": "ctrl", "role": "control_baseline", "exclusionReason": "clogged fluidics"},
            {"sampleId": "s3", "unitId": "m3", "condition": "tx", "role": "test"},
            {"sampleId": "s4", "unitId": "m4", "condition": "tx", "role": "test"}
        ]
    });
    let d = validate_design(&excl, false).unwrap();
    assert_eq!(d.biological_n(Some("ctrl")).unwrap(), 1);
    assert!(validate_design(&excl, true).is_err());

    // Valid N=2 per condition passes
    let ok = json!({
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m2", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s3", "unitId": "m3", "condition": "tx", "role": "test"},
            {"sampleId": "s4", "unitId": "m4", "condition": "tx", "role": "test"}
        ]
    });
    assert_eq!(validate_design(&ok, true).unwrap().biological_n(None).unwrap(), 4);
}

#[test]
fn p1_13_10_and_p2_13_canonical_u64_privacy_tags_csv_pipe_and_cal_tolerance() {
    // RFC 8785 safe integer bound
    assert!(canonical_json(&9_007_199_254_740_991_u64).is_ok());
    assert!(canonical_json(&9_007_199_254_740_993_u64).is_err());

    // Invisible Unicode Tag / LRM / RLM / BOM stripping in read_untrusted_text
    let shield = PrivacyShield::new(PrivacyTier::SummaryOnly);
    let cleaned = shield
        .read_untrusted_text("ok\u{E0041}\u{200E}\u{200F}\u{061C}\u{FEFF}end", true)
        .unwrap();
    assert_eq!(cleaned, "okend");

    // CSV pipe and leading control char neutralization
    assert_eq!(neutralize_csv("|cmd"), "'|cmd");
    assert_eq!(neutralize_csv("\x01=1+1"), "'\x01=1+1");

    // 1e-4 calibration dual-unit parity
    assert!(Calibration::from_units(Some(0.871004), Some(1.1481)).is_ok());
    assert!(Calibration::from_units(Some(0.5), Some(1.99)).is_err());
}
