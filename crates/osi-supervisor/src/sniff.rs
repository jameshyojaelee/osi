use osi_core::canonical::sha256_hex;
use osi_core::privacy::{asset_id, PrivacyTier};
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const HEADER_PEEK_BYTES: usize = 65_536;
const MAX_SNIFF_FILES: usize = 4_096;
const DEFAULT_MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SniffedFile {
    pub rel_path: String,
    pub modality: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub header_valid: bool,
    pub clinical_wsi: bool,
    pub recommended_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SniffReport {
    pub asset_id: String,
    pub total_files: usize,
    pub modalities: BTreeMap<String, usize>,
    pub recommended_apps: Vec<String>,
    pub privacy_floor: PrivacyTier,
    pub files: Vec<SniffedFile>,
}

#[derive(Debug, Clone, Copy)]
pub struct SniffOptions {
    pub max_depth: usize,
    pub max_files: usize,
}

impl Default for SniffOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_files: MAX_SNIFF_FILES,
        }
    }
}

/// Inspect a file or directory under `allowed_roots` (if non-empty) using magic bytes and header structure.
/// Never returns raw data arrays or untrusted text strings.
pub fn sniff_path(
    target: &Path,
    allowed_roots: &[PathBuf],
    options: SniffOptions,
) -> Result<SniffReport> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Symlink targets are rejected during inspection",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(OsiError::new(ErrorCode::NotFound, "Inspect target not found"));
        }
        Err(e) => return Err(e.into()),
    }

    let canonical_target = target.canonicalize()?;

    if !allowed_roots.is_empty() {
        let mut allowed_root: Option<PathBuf> = None;
        for root in allowed_roots {
            if let Ok(canon_root) = root.canonicalize() {
                if canonical_target.starts_with(&canon_root) {
                    allowed_root = Some(canon_root);
                    break;
                }
            }
        }
        let Some(canon_root) = allowed_root else {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Inspect target outside configured allowed roots",
            ));
        };
        // Reject any symlink component inside the allowed root along the unresolved target path,
        // even when `target` uses a non-canonical OS alias (e.g. `/tmp/...` vs `/private/tmp/...`).
        reject_symlinks_below_root(&canon_root, target)?;
    }

    let mut files = Vec::new();
    let max_files = options.max_files.clamp(1, MAX_SNIFF_FILES);

    if canonical_target.is_file() {
        let name = canonical_target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_owned();
        if let Some(sf) = sniff_single_file(&canonical_target, &name)? {
            files.push(sf);
        }
    } else if canonical_target.is_dir() {
        walk_dir(
            &canonical_target,
            &canonical_target,
            0,
            options.max_depth,
            max_files,
            &mut files,
        )?;
    } else {
        return Err(OsiError::invalid("Inspect target must be a file or directory"));
    }

    let mut modalities: BTreeMap<String, usize> = BTreeMap::new();
    let mut app_set: BTreeSet<String> = BTreeSet::new();
    let mut privacy_floor = PrivacyTier::SummaryOnly;

    for f in &files {
        *modalities.entry(f.modality.clone()).or_insert(0) += 1;
        for app in &f.recommended_apps {
            app_set.insert(app.clone());
        }
        if f.clinical_wsi {
            privacy_floor = PrivacyTier::StrictOffline;
        }
    }

    Ok(SniffReport {
        asset_id: asset_id(),
        total_files: files.len(),
        modalities,
        recommended_apps: app_set.into_iter().collect(),
        privacy_floor,
        files,
    })
}

fn reject_symlinks_below_root(canon_root: &Path, target: &Path) -> Result<()> {
    let comps: Vec<Component<'_>> = target.components().collect();
    if comps.iter().any(|c| matches!(c, Component::ParentDir)) {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid path component during inspection",
        ));
    }
    let mut prefix = PathBuf::new();
    let mut matched_idx = None;
    for (idx, comp) in comps.iter().enumerate() {
        prefix.push(comp.as_os_str());
        if prefix.canonicalize().ok().as_deref() == Some(canon_root) {
            matched_idx = Some(idx);
            break;
        }
    }
    let Some(root_idx) = matched_idx else {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Inspect target outside configured allowed roots",
        ));
    };
    let mut rel = PathBuf::new();
    for comp in &comps[root_idx + 1..] {
        rel.push(comp.as_os_str());
    }
    reject_relative_symlinks(canon_root, &rel)
}

fn reject_relative_symlinks(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(name) => {
                cur.push(name);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(OsiError::new(
                            ErrorCode::PathTraversal,
                            "Symlink targets are rejected during inspection",
                        ));
                    }
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
            _ => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Invalid path component during inspection",
                ));
            }
        }
    }
    Ok(())
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_files: usize,
    out: &mut Vec<SniffedFile>,
) -> Result<()> {
    if out.len() >= max_files || depth > max_depth {
        return Ok(());
    }

    // Check if directory itself is a Zarr store or Bruker NMR folder
    if let Some(zarr_entry) = detect_zarr_dir(root, dir)? {
        out.push(zarr_entry);
        return Ok(());
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();

    let has_bruker_pair = dir.join("fid").is_file() && dir.join("acqus").is_file()
        || dir.join("ser").is_file() && dir.join("acqu").is_file();

    for path in entries {
        if out.len() >= max_files {
            break;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.starts_with('.') {
            continue;
        }
        let canon = match path.canonicalize() {
            Ok(c) if c.starts_with(root) => c,
            _ => continue,
        };

        let rel = canon
            .strip_prefix(root)
            .unwrap_or(&canon)
            .to_string_lossy()
            .replace('\\', "/");

        if meta.is_file() {
            if has_bruker_pair && matches!(fname, "fid" | "ser" | "acqus" | "acqu") {
                if let Some(mut sf) = sniff_single_file(&canon, &rel)? {
                    sf.modality = "bruker_nmr".into();
                    sf.mime_type = "application/vnd.bondsmith.bruker-fid".into();
                    sf.header_valid = true;
                    sf.recommended_apps = vec!["bondsmith".into()];
                    out.push(sf);
                    continue;
                }
            }
            if let Some(sf) = sniff_single_file(&canon, &rel)? {
                out.push(sf);
            }
        } else if meta.is_dir() && depth < max_depth {
            walk_dir(root, &canon, depth + 1, max_depth, max_files, out)?;
        }
    }
    Ok(())
}

fn detect_zarr_dir(root: &Path, dir: &Path) -> Result<Option<SniffedFile>> {
    const MAX_ZARR_MARKER_BYTES: u64 = 1024 * 1024;
    let zarr_markers = [".zarray", ".zgroup", ".zattrs", "zarr.json"];
    let mut found_marker: Option<(PathBuf, u64)> = None;
    for marker in zarr_markers {
        let candidate = dir.join(marker);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Symlink targets are rejected inside Zarr directories",
                ));
            }
            Ok(meta) if meta.is_file() => {
                let canon_marker = candidate.canonicalize()?;
                if !canon_marker.starts_with(root) {
                    return Err(OsiError::new(
                        ErrorCode::PathTraversal,
                        "Zarr metadata escapes configured inspect root",
                    ));
                }
                found_marker = Some((canon_marker, meta.len()));
                break;
            }
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some((marker_path, file_len)) = found_marker else {
        return Ok(None);
    };
    if file_len > MAX_ZARR_MARKER_BYTES {
        return Err(OsiError::invalid("Zarr metadata file exceeds 1 MiB safety limit"));
    }
    let mut bytes = Vec::with_capacity(file_len as usize);
    File::open(&marker_path)?
        .take(MAX_ZARR_MARKER_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ZARR_MARKER_BYTES {
        return Err(OsiError::invalid("Zarr metadata file exceeds 1 MiB safety limit"));
    }
    let is_json_valid = serde_json::from_slice::<serde_json::Value>(&bytes).is_ok();
    let rel = dir
        .strip_prefix(root)
        .unwrap_or(dir)
        .to_string_lossy()
        .replace('\\', "/");
    let rel_display = if rel.is_empty() {
        dir.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("zarr")
            .to_owned()
    } else {
        rel
    };
    Ok(Some(SniffedFile {
        rel_path: rel_display,
        modality: "ome_zarr".into(),
        mime_type: "application/vnd.ome.zarr".into(),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        header_valid: is_json_valid,
        clinical_wsi: false,
        recommended_apps: vec!["pixelogy".into()],
    }))
}

fn sniff_single_file(path: &Path, rel_path: &str) -> Result<Option<SniffedFile>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Ok(None);
    }
    let size_bytes = meta.len();
    let mut f = File::open(path)?;
    let mut head = vec![0u8; HEADER_PEEK_BYTES.min(size_bytes as usize)];
    if !head.is_empty() {
        f.read_exact(&mut head)?;
    }
    let sha256 = sha256_file(path)?;

    let lower_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (modality, mime_type, header_valid, clinical_wsi, recommended_apps) =
        classify_bytes(&head, &lower_name, &ext);

    Ok(Some(SniffedFile {
        rel_path: rel_path.to_owned(),
        modality,
        mime_type,
        size_bytes,
        sha256,
        header_valid,
        clinical_wsi,
        recommended_apps,
    }))
}

fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn classify_bytes(
    head: &[u8],
    lower_name: &str,
    ext: &str,
) -> (String, String, bool, bool, Vec<String>) {
    // 1. FCS (Flow Cytometry Standard)
    if head.starts_with(b"FCS2.0")
        || head.starts_with(b"FCS3.0")
        || head.starts_with(b"FCS3.1")
        || head.starts_with(b"FCS3.2")
    {
        return (
            "flow_cytometry".into(),
            "application/vnd.flowcyto.fcs".into(),
            true,
            false,
            vec!["flowcyto".into()],
        );
    }
    if matches!(ext, "fcs" | "lmd" | "acs" | "wsp" | "flowcyto")
        || lower_name.ends_with(".flowcyto.json")
    {
        return (
            "flow_cytometry".into(),
            "application/vnd.flowcyto.fcs".into(),
            ext != "fcs",
            false,
            vec!["flowcyto".into()],
        );
    }

    // 2. DICOM magic ("DICM" at offset 128) or clinical WSI extensions
    let is_dicom_magic = head.len() >= 132 && &head[128..132] == b"DICM";
    if is_dicom_magic || matches!(ext, "svs" | "scn" | "ndpi" | "mrxs" | "dcm" | "qptiff") {
        let is_tiff = is_tiff_magic(head);
        let valid = if is_dicom_magic {
            true
        } else if matches!(ext, "svs" | "ndpi" | "qptiff" | "scn") {
            is_tiff
        } else {
            !head.is_empty()
        };
        return (
            "wsi_clinical".into(),
            if is_dicom_magic || ext == "dcm" {
                "application/dicom".into()
            } else {
                "image/tiff".into()
            },
            valid,
            true,
            vec!["pixelogy".into()],
        );
    }

    // 3. TIFF / OME-TIFF
    if is_tiff_magic(head) || lower_name.ends_with(".ome.tif") || lower_name.ends_with(".ome.tiff") || matches!(ext, "tif" | "tiff") {
        let head_str = String::from_utf8_lossy(head);
        let valid = is_tiff_magic(head);
        if head_str.contains("Aperio") {
            return (
                "wsi_clinical".into(),
                "image/tiff".into(),
                valid,
                true,
                vec!["pixelogy".into()],
            );
        }
        let is_ome = lower_name.ends_with(".ome.tif")
            || lower_name.ends_with(".ome.tiff")
            || head_str.contains("OME-XML")
            || head_str.contains("openmicroscopy.org/Schemas/OME");
        return (
            if is_ome { "ome_tiff" } else { "tiff_image" }.into(),
            "image/tiff".into(),
            valid,
            false,
            vec!["pixelogy".into(), "cytocount".into()],
        );
    }

    // 4. PNG / JPEG / HEIC
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return (
            "raster_image".into(),
            "image/png".into(),
            true,
            false,
            vec!["pixelogy".into(), "cytocount".into(), "figsmith".into()],
        );
    }
    if head.starts_with(b"\xff\xd8\xff") {
        return (
            "raster_image".into(),
            "image/jpeg".into(),
            true,
            false,
            vec!["pixelogy".into(), "cytocount".into()],
        );
    }
    if is_heic_magic(head) || matches!(ext, "heic" | "heif") {
        return (
            "raster_image".into(),
            "image/heic".into(),
            is_heic_magic(head),
            false,
            vec!["pixelogy".into(), "cytocount".into()],
        );
    }
    if matches!(ext, "png" | "jpg" | "jpeg") {
        return (
            "raster_image".into(),
            if ext == "png" { "image/png" } else { "image/jpeg" }.into(),
            false,
            false,
            vec!["pixelogy".into(), "cytocount".into()],
        );
    }

    // 5. GenBank & Sanger AB1
    if head.starts_with(b"ABIF") || ext == "ab1" {
        return (
            "sanger_ab1".into(),
            "application/octet-stream".into(),
            head.starts_with(b"ABIF"),
            false,
            vec!["pstash".into()],
        );
    }
    if head.starts_with(b"LOCUS ") || matches!(ext, "gb" | "gbk") {
        return (
            "genbank".into(),
            "chemical/x-genbank".into(),
            head.starts_with(b"LOCUS "),
            false,
            vec!["pstash".into()],
        );
    }

    // 6. Bruker NMR
    if matches!(lower_name, "fid" | "ser" | "acqus" | "acqu") {
        let head_str = String::from_utf8_lossy(head);
        let valid = if matches!(lower_name, "acqus" | "acqu") {
            head_str.contains("##TITLE=") || head_str.contains("##$TD=")
        } else {
            !head.is_empty()
        };
        return (
            "bruker_nmr".into(),
            "application/vnd.bondsmith.bruker-fid".into(),
            valid,
            false,
            vec!["bondsmith".into()],
        );
    }

    // 7. Chemistry (MOL / SDF / CDXML)
    if matches!(ext, "mol" | "sdf" | "cdxml") {
        let head_str = String::from_utf8_lossy(head);
        let valid = if ext == "cdxml" {
            head_str.contains("<CDXML")
        } else {
            head_str.contains("V2000") || head_str.contains("V3000") || head_str.contains("M  END")
        };
        return (
            "chemistry".into(),
            if ext == "cdxml" {
                "chemical/x-cdxml"
            } else {
                "chemical/x-mdl-molfile"
            }
            .into(),
            valid,
            false,
            vec!["bondsmith".into()],
        );
    }

    // 8. GraphPad Prism (.prism / .pzfx)
    if matches!(ext, "prism" | "pzfx") {
        let head_str = String::from_utf8_lossy(head);
        let valid = head_str.contains("<GraphPadPrismFile")
            || head.starts_with(b"PK\x03\x04")
            || head.starts_with(b"{");
        return (
            "prism".into(),
            "application/x-prism-pzfx".into(),
            valid,
            false,
            vec!["sigcurve".into()],
        );
    }

    // 9. XLSX (ZIP OOXML)
    if ext == "xlsx" {
        let is_zip = head.starts_with(b"PK\x03\x04");
        return (
            "xlsx".into(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".into(),
            is_zip,
            false,
            vec!["sigcurve".into(), "lab-skills".into()],
        );
    }

    // 10. CSV / TSV
    if matches!(ext, "csv" | "tsv") {
        let valid = std::str::from_utf8(head).is_ok() && !head.is_empty();
        return (
            "tabular".into(),
            if ext == "tsv" {
                "text/tab-separated-values"
            } else {
                "text/csv"
            }
            .into(),
            valid,
            false,
            vec!["sigcurve".into(), "lab-skills".into()],
        );
    }

    // 11. SVG
    if ext == "svg" {
        let head_str = String::from_utf8_lossy(head);
        return (
            "svg_figure".into(),
            "image/svg+xml".into(),
            head_str.contains("<svg"),
            false,
            vec!["figsmith".into()],
        );
    }

    (
        "unknown".into(),
        "application/octet-stream".into(),
        !head.is_empty(),
        false,
        vec![],
    )
}

fn is_tiff_magic(head: &[u8]) -> bool {
    head.starts_with(b"II*\x00")
        || head.starts_with(b"MM\x00*")
        || head.starts_with(b"II+\x00")
        || head.starts_with(b"MM\x00+")
}

fn is_heic_magic(head: &[u8]) -> bool {
    if head.len() < 12 || &head[4..8] != b"ftyp" {
        return false;
    }
    matches!(&head[8..12], b"heic" | b"heix" | b"mif1" | b"msf1" | b"hevc")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sniffs_modalities_without_leaking_untrusted_text() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("sample.fcs"), b"FCS3.1         256    512").unwrap();
        fs::write(root.join("slide.ome.tif"), b"II*\x00\x08\x00\x00\x00<OME-XML>SECRET_PATIENT_NAME</OME-XML>").unwrap();
        fs::write(root.join("plate.png"), b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
        fs::write(root.join("trace.ab1"), b"ABIF\x00\x65\x00\x00").unwrap();
        fs::write(root.join("plasmid.gb"), b"LOCUS       pTest 100 bp ds-DNA circular\n").unwrap();
        fs::write(root.join("dose.csv"), b"conc,response\n1,10\n").unwrap();
        fs::write(root.join("sheet.xlsx"), b"PK\x03\x04\x14\x00\x00\x00").unwrap();
        fs::write(root.join("curve.pzfx"), b"<GraphPadPrismFile></GraphPadPrismFile>").unwrap();

        let nmr = root.join("nmr");
        fs::create_dir(&nmr).unwrap();
        fs::write(nmr.join("fid"), b"\x00\x01\x02\x03").unwrap();
        fs::write(nmr.join("acqus"), b"##TITLE= SecretCompound\n##$TD= 65536\n").unwrap();

        let zarr = root.join("img.zarr");
        fs::create_dir(&zarr).unwrap();
        fs::write(zarr.join(".zattrs"), br#"{"multiscales":[{"version":"0.4"}]}"#).unwrap();

        let report = sniff_path(root, &[root.to_path_buf()], SniffOptions::default()).unwrap();
        assert_eq!(report.total_files, 11);
        assert_eq!(report.privacy_floor, PrivacyTier::SummaryOnly);
        assert!(report.recommended_apps.contains(&"flowcyto".to_string()));
        assert!(report.recommended_apps.contains(&"pixelogy".to_string()));
        assert!(report.recommended_apps.contains(&"pstash".to_string()));
        assert!(report.recommended_apps.contains(&"bondsmith".to_string()));
        assert!(report.recommended_apps.contains(&"sigcurve".to_string()));

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SECRET_PATIENT_NAME"));
        assert!(!serialized.contains("SecretCompound"));
    }

    #[test]
    fn clinical_wsi_escalates_privacy_floor_to_strict_offline() {
        let dir = tempdir().unwrap();
        let svs = dir.path().join("biopsy.svs");
        fs::write(&svs, b"II*\x00\x08\x00\x00\x00Aperio Image Library").unwrap();
        let report = sniff_path(&svs, &[dir.path().to_path_buf()], SniffOptions::default()).unwrap();
        assert_eq!(report.privacy_floor, PrivacyTier::StrictOffline);
        assert!(report.files[0].clinical_wsi);
    }

    #[test]
    fn rejects_symlink_escape() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("secret.fcs");
        fs::write(&target, b"FCS3.1").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dir.path().join("link.fcs")).unwrap();
        #[cfg(unix)]
        assert!(sniff_path(
            &dir.path().join("link.fcs"),
            &[dir.path().to_path_buf()],
            SniffOptions::default()
        )
        .is_err());
    }
}
