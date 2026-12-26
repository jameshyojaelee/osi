//! Streaming, constant-memory HUPO-PSI `<indexedmzML>` and unindexed `.mzML` reader.
//!
//! [`IndexedMzmlReader`] backs random-access spectrum/chromatogram retrieval and streaming
//! retention-time/EIC queries with `std::io::Read + std::io::Seek`. For `<indexedmzML>` files,
//! opening reads only the header preamble (for `<referenceableParamGroup>` and `<run>` metadata)
//! plus the trailing `<indexListOffset>` and `<indexList>` byte-offset tables, then seeks directly
//! to individual `<spectrum>` or `<chromatogram>` records on demand. Unindexed `.mzML` files fall
//! back cleanly to a single bounded 64 KiB streaming scan that indexes record byte offsets without
//! holding spectrum binary arrays in RAM.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::MsCoreError;
use crate::io_util::open_regular_file_nofollow;
use crate::mzml::{
    ChromatogramKind, ChromatogramTrace, EicTolerance, MAX_CHROMATOGRAMS, MAX_SPECTRA_COUNT,
    MAX_XML_RECORD_BYTES, MsSpectrum, ParsedHeader, ParsedSpectrumRecord, find_attr, local_name,
    parse_attributes, parse_header_preamble, parse_single_chromatogram_xml,
    parse_single_spectrum_xml, parse_xml_name, skip_ws, unescape_xml,
};
use crate::pda::PdaMatrix;

/// Tail window inspected for `<indexListOffset>` in `<indexedmzML>` files (`8 KiB`).
const TAIL_SEARCH_BYTES: u64 = 8 * 1024;

/// Maximum bytes read when scanning the `.mzML` header preamble (`4 MiB`).
const MAX_HEADER_PREAMBLE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `<indexList>` tail payload accepted (`64 MiB`).
const MAX_INDEX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Chunk size for bounded streaming reads (`64 KiB`).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum buffered incomplete tag/comment span during unindexed streaming scan (`1 MiB`).
const MAX_UNINDEXED_CARRY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
struct IndexEntry {
    id: String,
    offset: u64,
}

type IndexTables = (Vec<IndexEntry>, Vec<IndexEntry>);

fn idx_err(reason: impl Into<String>) -> MsCoreError {
    MsCoreError::missing("indexed_mzml", reason)
}

fn io_err(source: std::io::Error) -> MsCoreError {
    MsCoreError::Io {
        path: PathBuf::from("<indexed_mzml>"),
        source,
    }
}

/// Streaming `Read + Seek`-backed reader for `<indexedmzML>` and unindexed `.mzML` files.
///
/// Peak memory stays bounded to the lightweight offset index plus a single decoded `<spectrum>`
/// or `<chromatogram>` record, enabling `500 MiB–2 GiB+` LC-MS runs to stream cleanly in low RAM.
#[derive(Debug)]
pub struct IndexedMzmlReader<R: Read + Seek> {
    reader: R,
    file_len: u64,
    indexed: bool,
    header: ParsedHeader,
    spectrum_entries: Vec<IndexEntry>,
    spectrum_lookup: HashMap<String, usize>,
    chromatogram_entries: Vec<IndexEntry>,
    chromatogram_lookup: HashMap<String, usize>,
}

impl IndexedMzmlReader<std::fs::File> {
    /// Open an `.mzML` / `<indexedmzML>` regular file from disk (refusing symlinks and non-regular
    /// files on Unix) and construct a streaming [`IndexedMzmlReader`].
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O errors, forbidden XML DTD/entity constructs, invalid UTF-8,
    /// or index/record counts exceeding security bounds.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MsCoreError> {
        let (file, _meta) = open_regular_file_nofollow(path.as_ref())?;
        Self::new(file)
    }
}

impl<R: Read + Seek> IndexedMzmlReader<R> {
    /// Construct a streaming [`IndexedMzmlReader`] from any `Read + Seek` source.
    ///
    /// Parses `<indexedmzML>` trailing `<indexListOffset>` and `<indexList>` when present;
    /// otherwise falls back transparently to a single bounded 64 KiB streaming scan.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O failures, XXE / DTD declarations, malformed `<indexList>`
    /// XML, or record counts exceeding [`MAX_SPECTRA_COUNT`] / [`MAX_CHROMATOGRAMS`].
    pub fn new(mut reader: R) -> Result<Self, MsCoreError> {
        let file_len = reader.seek(SeekFrom::End(0)).map_err(io_err)?;
        if file_len == 0 {
            return Err(idx_err("mzML input stream is empty"));
        }

        // 1. Parse bounded header preamble for <run> metadata and <referenceableParamGroup>s.
        let header = read_and_parse_header(&mut reader)?;

        // 2. Try native <indexedmzML> trailing <indexListOffset> + <indexList>.
        if let Some((spec_entries, chrom_entries)) =
            try_parse_trailing_index(&mut reader, file_len)?
        {
            let spectrum_lookup = build_lookup(&spec_entries);
            let chromatogram_lookup = build_lookup(&chrom_entries);
            return Ok(Self {
                reader,
                file_len,
                indexed: true,
                header,
                spectrum_entries: spec_entries,
                spectrum_lookup,
                chromatogram_entries: chrom_entries,
                chromatogram_lookup,
            });
        }

        // 3. Graceful fallback: bounded 64 KiB streaming offset scan for unindexed .mzML files.
        let (spec_entries, chrom_entries) = scan_unindexed_offsets(&mut reader, file_len)?;
        let spectrum_lookup = build_lookup(&spec_entries);
        let chromatogram_lookup = build_lookup(&chrom_entries);

        Ok(Self {
            reader,
            file_len,
            indexed: false,
            header,
            spectrum_entries: spec_entries,
            spectrum_lookup,
            chromatogram_entries: chrom_entries,
            chromatogram_lookup,
        })
    }

    /// `true` if offsets were loaded from a native `<indexedmzML>` `<indexList>`, `false` if
    /// built via bounded unindexed streaming scan fallback.
    #[must_use]
    pub const fn is_indexed(&self) -> bool {
        self.indexed
    }

    /// Run identifier extracted from `<run id="...">`.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.header.run_id
    }

    /// Acquisition timestamp extracted from `<run startTimeStamp="...">`, if present.
    #[must_use]
    pub fn start_time_stamp(&self) -> Option<&str> {
        self.header.start_time_stamp.as_deref()
    }

    /// Total number of indexed `<spectrum>` records.
    #[must_use]
    pub fn spectrum_count(&self) -> usize {
        self.spectrum_entries.len()
    }

    /// Total number of indexed `<chromatogram>` records.
    #[must_use]
    pub fn chromatogram_count(&self) -> usize {
        self.chromatogram_entries.len()
    }

    /// List all indexed `<spectrum>` identifiers in file order.
    #[must_use]
    pub fn list_spectrum_ids(&self) -> Vec<&str> {
        self.spectrum_entries
            .iter()
            .map(|e| e.id.as_str())
            .collect()
    }

    /// List all indexed `<chromatogram>` identifiers in file order.
    #[must_use]
    pub fn list_chromatogram_ids(&self) -> Vec<&str> {
        self.chromatogram_entries
            .iter()
            .map(|e| e.id.as_str())
            .collect()
    }

    /// Seek directly to the `<spectrum>` with identifier `id` and decode only that record.
    ///
    /// # Errors
    /// Returns [`MsCoreError::NotFound`] if `id` is absent, or a typed error on I/O, XML,
    /// decompression-limit, or array-decoding failures.
    pub fn read_spectrum_by_id(&mut self, id: &str) -> Result<MsSpectrum, MsCoreError> {
        let Some(&idx) = self.spectrum_lookup.get(id) else {
            return Err(MsCoreError::NotFound {
                kind: "spectrum",
                id: id.to_string(),
            });
        };
        self.read_spectrum_by_index(idx)
    }

    /// Seek directly to the `index`-th `<spectrum>` record and decode it.
    ///
    /// # Errors
    /// Returns [`MsCoreError::NotFound`] if `index >= self.spectrum_count()`, or a typed error if
    /// the record is malformed, oversized, or is a PDA absorption spectrum rather than an MS scan.
    pub fn read_spectrum_by_index(&mut self, index: usize) -> Result<MsSpectrum, MsCoreError> {
        let Some(entry) = self.spectrum_entries.get(index) else {
            return Err(MsCoreError::NotFound {
                kind: "spectrum",
                id: format!("index={index}"),
            });
        };
        let offset = entry.offset;
        let expected_id = entry.id.clone();
        let xml = read_xml_record_at(&mut self.reader, self.file_len, offset, "spectrum")?;
        match parse_single_spectrum_xml(&xml, &self.header.param_groups, None, false, false)? {
            Some(ParsedSpectrumRecord::Ms(mut spec)) => {
                if spec.id.is_empty() {
                    spec.id = expected_id;
                }
                Ok(spec)
            }
            Some(ParsedSpectrumRecord::Pda(_)) => Err(idx_err(format!(
                "spectrum {expected_id:?} is a PDA absorption spectrum (MS:1000806), not an MS spectrum"
            ))),
            None => Err(idx_err(format!(
                "failed to decode <spectrum> record for id {expected_id:?}"
            ))),
        }
    }

    /// Seek directly to the `<chromatogram>` with identifier `id` and decode only that record.
    ///
    /// # Errors
    /// Returns [`MsCoreError::NotFound`] if `id` is absent, or a typed error on I/O, XML,
    /// decompression-limit, or array-decoding failures.
    pub fn read_chromatogram_by_id(&mut self, id: &str) -> Result<ChromatogramTrace, MsCoreError> {
        let Some(&idx) = self.chromatogram_lookup.get(id) else {
            return Err(MsCoreError::NotFound {
                kind: "chromatogram",
                id: id.to_string(),
            });
        };
        let offset = self.chromatogram_entries[idx].offset;
        let xml = read_xml_record_at(&mut self.reader, self.file_len, offset, "chromatogram")?;
        parse_single_chromatogram_xml(&xml, &self.header.param_groups)
    }

    /// Lazily stream all MS spectra whose scan retention time falls in `[min_s, max_s]`
    /// (**seconds**), decoding only in-range spectra one at a time without holding the full run
    /// in RAM.
    pub fn stream_spectra_in_rt_range(&mut self, min_s: f64, max_s: f64) -> SpectrumRangeIter<'_, R> {
        if !(min_s.is_finite() && max_s.is_finite()) {
            return SpectrumRangeIter {
                reader: self,
                next_idx: 0,
                rt_bounds_min: None,
                pending_error: Some(idx_err(
                    "stream_spectra_in_rt_range requires finite min_s and max_s bounds",
                )),
            };
        }
        let lo_min = min_s.min(max_s) / 60.0;
        let hi_min = min_s.max(max_s) / 60.0;
        SpectrumRangeIter {
            reader: self,
            next_idx: 0,
            rt_bounds_min: Some((lo_min, hi_min)),
            pending_error: None,
        }
    }

    /// Stream spectrum-by-spectrum across all MS1 scans to extract an Extracted Ion Chromatogram
    /// (EIC) at `target_mz ± ppm_tol` (ppm) without holding all spectra in RAM.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on invalid parameters, I/O errors, or malformed/oversized records.
    pub fn extract_eic(
        &mut self,
        target_mz: f64,
        ppm_tol: f64,
    ) -> Result<ChromatogramTrace, MsCoreError> {
        self.extract_eic_with_tolerance(target_mz, EicTolerance::Ppm(ppm_tol))
    }

    /// Stream spectrum-by-spectrum across all MS1 scans to extract an EIC using either ppm or
    /// Dalton tolerance without holding all spectra in RAM.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on invalid parameters, I/O errors, or malformed/oversized records.
    pub fn extract_eic_with_tolerance(
        &mut self,
        target_mz: f64,
        tol: EicTolerance,
    ) -> Result<ChromatogramTrace, MsCoreError> {
        let tol_scalar = match tol {
            EicTolerance::Ppm(v) | EicTolerance::Da(v) => v,
        };
        if !target_mz.is_finite()
            || target_mz <= 0.0
            || !tol_scalar.is_finite()
            || tol_scalar < 0.0
        {
            return Err(idx_err(
                "extract_eic requires finite target_mz > 0 and finite tolerance >= 0",
            ));
        }

        let id = match tol {
            EicTolerance::Ppm(ppm) => format!("EIC {target_mz:.4} ± {ppm:.2} ppm"),
            EicTolerance::Da(da) => format!("EIC {target_mz:.4} ± {da:.4} Da"),
        };
        let half_da = tol.half_width_da(target_mz);

        let mut rt_min = Vec::new();
        let mut intensities = Vec::new();

        for i in 0..self.spectrum_entries.len() {
            let offset = self.spectrum_entries[i].offset;
            let xml = read_xml_record_at(&mut self.reader, self.file_len, offset, "spectrum")?;
            let Some(ParsedSpectrumRecord::Ms(spec)) =
                parse_single_spectrum_xml(&xml, &self.header.param_groups, None, true, false)?
            else {
                continue;
            };
            if !spec.retention_time_min.is_finite() {
                continue;
            }
            let mut sum = 0.0_f64;
            for (&mz, &inten) in spec.mz.iter().zip(&spec.intensities) {
                if mz.is_finite()
                    && inten.is_finite()
                    && inten > 0.0
                    && (mz - target_mz).abs() <= half_da
                {
                    sum += inten;
                }
            }
            rt_min.push(spec.retention_time_min);
            intensities.push(sum);
        }

        Ok(ChromatogramTrace::from_points(
            id,
            ChromatogramKind::Eic,
            rt_min,
            intensities,
            Some(target_mz),
        ))
    }

    /// Stream spectrum-by-spectrum to extract all 3D PDA / DAD absorption spectra (`MS:1000806`)
    /// into a compact [`PdaMatrix`], skipping non-PDA MS spectra without decoding their binaries.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O, XML, decoding, or matrix assembly errors.
    pub fn extract_pda_matrix(&mut self) -> Result<PdaMatrix, MsCoreError> {
        let mut scans = Vec::new();
        for i in 0..self.spectrum_entries.len() {
            let offset = self.spectrum_entries[i].offset;
            let xml = read_xml_record_at(&mut self.reader, self.file_len, offset, "spectrum")?;
            if let Some(ParsedSpectrumRecord::Pda(scan)) =
                parse_single_spectrum_xml(&xml, &self.header.param_groups, None, false, true)?
            {
                scans.push(scan);
            }
        }
        PdaMatrix::from_raw_scans(scans)
    }
}

/// Streaming iterator returned by [`IndexedMzmlReader::stream_spectra_in_rt_range`].
#[derive(Debug)]
pub struct SpectrumRangeIter<'a, R: Read + Seek> {
    reader: &'a mut IndexedMzmlReader<R>,
    next_idx: usize,
    rt_bounds_min: Option<(f64, f64)>,
    pending_error: Option<MsCoreError>,
}

impl<R: Read + Seek> Iterator for SpectrumRangeIter<'_, R> {
    type Item = Result<MsSpectrum, MsCoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(err) = self.pending_error.take() {
            return Some(Err(err));
        }
        let bounds = self.rt_bounds_min?;

        while self.next_idx < self.reader.spectrum_entries.len() {
            let idx = self.next_idx;
            self.next_idx += 1;
            let offset = self.reader.spectrum_entries[idx].offset;
            let expected_id = self.reader.spectrum_entries[idx].id.clone();

            let xml = match read_xml_record_at(
                &mut self.reader.reader,
                self.reader.file_len,
                offset,
                "spectrum",
            ) {
                Ok(x) => x,
                Err(e) => return Some(Err(e)),
            };

            match parse_single_spectrum_xml(
                &xml,
                &self.reader.header.param_groups,
                Some(bounds),
                false,
                false,
            ) {
                Ok(Some(ParsedSpectrumRecord::Ms(mut spec))) => {
                    if spec.id.is_empty() {
                        spec.id = expected_id;
                    }
                    return Some(Ok(spec));
                }
                Ok(Some(ParsedSpectrumRecord::Pda(_)) | None) => {}
                Err(e) => return Some(Err(e)),
            }
        }

        None
    }
}

fn build_lookup(entries: &[IndexEntry]) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        map.entry(entry.id.clone()).or_insert(idx);
    }
    map
}

fn read_and_parse_header<R: Read + Seek>(reader: &mut R) -> Result<ParsedHeader, MsCoreError> {
    reader.seek(SeekFrom::Start(0)).map_err(io_err)?;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];

    loop {
        let n = reader.read(&mut chunk).map_err(io_err)?;
        if n == 0 {
            break;
        }
        let prev_len = buf.len();
        if prev_len.saturating_add(n) > MAX_HEADER_PREAMBLE_BYTES {
            let take = MAX_HEADER_PREAMBLE_BYTES.saturating_sub(prev_len);
            buf.extend_from_slice(&chunk[..take]);
            break;
        }
        buf.extend_from_slice(&chunk[..n]);

        let search_from = prev_len.saturating_sub(64);
        if find_header_stop(&buf[search_from..]).is_some() {
            break;
        }
    }

    let stripped = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&buf);
    // Cut at last valid UTF-8 boundary if we truncated mid-character at MAX_HEADER_PREAMBLE_BYTES.
    let valid_text = match std::str::from_utf8(stripped) {
        Ok(s) => s,
        Err(e) => {
            if e.error_len().is_none() {
                std::str::from_utf8(&stripped[..e.valid_up_to()])
                    .map_err(|err| idx_err(format!("mzML header is not valid UTF-8: {err}")))?
            } else {
                return Err(idx_err(format!("mzML header is not valid UTF-8: {e}")));
            }
        }
    };

    parse_header_preamble(valid_text)
}

fn find_header_stop(slice: &[u8]) -> Option<usize> {
    for needle in [
        b"<spectrumList".as_slice(),
        b"<chromatogramList".as_slice(),
        b"<spectrum ".as_slice(),
        b"<spectrum\t".as_slice(),
        b"<spectrum\n".as_slice(),
        b"<chromatogram ".as_slice(),
    ] {
        if let Some(pos) = find_bytes(slice, needle) {
            return Some(pos);
        }
    }
    None
}

fn try_parse_trailing_index<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<Option<IndexTables>, MsCoreError> {
    let tail_start = file_len.saturating_sub(TAIL_SEARCH_BYTES);
    reader.seek(SeekFrom::Start(tail_start)).map_err(io_err)?;
    let mut tail_bytes = Vec::new();
    reader
        .by_ref()
        .take(TAIL_SEARCH_BYTES.saturating_add(1))
        .read_to_end(&mut tail_bytes)
        .map_err(io_err)?;

    let tail_str = String::from_utf8_lossy(&tail_bytes);
    let Some(index_list_offset) = extract_index_list_offset(&tail_str) else {
        return Ok(None);
    };
    if index_list_offset >= file_len {
        return Ok(None);
    }

    let remaining = file_len - index_list_offset;
    if remaining > MAX_INDEX_LIST_BYTES as u64 {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<indexedmzML:indexList>"),
            actual_bytes: remaining,
            max_bytes: MAX_INDEX_LIST_BYTES,
        });
    }

    reader
        .seek(SeekFrom::Start(index_list_offset))
        .map_err(io_err)?;
    let mut index_bytes = Vec::with_capacity(usize::try_from(remaining).unwrap_or(0));
    reader
        .by_ref()
        .take((MAX_INDEX_LIST_BYTES as u64).saturating_add(1))
        .read_to_end(&mut index_bytes)
        .map_err(io_err)?;
    if index_bytes.len() > MAX_INDEX_LIST_BYTES {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<indexedmzML:indexList>"),
            actual_bytes: index_bytes.len() as u64,
            max_bytes: MAX_INDEX_LIST_BYTES,
        });
    }

    let index_text = std::str::from_utf8(&index_bytes)
        .map_err(|e| idx_err(format!("indexList section is not valid UTF-8: {e}")))?;

    let parsed = parse_index_list_xml(index_text, file_len)?;
    Ok(parsed)
}

fn extract_index_list_offset(tail: &str) -> Option<u64> {
    // Locate `<indexListOffset>` or `<ns:indexListOffset>` case-sensitively per mzML XSD.
    let bytes = tail.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = tail[search..].find("indexListOffset") {
        let name_pos = search + rel;
        search = name_pos + "indexListOffset".len();

        // Walk back to '<', allowing an optional XML namespace prefix `ns:`.
        let mut lt = name_pos;
        while lt > 0 && bytes[lt - 1] != b'<' {
            let b = bytes[lt - 1];
            if !(b.is_ascii_alphanumeric() || b == b':' || b == b'_' || b == b'-') {
                break;
            }
            lt -= 1;
        }
        if lt == 0 || bytes[lt - 1] != b'<' {
            continue;
        }
        // Skip closing tags `</indexListOffset>`.
        if bytes[lt] == b'/' {
            continue;
        }
        let after_name = name_pos + "indexListOffset".len();
        let Some(gt_rel) = tail[after_name..].find('>') else {
            continue;
        };
        let content_start = after_name + gt_rel + 1;
        let Some(close_rel) = tail[content_start..].find("</") else {
            continue;
        };
        let raw_num = tail[content_start..content_start + close_rel].trim();
        if let Ok(offset) = raw_num.parse::<u64>() {
            return Some(offset);
        }
    }
    None
}

fn parse_index_list_xml(
    text: &str,
    file_len: u64,
) -> Result<Option<IndexTables>, MsCoreError> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut seen_index_list = false;
    let mut active_index: Option<String> = None;
    let mut active_offset_id: Option<String> = None;
    let mut active_offset_text = String::new();
    let mut spectra = Vec::new();
    let mut chromatograms = Vec::new();

    while pos < len {
        if bytes[pos] == b'<' {
            if text[pos..].starts_with("<!--") {
                let Some(end_rel) = text[pos + 4..].find("-->") else {
                    return Err(idx_err("unterminated XML comment in <indexList>"));
                };
                pos = pos + 4 + end_rel + 3;
            } else if text[pos..].starts_with("<![CDATA[") {
                let Some(end_rel) = text[pos + 9..].find("]]>") else {
                    return Err(idx_err("unterminated CDATA in <indexList>"));
                };
                pos = pos + 9 + end_rel + 3;
            } else if text[pos..].starts_with("<!") {
                return Err(idx_err(
                    "forbidden XML DTD / <!DOCTYPE / <!ENTITY declaration in <indexList>",
                ));
            } else if text[pos..].starts_with("<?") {
                let Some(end_rel) = text[pos + 2..].find("?>") else {
                    return Err(idx_err("unterminated XML PI in <indexList>"));
                };
                pos = pos + 2 + end_rel + 2;
            } else if text[pos..].starts_with("</") {
                pos += 2;
                let name = parse_xml_name(text, &mut pos)?;
                skip_ws(bytes, &mut pos);
                if pos >= len || bytes[pos] != b'>' {
                    return Err(idx_err(format!("malformed closing tag </{name}> in indexList")));
                }
                pos += 1;
                match local_name(name) {
                    "offset" => {
                        if let (Some(idx_kind), Some(id_ref)) =
                            (active_index.as_deref(), active_offset_id.take())
                        {
                            let raw = active_offset_text.trim();
                            let off = raw.parse::<u64>().map_err(|_| {
                                idx_err(format!("invalid byte offset {raw:?} for idRef {id_ref:?}"))
                            })?;
                            if off >= file_len {
                                return Err(idx_err(format!(
                                    "index offset {off} out of bounds for file length {file_len}"
                                )));
                            }
                            match idx_kind {
                                "spectrum" => {
                                    if spectra.len() >= MAX_SPECTRA_COUNT {
                                        return Err(idx_err(format!(
                                            "indexed spectrum count exceeds maximum ({MAX_SPECTRA_COUNT})"
                                        )));
                                    }
                                    spectra.push(IndexEntry {
                                        id: id_ref,
                                        offset: off,
                                    });
                                }
                                "chromatogram" => {
                                    if chromatograms.len() >= MAX_CHROMATOGRAMS {
                                        return Err(idx_err(format!(
                                            "indexed chromatogram count exceeds maximum ({MAX_CHROMATOGRAMS})"
                                        )));
                                    }
                                    chromatograms.push(IndexEntry {
                                        id: id_ref,
                                        offset: off,
                                    });
                                }
                                _ => {}
                            }
                        }
                        active_offset_text.clear();
                    }
                    "index" => {
                        active_index = None;
                    }
                    "indexList" => {
                        break;
                    }
                    _ => {}
                }
            } else {
                pos += 1;
                let raw_name = parse_xml_name(text, &mut pos)?;
                let mut attrs = Vec::new();
                let self_closing = parse_attributes(text, &mut pos, &mut attrs)?;
                match local_name(raw_name) {
                    "indexList" => {
                        seen_index_list = true;
                        if self_closing {
                            break;
                        }
                    }
                    "index" if !self_closing => {
                        active_index = find_attr(&attrs, "name").map(str::to_string);
                    }
                    "offset" if !self_closing => {
                        active_offset_id = find_attr(&attrs, "idRef").map(str::to_string);
                        active_offset_text.clear();
                    }
                    _ => {}
                }
            }
        } else {
            let next_lt = bytes[pos..]
                .iter()
                .position(|&b| b == b'<')
                .map_or(len, |rel| pos + rel);
            let chunk = &text[pos..next_lt];
            if active_offset_id.is_some() {
                if chunk.contains('&') {
                    active_offset_text.push_str(&unescape_xml(chunk)?);
                } else {
                    active_offset_text.push_str(chunk);
                }
            } else if chunk.contains('&') {
                let _ = unescape_xml(chunk)?;
            }
            pos = next_lt;
        }
    }

    if !seen_index_list {
        return Ok(None);
    }
    Ok(Some((spectra, chromatograms)))
}

fn scan_unindexed_offsets<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<(Vec<IndexEntry>, Vec<IndexEntry>), MsCoreError> {
    reader.seek(SeekFrom::Start(0)).map_err(io_err)?;

    let mut spectra = Vec::new();
    let mut chromatograms = Vec::new();
    let mut seen_mzml_root = false;
    let mut open_depth: usize = 0;

    let mut buf: Vec<u8> = Vec::with_capacity(STREAM_CHUNK_BYTES * 2);
    let mut buf_start_offset: u64 = 0;
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut eof = false;

    let mut in_comment = false;
    let mut in_cdata = false;

    loop {
        if !eof && buf.len() < STREAM_CHUNK_BYTES {
            let n = reader.read(&mut chunk).map_err(io_err)?;
            if n == 0 {
                eof = true;
            } else {
                buf.extend_from_slice(&chunk[..n]);
            }
        }

        let mut pos = 0usize;
        let mut need_more = false;

        while pos < buf.len() {
            if in_comment {
                if let Some(end_rel) = find_bytes(&buf[pos..], b"-->") {
                    pos = pos + end_rel + 3;
                    in_comment = false;
                    continue;
                }
                if eof {
                    return Err(idx_err("unterminated XML comment in unindexed mzML"));
                }
                // Keep last 2 bytes in case `-->` spans chunk boundary.
                pos = buf.len().saturating_sub(2);
                need_more = true;
                break;
            }

            if in_cdata {
                if let Some(end_rel) = find_bytes(&buf[pos..], b"]]>") {
                    pos = pos + end_rel + 3;
                    in_cdata = false;
                    continue;
                }
                if eof {
                    return Err(idx_err("unterminated CDATA section in unindexed mzML"));
                }
                pos = buf.len().saturating_sub(2);
                need_more = true;
                break;
            }

            let Some(lt_rel) = buf[pos..].iter().position(|&b| b == b'<') else {
                pos = buf.len();
                break;
            };
            pos += lt_rel;

            let rem = &buf[pos..];
            if rem.len() < 9 && !eof {
                need_more = true;
                break;
            }

            if rem.starts_with(b"<!--") {
                pos += 4;
                in_comment = true;
                continue;
            }
            if rem.starts_with(b"<![CDATA[") {
                pos += 9;
                in_cdata = true;
                continue;
            }
            if rem.starts_with(b"<!") {
                return Err(idx_err(
                    "forbidden XML DTD / <!DOCTYPE / <!ENTITY declaration (XXE protection)",
                ));
            }
            if rem.starts_with(b"<?") {
                if let Some(end_rel) = find_bytes(&rem[2..], b"?>") {
                    pos += 2 + end_rel + 2;
                    continue;
                }
                if eof {
                    return Err(idx_err("unterminated XML processing instruction"));
                }
                need_more = true;
                break;
            }
            if rem.starts_with(b"</") {
                if let Some(gt_rel) = rem.iter().position(|&b| b == b'>') {
                    open_depth = open_depth.saturating_sub(1);
                    pos += gt_rel + 1;
                    continue;
                }
                if eof {
                    return Err(idx_err("unterminated XML closing tag"));
                }
                need_more = true;
                break;
            }

            // Start tag `<name ...>`: find its closing `>` respecting quoted attribute values.
            match find_tag_end(rem) {
                Some(gt_rel) => {
                    let tag_bytes = &rem[..=gt_rel];
                    let self_closing = gt_rel >= 2 && rem[gt_rel - 1] == b'/';
                    if !self_closing {
                        open_depth += 1;
                    }
                    let tag_offset = buf_start_offset + pos as u64;
                    if tag_offset < file_len
                        && let Ok(tag_str) = std::str::from_utf8(tag_bytes)
                    {
                        let mut tpos = 1usize;
                        if let Ok(raw_name) = parse_xml_name(tag_str, &mut tpos) {
                            let lname = local_name(raw_name);
                            match lname {
                                "mzML" => {
                                    seen_mzml_root = true;
                                }
                                "spectrum" => {
                                    let mut attrs = Vec::new();
                                    let _ = parse_attributes(tag_str, &mut tpos, &mut attrs)?;
                                    if spectra.len() >= MAX_SPECTRA_COUNT {
                                        return Err(idx_err(format!(
                                            "spectrum count exceeds maximum ({MAX_SPECTRA_COUNT})"
                                        )));
                                    }
                                    let id = find_attr(&attrs, "id")
                                        .map_or_else(|| format!("spectrum_{}", spectra.len()), str::to_string);
                                    spectra.push(IndexEntry {
                                        id,
                                        offset: tag_offset,
                                    });
                                }
                                "chromatogram" => {
                                    let mut attrs = Vec::new();
                                    let _ = parse_attributes(tag_str, &mut tpos, &mut attrs)?;
                                    if chromatograms.len() >= MAX_CHROMATOGRAMS {
                                        return Err(idx_err(format!(
                                            "chromatogram count exceeds maximum ({MAX_CHROMATOGRAMS})"
                                        )));
                                    }
                                    let id = find_attr(&attrs, "id").map_or_else(
                                        || format!("chromatogram_{}", chromatograms.len()),
                                        str::to_string,
                                    );
                                    chromatograms.push(IndexEntry {
                                        id,
                                        offset: tag_offset,
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                    pos += gt_rel + 1;
                }
                None => {
                    if eof {
                        return Err(idx_err("unterminated XML start tag in unindexed mzML"));
                    }
                    need_more = true;
                    break;
                }
            }
        }

        if pos > 0 {
            buf.drain(..pos);
            buf_start_offset += pos as u64;
        }

        if buf.len() > MAX_UNINDEXED_CARRY_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml:unindexedTag>"),
                actual_bytes: buf.len() as u64,
                max_bytes: MAX_UNINDEXED_CARRY_BYTES,
            });
        }

        if eof && !need_more {
            break;
        }
        if eof && need_more {
            return Err(idx_err("truncated XML structure at end of unindexed mzML"));
        }
    }

    if !seen_mzml_root {
        return Err(idx_err("missing <mzML> root element"));
    }
    if open_depth != 0 {
        return Err(idx_err("truncated XML document: unclosed element(s) at EOF"));
    }

    Ok((spectra, chromatograms))
}

fn read_xml_record_at<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    offset: u64,
    expected_local_name: &str,
) -> Result<String, MsCoreError> {
    if offset >= file_len {
        return Err(idx_err(format!(
            "record offset {offset} out of bounds for file length {file_len}"
        )));
    }
    reader.seek(SeekFrom::Start(offset)).map_err(io_err)?;

    let mut raw: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut chunk = vec![0u8; 16 * 1024];

    let mut scan_pos = 0usize;
    let mut started = false;
    let mut depth = 0usize;
    let mut in_comment = false;
    let mut in_cdata = false;

    loop {
        let n = reader.read(&mut chunk).map_err(io_err)?;
        if n > 0 {
            if raw.len().saturating_add(n) > MAX_XML_RECORD_BYTES {
                let take = MAX_XML_RECORD_BYTES.saturating_sub(raw.len());
                raw.extend_from_slice(&chunk[..take]);
                // Try scanning what we have up to MAX_XML_RECORD_BYTES before rejecting.
            } else {
                raw.extend_from_slice(&chunk[..n]);
            }
        }

        let eof = n == 0;

        while scan_pos < raw.len() {
            if in_comment {
                if let Some(end_rel) = find_bytes(&raw[scan_pos..], b"-->") {
                    scan_pos += end_rel + 3;
                    in_comment = false;
                    continue;
                }
                break;
            }
            if in_cdata {
                if let Some(end_rel) = find_bytes(&raw[scan_pos..], b"]]>") {
                    scan_pos += end_rel + 3;
                    in_cdata = false;
                    continue;
                }
                break;
            }

            if !started {
                while scan_pos < raw.len() && raw[scan_pos].is_ascii_whitespace() {
                    scan_pos += 1;
                }
                if scan_pos >= raw.len() {
                    break;
                }
                if raw[scan_pos] != b'<' {
                    return Err(idx_err(format!(
                        "expected '<{expected_local_name}>' at byte offset {offset}"
                    )));
                }
            }

            let Some(lt_rel) = raw[scan_pos..].iter().position(|&b| b == b'<') else {
                scan_pos = raw.len();
                break;
            };
            scan_pos += lt_rel;
            let rem = &raw[scan_pos..];
            if rem.len() < 9 && !eof {
                break;
            }

            if rem.starts_with(b"<!--") {
                scan_pos += 4;
                in_comment = true;
                continue;
            }
            if rem.starts_with(b"<![CDATA[") {
                scan_pos += 9;
                in_cdata = true;
                continue;
            }
            if rem.starts_with(b"<!") {
                return Err(idx_err(
                    "forbidden XML DTD / <!DOCTYPE / <!ENTITY declaration inside record",
                ));
            }
            if rem.starts_with(b"<?") {
                if let Some(end_rel) = find_bytes(&rem[2..], b"?>") {
                    scan_pos += 2 + end_rel + 2;
                    continue;
                }
                break;
            }
            if rem.starts_with(b"</") {
                let Some(gt_rel) = rem.iter().position(|&b| b == b'>') else {
                    break;
                };
                scan_pos += gt_rel + 1;
                if depth == 0 {
                    return Err(idx_err(format!(
                        "unexpected closing tag in <{expected_local_name}> record at offset {offset}"
                    )));
                }
                depth -= 1;
                if depth == 0 {
                    let record_slice = &raw[..scan_pos];
                    let text = std::str::from_utf8(record_slice)
                        .map_err(|e| idx_err(format!("XML record is not valid UTF-8: {e}")))?;
                    return Ok(text.to_string());
                }
                continue;
            }

            // Opening or self-closing tag
            let Some(gt_rel) = find_tag_end(rem) else {
                break;
            };
            let self_closing = gt_rel >= 2 && rem[gt_rel - 1] == b'/';
            if !started {
                let tag_str = std::str::from_utf8(&rem[..=gt_rel])
                    .map_err(|e| idx_err(format!("XML start tag is not valid UTF-8: {e}")))?;
                let mut tpos = 1usize;
                let raw_name = parse_xml_name(tag_str, &mut tpos)?;
                if local_name(raw_name) != expected_local_name {
                    return Err(idx_err(format!(
                        "expected <{expected_local_name}> at offset {offset}, found <{raw_name}>"
                    )));
                }
                started = true;
            }
            scan_pos += gt_rel + 1;
            if !self_closing {
                depth += 1;
            } else if depth == 0 {
                let record_slice = &raw[..scan_pos];
                let text = std::str::from_utf8(record_slice)
                    .map_err(|e| idx_err(format!("XML record is not valid UTF-8: {e}")))?;
                return Ok(text.to_string());
            }
        }

        if raw.len() >= MAX_XML_RECORD_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from(format!("<mzml:{expected_local_name}>")),
                actual_bytes: raw.len() as u64,
                max_bytes: MAX_XML_RECORD_BYTES,
            });
        }
        if eof {
            return Err(idx_err(format!(
                "truncated <{expected_local_name}> record at byte offset {offset}"
            )));
        }
    }
}

fn find_tag_end(rem: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, &b) in rem.iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
