//! Pure-Rust, zero-C-dependency HUPO-PSI `.mzML` LC-MS / HRMS reader and analytics engine.
//!
//! Parses standard `.mzML` (and `<indexedmzML>`-wrapped) liquid chromatography–mass spectrometry
//! and high-resolution mass spectrometry runs without vendor DLLs or C XML libraries, enforcing
//! strict security and memory bounds:
//!
//! - Rejects `<!DOCTYPE`, `<!ENTITY`, internal DTD subsets, and non-predefined XML entities
//!   (immune to XXE and billion-laughs expansion attacks).
//! - Streams files with a hard [`MAX_MZML_BYTES`] (`128 MiB`) limit.
//! - Bounds every decoded `<binaryDataArray>` to [`MAX_DECOMPRESSED_ARRAY_BYTES`] (`64 MiB`) via
//!   `flate2::read::ZlibDecoder::take(MAX_DECOMPRESSED_ARRAY_BYTES + 1)` and caps cumulative
//!   decoded array bytes at [`MAX_TOTAL_DECODED_BYTES`].
//! - Caps in-memory spectrum count at [`MAX_SPECTRA`] (`20,000`), streaming/indexed spectrum count
//!   at [`MAX_SPECTRA_COUNT`] (`200,000`), single XML record size at [`MAX_XML_RECORD_BYTES`]
//!   (`64 MiB`), chromatogram count at [`MAX_CHROMATOGRAMS`], and XML nesting depth at
//!   [`MAX_XML_DEPTH`].

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

use crate::error::MsCoreError;
use crate::io_util::{read_file_bounded, sha256_hex};

/// Maximum raw `.mzML` file or buffer size accepted by the eager in-memory parser (`128 MiB`).
/// For larger `.mzML` runs (`500 MiB–2 GiB+`), use [`crate::indexed_mzml::IndexedMzmlReader`].
pub const MAX_MZML_BYTES: usize = 128 * 1024 * 1024;

/// Maximum decompressed byte length accepted for any single `<binaryDataArray>` (`64 MiB`).
pub const MAX_DECOMPRESSED_ARRAY_BYTES: usize = 64 * 1024 * 1024;

/// Compatibility alias for [`MAX_DECOMPRESSED_ARRAY_BYTES`] (`64 MiB`).
pub const MAX_ARRAY_BYTES: usize = MAX_DECOMPRESSED_ARRAY_BYTES;

/// Maximum cumulative decoded binary array bytes across an eager in-memory `.mzML` run (`512 MiB`).
pub const MAX_TOTAL_DECODED_BYTES: usize = 512 * 1024 * 1024;

/// Maximum number of `<spectrum>` elements accepted in an eager in-memory `.mzML` run (`20,000`).
pub const MAX_SPECTRA: usize = 20_000;

/// Maximum number of `<spectrum>` entries accepted by the streaming [`crate::indexed_mzml::IndexedMzmlReader`] (`200,000`).
pub const MAX_SPECTRA_COUNT: usize = 200_000;

/// Maximum byte length accepted for a single `<spectrum>` or `<chromatogram>` XML record during
/// streaming/indexed access (`64 MiB`).
pub const MAX_XML_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of `<chromatogram>` elements accepted in a single `.mzML` run (`1,024`).
pub const MAX_CHROMATOGRAMS: usize = 1_024;

/// Maximum XML element nesting depth accepted (`128`).
pub const MAX_XML_DEPTH: usize = 128;

/// Default minimum isotope envelope cosine similarity required for an HRMS match to pass.
pub const DEFAULT_MIN_ISOTOPE_COSINE: f64 = 0.90;

/// Maximum attributes allowed on a single XML start tag.
const MAX_ATTRS_PER_TAG: usize = 256;

/// Maximum `<referenceableParamGroup>` definitions accepted.
const MAX_PARAM_GROUPS: usize = 256;

/// Maximum `<cvParam>` entries accepted in a single `<referenceableParamGroup>`.
const MAX_PARAMS_PER_GROUP: usize = 256;

/// Maximum cumulative byte size of all stored `<referenceableParamGroup>` metadata (`256 KiB`).
pub const MAX_PARAM_GROUP_BYTES: usize = 256 * 1024;

/// Maximum cumulative `<cvParam>` expansions allowed via `<referenceableParamGroupRef>`
/// across an entire `.mzML` run (`1,000,000`), preventing adversarial fanout amplification.
pub const MAX_TOTAL_EXPANDED_PARAMS: usize = 1_000_000;

/// Maximum cumulative expanded byte footprint allowed via `<referenceableParamGroupRef>`
/// across an entire `.mzML` run (`16 MiB`), preventing single-param fanout CPU DoS.
pub const MAX_TOTAL_EXPANDED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum trimmed byte length accepted for any numeric CV parameter string.
const MAX_NUMERIC_CV_LEN: usize = 128;

/// Maximum number of decoded values allowed from a single MS-Numpress `<binaryDataArray>`
/// (`MAX_DECOMPRESSED_ARRAY_BYTES / 8` = `8,388,608` values = `64 MiB` as `Vec<f64>`).
pub const MAX_NUMPRESS_VALUES: usize = MAX_DECOMPRESSED_ARRAY_BYTES / std::mem::size_of::<f64>();

/// Maximum raw byte size accepted for a delimited chiral HPLC/SFC `.csv`/`.tsv` export (`32 MiB`).
pub const MAX_CHIRAL_CSV_BYTES: usize = 32 * 1024 * 1024;

/// Maximum retention-time data points accepted in a chiral `.csv`/`.tsv` export (`1,000,000`).
pub const MAX_CHIRAL_CSV_POINTS: usize = 1_000_000;

/// USP `<621>` / Ph. Eur. 2.2.46 half-height chromatographic resolution factor:
/// `R_s = 1.18 * (t_R2 - t_R1) / (w_{0.5,1} + w_{0.5,2})`.
pub const USP_RESOLUTION_FWHM_FACTOR: f64 = 1.18;

// HUPO-PSI Mass Spectrometry Controlled Vocabulary (MS) and Unit Ontology (UO) accessions.
const CV_SCAN_START_TIME: &str = "MS:1000016";
const CV_CENTROID_SPECTRUM: &str = "MS:1000127";
const CV_PROFILE_SPECTRUM: &str = "MS:1000128";
const CV_NEGATIVE_SCAN: &str = "MS:1000129";
const CV_POSITIVE_SCAN: &str = "MS:1000130";
const CV_TIC_CHROMATOGRAM: &str = "MS:1000235";
const CV_TOTAL_ION_CURRENT: &str = "MS:1000285";
const CV_BASE_PEAK_MZ: &str = "MS:1000504";
const CV_BASE_PEAK_INTENSITY: &str = "MS:1000505";
const CV_MS_LEVEL: &str = "MS:1000511";
const CV_MZ_ARRAY: &str = "MS:1000514";
const CV_INTENSITY_ARRAY: &str = "MS:1000515";
const CV_FLOAT_32: &str = "MS:1000521";
const CV_FLOAT_64: &str = "MS:1000523";
const CV_ZLIB_COMPRESSION: &str = "MS:1000574";
const CV_NO_COMPRESSION: &str = "MS:1000576";
const CV_TIME_ARRAY: &str = "MS:1000595";
const CV_WAVELENGTH_ARRAY: &str = "MS:1000617";
const CV_HIGHEST_WAVELENGTH: &str = "MS:1000618";
const CV_LOWEST_WAVELENGTH: &str = "MS:1000619";
const CV_SIC_CHROMATOGRAM: &str = "MS:1000627";
const CV_BPC_CHROMATOGRAM: &str = "MS:1000628";
const CV_SELECTED_ION_MZ: &str = "MS:1000744";
const CV_EMR_SPECTRUM_OR_CHROM: &str = "MS:1000804";
const CV_ABSORPTION_SPECTRUM: &str = "MS:1000806";
const CV_EMR_CHROMATOGRAM: &str = "MS:1000811";
const CV_ABSORPTION_CHROMATOGRAM: &str = "MS:1000812";
const CV_ELSD_CHROMATOGRAM: &str = "MS:1000813";
const CV_NUMPRESS_LINEAR: &str = "MS:1002312";
const CV_NUMPRESS_PIC: &str = "MS:1002313";
const CV_NUMPRESS_SLOF: &str = "MS:1002314";
const CV_NUMPRESS_LINEAR_ZLIB: &str = "MS:1002746";
const CV_NUMPRESS_PIC_ZLIB: &str = "MS:1002747";
const CV_NUMPRESS_SLOF_ZLIB: &str = "MS:1002748";

const UO_METER: &str = "UO:0000008";
const UO_SECOND: &str = "UO:0000010";
const UO_MICROMETER: &str = "UO:0000017";
const UO_NANOMETER: &str = "UO:0000018";
const UO_MILLISECOND: &str = "UO:0000028";
const UO_MINUTE: &str = "UO:0000031";
const UO_HOUR: &str = "UO:0000032";

/// Ionization scan polarity (`MS:1000130` positive / `MS:1000129` negative).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Polarity {
    /// Polarity was not declared in the spectrum metadata.
    #[default]
    Unknown,
    /// Positive-ion scan (`MS:1000130`).
    Positive,
    /// Negative-ion scan (`MS:1000129`).
    Negative,
}

/// Mass spectrum data representation (`MS:1000127` centroid / `MS:1000128` profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SpectrumRepresentation {
    /// Representation was not declared in the spectrum metadata.
    #[default]
    Unknown,
    /// Centroided peak list (`MS:1000127`).
    Centroid,
    /// Continuous profile spectrum (`MS:1000128`).
    Profile,
}

/// Semantic kind of a 1D LC-MS / LC-UV / ELSD chromatogram trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChromatogramKind {
    /// Total Ion Current chromatogram (`MS:1000235`).
    Tic,
    /// Base Peak Chromatogram (`MS:1000628`).
    Bpc,
    /// Extracted Ion Chromatogram (computed via [`MzmlRun::extract_eic`]).
    Eic,
    /// Selected Ion Current chromatogram (`MS:1000627`).
    Sic,
    /// UV-DAD / PDA electromagnetic radiation or absorption chromatogram
    /// (`MS:1000804`, `MS:1000811`, `MS:1000812`).
    UvAbsorbance,
    /// Evaporative Light Scattering Detector (ELSD) / Charged Aerosol Detector (CAD) trace
    /// (`MS:1000813`).
    Elsd,
    /// Any other chromatogram trace.
    #[default]
    Other,
}

/// Mass-to-charge tolerance specification for Extracted Ion Chromatogram (EIC) extraction.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum EicTolerance {
    /// Relative tolerance in parts per million (`± target_mz * ppm * 1e-6`).
    Ppm(f64),
    /// Absolute tolerance in Daltons (`± da`).
    Da(f64),
}

impl EicTolerance {
    /// Half-width in Daltons around `target_mz`.
    #[must_use]
    pub fn half_width_da(self, target_mz: f64) -> f64 {
        let half = match self {
            Self::Ppm(ppm) => target_mz.abs() * ppm.abs() * 1e-6,
            Self::Da(da) => da.abs(),
        };
        if half.is_finite() { half } else { 0.0 }
    }
}

/// Integrated chromatographic elution peak summary around a trace apex.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromatogramPeak {
    /// Peak start retention time in minutes.
    pub rt_start_min: f64,
    /// Peak end retention time in minutes.
    pub rt_end_min: f64,
    /// Apex retention time in minutes.
    pub apex_rt_min: f64,
    /// Peak apex intensity.
    pub apex_intensity: f64,
    /// Trapezoidal peak area (`intensity · min`) between `rt_start_min` and `rt_end_min`.
    pub area: f64,
    /// Full width at half maximum in minutes, when both half-maximum crossings lie within the trace.
    pub fwhm_min: Option<f64>,
}

/// A 1D retention-time chromatogram trace (TIC, BPC, EIC, UV-DAD, ELSD, or parsed `<chromatogram>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromatogramTrace {
    /// Chromatogram identifier (e.g. `"TIC"`, `"BPC"`, `"UV 254 nm"`, or `<chromatogram id="...">`).
    pub id: String,
    /// Semantic chromatogram kind.
    pub kind: ChromatogramKind,
    /// Retention time axis in **minutes**.
    pub rt_min: Vec<f64>,
    /// Signal intensities aligned 1:1 with `rt_min`.
    pub intensities: Vec<f64>,
    /// Target `m/z` for an EIC/SIC trace (`None` for TIC/BPC/UV/ELSD).
    pub target_mz: Option<f64>,
    /// Detection wavelength in **nanometers** for a UV-DAD/PDA trace (`MS:1000618` / `MS:1000619`
    /// or parsed from `id` strings such as `"UV 254 nm"`).
    #[serde(default)]
    pub wavelength_nm: Option<f64>,
    /// Retention time (minutes) of the maximum positive intensity point (`None` if empty or all zero).
    pub apex_rt_min: Option<f64>,
    /// Maximum positive intensity value (`None` if empty or all zero).
    pub apex_intensity: Option<f64>,
    /// Trapezoidal integral (`∫ intensity d(rt_min)`) over the full trace in `intensity · min`.
    pub total_area: f64,
}

impl ChromatogramTrace {
    /// Construct a [`ChromatogramTrace`] from retention time (minutes) and intensity vectors,
    /// sorting by ascending retention time if needed and computing apex & trapezoidal area.
    #[must_use]
    pub fn from_points(
        id: impl Into<String>,
        kind: ChromatogramKind,
        mut rt_min: Vec<f64>,
        mut intensities: Vec<f64>,
        target_mz: Option<f64>,
    ) -> Self {
        let len = rt_min.len().min(intensities.len());
        rt_min.truncate(len);
        intensities.truncate(len);

        if !rt_min.windows(2).all(|w| w[0] <= w[1]) {
            let mut order: Vec<usize> = (0..len).collect();
            order.sort_by(|&a, &b| rt_min[a].total_cmp(&rt_min[b]));
            rt_min = order.iter().map(|&i| rt_min[i]).collect();
            intensities = order.iter().map(|&i| intensities[i]).collect();
        }

        let mut apex_rt_min = None;
        let mut apex_intensity = None;
        let mut best_y = 0.0_f64;
        for (&rt, &y) in rt_min.iter().zip(&intensities) {
            if rt.is_finite() && y.is_finite() && y > best_y {
                best_y = y;
                apex_rt_min = Some(rt);
                apex_intensity = Some(y);
            }
        }

        let total_area = trapezoidal_area(&rt_min, &intensities);

        Self {
            id: id.into(),
            kind,
            rt_min,
            intensities,
            target_mz,
            wavelength_nm: None,
            apex_rt_min,
            apex_intensity,
            total_area,
        }
    }

    /// Attach a UV-DAD/PDA detection wavelength in nanometers (ignoring non-finite or non-positive values).
    #[must_use]
    pub fn with_wavelength_nm(mut self, wavelength_nm: Option<f64>) -> Self {
        self.wavelength_nm = wavelength_nm.filter(|w| w.is_finite() && *w > 0.0);
        self
    }

    /// Deterministically detect and integrate all baseline-subtracted chromatographic peaks
    /// with area-% purity normalization.
    #[must_use]
    pub fn integrate_peaks(&self, config: &PeakIntegrationConfig) -> Vec<IntegratedChromatogramPeak> {
        integrate_chromatogram_peaks(self, config)
    }

    /// Number of retention-time points in this trace.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rt_min.len()
    }

    /// `true` if this trace has no retention-time points.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rt_min.is_empty()
    }

    /// Trapezoidal peak integration (`intensity · min`) over `[rt_start_min, rt_end_min]`
    /// with exact linear interpolation at window boundaries.
    #[must_use]
    pub fn integrate_window(&self, rt_start_min: f64, rt_end_min: f64) -> f64 {
        let n = self.rt_min.len().min(self.intensities.len());
        if !rt_start_min.is_finite() || !rt_end_min.is_finite() || n < 2 {
            return 0.0;
        }
        let (lo, hi) = if rt_start_min <= rt_end_min {
            (rt_start_min, rt_end_min)
        } else {
            (rt_end_min, rt_start_min)
        };
        if hi <= lo {
            return 0.0;
        }

        let mut area = 0.0;
        for i in 0..n - 1 {
            let t0 = self.rt_min[i];
            let t1 = self.rt_min[i + 1];
            let y0 = self.intensities[i];
            let y1 = self.intensities[i + 1];
            if !(t0.is_finite() && t1.is_finite() && y0.is_finite() && y1.is_finite()) || t1 <= t0 {
                continue;
            }
            let a = t0.max(lo);
            let b = t1.min(hi);
            if b <= a {
                continue;
            }
            let dt = t1 - t0;
            let ya = y0 + (y1 - y0) * ((a - t0) / dt);
            let yb = y0 + (y1 - y0) * ((b - t0) / dt);
            area += 0.5 * (ya + yb) * (b - a);
        }
        area
    }

    /// Return `(apex_rt_min, apex_intensity)` for the strongest positive point within
    /// `[rt_start_min, rt_end_min]`.
    #[must_use]
    pub fn apex_in_window(&self, rt_start_min: f64, rt_end_min: f64) -> Option<(f64, f64)> {
        if !rt_start_min.is_finite() || !rt_end_min.is_finite() {
            return None;
        }
        let (lo, hi) = if rt_start_min <= rt_end_min {
            (rt_start_min, rt_end_min)
        } else {
            (rt_end_min, rt_start_min)
        };
        let mut best: Option<(f64, f64)> = None;
        for (&rt, &y) in self.rt_min.iter().zip(&self.intensities) {
            if rt >= lo && rt <= hi && y.is_finite() && y > best.map_or(0.0, |b| b.1) {
                best = Some((rt, y));
            }
        }
        best
    }

    /// Estimate Full Width at Half Maximum (FWHM) in minutes around the primary apex.
    #[must_use]
    pub fn fwhm_min(&self) -> Option<f64> {
        let n = self.rt_min.len().min(self.intensities.len());
        let (apex_idx, apex_y) = self.apex_index()?;
        let half = 0.5 * apex_y;

        let mut left_rt = None;
        let mut i = apex_idx;
        while i > 0 {
            let y_prev = self.intensities[i - 1];
            let y_curr = self.intensities[i];
            if y_prev <= half && y_curr >= half {
                let dy = y_curr - y_prev;
                let frac = if dy > 0.0 { (half - y_prev) / dy } else { 0.0 };
                left_rt = Some(self.rt_min[i - 1] + frac * (self.rt_min[i] - self.rt_min[i - 1]));
                break;
            }
            i -= 1;
        }

        let mut right_rt = None;
        let mut j = apex_idx;
        while j + 1 < n {
            let y_curr = self.intensities[j];
            let y_next = self.intensities[j + 1];
            if y_curr >= half && y_next <= half {
                let dy = y_curr - y_next;
                let frac = if dy > 0.0 { (y_curr - half) / dy } else { 0.0 };
                right_rt = Some(self.rt_min[j] + frac * (self.rt_min[j + 1] - self.rt_min[j]));
                break;
            }
            j += 1;
        }

        match (left_rt, right_rt) {
            (Some(l), Some(r))
                if l.is_finite() && r.is_finite() && r >= l && (r - l).is_finite() =>
            {
                Some(r - l)
            }
            _ => None,
        }
    }

    /// Detect and integrate the primary chromatographic peak surrounding the trace apex.
    #[must_use]
    pub fn main_peak(&self) -> Option<ChromatogramPeak> {
        let n = self.rt_min.len().min(self.intensities.len());
        let (apex_idx, apex_y) = self.apex_index()?;
        let threshold = 0.01 * apex_y;

        let mut left = apex_idx;
        while left > 0 {
            if self.intensities[left] <= threshold {
                break;
            }
            if self.intensities[left - 1] > self.intensities[left] {
                break;
            }
            left -= 1;
        }

        let mut right = apex_idx;
        while right + 1 < n {
            if self.intensities[right] <= threshold {
                break;
            }
            if self.intensities[right + 1] > self.intensities[right] {
                break;
            }
            right += 1;
        }

        let rt_start_min = self.rt_min[left];
        let rt_end_min = self.rt_min[right];
        let area = self.integrate_window(rt_start_min, rt_end_min);
        Some(ChromatogramPeak {
            rt_start_min,
            rt_end_min,
            apex_rt_min: self.rt_min[apex_idx],
            apex_intensity: apex_y,
            area,
            fwhm_min: self.fwhm_min(),
        })
    }

    fn apex_index(&self) -> Option<(usize, f64)> {
        let n = self.rt_min.len().min(self.intensities.len());
        let mut best_idx = None;
        let mut best_y = 0.0_f64;
        for i in 0..n {
            let rt = self.rt_min[i];
            let y = self.intensities[i];
            if rt.is_finite() && y.is_finite() && y > best_y {
                best_y = y;
                best_idx = Some(i);
            }
        }
        best_idx.map(|idx| (idx, best_y))
    }
}

fn trapezoidal_area(rt_min: &[f64], intensities: &[f64]) -> f64 {
    if rt_min.len() < 2 || intensities.len() < 2 {
        return 0.0;
    }
    let n = rt_min.len().min(intensities.len());
    let mut area = 0.0;
    for i in 0..n - 1 {
        let dt = rt_min[i + 1] - rt_min[i];
        let y0 = intensities[i];
        let y1 = intensities[i + 1];
        if dt.is_finite() && dt > 0.0 && y0.is_finite() && y1.is_finite() {
            area += 0.5 * (y0 + y1) * dt;
        }
    }
    area
}

/// A single mass spectrum (`<spectrum>`) decoded from an `.mzML` run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MsSpectrum {
    /// Native spectrum identifier (`id` attribute, e.g. `"scan=1"`).
    pub id: String,
    /// Zero-based spectrum index (`index` attribute, or sequential order when omitted).
    pub index: usize,
    /// MS level (`MS:1000511`; defaults to `1` when omitted).
    pub ms_level: u8,
    /// Scan retention time in **minutes** (from `MS:1000016`, normalized from s/min/ms/h).
    pub retention_time_min: f64,
    /// Scan polarity (`MS:1000130` positive / `MS:1000129` negative).
    pub polarity: Polarity,
    /// Spectrum representation (`MS:1000127` centroid / `MS:1000128` profile).
    pub representation: SpectrumRepresentation,
    /// Total ion current (`MS:1000285`, or computed from decoded intensities when absent).
    pub tic: f64,
    /// Base peak `m/z` (`MS:1000504`, or computed from decoded peaks when absent).
    pub base_peak_mz: Option<f64>,
    /// Base peak intensity (`MS:1000505`, or computed from decoded peaks when absent).
    pub base_peak_intensity: Option<f64>,
    /// Selected precursor ion `m/z` (`MS:1000744`) for MS2+ scans, if present.
    pub precursor_mz: Option<f64>,
    /// Mass-to-charge ratio (`m/z`) array (`MS:1000514`), aligned 1:1 with `intensities`.
    pub mz: Vec<f64>,
    /// Intensity array (`MS:1000515`), aligned 1:1 with `mz`.
    pub intensities: Vec<f64>,
}

impl MsSpectrum {
    /// Return `(base_peak_mz, base_peak_intensity)` when available.
    #[must_use]
    pub fn base_peak(&self) -> Option<(f64, f64)> {
        self.base_peak_mz.zip(self.base_peak_intensity)
    }

    /// Match a theoretical HRMS isotope envelope against this spectrum within `±tol_ppm`.
    #[must_use]
    pub fn match_isotope_envelope(
        &self,
        theoretical_peaks: &[(f64, f64)],
        tol_ppm: f64,
    ) -> HrmsMatchReport {
        match_hrms_isotope_envelope(self, theoretical_peaks, tol_ppm)
    }
}

/// Per-isotopologue matching detail inside an [`HrmsMatchReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IsotopePeakMatch {
    /// Expected theoretical `m/z`.
    pub theoretical_mz: f64,
    /// Expected theoretical relative abundance.
    pub theoretical_intensity: f64,
    /// Observed `m/z` matched within tolerance, if found.
    pub observed_mz: Option<f64>,
    /// Observed signal intensity (`0.0` when unmatched).
    pub observed_intensity: f64,
    /// Signed mass error in ppm: `(observed_mz - theoretical_mz) / theoretical_mz * 1e6`.
    pub mass_error_ppm: Option<f64>,
    /// Signed mass error in milliDaltons (`(observed_mz - theoretical_mz) * 1000.0`).
    pub mass_error_mda: Option<f64>,
}

/// High-resolution MS (HRMS) isotope envelope match result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HrmsMatchReport {
    /// Matching mass tolerance in ppm.
    pub tolerance_ppm: f64,
    /// Signed mass error in ppm of the monoisotopic (first) theoretical peak, if matched.
    pub monoisotopic_error_ppm: Option<f64>,
    /// Intensity-weighted mean absolute mass error in ppm across matched peaks.
    pub mean_abs_error_ppm: Option<f64>,
    /// Maximum absolute mass error in ppm across matched peaks.
    pub max_abs_error_ppm: Option<f64>,
    /// Cosine similarity in `[0.0, 1.0]` between theoretical and observed isotope ratios.
    pub isotope_cosine: f64,
    /// Number of theoretical isotope peaks matched within `±tolerance_ppm`.
    pub matched_peaks: usize,
    /// Total number of theoretical isotope peaks evaluated.
    pub total_peaks: usize,
    /// Per-peak match records aligned 1:1 with `theoretical_peaks`.
    pub peak_matches: Vec<IsotopePeakMatch>,
    /// Overall HRMS confirmation verdict (`true` = pass, `false` = fail).
    pub passed: bool,
    /// Human-readable verdict summary.
    pub summary: String,
}

/// Match a theoretical HRMS isotope envelope (`(m/z, relative_intensity)` pairs such as
/// `M`, `M+1`, `M+2`) against an observed [`MsSpectrum`] within `±tol_ppm`.
///
/// Computes per-peak signed mass errors in **ppm**, intensity-weighted mean and max absolute
/// mass errors, the scale-invariant **cosine similarity** of the theoretical vs. observed
/// isotope intensity vectors, and an overall pass/fail verdict.
#[must_use]
pub fn match_hrms_isotope_envelope(
    spectrum: &MsSpectrum,
    theoretical_peaks: &[(f64, f64)],
    tol_ppm: f64,
) -> HrmsMatchReport {
    if theoretical_peaks.is_empty() || !tol_ppm.is_finite() || tol_ppm <= 0.0 {
        return HrmsMatchReport {
            tolerance_ppm: tol_ppm,
            monoisotopic_error_ppm: None,
            mean_abs_error_ppm: None,
            max_abs_error_ppm: None,
            isotope_cosine: 0.0,
            matched_peaks: 0,
            total_peaks: theoretical_peaks.len(),
            peak_matches: Vec::new(),
            passed: false,
            summary: "invalid or empty theoretical isotope envelope / tolerance".to_string(),
        };
    }

    let mut peak_matches = Vec::with_capacity(theoretical_peaks.len());
    let mut weighted_err_sum = 0.0_f64;
    let mut err_weight_sum = 0.0_f64;
    let mut unweighted_err_sum = 0.0_f64;
    let mut max_abs_err: Option<f64> = None;
    let mut matched_peaks = 0usize;

    let mut max_theo_intensity = 0.0_f64;
    let mut strongest_theo_idx = 0usize;
    for (idx, &(_, ti)) in theoretical_peaks.iter().enumerate() {
        if ti.is_finite() && ti > max_theo_intensity {
            max_theo_intensity = ti;
            strongest_theo_idx = idx;
        }
    }

    for &(theo_mz, raw_theo_inten) in theoretical_peaks {
        let theo_inten = if raw_theo_inten.is_finite() && raw_theo_inten > 0.0 {
            raw_theo_inten
        } else {
            0.0
        };

        let mut best_match: Option<(f64, f64, f64, f64, f64)> = None; // (obs_mz, obs_inten, abs_diff_da, err_ppm, err_mda)
        if theo_mz.is_finite() && theo_mz > 0.0 {
            let half_da = theo_mz * (tol_ppm * 1e-6);
            if half_da.is_finite() && half_da >= 0.0 {
                for (&obs_mz, &obs_inten) in spectrum.mz.iter().zip(&spectrum.intensities) {
                    if !obs_mz.is_finite() || !obs_inten.is_finite() || obs_inten <= 0.0 {
                        continue;
                    }
                    let diff = (obs_mz - theo_mz).abs();
                    if diff <= half_da {
                        let err_ppm = (obs_mz - theo_mz) / theo_mz * 1e6;
                        let err_mda = (obs_mz - theo_mz) * 1e3;
                        if !(err_ppm.is_finite() && err_mda.is_finite()) {
                            continue;
                        }
                        let replace = match best_match {
                            None => true,
                            Some((_, best_inten, best_diff, _, _)) => {
                                obs_inten > best_inten
                                    || (obs_inten == best_inten && diff < best_diff)
                            }
                        };
                        if replace {
                            best_match = Some((obs_mz, obs_inten, diff, err_ppm, err_mda));
                        }
                    }
                }
            }
        }

        if let Some((obs_mz, obs_inten, _, err_ppm, err_mda)) = best_match {
            let abs_ppm = err_ppm.abs();
            let t_weight = if max_theo_intensity > 0.0 {
                theo_inten / max_theo_intensity
            } else {
                0.0
            };
            matched_peaks += 1;
            weighted_err_sum += abs_ppm * t_weight;
            err_weight_sum += t_weight;
            unweighted_err_sum += abs_ppm;
            max_abs_err = Some(max_abs_err.map_or(abs_ppm, |m| m.max(abs_ppm)));

            peak_matches.push(IsotopePeakMatch {
                theoretical_mz: theo_mz,
                theoretical_intensity: theo_inten,
                observed_mz: Some(obs_mz),
                observed_intensity: obs_inten,
                mass_error_ppm: Some(err_ppm),
                mass_error_mda: Some(err_mda),
            });
        } else {
            peak_matches.push(IsotopePeakMatch {
                theoretical_mz: theo_mz,
                theoretical_intensity: theo_inten,
                observed_mz: None,
                observed_intensity: 0.0,
                mass_error_ppm: None,
                mass_error_mda: None,
            });
        }
    }

    let max_obs_intensity = peak_matches
        .iter()
        .map(|m| m.observed_intensity)
        .filter(|v| v.is_finite() && *v > 0.0)
        .fold(0.0_f64, f64::max);

    let isotope_cosine = if max_theo_intensity > 0.0 && max_obs_intensity > 0.0 {
        let mut dot = 0.0_f64;
        let mut norm_t_sq = 0.0_f64;
        let mut norm_o_sq = 0.0_f64;
        for m in &peak_matches {
            let t = m.theoretical_intensity / max_theo_intensity;
            let o = m.observed_intensity / max_obs_intensity;
            dot += t * o;
            norm_t_sq += t * t;
            norm_o_sq += o * o;
        }
        if norm_t_sq > 0.0 && norm_o_sq > 0.0 {
            let cos = dot / (norm_t_sq.sqrt() * norm_o_sq.sqrt());
            if cos.is_finite() {
                cos.clamp(0.0, 1.0)
            } else {
                0.0
            }
        } else {
            0.0
        }
    } else {
        0.0
    };

    let monoisotopic_error_ppm = peak_matches.first().and_then(|m| m.mass_error_ppm);
    let mean_abs_error_ppm = if matched_peaks == 0 {
        None
    } else if err_weight_sum > 0.0 {
        let mean = weighted_err_sum / err_weight_sum;
        mean.is_finite().then_some(mean)
    } else {
        let mean = unweighted_err_sum / matched_peaks as f64;
        mean.is_finite().then_some(mean)
    };

    let strongest_matched = peak_matches
        .get(strongest_theo_idx)
        .is_some_and(|m| m.observed_mz.is_some());
    let mono_required_and_matched = peak_matches.first().is_some_and(|m| {
        m.observed_mz.is_some()
            || (max_theo_intensity > 0.0 && m.theoretical_intensity < 0.01 * max_theo_intensity)
    });

    let passed = if theoretical_peaks.len() == 1 {
        matched_peaks == 1
    } else {
        strongest_matched
            && mono_required_and_matched
            && matched_peaks >= 2
            && isotope_cosine >= DEFAULT_MIN_ISOTOPE_COSINE
    };

    let summary = if passed {
        format!(
            "PASS: matched {matched_peaks}/{} isotope peaks within ±{tol_ppm:.2} ppm (mean |Δm| = {:.3} ppm, cosine = {:.4})",
            theoretical_peaks.len(),
            mean_abs_error_ppm.unwrap_or(0.0),
            isotope_cosine
        )
    } else if matched_peaks == 0 {
        format!(
            "FAIL: 0/{} theoretical peaks matched within ±{tol_ppm:.2} ppm",
            theoretical_peaks.len()
        )
    } else {
        format!(
            "FAIL: matched {matched_peaks}/{} peaks within ±{tol_ppm:.2} ppm, isotope cosine = {:.4} (threshold {:.2})",
            theoretical_peaks.len(),
            isotope_cosine,
            DEFAULT_MIN_ISOTOPE_COSINE
        )
    };

    HrmsMatchReport {
        tolerance_ppm: tol_ppm,
        monoisotopic_error_ppm,
        mean_abs_error_ppm,
        max_abs_error_ppm: max_abs_err,
        isotope_cosine,
        matched_peaks,
        total_peaks: theoretical_peaks.len(),
        peak_matches,
        passed,
        summary,
    }
}

/// Parsed HUPO-PSI `.mzML` LC-MS / HRMS run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MzmlRun {
    /// Run identifier from `<run id="...">`.
    pub run_id: String,
    /// Optional ISO-8601 acquisition timestamp from `<run startTimeStamp="...">`.
    pub start_time_stamp: Option<String>,
    /// All parsed mass spectra (`<spectrum>`), in file order.
    pub spectra: Vec<MsSpectrum>,
    /// All `<chromatogram>` traces parsed directly from `<chromatogramList>`.
    pub chromatograms: Vec<ChromatogramTrace>,
    /// Total Ion Current (TIC) chromatogram — parsed from `<chromatogramList>` when present,
    /// otherwise cleanly synthesized from MS1 scans.
    pub tic: ChromatogramTrace,
    /// Base Peak Chromatogram (BPC) — parsed from `<chromatogramList>` when present,
    /// otherwise cleanly synthesized from MS1 scans.
    pub bpc: ChromatogramTrace,
    /// `true` if `tic` was synthesized from MS1 scans rather than read from `<chromatogramList>`.
    pub tic_synthesized: bool,
    /// `true` if `bpc` was synthesized from MS1 scans rather than read from `<chromatogramList>`.
    pub bpc_synthesized: bool,
    /// Lower-case hex SHA-256 of the raw `.mzML` input bytes.
    pub sha256: String,
}

impl MzmlRun {
    /// Stream-read and parse an `.mzML` file from disk with a strict [`MAX_MZML_BYTES`] bound.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O failures, files exceeding [`MAX_MZML_BYTES`],
    /// XXE / `<!DOCTYPE` / `<!ENTITY` payloads, malformed XML/base64/zlib, or decoded arrays
    /// exceeding [`MAX_ARRAY_BYTES`] / [`MAX_SPECTRA`].
    pub fn read(path: impl AsRef<Path>) -> Result<Self, MsCoreError> {
        let bytes = read_file_bounded(path.as_ref(), MAX_MZML_BYTES)?;
        Self::parse_bytes(&bytes)
    }

    /// Parse an `.mzML` document from an in-memory byte slice.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if input exceeds [`MAX_MZML_BYTES`], contains forbidden XML
    /// DTD/entity constructs, fails XML or base64/zlib decoding, or exceeds [`MAX_ARRAY_BYTES`]
    /// or [`MAX_SPECTRA`].
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, MsCoreError> {
        if bytes.len() > MAX_MZML_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml>"),
                actual_bytes: bytes.len() as u64,
                max_bytes: MAX_MZML_BYTES,
            });
        }
        let sha256 = sha256_hex(bytes);
        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let text = std::str::from_utf8(stripped)
            .map_err(|e| mzml_err(format!("mzML input is not valid UTF-8: {e}")))?;

        let mut parser = MzmlParser::new();
        parser.parse_document(text)?;
        Ok(parser.finish(sha256))
    }

    /// Iterator over all MS1 spectra (`ms_level == 1`).
    pub fn ms1_spectra(&self) -> impl Iterator<Item = &MsSpectrum> {
        self.spectra.iter().filter(|s| s.ms_level == 1)
    }

    /// Iterator over all MS2+ tandem spectra (`ms_level >= 2`).
    pub fn ms2_spectra(&self) -> impl Iterator<Item = &MsSpectrum> {
        self.spectra.iter().filter(|s| s.ms_level >= 2)
    }

    /// Extract an Extracted Ion Chromatogram (EIC) across all MS1 scans for a target `m/z`
    /// (e.g. `[M+H]+`, `[M+Na]+`, `[M-H]-`) within the specified ppm or Dalton tolerance,
    /// including apex retention time and trapezoidal retention-time peak integration.
    #[must_use]
    pub fn extract_eic(
        &self,
        target_mz: f64,
        tol_ppm_or_da: EicTolerance,
    ) -> ChromatogramTrace {
        let id = match tol_ppm_or_da {
            EicTolerance::Ppm(ppm) => format!("EIC {target_mz:.4} ± {ppm:.2} ppm"),
            EicTolerance::Da(da) => format!("EIC {target_mz:.4} ± {da:.4} Da"),
        };

        let tol_scalar = match tol_ppm_or_da {
            EicTolerance::Ppm(v) | EicTolerance::Da(v) => v,
        };
        if !target_mz.is_finite()
            || target_mz <= 0.0
            || !tol_scalar.is_finite()
            || tol_scalar < 0.0
        {
            return ChromatogramTrace::from_points(
                id,
                ChromatogramKind::Eic,
                Vec::new(),
                Vec::new(),
                None,
            );
        }

        let half_da = match tol_ppm_or_da {
            EicTolerance::Ppm(ppm) => target_mz * (ppm * 1e-6),
            EicTolerance::Da(da) => da,
        };
        if !half_da.is_finite() {
            return ChromatogramTrace::from_points(
                id,
                ChromatogramKind::Eic,
                Vec::new(),
                Vec::new(),
                None,
            );
        }
        let mut rt_min = Vec::new();
        let mut intensities = Vec::new();

        for spec in self.ms1_spectra() {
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

        ChromatogramTrace::from_points(
            id,
            ChromatogramKind::Eic,
            rt_min,
            intensities,
            Some(target_mz),
        )
    }

    /// Return the MS1 spectrum closest in retention time to `rt_min` (minutes).
    #[must_use]
    pub fn ms1_at_rt(&self, rt_min: f64) -> Option<&MsSpectrum> {
        if !rt_min.is_finite() {
            return None;
        }
        let mut best: Option<(&MsSpectrum, f64)> = None;
        for spec in self.ms1_spectra() {
            if !spec.retention_time_min.is_finite() {
                continue;
            }
            let dist = (spec.retention_time_min - rt_min).abs();
            if best.is_none_or(|(_, best_dist)| dist < best_dist) {
                best = Some((spec, dist));
            }
        }
        best.map(|(spec, _)| spec)
    }

    /// Average all MS1 spectra whose retention time falls in `[rt_start_min, rt_end_min]`
    /// into `bin_da`-wide `m/z` bins, returning ascending `(centroid_mz, mean_intensity)` pairs.
    ///
    /// Within each occupied bin, the representative `m/z` is the intensity-weighted centroid
    /// (preserving sub-ppm HRMS mass accuracy) and the intensity is divided by the number of
    /// MS1 scans inside the retention-time window.
    #[must_use]
    pub fn average_ms1_window(
        &self,
        rt_start_min: f64,
        rt_end_min: f64,
        bin_da: f64,
    ) -> Vec<(f64, f64)> {
        if !rt_start_min.is_finite()
            || !rt_end_min.is_finite()
            || !bin_da.is_finite()
            || bin_da <= 0.0
        {
            return Vec::new();
        }
        let (lo, hi) = if rt_start_min <= rt_end_min {
            (rt_start_min, rt_end_min)
        } else {
            (rt_end_min, rt_start_min)
        };

        let mut bins: BTreeMap<i64, (f64, f64)> = BTreeMap::new();
        let mut scan_count = 0usize;

        for spec in self.ms1_spectra() {
            if !spec.retention_time_min.is_finite()
                || spec.retention_time_min < lo
                || spec.retention_time_min > hi
            {
                continue;
            }
            scan_count += 1;
            for (&mz, &inten) in spec.mz.iter().zip(&spec.intensities) {
                if !mz.is_finite() || !inten.is_finite() || inten <= 0.0 {
                    continue;
                }
                let scaled = (mz / bin_da).round();
                if !scaled.is_finite() || scaled.abs() > 1e15 {
                    continue;
                }
                #[allow(clippy::cast_possible_truncation)]
                let bin_idx = scaled as i64;
                let entry = bins.entry(bin_idx).or_insert((0.0, 0.0));
                entry.0 += mz * inten;
                entry.1 += inten;
            }
        }

        if scan_count == 0 {
            return Vec::new();
        }
        let denom = scan_count as f64;
        bins.into_values()
            .filter(|&(_, inten_sum)| inten_sum > 0.0)
            .map(|(weighted_mz, inten_sum)| (weighted_mz / inten_sum, inten_sum / denom))
            .collect()
    }

    /// Return all UV-DAD / PDA absorbance chromatograms (`ChromatogramKind::UvAbsorbance`)
    /// parsed from `<chromatogramList>`, in file order.
    #[must_use]
    pub fn uv_chromatograms(&self) -> Vec<&ChromatogramTrace> {
        self.chromatograms
            .iter()
            .filter(|c| c.kind == ChromatogramKind::UvAbsorbance)
            .collect()
    }

    /// Return the UV-DAD / PDA chromatogram whose detected wavelength is closest to
    /// `wavelength_nm` within `±tol_nm` nanometers.
    #[must_use]
    pub fn uv_chromatogram_at(&self, wavelength_nm: f64, tol_nm: f64) -> Option<&ChromatogramTrace> {
        if !wavelength_nm.is_finite() || wavelength_nm <= 0.0 || !tol_nm.is_finite() || tol_nm < 0.0
        {
            return None;
        }
        let mut best: Option<(&ChromatogramTrace, f64)> = None;
        for chrom in self.uv_chromatograms() {
            if let Some(wl) = chrom.wavelength_nm {
                let dist = (wl - wavelength_nm).abs();
                if dist <= tol_nm && best.is_none_or(|(_, best_dist)| dist < best_dist) {
                    best = Some((chrom, dist));
                }
            }
        }
        best.map(|(c, _)| c)
    }

    /// Return all Evaporative Light Scattering / Charged Aerosol Detector (ELSD/CAD)
    /// chromatograms (`ChromatogramKind::Elsd`) parsed from `<chromatogramList>`, in file order.
    #[must_use]
    pub fn elsd_chromatograms(&self) -> Vec<&ChromatogramTrace> {
        self.chromatograms
            .iter()
            .filter(|c| c.kind == ChromatogramKind::Elsd)
            .collect()
    }
}

fn mzml_err(reason: impl Into<String>) -> MsCoreError {
    MsCoreError::MissingParameter {
        file: "mzml",
        key: reason.into(),
    }
}

// ============================================================================
// Pure-Rust HUPO-PSI MS-Numpress Codecs (Linear, Pic, Slof)
// ============================================================================

struct NibbleWriter<'a> {
    out: &'a mut Vec<u8>,
    pending_high: Option<u8>,
}

impl<'a> NibbleWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            pending_high: None,
        }
    }

    fn push_nibble(&mut self, nib: u8) {
        let n = nib & 0x0f;
        if let Some(hi) = self.pending_high.take() {
            self.out.push((hi << 4) | n);
        } else {
            self.pending_high = Some(n);
        }
    }

    fn finish(mut self) {
        if let Some(hi) = self.pending_high.take() {
            self.out.push(hi << 4);
        }
    }
}

fn write_int_nibbles(x: u32, writer: &mut NibbleWriter<'_>) {
    let init = x & 0xf000_0000;
    if init == 0 {
        let mut leading = 8usize;
        for i in 0..8usize {
            let mask = 0xf000_0000u32 >> (4 * i);
            if (x & mask) != 0 {
                leading = i;
                break;
            }
        }
        writer.push_nibble(leading as u8);
        for k in 0..(8 - leading) {
            writer.push_nibble(((x >> (4 * k)) & 0x0f) as u8);
        }
    } else if init == 0xf000_0000 {
        let mut leading = 7usize;
        for i in 0..8usize {
            let mask = 0xf000_0000u32 >> (4 * i);
            if (x & mask) != mask {
                leading = i;
                break;
            }
        }
        writer.push_nibble((leading + 8) as u8);
        for k in 0..(8 - leading) {
            writer.push_nibble(((x >> (4 * k)) & 0x0f) as u8);
        }
    } else {
        writer.push_nibble(0);
        for k in 0..8usize {
            writer.push_nibble(((x >> (4 * k)) & 0x0f) as u8);
        }
    }
}

struct NibbleReader<'a> {
    data: &'a [u8],
    nibble_pos: usize,
    total_nibbles: usize,
}

impl<'a> NibbleReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            nibble_pos: 0,
            total_nibbles: data.len().saturating_mul(2),
        }
    }

    fn is_at_end_or_padding(&self) -> bool {
        if self.nibble_pos >= self.total_nibbles {
            return true;
        }
        if self.nibble_pos + 1 == self.total_nibbles
            && let Some(&last) = self.data.last()
            && (last & 0x0f) == 0x0
        {
            return true;
        }
        false
    }

    fn next_nibble(&mut self) -> Result<u8, MsCoreError> {
        if self.nibble_pos >= self.total_nibbles {
            return Err(mzml_err("truncated MS-Numpress half-byte stream"));
        }
        let byte = self.data[self.nibble_pos >> 1];
        let nib = if (self.nibble_pos & 1) == 0 {
            byte >> 4
        } else {
            byte & 0x0f
        };
        self.nibble_pos += 1;
        Ok(nib)
    }

    fn read_int(&mut self) -> Result<u32, MsCoreError> {
        let head = self.next_nibble()?;
        let (leading, mut res) = if head <= 8 {
            (usize::from(head), 0u32)
        } else {
            let lead = usize::from(head - 8);
            let fill = !0u32 << (32 - 4 * lead);
            (lead, fill)
        };
        let remaining = 8 - leading;
        if remaining == 0 {
            return Ok(res);
        }
        if remaining > self.total_nibbles.saturating_sub(self.nibble_pos) {
            return Err(mzml_err("truncated MS-Numpress integer payload"));
        }
        for k in 0..remaining {
            let nib = self.next_nibble()?;
            res |= u32::from(nib) << (k * 4);
        }
        Ok(res)
    }
}

/// Compute the optimal MS-Numpress linear-prediction fixed-point scaling factor for `data`
/// (matching the HUPO-PSI MS-Numpress `optimalLinearFixedPoint` specification).
#[must_use]
pub fn optimal_linear_fixed_point(data: &[f64]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let max_i32 = f64::from(i32::MAX);
    if data.len() == 1 {
        let v = data[0].abs();
        if !v.is_finite() || v <= 0.0 {
            return 1.0;
        }
        let fp = (max_i32 / v).floor();
        return if fp >= 1.0 { fp } else { max_i32 / v };
    }

    let mut max_double = data[0].abs().max(data[1].abs());
    if !max_double.is_finite() {
        return 0.0;
    }
    for i in 2..data.len() {
        let extrapol = data[i - 1] + (data[i - 1] - data[i - 2]);
        let diff = data[i] - extrapol;
        let bound = (diff.abs() + 1.0).ceil();
        if bound.is_finite() {
            max_double = max_double.max(bound);
        }
    }
    if !max_double.is_finite() || max_double <= 0.0 {
        return 1.0;
    }
    let fp = (max_i32 / max_double).floor();
    if fp >= 1.0 { fp } else { max_i32 / max_double }
}

/// Compute the optimal MS-Numpress Short Logged Float (`slof`) fixed-point scaling factor
/// for non-negative `data` (matching `optimalSlofFixedPoint`).
#[must_use]
pub fn optimal_slof_fixed_point(data: &[f64]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut max_log = 1.0_f64;
    for &v in data {
        if v.is_finite() && v >= 0.0 {
            let lv = (v + 1.0).ln();
            if lv.is_finite() {
                max_log = max_log.max(lv);
            }
        }
    }
    (f64::from(u16::MAX) / max_log).floor()
}

/// Encode floating-point values using HUPO-PSI MS-Numpress linear prediction (`MS:1002312`).
///
/// # Errors
/// Returns [`MsCoreError`] on non-finite values, non-positive `fixed_point` for non-empty
/// data, negative initial anchor values, or integer overflow during scaling or residual encoding.
pub fn encode_numpress_linear(data: &[f64], fixed_point: f64) -> Result<Vec<u8>, MsCoreError> {
    if !fixed_point.is_finite() || fixed_point < 0.0 {
        return Err(mzml_err("MS-Numpress linear fixedPoint must be finite and >= 0"));
    }
    let mut out = Vec::with_capacity(8 + data.len().saturating_mul(2));
    out.extend_from_slice(&fixed_point.to_be_bytes());
    if data.is_empty() {
        return Ok(out);
    }
    if fixed_point <= 0.0 {
        return Err(mzml_err("MS-Numpress linear fixedPoint must be > 0 for non-empty data"));
    }

    let scale_anchor = |v: f64| -> Result<u32, MsCoreError> {
        if !v.is_finite() || v < 0.0 {
            return Err(mzml_err("MS-Numpress linear anchor values must be finite and >= 0"));
        }
        let scaled = (v * fixed_point + 0.5).floor();
        if !scaled.is_finite() || scaled < 0.0 || scaled > f64::from(u32::MAX) {
            return Err(mzml_err("MS-Numpress linear anchor value overflows u32"));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(scaled as u32)
    };

    let u0 = scale_anchor(data[0])?;
    out.extend_from_slice(&u0.to_le_bytes());
    if data.len() == 1 {
        return Ok(out);
    }

    let u1 = scale_anchor(data[1])?;
    out.extend_from_slice(&u1.to_le_bytes());
    if data.len() == 2 {
        return Ok(out);
    }

    let mut ints = [0i64, i64::from(u0), i64::from(u1)];
    let mut writer = NibbleWriter::new(&mut out);

    for &v in &data[2..] {
        if !v.is_finite() {
            return Err(mzml_err("MS-Numpress linear input contains non-finite value"));
        }
        let scaled = if v >= 0.0 {
            (v * fixed_point + 0.5).floor()
        } else {
            (v * fixed_point - 0.5).ceil()
        };
        if !scaled.is_finite() || scaled < (i64::MIN as f64) || scaled > (i64::MAX as f64) {
            return Err(mzml_err("MS-Numpress linear scaled value overflows i64"));
        }
        #[allow(clippy::cast_possible_truncation)]
        let curr = scaled as i64;
        ints[0] = ints[1];
        ints[1] = ints[2];
        let delta = ints[1]
            .checked_sub(ints[0])
            .ok_or_else(|| mzml_err("MS-Numpress linear extrapolation overflow"))?;
        let extrapol = ints[1]
            .checked_add(delta)
            .ok_or_else(|| mzml_err("MS-Numpress linear extrapolation overflow"))?;
        let diff_i64 = curr
            .checked_sub(extrapol)
            .ok_or_else(|| mzml_err("MS-Numpress linear residual overflow"))?;
        let diff = i32::try_from(diff_i64)
            .map_err(|_| mzml_err("MS-Numpress linear residual overflows i32"))?;
        ints[2] = curr;
        write_int_nibbles(diff as u32, &mut writer);
    }

    writer.finish();
    Ok(out)
}

/// Decode HUPO-PSI MS-Numpress linear-prediction bytes (`MS:1002312`) into `Vec<f64>` with strict
/// bounds, checked integer arithmetic, and finiteness verification.
///
/// # Errors
/// Returns [`MsCoreError`] on truncated/malformed streams, non-finite or non-positive
/// `fixedPoint`, integer overflow during extrapolation, non-finite decoded outputs, or decoded
/// counts exceeding [`MAX_NUMPRESS_VALUES`].
pub fn decode_numpress_linear(data: &[u8]) -> Result<Vec<f64>, MsCoreError> {
    decode_numpress_linear_bounded(data, MAX_NUMPRESS_VALUES)
}

fn decode_numpress_linear_bounded(
    data: &[u8],
    max_values: usize,
) -> Result<Vec<f64>, MsCoreError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() < 8 {
        return Err(mzml_err(
            "MS-Numpress linear stream shorter than 8-byte fixedPoint header",
        ));
    }
    let fixed_point = f64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    if !fixed_point.is_finite() {
        return Err(mzml_err("MS-Numpress linear fixedPoint header is non-finite"));
    }
    if data.len() == 8 {
        return Ok(Vec::new());
    }
    if fixed_point <= 0.0 {
        return Err(mzml_err(
            "MS-Numpress linear fixedPoint header must be positive for non-empty data",
        ));
    }
    if data.len() < 12 {
        return Err(mzml_err(
            "MS-Numpress linear stream truncated before first 4-byte value",
        ));
    }
    if max_values < 1 {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:numpressLinear>"),
            actual_bytes: std::mem::size_of::<f64>() as u64,
            max_bytes: MAX_ARRAY_BYTES,
        });
    }

    let i1 = i64::from(u32::from_le_bytes([data[8], data[9], data[10], data[11]]));
    let v0 = (i1 as f64) / fixed_point;
    if !v0.is_finite() {
        return Err(mzml_err("MS-Numpress linear first value overflowed to non-finite"));
    }
    if data.len() == 12 {
        return Ok(vec![v0]);
    }
    if data.len() < 16 {
        return Err(mzml_err(
            "MS-Numpress linear stream truncated before second 4-byte value",
        ));
    }
    if max_values < 2 {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:numpressLinear>"),
            actual_bytes: (2 * std::mem::size_of::<f64>()) as u64,
            max_bytes: MAX_ARRAY_BYTES,
        });
    }

    let i2 = i64::from(u32::from_le_bytes([data[12], data[13], data[14], data[15]]));
    let v1 = (i2 as f64) / fixed_point;
    if !v1.is_finite() {
        return Err(mzml_err("MS-Numpress linear second value overflowed to non-finite"));
    }

    let init_cap = (data.len() - 16)
        .saturating_mul(2)
        .saturating_add(2)
        .min(max_values)
        .min(65_536);
    let mut out = Vec::with_capacity(init_cap);
    out.push(v0);
    out.push(v1);

    let mut ints = [0i64, i1, i2];
    let mut reader = NibbleReader::new(&data[16..]);

    while !reader.is_at_end_or_padding() {
        if out.len() >= max_values {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml:numpressLinear>"),
                actual_bytes: out
                    .len()
                    .saturating_add(1)
                    .saturating_mul(std::mem::size_of::<f64>()) as u64,
                max_bytes: MAX_ARRAY_BYTES,
            });
        }
        let raw_diff = reader.read_int()?;
        let diff = raw_diff as i32;
        ints[0] = ints[1];
        ints[1] = ints[2];
        let delta = ints[1]
            .checked_sub(ints[0])
            .ok_or_else(|| mzml_err("MS-Numpress linear prediction integer overflow"))?;
        let extrapol = ints[1]
            .checked_add(delta)
            .ok_or_else(|| mzml_err("MS-Numpress linear prediction integer overflow"))?;
        let y = extrapol
            .checked_add(i64::from(diff))
            .ok_or_else(|| mzml_err("MS-Numpress linear prediction integer overflow"))?;
        let val = (y as f64) / fixed_point;
        if !val.is_finite() {
            return Err(mzml_err("MS-Numpress linear decoded non-finite value"));
        }
        out.push(val);
        ints[2] = y;
    }

    Ok(out)
}

/// Encode non-negative values using HUPO-PSI MS-Numpress positive integer compression (`MS:1002313`).
///
/// # Errors
/// Returns [`MsCoreError`] if any input value is non-finite, below `-0.5`, or exceeds `u32::MAX`.
pub fn encode_numpress_pic(data: &[f64]) -> Result<Vec<u8>, MsCoreError> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));
    let mut writer = NibbleWriter::new(&mut out);

    for &v in data {
        if !v.is_finite() || v < -0.5 {
            return Err(mzml_err(
                "MS-Numpress pic requires finite values >= -0.5",
            ));
        }
        let rounded = (v + 0.5).floor();
        if !rounded.is_finite() || rounded < 0.0 || rounded > f64::from(u32::MAX) {
            return Err(mzml_err("MS-Numpress pic value overflows u32"));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let x = rounded as u32;
        write_int_nibbles(x, &mut writer);
    }

    writer.finish();
    Ok(out)
}

/// Decode HUPO-PSI MS-Numpress positive integer compression bytes (`MS:1002313`) into `Vec<f64>`
/// with strict bounds checking.
///
/// # Errors
/// Returns [`MsCoreError`] on truncated half-byte payloads or decoded counts exceeding
/// [`MAX_NUMPRESS_VALUES`].
pub fn decode_numpress_pic(data: &[u8]) -> Result<Vec<f64>, MsCoreError> {
    decode_numpress_pic_bounded(data, MAX_NUMPRESS_VALUES)
}

fn decode_numpress_pic_bounded(
    data: &[u8],
    max_values: usize,
) -> Result<Vec<f64>, MsCoreError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let init_cap = data.len().saturating_mul(2).min(max_values).min(65_536);
    let mut out = Vec::with_capacity(init_cap);
    let mut reader = NibbleReader::new(data);

    while !reader.is_at_end_or_padding() {
        if out.len() >= max_values {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml:numpressPic>"),
                actual_bytes: out
                    .len()
                    .saturating_add(1)
                    .saturating_mul(std::mem::size_of::<f64>()) as u64,
                max_bytes: MAX_ARRAY_BYTES,
            });
        }
        let x = reader.read_int()?;
        out.push(f64::from(x));
    }

    Ok(out)
}

/// Encode non-negative values using HUPO-PSI MS-Numpress short logged float (`slof`, `MS:1002314`).
///
/// # Errors
/// Returns [`MsCoreError`] on invalid `fixed_point`, non-finite or negative data values,
/// or scaled values overflowing `u16::MAX`.
pub fn encode_numpress_slof(data: &[f64], fixed_point: f64) -> Result<Vec<u8>, MsCoreError> {
    if !fixed_point.is_finite() || fixed_point < 0.0 {
        return Err(mzml_err("MS-Numpress slof fixedPoint must be finite and >= 0"));
    }
    let mut out = Vec::with_capacity(8 + data.len().saturating_mul(2));
    out.extend_from_slice(&fixed_point.to_be_bytes());
    if data.is_empty() {
        return Ok(out);
    }
    if fixed_point <= 0.0 {
        return Err(mzml_err("MS-Numpress slof fixedPoint must be > 0 for non-empty data"));
    }

    for &v in data {
        if !v.is_finite() || v < 0.0 {
            return Err(mzml_err("MS-Numpress slof requires finite values >= 0"));
        }
        let scaled = ((v + 1.0).ln() * fixed_point + 0.5).floor();
        if !scaled.is_finite() || scaled < 0.0 || scaled > f64::from(u16::MAX) {
            return Err(mzml_err("MS-Numpress slof scaled value overflows u16"));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let x = scaled as u16;
        out.extend_from_slice(&x.to_le_bytes());
    }

    Ok(out)
}

/// Decode HUPO-PSI MS-Numpress short logged float (`slof`, `MS:1002314`) bytes into `Vec<f64>`
/// with strict bounds and finiteness checking.
///
/// # Errors
/// Returns [`MsCoreError`] on truncated headers/odd trailing bytes, non-finite or non-positive
/// `fixedPoint`, exponential overflow to `Inf`, or decoded counts exceeding [`MAX_NUMPRESS_VALUES`].
pub fn decode_numpress_slof(data: &[u8]) -> Result<Vec<f64>, MsCoreError> {
    decode_numpress_slof_bounded(data, MAX_NUMPRESS_VALUES)
}

fn decode_numpress_slof_bounded(
    data: &[u8],
    max_values: usize,
) -> Result<Vec<f64>, MsCoreError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() < 8 {
        return Err(mzml_err(
            "MS-Numpress slof stream shorter than 8-byte fixedPoint header",
        ));
    }
    let fixed_point = f64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    if !fixed_point.is_finite() {
        return Err(mzml_err("MS-Numpress slof fixedPoint header is non-finite"));
    }
    let payload = &data[8..];
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    if fixed_point <= 0.0 {
        return Err(mzml_err(
            "MS-Numpress slof fixedPoint header must be positive for non-empty data",
        ));
    }
    if payload.len() % 2 != 0 {
        return Err(MsCoreError::Truncated {
            what: "mzml MS-Numpress slof array".to_string(),
            bytes: payload.len(),
            width: 2,
        });
    }
    let count = payload.len() / 2;
    if count > max_values {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:numpressSlof>"),
            actual_bytes: count.saturating_mul(std::mem::size_of::<f64>()) as u64,
            max_bytes: MAX_ARRAY_BYTES,
        });
    }

    let mut out = Vec::with_capacity(count);
    for c in payload.chunks_exact(2) {
        let x = u16::from_le_bytes([c[0], c[1]]);
        let exponent = f64::from(x) / fixed_point;
        let val = exponent.exp_m1();
        if !val.is_finite() {
            return Err(mzml_err("MS-Numpress slof decoded non-finite value"));
        }
        out.push(val);
    }

    Ok(out)
}

// ============================================================================
// Pure-Rust Streaming XML Parser & Binary Decoder
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct CvParam {
    pub(crate) accession: String,
    pub(crate) value: Option<String>,
    pub(crate) unit_accession: Option<String>,
    pub(crate) unit_name: Option<String>,
}

pub(crate) type ParamGroupMap = HashMap<String, (Arc<[CvParam]>, usize)>;

/// Header metadata parsed from an `.mzML` preamble for streaming/indexed reading.
#[derive(Debug, Clone, Default)]
pub(crate) struct ParsedHeader {
    pub(crate) run_id: String,
    pub(crate) start_time_stamp: Option<String>,
    pub(crate) param_groups: ParamGroupMap,
}

/// Raw 3D PDA / DAD absorption spectrum scan (`MS:1000806`).
#[derive(Debug, Clone)]
pub(crate) struct RawPdaScan {
    pub(crate) id: String,
    pub(crate) retention_time_min: f64,
    pub(crate) wavelengths_nm: Vec<f64>,
    pub(crate) absorbance_au: Vec<f64>,
}

/// Decoded single `<spectrum>` record (either MS or PDA absorption spectrum).
#[derive(Debug, Clone)]
pub(crate) enum ParsedSpectrumRecord {
    Ms(MsSpectrum),
    Pda(RawPdaScan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayKind {
    Mz,
    Intensity,
    Time,
    Wavelength,
    Absorbance,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloatWidth {
    F32,
    F64,
}

impl FloatWidth {
    fn byte_width(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F64 => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    Zlib,
    NumpressLinear,
    NumpressPic,
    NumpressSlof,
    NumpressLinearZlib,
    NumpressPicZlib,
    NumpressSlofZlib,
    Unsupported,
}

impl Compression {
    fn is_numpress(self) -> bool {
        matches!(
            self,
            Self::NumpressLinear
                | Self::NumpressPic
                | Self::NumpressSlof
                | Self::NumpressLinearZlib
                | Self::NumpressPicZlib
                | Self::NumpressSlofZlib
        )
    }

    fn uses_zlib(self) -> bool {
        matches!(
            self,
            Self::Zlib
                | Self::NumpressLinearZlib
                | Self::NumpressPicZlib
                | Self::NumpressSlofZlib
        )
    }

    fn merge(existing: Option<Self>, incoming: Self) -> Self {
        match (existing, incoming) {
            (None, inc) => inc,
            (Some(Self::Unsupported), _) | (_, Self::Unsupported) => Self::Unsupported,
            (Some(a), b) if a == b => a,
            // Legacy ProteoWizard (2013-2016) emitted separate zlib + MS-Numpress CV terms
            // before the combined MS:1002746..1002748 accessions were standardized.
            (Some(Self::Zlib), Self::NumpressLinear)
            | (Some(Self::NumpressLinear), Self::Zlib)
            | (Some(Self::Zlib), Self::NumpressLinearZlib)
            | (Some(Self::NumpressLinearZlib), Self::Zlib) => Self::NumpressLinearZlib,
            (Some(Self::Zlib), Self::NumpressPic)
            | (Some(Self::NumpressPic), Self::Zlib)
            | (Some(Self::Zlib), Self::NumpressPicZlib)
            | (Some(Self::NumpressPicZlib), Self::Zlib) => Self::NumpressPicZlib,
            (Some(Self::Zlib), Self::NumpressSlof)
            | (Some(Self::NumpressSlof), Self::Zlib)
            | (Some(Self::Zlib), Self::NumpressSlofZlib)
            | (Some(Self::NumpressSlofZlib), Self::Zlib) => Self::NumpressSlofZlib,
            // Conflicting compression schemes (e.g. Numpress + no-compression, Zlib + no-compression,
            // or two distinct Numpress codecs) stay sticky Unsupported rather than silently overwriting.
            _ => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TimeUnit {
    #[default]
    Minute,
    Second,
    Millisecond,
    Hour,
}

impl TimeUnit {
    fn from_cv(unit_accession: Option<&str>, unit_name: Option<&str>) -> Self {
        if let Some(acc) = unit_accession {
            match acc {
                UO_MINUTE => return Self::Minute,
                UO_SECOND => return Self::Second,
                UO_MILLISECOND => return Self::Millisecond,
                UO_HOUR => return Self::Hour,
                _ => {}
            }
        }
        if let Some(name) = unit_name {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("minute")
                || trimmed.eq_ignore_ascii_case("minutes")
                || trimmed.eq_ignore_ascii_case("min")
            {
                return Self::Minute;
            }
            if trimmed.eq_ignore_ascii_case("second")
                || trimmed.eq_ignore_ascii_case("seconds")
                || trimmed.eq_ignore_ascii_case("sec")
                || trimmed.eq_ignore_ascii_case("s")
            {
                return Self::Second;
            }
            if trimmed.eq_ignore_ascii_case("millisecond")
                || trimmed.eq_ignore_ascii_case("milliseconds")
                || trimmed.eq_ignore_ascii_case("ms")
            {
                return Self::Millisecond;
            }
            if trimmed.eq_ignore_ascii_case("hour")
                || trimmed.eq_ignore_ascii_case("hours")
                || trimmed.eq_ignore_ascii_case("h")
                || trimmed.eq_ignore_ascii_case("hr")
            {
                return Self::Hour;
            }
        }
        Self::Minute
    }

    fn to_minutes(self, value: f64) -> Result<f64, MsCoreError> {
        let converted = match self {
            Self::Minute => value,
            Self::Second => value / 60.0,
            Self::Millisecond => value / 60_000.0,
            Self::Hour => value * 60.0,
        };
        if !converted.is_finite() {
            return Err(mzml_err(
                "retention time overflowed to non-finite value during unit conversion",
            ));
        }
        Ok(converted)
    }
}

#[derive(Debug, Default)]
struct BinaryArrayBuilder {
    kind: Option<ArrayKind>,
    width: Option<FloatWidth>,
    compression: Option<Compression>,
    time_unit: TimeUnit,
    wavelength_unit_accession: Option<String>,
    wavelength_unit_name: Option<String>,
    absorbance_is_milli_au: bool,
    binary_b64: String,
    has_binary_elem: bool,
}

impl BinaryArrayBuilder {
    fn apply_cv(&mut self, cv: &CvParam) {
        match cv.accession.as_str() {
            CV_MZ_ARRAY => self.kind = Some(ArrayKind::Mz),
            CV_INTENSITY_ARRAY => {
                self.kind = Some(ArrayKind::Intensity);
                if is_milli_absorbance_unit(cv.unit_name.as_deref()) {
                    self.absorbance_is_milli_au = true;
                }
            }
            CV_TIME_ARRAY => {
                self.kind = Some(ArrayKind::Time);
                self.time_unit =
                    TimeUnit::from_cv(cv.unit_accession.as_deref(), cv.unit_name.as_deref());
            }
            CV_WAVELENGTH_ARRAY => {
                self.kind = Some(ArrayKind::Wavelength);
                self.wavelength_unit_accession = cv.unit_accession.clone();
                self.wavelength_unit_name = cv.unit_name.clone();
            }
            CV_HIGHEST_WAVELENGTH => {
                // Inside a 3D PDA/DAD <spectrum> (MS:1000806), MS:1000618 may tag the
                // absorbance/intensity binaryDataArray alongside MS:1000515.
                self.kind = Some(ArrayKind::Absorbance);
                if is_milli_absorbance_unit(cv.unit_name.as_deref()) {
                    self.absorbance_is_milli_au = true;
                }
            }
            CV_FLOAT_32 => self.width = Some(FloatWidth::F32),
            CV_FLOAT_64 => self.width = Some(FloatWidth::F64),
            CV_ZLIB_COMPRESSION => {
                self.compression = Some(Compression::merge(self.compression, Compression::Zlib));
            }
            CV_NO_COMPRESSION => {
                self.compression = Some(Compression::merge(self.compression, Compression::None));
            }
            CV_NUMPRESS_LINEAR => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressLinear,
                ));
            }
            CV_NUMPRESS_PIC => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressPic,
                ));
            }
            CV_NUMPRESS_SLOF => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressSlof,
                ));
            }
            CV_NUMPRESS_LINEAR_ZLIB => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressLinearZlib,
                ));
            }
            CV_NUMPRESS_PIC_ZLIB => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressPicZlib,
                ));
            }
            CV_NUMPRESS_SLOF_ZLIB => {
                self.compression = Some(Compression::merge(
                    self.compression,
                    Compression::NumpressSlofZlib,
                ));
            }
            // Unsupported binary compression CV accessions (e.g. zstd / Numpress+zstd); fail explicitly.
            "MS:1003088" | "MS:1003089" | "MS:1003090" | "MS:1003091" | "MS:1003780"
            | "MS:1003781" => {
                self.compression = Some(Compression::Unsupported);
            }
            // Known auxiliary non-m/z, non-intensity, non-time, non-wavelength data array accessions.
            "MS:1000516" | "MS:1000517" | "MS:1000596" | "MS:1000597" | "MS:1000786"
            | "MS:1000820" | "MS:1000821" | "MS:1000822" | "MS:1002476" | "MS:1002893"
                if self.kind.is_none() =>
            {
                self.kind = Some(ArrayKind::Other);
            }
            _ => {}
        }
    }

    fn decode(
        &self,
        total_decoded_bytes: &mut usize,
    ) -> Result<Option<(ArrayKind, Vec<f64>)>, MsCoreError> {
        if self.kind == Some(ArrayKind::Other) {
            return Ok(None);
        }
        let kind = match self.kind {
            Some(k) => k,
            None => {
                if self.binary_b64.is_empty() {
                    return Ok(None);
                }
                return Err(mzml_err(
                    "binaryDataArray contains data without a recognized array type CV term",
                ));
            }
        };

        let compression = self.compression.unwrap_or(Compression::None);
        let mut values = decode_binary_data_array(
            compression,
            self.width,
            &self.binary_b64,
            total_decoded_bytes,
        )?;

        match kind {
            ArrayKind::Time => {
                for v in &mut values {
                    *v = self.time_unit.to_minutes(*v)?;
                }
            }
            ArrayKind::Wavelength => {
                for v in &mut values {
                    *v = wavelength_to_nm(
                        *v,
                        self.wavelength_unit_accession.as_deref(),
                        self.wavelength_unit_name.as_deref(),
                    )?;
                }
            }
            ArrayKind::Absorbance | ArrayKind::Intensity if self.absorbance_is_milli_au => {
                for v in &mut values {
                    *v /= 1_000.0;
                }
            }
            ArrayKind::Mz | ArrayKind::Intensity | ArrayKind::Absorbance | ArrayKind::Other => {}
        }

        Ok(Some((kind, values)))
    }
}

fn is_milli_absorbance_unit(unit_name: Option<&str>) -> bool {
    let Some(name) = unit_name else {
        return false;
    };
    let t = name.trim();
    t.eq_ignore_ascii_case("mau")
        || t.eq_ignore_ascii_case("milliabsorbance unit")
        || t.eq_ignore_ascii_case("milli-absorbance unit")
}

fn decode_binary_data_array(
    compression: Compression,
    width: Option<FloatWidth>,
    binary_b64: &str,
    total_decoded_bytes: &mut usize,
) -> Result<Vec<f64>, MsCoreError> {
    if compression == Compression::Unsupported {
        return Err(mzml_err("unsupported binaryDataArray compression scheme"));
    }
    let float_width = if compression.is_numpress() {
        None
    } else {
        Some(width.ok_or_else(|| {
            mzml_err("binaryDataArray missing float precision CV term (MS:1000521 or MS:1000523)")
        })?)
    };

    if binary_b64.is_empty() {
        return Ok(Vec::new());
    }

    // Bound encoded base64 payload before allocating the decode buffer (even for zlib streams,
    // an incompressible 64 MiB array adds at most ~0.1% deflate framing overhead).
    let est_bytes = (binary_b64.len() / 4).saturating_mul(3);
    let max_b64_bytes = if compression.uses_zlib() {
        MAX_DECOMPRESSED_ARRAY_BYTES.saturating_add(64 * 1024)
    } else {
        MAX_DECOMPRESSED_ARRAY_BYTES.saturating_add(3)
    };
    if est_bytes > max_b64_bytes {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:binaryDataArray>"),
            actual_bytes: est_bytes as u64,
            max_bytes: MAX_DECOMPRESSED_ARRAY_BYTES,
        });
    }

    let decoded_b64 = BASE64_STANDARD
        .decode(binary_b64.as_bytes())
        .map_err(|e| mzml_err(format!("malformed base64 in <binary>: {e}")))?;

    let raw_bytes = if compression.uses_zlib() {
        let mut decoder = ZlibDecoder::new(decoded_b64.as_slice());
        let mut out = Vec::new();
        let limit = (MAX_ARRAY_BYTES as u64).saturating_add(1);
        decoder
            .by_ref()
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|e| mzml_err(format!("invalid zlib stream in <binary>: {e}")))?;
        if out.len() > MAX_ARRAY_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml:binaryDataArray>"),
                actual_bytes: out.len() as u64,
                max_bytes: MAX_ARRAY_BYTES,
            });
        }
        out
    } else {
        if decoded_b64.len() > MAX_ARRAY_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<mzml:binaryDataArray>"),
                actual_bytes: decoded_b64.len() as u64,
                max_bytes: MAX_ARRAY_BYTES,
            });
        }
        decoded_b64
    };

    let values = match compression {
        Compression::None | Compression::Zlib => {
            let width = float_width.expect("validated above");
            let w = width.byte_width();
            if raw_bytes.len() % w != 0 {
                return Err(MsCoreError::Truncated {
                    what: "mzml binaryDataArray".to_string(),
                    bytes: raw_bytes.len(),
                    width: w,
                });
            }

            // Charge post-widening Vec<f64> footprint against the cumulative memory budget
            // before allocating the output vector.
            let decoded_mem_bytes =
                (raw_bytes.len() / w).saturating_mul(std::mem::size_of::<f64>());
            *total_decoded_bytes = total_decoded_bytes.saturating_add(decoded_mem_bytes);
            if *total_decoded_bytes > MAX_TOTAL_DECODED_BYTES {
                return Err(MsCoreError::TooLarge {
                    path: PathBuf::from("<mzml:totalDecodedArrays>"),
                    actual_bytes: *total_decoded_bytes as u64,
                    max_bytes: MAX_TOTAL_DECODED_BYTES,
                });
            }

            let mut vals = Vec::with_capacity(raw_bytes.len() / w);
            match width {
                FloatWidth::F32 => {
                    for c in raw_bytes.chunks_exact(4) {
                        let v = f64::from(f32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                        if !v.is_finite() {
                            return Err(mzml_err("non-finite f32 value in binaryDataArray"));
                        }
                        vals.push(v);
                    }
                }
                FloatWidth::F64 => {
                    for c in raw_bytes.chunks_exact(8) {
                        let v = f64::from_le_bytes([
                            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
                        ]);
                        if !v.is_finite() {
                            return Err(mzml_err("non-finite f64 value in binaryDataArray"));
                        }
                        vals.push(v);
                    }
                }
            }
            vals
        }
        Compression::NumpressLinear | Compression::NumpressLinearZlib => {
            let vals = decode_numpress_linear_bounded(&raw_bytes, MAX_NUMPRESS_VALUES)?;
            charge_decoded_budget(vals.len(), total_decoded_bytes)?;
            vals
        }
        Compression::NumpressPic | Compression::NumpressPicZlib => {
            let vals = decode_numpress_pic_bounded(&raw_bytes, MAX_NUMPRESS_VALUES)?;
            charge_decoded_budget(vals.len(), total_decoded_bytes)?;
            vals
        }
        Compression::NumpressSlof | Compression::NumpressSlofZlib => {
            let vals = decode_numpress_slof_bounded(&raw_bytes, MAX_NUMPRESS_VALUES)?;
            charge_decoded_budget(vals.len(), total_decoded_bytes)?;
            vals
        }
        Compression::Unsupported => unreachable!(),
    };

    Ok(values)
}

fn charge_decoded_budget(
    value_count: usize,
    total_decoded_bytes: &mut usize,
) -> Result<(), MsCoreError> {
    let decoded_mem_bytes = value_count.saturating_mul(std::mem::size_of::<f64>());
    *total_decoded_bytes = total_decoded_bytes.saturating_add(decoded_mem_bytes);
    if *total_decoded_bytes > MAX_TOTAL_DECODED_BYTES {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:totalDecodedArrays>"),
            actual_bytes: *total_decoded_bytes as u64,
            max_bytes: MAX_TOTAL_DECODED_BYTES,
        });
    }
    Ok(())
}

#[derive(Debug, Default)]
struct SpectrumBuilder {
    id: String,
    index: usize,
    is_absorption_spectrum: bool,
    ms_level: Option<u8>,
    retention_time_min: Option<f64>,
    polarity: Polarity,
    representation: SpectrumRepresentation,
    tic: Option<f64>,
    base_peak_mz: Option<f64>,
    base_peak_intensity: Option<f64>,
    precursor_mz: Option<f64>,
    mz: Vec<f64>,
    intensities: Vec<f64>,
    wavelengths_nm: Vec<f64>,
    absorbance_au: Vec<f64>,
}

impl SpectrumBuilder {
    fn apply_spectrum_cv(&mut self, cv: &CvParam) -> Result<(), MsCoreError> {
        match cv.accession.as_str() {
            CV_ABSORPTION_SPECTRUM => self.is_absorption_spectrum = true,
            CV_MS_LEVEL => {
                if let Some(raw) = &cv.value {
                    self.ms_level = Some(parse_u8(raw, CV_MS_LEVEL)?);
                }
            }
            CV_POSITIVE_SCAN => self.polarity = Polarity::Positive,
            CV_NEGATIVE_SCAN => self.polarity = Polarity::Negative,
            CV_CENTROID_SPECTRUM => self.representation = SpectrumRepresentation::Centroid,
            CV_PROFILE_SPECTRUM => self.representation = SpectrumRepresentation::Profile,
            CV_TOTAL_ION_CURRENT => {
                if let Some(raw) = &cv.value {
                    self.tic = Some(parse_finite_f64(raw, CV_TOTAL_ION_CURRENT)?);
                }
            }
            CV_BASE_PEAK_MZ => {
                if let Some(raw) = &cv.value {
                    self.base_peak_mz = Some(parse_finite_f64(raw, CV_BASE_PEAK_MZ)?);
                }
            }
            CV_BASE_PEAK_INTENSITY => {
                if let Some(raw) = &cv.value {
                    self.base_peak_intensity = Some(parse_finite_f64(raw, CV_BASE_PEAK_INTENSITY)?);
                }
            }
            CV_SCAN_START_TIME => {
                if self.retention_time_min.is_none()
                    && let Some(raw) = &cv.value
                {
                    let val = parse_finite_f64(raw, CV_SCAN_START_TIME)?;
                    self.retention_time_min = Some(time_to_minutes(
                        val,
                        cv.unit_accession.as_deref(),
                        cv.unit_name.as_deref(),
                    )?);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_scan_cv(&mut self, cv: &CvParam) -> Result<(), MsCoreError> {
        match cv.accession.as_str() {
            CV_SCAN_START_TIME => {
                if self.retention_time_min.is_none()
                    && let Some(raw) = &cv.value
                {
                    let val = parse_finite_f64(raw, CV_SCAN_START_TIME)?;
                    self.retention_time_min = Some(time_to_minutes(
                        val,
                        cv.unit_accession.as_deref(),
                        cv.unit_name.as_deref(),
                    )?);
                }
            }
            CV_POSITIVE_SCAN if self.polarity == Polarity::Unknown => {
                self.polarity = Polarity::Positive;
            }
            CV_NEGATIVE_SCAN if self.polarity == Polarity::Unknown => {
                self.polarity = Polarity::Negative;
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_selected_ion_cv(&mut self, cv: &CvParam) -> Result<(), MsCoreError> {
        if cv.accession == CV_SELECTED_ION_MZ
            && self.precursor_mz.is_none()
            && let Some(raw) = &cv.value
        {
            self.precursor_mz = Some(parse_finite_f64(raw, CV_SELECTED_ION_MZ)?);
        }
        Ok(())
    }

    fn build_record(self) -> Result<ParsedSpectrumRecord, MsCoreError> {
        if self.is_absorption_spectrum {
            let absorbance = if !self.absorbance_au.is_empty() {
                self.absorbance_au
            } else {
                self.intensities
            };
            if self.wavelengths_nm.len() != absorbance.len() {
                return Err(mzml_err(format!(
                    "PDA absorption spectrum {:?} has mismatched wavelength ({}) and absorbance ({}) array lengths",
                    self.id,
                    self.wavelengths_nm.len(),
                    absorbance.len()
                )));
            }
            return Ok(ParsedSpectrumRecord::Pda(RawPdaScan {
                id: self.id,
                retention_time_min: self.retention_time_min.unwrap_or(0.0),
                wavelengths_nm: self.wavelengths_nm,
                absorbance_au: absorbance,
            }));
        }
        Ok(ParsedSpectrumRecord::Ms(self.build()?))
    }

    fn build(self) -> Result<MsSpectrum, MsCoreError> {
        if self.mz.len() != self.intensities.len() {
            return Err(mzml_err(format!(
                "spectrum {:?} has mismatched m/z ({}) and intensity ({}) array lengths",
                self.id,
                self.mz.len(),
                self.intensities.len()
            )));
        }

        let tic = self.tic.unwrap_or_else(|| {
            self.intensities
                .iter()
                .copied()
                .filter(|v| v.is_finite() && *v > 0.0)
                .sum()
        });

        let (computed_bp_mz, computed_bp_inten) = if self.base_peak_mz.is_none()
            || self.base_peak_intensity.is_none()
        {
            let mut best: Option<(f64, f64)> = None;
            for (&mz, &inten) in self.mz.iter().zip(&self.intensities) {
                if mz.is_finite() && inten.is_finite() && best.is_none_or(|(_, bi)| inten > bi) {
                    best = Some((mz, inten));
                }
            }
            match best {
                Some((m, i)) => (Some(m), Some(i)),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        Ok(MsSpectrum {
            id: self.id,
            index: self.index,
            ms_level: self.ms_level.unwrap_or(1),
            retention_time_min: self.retention_time_min.unwrap_or(0.0),
            polarity: self.polarity,
            representation: self.representation,
            tic,
            base_peak_mz: self.base_peak_mz.or(computed_bp_mz),
            base_peak_intensity: self.base_peak_intensity.or(computed_bp_inten),
            precursor_mz: self.precursor_mz,
            mz: self.mz,
            intensities: self.intensities,
        })
    }
}

#[derive(Debug, Default)]
struct ChromatogramBuilder {
    id: String,
    kind: ChromatogramKind,
    target_mz: Option<f64>,
    wavelength_high_nm: Option<f64>,
    wavelength_low_nm: Option<f64>,
    rt_min: Vec<f64>,
    intensities: Vec<f64>,
}

impl ChromatogramBuilder {
    fn apply_cv(&mut self, cv: &CvParam) -> Result<(), MsCoreError> {
        match cv.accession.as_str() {
            CV_TIC_CHROMATOGRAM => self.kind = ChromatogramKind::Tic,
            CV_BPC_CHROMATOGRAM => self.kind = ChromatogramKind::Bpc,
            CV_SIC_CHROMATOGRAM => self.kind = ChromatogramKind::Sic,
            CV_EMR_SPECTRUM_OR_CHROM | CV_EMR_CHROMATOGRAM | CV_ABSORPTION_CHROMATOGRAM => {
                self.kind = ChromatogramKind::UvAbsorbance;
            }
            CV_ELSD_CHROMATOGRAM => self.kind = ChromatogramKind::Elsd,
            CV_HIGHEST_WAVELENGTH => {
                if let Some(raw) = &cv.value {
                    let val = parse_finite_f64(raw, CV_HIGHEST_WAVELENGTH)?;
                    let nm = wavelength_to_nm(
                        val,
                        cv.unit_accession.as_deref(),
                        cv.unit_name.as_deref(),
                    )?;
                    if nm > 0.0 {
                        self.wavelength_high_nm = Some(nm);
                    }
                }
            }
            CV_LOWEST_WAVELENGTH => {
                if let Some(raw) = &cv.value {
                    let val = parse_finite_f64(raw, CV_LOWEST_WAVELENGTH)?;
                    let nm = wavelength_to_nm(
                        val,
                        cv.unit_accession.as_deref(),
                        cv.unit_name.as_deref(),
                    )?;
                    if nm > 0.0 {
                        self.wavelength_low_nm = Some(nm);
                    }
                }
            }
            CV_SELECTED_ION_MZ => {
                if let Some(raw) = &cv.value {
                    self.target_mz = Some(parse_finite_f64(raw, CV_SELECTED_ION_MZ)?);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn build(mut self) -> Result<ChromatogramTrace, MsCoreError> {
        if self.rt_min.len() != self.intensities.len() {
            return Err(mzml_err(format!(
                "chromatogram {:?} has mismatched time ({}) and intensity ({}) array lengths",
                self.id,
                self.rt_min.len(),
                self.intensities.len()
            )));
        }
        if self.kind == ChromatogramKind::Other {
            let lower = self.id.trim().to_ascii_lowercase();
            if lower == "tic" {
                self.kind = ChromatogramKind::Tic;
            } else if lower == "bpc" {
                self.kind = ChromatogramKind::Bpc;
            } else if has_ascii_token(&lower, "elsd")
                || lower.contains("evaporative light")
                || has_ascii_token(&lower, "cad")
            {
                self.kind = ChromatogramKind::Elsd;
            } else if self.wavelength_high_nm.is_some()
                || self.wavelength_low_nm.is_some()
                || has_ascii_token(&lower, "uv")
                || has_ascii_token(&lower, "dad")
                || has_ascii_token(&lower, "pda")
                || has_ascii_token(&lower, "absorbance")
                || lower.starts_with("dad")
                || lower.starts_with("pda")
            {
                self.kind = ChromatogramKind::UvAbsorbance;
            }
        }

        let wavelength_nm = match (self.wavelength_low_nm, self.wavelength_high_nm) {
            (Some(lo), Some(hi)) => {
                let mid = 0.5 * (lo + hi);
                (mid.is_finite() && mid > 0.0).then_some(mid)
            }
            (Some(wl), None) | (None, Some(wl)) => (wl.is_finite() && wl > 0.0).then_some(wl),
            (None, None) if self.kind == ChromatogramKind::UvAbsorbance => {
                parse_wavelength_from_id(&self.id)
            }
            (None, None) => None,
        };

        Ok(ChromatogramTrace::from_points(
            self.id,
            self.kind,
            self.rt_min,
            self.intensities,
            self.target_mz,
        )
        .with_wavelength_nm(wavelength_nm))
    }
}

fn wavelength_to_nm(
    value: f64,
    unit_accession: Option<&str>,
    unit_name: Option<&str>,
) -> Result<f64, MsCoreError> {
    let converted = if let Some(acc) = unit_accession {
        match acc {
            UO_NANOMETER => value,
            UO_MICROMETER => value * 1_000.0,
            UO_METER => value * 1e9,
            _ => value,
        }
    } else if let Some(name) = unit_name {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("um")
            || trimmed.eq_ignore_ascii_case("µm")
            || trimmed.eq_ignore_ascii_case("micrometer")
            || trimmed.eq_ignore_ascii_case("micrometers")
        {
            value * 1_000.0
        } else if trimmed.eq_ignore_ascii_case("m")
            || trimmed.eq_ignore_ascii_case("meter")
            || trimmed.eq_ignore_ascii_case("meters")
        {
            value * 1e9
        } else {
            value
        }
    } else {
        value
    };
    if !converted.is_finite() {
        return Err(mzml_err(
            "wavelength overflowed to non-finite value during unit conversion",
        ));
    }
    Ok(converted)
}

fn has_ascii_token(lower: &str, token: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

/// Extract a UV-DAD / PDA detection wavelength in nanometers from chromatogram `id` strings
/// such as `"UV 254 nm"`, `"PDA Ch1 214nm@4.8nm"`, `"DAD1 A, Sig=254,4 Ref=360,100"`, or `"UV_280"`.
fn parse_wavelength_from_id(id: &str) -> Option<f64> {
    let lower = id.to_ascii_lowercase();
    let bytes = lower.as_bytes();

    // 1. Standard HPLC UV channel signature pattern: `Sig=<wavelength>,<bandwidth>`
    if let Some(sig_idx) = lower.find("sig=") {
        let rest = &lower[sig_idx + 4..];
        let num_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        if num_len > 0
            && let Ok(v) = rest[..num_len].parse::<f64>()
            && v.is_finite()
            && (100.0..=2500.0).contains(&v)
        {
            return Some(v);
        }
    }

    // 2. Explicit `<number>[ _]*nm` pattern (first occurrence, e.g. `UV 254 nm`, `214nm@4.8nm`).
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("nm") {
        let nm_pos = search_from + rel;
        let after = nm_pos + 2;
        search_from = after;
        if after < bytes.len() && bytes[after].is_ascii_alphabetic() {
            continue;
        }
        let mut end = nm_pos;
        while end > 0 && (bytes[end - 1].is_ascii_whitespace() || bytes[end - 1] == b'_') {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
            start -= 1;
        }
        if start < end
            && let Ok(v) = lower[start..end].parse::<f64>()
            && v.is_finite()
            && (100.0..=2500.0).contains(&v)
        {
            return Some(v);
        }
    }

    // 3. Fallback: `uv`, `dad`, `pda`, `wl` prefix followed by delimiter and a 3-4 digit wavelength.
    for prefix in ["uv", "dad", "pda", "wl"] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(prefix) {
            let idx = pos + rel;
            let after = idx + prefix.len();
            pos = after;
            let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphabetic();
            if !left_ok {
                continue;
            }
            let rest = lower[after..].trim_start_matches(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '_' | '-' | ':' | '=')
            });
            let num_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_digit() || *b == b'.')
                .count();
            if num_len > 0
                && let Ok(v) = rest[..num_len].parse::<f64>()
                && v.is_finite()
                && (100.0..=2500.0).contains(&v)
            {
                return Some(v);
            }
        }
    }

    None
}

#[derive(Debug)]
struct MzmlParser {
    seen_mzml_root: bool,
    require_mzml_root: bool,
    run_id: String,
    start_time_stamp: Option<String>,
    param_groups: ParamGroupMap,
    active_param_group: Option<(String, Vec<CvParam>)>,
    total_param_group_bytes: usize,
    total_expanded_params: usize,
    total_expanded_bytes: usize,
    spectra: Vec<MsSpectrum>,
    pda_scans: Vec<RawPdaScan>,
    chromatograms: Vec<ChromatogramTrace>,
    active_spectrum: Option<SpectrumBuilder>,
    active_chromatogram: Option<ChromatogramBuilder>,
    active_binary_array: Option<BinaryArrayBuilder>,
    in_scan: bool,
    in_selected_ion: bool,
    in_binary_text: bool,
    skip_current_binaries: bool,
    rt_filter_min: Option<(f64, f64)>,
    ms1_only: bool,
    pda_only: bool,
    total_decoded_bytes: usize,
    tag_stack: Vec<String>,
}

impl MzmlParser {
    fn new() -> Self {
        Self {
            seen_mzml_root: false,
            require_mzml_root: true,
            run_id: String::new(),
            start_time_stamp: None,
            param_groups: HashMap::new(),
            active_param_group: None,
            total_param_group_bytes: 0,
            total_expanded_params: 0,
            total_expanded_bytes: 0,
            spectra: Vec::new(),
            pda_scans: Vec::new(),
            chromatograms: Vec::new(),
            active_spectrum: None,
            active_chromatogram: None,
            active_binary_array: None,
            in_scan: false,
            in_selected_ion: false,
            in_binary_text: false,
            skip_current_binaries: false,
            rt_filter_min: None,
            ms1_only: false,
            pda_only: false,
            total_decoded_bytes: 0,
            tag_stack: Vec::new(),
        }
    }

    fn for_record(param_groups: ParamGroupMap) -> Self {
        let mut p = Self::new();
        p.require_mzml_root = false;
        p.param_groups = param_groups;
        p
    }

    fn parse_document(&mut self, text: &str) -> Result<(), MsCoreError> {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut pos = 0usize;
        let mut seen_any_root = false;

        while pos < len {
            if bytes[pos] == b'<' {
                if text[pos..].starts_with("<!--") {
                    let Some(end_rel) = text[pos + 4..].find("-->") else {
                        return Err(mzml_err("unterminated XML comment"));
                    };
                    pos = pos + 4 + end_rel + 3;
                } else if text[pos..].starts_with("<![CDATA[") {
                    let Some(end_rel) = text[pos + 9..].find("]]>") else {
                        return Err(mzml_err("unterminated XML CDATA section"));
                    };
                    let cdata = &text[pos + 9..pos + 9 + end_rel];
                    self.on_cdata(cdata)?;
                    pos = pos + 9 + end_rel + 3;
                } else if text[pos..].starts_with("<!") {
                    return Err(mzml_err(
                        "forbidden XML DTD / <!DOCTYPE / <!ENTITY declaration (XXE protection)",
                    ));
                } else if text[pos..].starts_with("<?") {
                    let Some(end_rel) = text[pos + 2..].find("?>") else {
                        return Err(mzml_err("unterminated XML processing instruction"));
                    };
                    pos = pos + 2 + end_rel + 2;
                } else if text[pos..].starts_with("</") {
                    pos += 2;
                    let name = parse_xml_name(text, &mut pos)?;
                    skip_ws(bytes, &mut pos);
                    if pos >= len || bytes[pos] != b'>' {
                        return Err(mzml_err(format!("malformed closing tag </{name}>")));
                    }
                    pos += 1;
                    let Some(expected) = self.tag_stack.pop() else {
                        return Err(mzml_err(format!("unexpected closing tag </{name}>")));
                    };
                    if expected != name {
                        return Err(mzml_err(format!(
                            "mismatched closing tag </{name}> (expected </{expected}>)"
                        )));
                    }
                    self.on_end_element(local_name(name))?;
                } else {
                    if self.tag_stack.is_empty() && seen_any_root {
                        return Err(mzml_err("multiple top-level XML root elements"));
                    }
                    seen_any_root = true;

                    pos += 1;
                    let raw_name = parse_xml_name(text, &mut pos)?;
                    let mut attrs: Vec<(String, String)> = Vec::new();
                    let self_closing = parse_attributes(text, &mut pos, &mut attrs)?;

                    if self.tag_stack.len() >= MAX_XML_DEPTH {
                        return Err(mzml_err(format!(
                            "XML nesting depth exceeds maximum allowed ({MAX_XML_DEPTH})"
                        )));
                    }
                    if !self_closing {
                        self.tag_stack.push(raw_name.to_string());
                    }

                    let lname = local_name(raw_name);
                    self.on_start_element(lname, &attrs)?;
                    if self_closing {
                        self.on_end_element(lname)?;
                    }
                }
            } else {
                let next_lt = bytes[pos..]
                    .iter()
                    .position(|&b| b == b'<')
                    .map_or(len, |rel| pos + rel);
                let chunk = &text[pos..next_lt];
                pos = next_lt;
                self.on_text(chunk)?;
            }
        }

        if let Some(unclosed) = self.tag_stack.last() {
            return Err(mzml_err(format!("unclosed XML element <{unclosed}>")));
        }
        if self.require_mzml_root && !self.seen_mzml_root {
            return Err(mzml_err("missing <mzML> root element"));
        }
        Ok(())
    }

    fn on_start_element(
        &mut self,
        name: &str,
        attrs: &[(String, String)],
    ) -> Result<(), MsCoreError> {
        match name {
            "mzML" => {
                self.seen_mzml_root = true;
            }
            "run" => {
                if let Some(id) = find_attr(attrs, "id") {
                    self.run_id = id.to_string();
                }
                if let Some(ts) = find_attr(attrs, "startTimeStamp") {
                    self.start_time_stamp = Some(ts.to_string());
                }
            }
            "referenceableParamGroup" => {
                if self.active_param_group.is_some() {
                    return Err(mzml_err(
                        "nested <referenceableParamGroup> is not allowed",
                    ));
                }
                if self.param_groups.len() >= MAX_PARAM_GROUPS {
                    return Err(mzml_err(format!(
                        "referenceableParamGroup count exceeds maximum ({MAX_PARAM_GROUPS})"
                    )));
                }
                if let Some(id) = find_attr(attrs, "id") {
                    self.total_param_group_bytes =
                        self.total_param_group_bytes.saturating_add(id.len());
                    if self.total_param_group_bytes > MAX_PARAM_GROUP_BYTES {
                        return Err(mzml_err(format!(
                            "referenceableParamGroup total bytes exceed maximum ({MAX_PARAM_GROUP_BYTES})"
                        )));
                    }
                    self.active_param_group = Some((id.to_string(), Vec::new()));
                }
            }
            "spectrum" => {
                if self.active_spectrum.is_some() || self.active_chromatogram.is_some() {
                    return Err(mzml_err("nested <spectrum> element is not allowed"));
                }
                if self.spectra.len() >= MAX_SPECTRA {
                    return Err(mzml_err(format!(
                        "spectrum count exceeds maximum allowed ({MAX_SPECTRA})"
                    )));
                }
                let id = find_attr(attrs, "id").unwrap_or("").to_string();
                let index = find_attr(attrs, "index")
                    .map(str::trim)
                    .filter(|v| v.len() <= MAX_NUMERIC_CV_LEN)
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(self.spectra.len());
                self.active_spectrum = Some(SpectrumBuilder {
                    id,
                    index,
                    ..SpectrumBuilder::default()
                });
            }
            "chromatogram" => {
                if self.active_chromatogram.is_some() || self.active_spectrum.is_some() {
                    return Err(mzml_err("nested <chromatogram> element is not allowed"));
                }
                if self.chromatograms.len() >= MAX_CHROMATOGRAMS {
                    return Err(mzml_err(format!(
                        "chromatogram count exceeds maximum allowed ({MAX_CHROMATOGRAMS})"
                    )));
                }
                let id = find_attr(attrs, "id").unwrap_or("").to_string();
                self.active_chromatogram = Some(ChromatogramBuilder {
                    id,
                    ..ChromatogramBuilder::default()
                });
            }
            "scan" => {
                if self.active_spectrum.is_some() {
                    self.in_scan = true;
                }
            }
            "selectedIon" => {
                if self.active_spectrum.is_some() {
                    self.in_selected_ion = true;
                }
            }
            "binaryDataArrayList" => {
                self.skip_current_binaries = false;
                if let Some(spec) = self.active_spectrum.as_ref() {
                    if self.pda_only && !spec.is_absorption_spectrum {
                        self.skip_current_binaries = true;
                    }
                    if self.ms1_only {
                        if spec.is_absorption_spectrum {
                            self.skip_current_binaries = true;
                        } else if let Some(lvl) = spec.ms_level
                            && lvl != 1
                        {
                            self.skip_current_binaries = true;
                        }
                    }
                    if let (Some((lo, hi)), Some(rt)) = (self.rt_filter_min, spec.retention_time_min)
                        && (rt < lo || rt > hi)
                    {
                        self.skip_current_binaries = true;
                    }
                }
            }
            "binaryDataArray" => {
                if self.active_binary_array.is_some() {
                    return Err(mzml_err("nested <binaryDataArray> element is not allowed"));
                }
                if !self.skip_current_binaries
                    && (self.active_spectrum.is_some() || self.active_chromatogram.is_some())
                {
                    self.active_binary_array = Some(BinaryArrayBuilder::default());
                }
            }
            "binary" => {
                if let Some(ba) = self.active_binary_array.as_mut() {
                    ba.has_binary_elem = true;
                    self.in_binary_text = true;
                }
            }
            "cvParam" => {
                if let Some(accession) = find_attr(attrs, "accession") {
                    let cv = CvParam {
                        accession: accession.to_string(),
                        value: find_attr(attrs, "value").map(str::to_string),
                        unit_accession: find_attr(attrs, "unitAccession").map(str::to_string),
                        unit_name: find_attr(attrs, "unitName").map(str::to_string),
                    };
                    self.dispatch_cv_param(cv)?;
                }
            }
            "referenceableParamGroupRef" => {
                if self.active_param_group.is_some() {
                    return Err(mzml_err(
                        "nested referenceableParamGroupRef inside referenceableParamGroup is not allowed",
                    ));
                }
                if let Some(group_ref) = find_attr(attrs, "ref")
                    && let Some((params, group_bytes)) = self
                        .param_groups
                        .get(group_ref)
                        .map(|(p, bytes)| (Arc::clone(p), *bytes))
                {
                    self.total_expanded_params =
                        self.total_expanded_params.saturating_add(params.len());
                    if self.total_expanded_params > MAX_TOTAL_EXPANDED_PARAMS {
                        return Err(mzml_err(format!(
                            "expanded referenceableParamGroup parameter count exceeds maximum ({MAX_TOTAL_EXPANDED_PARAMS})"
                        )));
                    }
                    self.total_expanded_bytes =
                        self.total_expanded_bytes.saturating_add(group_bytes);
                    if self.total_expanded_bytes > MAX_TOTAL_EXPANDED_BYTES {
                        return Err(MsCoreError::TooLarge {
                            path: PathBuf::from("<mzml:referenceableParamGroup>"),
                            actual_bytes: self.total_expanded_bytes as u64,
                            max_bytes: MAX_TOTAL_EXPANDED_BYTES,
                        });
                    }
                    for cv in params.iter() {
                        self.apply_cv_param_to_active_target(cv)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch_cv_param(&mut self, mut cv: CvParam) -> Result<(), MsCoreError> {
        if self.active_param_group.is_some() {
            let cv_bytes = cv
                .accession
                .len()
                .saturating_add(cv.value.as_ref().map_or(0, String::len))
                .saturating_add(cv.unit_accession.as_ref().map_or(0, String::len))
                .saturating_add(cv.unit_name.as_ref().map_or(0, String::len));
            self.total_param_group_bytes = self.total_param_group_bytes.saturating_add(cv_bytes);
            if self.total_param_group_bytes > MAX_PARAM_GROUP_BYTES {
                return Err(mzml_err(format!(
                    "referenceableParamGroup total bytes exceed maximum ({MAX_PARAM_GROUP_BYTES})"
                )));
            }
            if let Some(v) = cv.value.as_mut() {
                let trimmed = v.trim();
                if trimmed.len() != v.len() {
                    *v = trimmed.to_string();
                }
            }
            if let Some(u) = cv.unit_name.as_mut() {
                let trimmed = u.trim();
                if trimmed.len() != u.len() {
                    *u = trimmed.to_string();
                }
            }
            if let Some((_, group_params)) = self.active_param_group.as_mut() {
                if group_params.len() >= MAX_PARAMS_PER_GROUP {
                    return Err(mzml_err(format!(
                        "referenceableParamGroup exceeds maximum CV params ({MAX_PARAMS_PER_GROUP})"
                    )));
                }
                group_params.push(cv);
            }
            return Ok(());
        }
        self.apply_cv_param_to_active_target(&cv)
    }

    fn apply_cv_param_to_active_target(&mut self, cv: &CvParam) -> Result<(), MsCoreError> {
        if let Some(ba) = self.active_binary_array.as_mut() {
            ba.apply_cv(cv);
            return Ok(());
        }
        if let Some(spec) = self.active_spectrum.as_mut() {
            if self.in_selected_ion {
                spec.apply_selected_ion_cv(cv)?;
            } else if self.in_scan {
                spec.apply_scan_cv(cv)?;
            } else {
                spec.apply_spectrum_cv(cv)?;
            }
            return Ok(());
        }
        if let Some(chrom) = self.active_chromatogram.as_mut() {
            chrom.apply_cv(cv)?;
        }
        Ok(())
    }

    fn on_text(&mut self, chunk: &str) -> Result<(), MsCoreError> {
        if self.tag_stack.is_empty() {
            if !chunk.bytes().all(|b| b.is_ascii_whitespace()) {
                return Err(mzml_err("unexpected non-whitespace text outside XML root"));
            }
            return Ok(());
        }

        if self.in_binary_text {
            let decoded_text;
            let src = if chunk.contains('&') {
                decoded_text = unescape_xml(chunk)?;
                decoded_text.as_str()
            } else {
                chunk
            };
            if let Some(ba) = self.active_binary_array.as_mut() {
                ba.binary_b64
                    .extend(src.chars().filter(|c| !c.is_ascii_whitespace()));
            }
        } else if chunk.contains('&') {
            // Validate all entity references in element text (rejects unknown/XXE entities).
            let _ = unescape_xml(chunk)?;
        }
        Ok(())
    }

    fn on_cdata(&mut self, cdata: &str) -> Result<(), MsCoreError> {
        if self.tag_stack.is_empty() {
            return Err(mzml_err("CDATA section outside XML root"));
        }
        if self.in_binary_text
            && let Some(ba) = self.active_binary_array.as_mut()
        {
            ba.binary_b64
                .extend(cdata.chars().filter(|c| !c.is_ascii_whitespace()));
        }
        Ok(())
    }

    fn on_end_element(&mut self, name: &str) -> Result<(), MsCoreError> {
        match name {
            "referenceableParamGroup" => {
                if let Some((id, params)) = self.active_param_group.take() {
                    let group_bytes = params.iter().fold(0usize, |acc, cv| {
                        acc.saturating_add(cv.accession.len())
                            .saturating_add(cv.value.as_ref().map_or(0, String::len))
                            .saturating_add(cv.unit_accession.as_ref().map_or(0, String::len))
                            .saturating_add(cv.unit_name.as_ref().map_or(0, String::len))
                    });
                    self.param_groups
                        .insert(id, (Arc::from(params), group_bytes));
                }
            }
            "binary" => {
                self.in_binary_text = false;
            }
            "binaryDataArray" => {
                self.in_binary_text = false;
                if let Some(ba) = self.active_binary_array.take()
                    && ba.has_binary_elem
                    && let Some((kind, values)) = ba.decode(&mut self.total_decoded_bytes)?
                {
                    if let Some(spec) = self.active_spectrum.as_mut() {
                        match kind {
                            ArrayKind::Mz => spec.mz = values,
                            ArrayKind::Intensity => spec.intensities = values,
                            ArrayKind::Wavelength => spec.wavelengths_nm = values,
                            ArrayKind::Absorbance => spec.absorbance_au = values,
                            ArrayKind::Time | ArrayKind::Other => {}
                        }
                    } else if let Some(chrom) = self.active_chromatogram.as_mut() {
                        match kind {
                            ArrayKind::Time => chrom.rt_min = values,
                            ArrayKind::Intensity | ArrayKind::Absorbance => {
                                chrom.intensities = values;
                            }
                            ArrayKind::Mz | ArrayKind::Wavelength | ArrayKind::Other => {}
                        }
                    }
                }
            }
            "scan" => {
                self.in_scan = false;
            }
            "selectedIon" => {
                self.in_selected_ion = false;
            }
            "spectrum" => {
                self.in_scan = false;
                self.in_selected_ion = false;
                self.active_binary_array = None;
                self.in_binary_text = false;
                let was_skipped = self.skip_current_binaries;
                self.skip_current_binaries = false;
                if let Some(builder) = self.active_spectrum.take()
                    && !was_skipped
                {
                    match builder.build_record()? {
                        ParsedSpectrumRecord::Ms(spec) => {
                            let ms_ok = !self.ms1_only || spec.ms_level == 1;
                            let rt_ok = self.rt_filter_min.is_none_or(|(lo, hi)| {
                                spec.retention_time_min >= lo && spec.retention_time_min <= hi
                            });
                            if !self.pda_only && ms_ok && rt_ok {
                                self.spectra.push(spec);
                            }
                        }
                        ParsedSpectrumRecord::Pda(scan) => {
                            let rt_ok = self.rt_filter_min.is_none_or(|(lo, hi)| {
                                scan.retention_time_min >= lo && scan.retention_time_min <= hi
                            });
                            if !self.ms1_only && rt_ok {
                                self.pda_scans.push(scan);
                            }
                        }
                    }
                }
            }
            "chromatogram" => {
                self.active_binary_array = None;
                self.in_binary_text = false;
                if let Some(builder) = self.active_chromatogram.take() {
                    self.chromatograms.push(builder.build()?);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(self, sha256: String) -> MzmlRun {
        let parsed_tic = self
            .chromatograms
            .iter()
            .find(|c| c.kind == ChromatogramKind::Tic && !c.is_empty())
            .cloned();
        let parsed_bpc = self
            .chromatograms
            .iter()
            .find(|c| c.kind == ChromatogramKind::Bpc && !c.is_empty())
            .cloned();

        let (tic, tic_synthesized) = match parsed_tic {
            Some(trace) => (trace, false),
            None => (synthesize_tic(&self.spectra), true),
        };
        let (bpc, bpc_synthesized) = match parsed_bpc {
            Some(trace) => (trace, false),
            None => (synthesize_bpc(&self.spectra), true),
        };

        MzmlRun {
            run_id: self.run_id,
            start_time_stamp: self.start_time_stamp,
            spectra: self.spectra,
            chromatograms: self.chromatograms,
            tic,
            bpc,
            tic_synthesized,
            bpc_synthesized,
            sha256,
        }
    }
}

fn synthesize_tic(spectra: &[MsSpectrum]) -> ChromatogramTrace {
    let mut rt_min = Vec::new();
    let mut intensities = Vec::new();
    for spec in spectra.iter().filter(|s| s.ms_level == 1) {
        if spec.retention_time_min.is_finite() && spec.tic.is_finite() {
            rt_min.push(spec.retention_time_min);
            intensities.push(spec.tic);
        }
    }
    ChromatogramTrace::from_points("TIC", ChromatogramKind::Tic, rt_min, intensities, None)
}

fn synthesize_bpc(spectra: &[MsSpectrum]) -> ChromatogramTrace {
    let mut rt_min = Vec::new();
    let mut intensities = Vec::new();
    for spec in spectra.iter().filter(|s| s.ms_level == 1) {
        let bp = spec.base_peak_intensity.unwrap_or(0.0);
        if spec.retention_time_min.is_finite() && bp.is_finite() {
            rt_min.push(spec.retention_time_min);
            intensities.push(bp);
        }
    }
    ChromatogramTrace::from_points("BPC", ChromatogramKind::Bpc, rt_min, intensities, None)
}

pub(crate) fn parse_header_preamble(text: &str) -> Result<ParsedHeader, MsCoreError> {
    let mut parser = MzmlParser::new();
    parser.require_mzml_root = false;
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    while pos < len {
        if bytes[pos] == b'<' {
            if text[pos..].starts_with("<!--") {
                let Some(end_rel) = text[pos + 4..].find("-->") else {
                    break;
                };
                pos = pos + 4 + end_rel + 3;
            } else if text[pos..].starts_with("<![CDATA[") {
                let Some(end_rel) = text[pos + 9..].find("]]>") else {
                    break;
                };
                pos = pos + 9 + end_rel + 3;
            } else if text[pos..].starts_with("<!") {
                return Err(mzml_err(
                    "forbidden XML DTD / <!DOCTYPE / <!ENTITY declaration (XXE protection)",
                ));
            } else if text[pos..].starts_with("<?") {
                let Some(end_rel) = text[pos + 2..].find("?>") else {
                    break;
                };
                pos = pos + 2 + end_rel + 2;
            } else if text[pos..].starts_with("</") {
                pos += 2;
                let Ok(name) = parse_xml_name(text, &mut pos) else {
                    break;
                };
                skip_ws(bytes, &mut pos);
                if pos >= len || bytes[pos] != b'>' {
                    break;
                }
                pos += 1;
                let lname = local_name(name);
                if lname == "referenceableParamGroup" {
                    parser.on_end_element(lname)?;
                }
                parser.tag_stack.pop();
            } else {
                pos += 1;
                let Ok(raw_name) = parse_xml_name(text, &mut pos) else {
                    break;
                };
                let mut attrs = Vec::new();
                let Ok(self_closing) = parse_attributes(text, &mut pos, &mut attrs) else {
                    break;
                };
                let lname = local_name(raw_name);
                if matches!(lname, "spectrumList" | "chromatogramList" | "spectrum" | "chromatogram") {
                    break;
                }
                if !self_closing {
                    if parser.tag_stack.len() >= MAX_XML_DEPTH {
                        return Err(mzml_err(format!(
                            "XML nesting depth exceeds maximum allowed ({MAX_XML_DEPTH})"
                        )));
                    }
                    parser.tag_stack.push(raw_name.to_string());
                }
                if matches!(
                    lname,
                    "mzML" | "run" | "referenceableParamGroup" | "cvParam"
                ) {
                    parser.on_start_element(lname, &attrs)?;
                    if self_closing {
                        parser.on_end_element(lname)?;
                    }
                }
            }
        } else {
            let next_lt = bytes[pos..]
                .iter()
                .position(|&b| b == b'<')
                .map_or(len, |rel| pos + rel);
            pos = next_lt;
        }
    }

    Ok(ParsedHeader {
        run_id: parser.run_id,
        start_time_stamp: parser.start_time_stamp,
        param_groups: parser.param_groups,
    })
}

pub(crate) fn parse_single_spectrum_xml(
    record_xml: &str,
    param_groups: &ParamGroupMap,
    rt_filter_min: Option<(f64, f64)>,
    ms1_only: bool,
    pda_only: bool,
) -> Result<Option<ParsedSpectrumRecord>, MsCoreError> {
    let mut parser = MzmlParser::for_record(param_groups.clone());
    parser.rt_filter_min = rt_filter_min;
    parser.ms1_only = ms1_only;
    parser.pda_only = pda_only;
    parser.parse_document(record_xml)?;
    if let Some(spec) = parser.spectra.into_iter().next() {
        return Ok(Some(ParsedSpectrumRecord::Ms(spec)));
    }
    if let Some(pda) = parser.pda_scans.into_iter().next() {
        return Ok(Some(ParsedSpectrumRecord::Pda(pda)));
    }
    Ok(None)
}

pub(crate) fn parse_single_chromatogram_xml(
    record_xml: &str,
    param_groups: &ParamGroupMap,
) -> Result<ChromatogramTrace, MsCoreError> {
    let mut parser = MzmlParser::for_record(param_groups.clone());
    parser.parse_document(record_xml)?;
    parser
        .chromatograms
        .into_iter()
        .next()
        .ok_or_else(|| mzml_err("XML record did not contain a <chromatogram> element"))
}

pub(crate) fn parse_pda_scans_from_mzml(bytes: &[u8]) -> Result<Vec<RawPdaScan>, MsCoreError> {
    if bytes.len() > MAX_MZML_BYTES {
        return Err(MsCoreError::TooLarge {
            path: PathBuf::from("<mzml:pda>"),
            actual_bytes: bytes.len() as u64,
            max_bytes: MAX_MZML_BYTES,
        });
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(stripped)
        .map_err(|e| mzml_err(format!("mzML input is not valid UTF-8: {e}")))?;
    let mut parser = MzmlParser::new();
    parser.pda_only = true;
    parser.parse_document(text)?;
    Ok(parser.pda_scans)
}

pub(crate) fn local_name(raw: &str) -> &str {
    raw.rsplit_once(':').map_or(raw, |(_, local)| local)
}

pub(crate) fn find_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

pub(crate) fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn is_xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}

fn is_xml_name_char(b: u8) -> bool {
    is_xml_name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

pub(crate) fn parse_xml_name<'a>(text: &'a str, pos: &mut usize) -> Result<&'a str, MsCoreError> {
    let bytes = text.as_bytes();
    let start = *pos;
    if start >= bytes.len() || !is_xml_name_start(bytes[start]) {
        return Err(mzml_err("invalid or missing XML element/attribute name"));
    }
    *pos += 1;
    while *pos < bytes.len() && is_xml_name_char(bytes[*pos]) {
        *pos += 1;
    }
    Ok(&text[start..*pos])
}

pub(crate) fn parse_attributes(
    text: &str,
    pos: &mut usize,
    attrs: &mut Vec<(String, String)>,
) -> Result<bool, MsCoreError> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut attr_count = 0usize;

    loop {
        let ws_start = *pos;
        skip_ws(bytes, pos);
        let saw_ws = *pos > ws_start;

        if *pos >= len {
            return Err(mzml_err("unterminated XML start tag"));
        }
        if bytes[*pos] == b'>' {
            *pos += 1;
            return Ok(false);
        }
        if text[*pos..].starts_with("/>") {
            *pos += 2;
            return Ok(true);
        }

        if !saw_ws && attr_count > 0 {
            return Err(mzml_err("missing whitespace between XML attributes"));
        }
        if attr_count >= MAX_ATTRS_PER_TAG {
            return Err(mzml_err(format!(
                "XML element exceeds maximum attribute count ({MAX_ATTRS_PER_TAG})"
            )));
        }

        let attr_raw_name = parse_xml_name(text, pos)?;
        skip_ws(bytes, pos);
        if *pos >= len || bytes[*pos] != b'=' {
            return Err(mzml_err(format!(
                "expected '=' after XML attribute {attr_raw_name:?}"
            )));
        }
        *pos += 1;
        skip_ws(bytes, pos);
        if *pos >= len || (bytes[*pos] != b'"' && bytes[*pos] != b'\'') {
            return Err(mzml_err(format!(
                "expected quoted value for XML attribute {attr_raw_name:?}"
            )));
        }
        let quote = bytes[*pos];
        *pos += 1;
        let val_start = *pos;
        while *pos < len && bytes[*pos] != quote {
            if bytes[*pos] == b'<' {
                return Err(mzml_err("unescaped '<' inside XML attribute value"));
            }
            *pos += 1;
        }
        if *pos >= len {
            return Err(mzml_err(format!(
                "unterminated value for XML attribute {attr_raw_name:?}"
            )));
        }
        let raw_val = &text[val_start..*pos];
        *pos += 1; // consume closing quote
        attr_count += 1;

        let unescaped = if raw_val.contains('&') {
            unescape_xml(raw_val)?
        } else {
            raw_val.to_string()
        };
        // Ignore XML namespace declarations so e.g. `xmlns:id="..."` never shadows `id="..."`.
        if attr_raw_name != "xmlns" && !attr_raw_name.starts_with("xmlns:") {
            attrs.push((local_name(attr_raw_name).to_string(), unescaped));
        }
    }
}

/// Strictly decode XML predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`)
/// and bounded numeric character references (`&#...;`, `&#x...;`), rejecting any unknown
/// or custom entity references (XXE / billion-laughs protection).
pub(crate) fn unescape_xml(input: &str) -> Result<String, MsCoreError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(mzml_err("unterminated XML entity reference"));
        };
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with('#') => {
                let code = if let Some(hex) =
                    entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X"))
                {
                    if hex.is_empty() || hex.len() > 6 {
                        return Err(mzml_err(format!("invalid hex XML character reference &{entity};")));
                    }
                    u32::from_str_radix(hex, 16)
                        .map_err(|_| mzml_err(format!("invalid hex XML character reference &{entity};")))?
                } else {
                    let dec = &entity[1..];
                    if dec.is_empty() || dec.len() > 7 {
                        return Err(mzml_err(format!("invalid XML character reference &{entity};")));
                    }
                    dec.parse::<u32>()
                        .map_err(|_| mzml_err(format!("invalid XML character reference &{entity};")))?
                };
                let ch = char::from_u32(code).filter(|&c| {
                    c == '\t' || c == '\n' || c == '\r' || (c as u32) >= 0x20
                }).ok_or_else(|| {
                    mzml_err(format!("invalid Unicode code point in XML reference &{entity};"))
                })?;
                out.push(ch);
            }
            _ => {
                return Err(mzml_err(format!(
                    "forbidden or unknown XML entity reference &{entity};"
                )));
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_u8(raw: &str, key: &str) -> Result<u8, MsCoreError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_NUMERIC_CV_LEN {
        return Err(mzml_err(format!(
            "numeric value for {key} exceeds maximum length ({MAX_NUMERIC_CV_LEN} bytes)"
        )));
    }
    trimmed
        .parse::<u8>()
        .map_err(|_| mzml_err(format!("invalid ms level value {trimmed:?}")))
}

fn parse_finite_f64(raw: &str, key: &str) -> Result<f64, MsCoreError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_NUMERIC_CV_LEN {
        return Err(mzml_err(format!(
            "numeric value for {key} exceeds maximum length ({MAX_NUMERIC_CV_LEN} bytes)"
        )));
    }
    let v = trimmed
        .parse::<f64>()
        .map_err(|_| mzml_err(format!("invalid numeric value {trimmed:?} for {key}")))?;
    if !v.is_finite() {
        return Err(mzml_err(format!("non-finite value {trimmed:?} for {key}")));
    }
    Ok(v)
}

fn time_to_minutes(
    value: f64,
    unit_accession: Option<&str>,
    unit_name: Option<&str>,
) -> Result<f64, MsCoreError> {
    TimeUnit::from_cv(unit_accession, unit_name).to_minutes(value)
}

// ============================================================================
// Deterministic Chromatographic Peak Integration & Area-% Purity
// ============================================================================

/// Configuration for deterministic baseline-subtracted chromatographic peak integration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PeakIntegrationConfig {
    /// Minimum baseline-subtracted peak height as a fraction of the tallest peak in the trace
    /// (default `0.002`, i.e. 0.2% of max height — resolves minor enantiomers down to >99:1 er).
    pub min_relative_height: f64,
    /// Minimum absolute baseline-subtracted peak height (default `0.0`).
    pub min_absolute_height: f64,
    /// Minimum peak area percentage of total integrated area (default `0.05%`); smaller noise
    /// peaks are pruned prior to final 100% area normalization.
    pub min_area_pct: f64,
    /// Minimum retention-time separation in minutes between adjacent resolved peak apexes
    /// (default `0.02` min = 1.2 s).
    pub min_peak_distance_min: f64,
    /// Minimum number of trace points required for a peak interval (default `3`).
    pub min_peak_points: usize,
    /// Optional retention-time integration window `(rt_start_min, rt_end_min)` (e.g. to exclude
    /// the solvent void front). `None` integrates the full trace.
    pub rt_window_min: Option<(f64, f64)>,
}

impl Default for PeakIntegrationConfig {
    fn default() -> Self {
        Self {
            min_relative_height: 0.002,
            min_absolute_height: 0.0,
            min_area_pct: 0.05,
            min_peak_distance_min: 0.02,
            min_peak_points: 3,
            rt_window_min: None,
        }
    }
}

/// A baseline-subtracted, integrated chromatographic peak with area-% purity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntegratedChromatogramPeak {
    /// 1-based peak index ordered by ascending `apex_rt_min`.
    pub peak_index: usize,
    /// Peak start retention time in minutes.
    pub rt_start_min: f64,
    /// Peak end retention time in minutes.
    pub rt_end_min: f64,
    /// Peak apex retention time in minutes.
    pub apex_rt_min: f64,
    /// Raw signal intensity at the apex.
    pub raw_apex_intensity: f64,
    /// Baseline-subtracted signal height at the apex.
    pub apex_height: f64,
    /// Baseline level at `rt_start_min`.
    pub baseline_start: f64,
    /// Baseline level at `rt_end_min`.
    pub baseline_end: f64,
    /// Baseline-subtracted trapezoidal peak area (`intensity · min`).
    pub area: f64,
    /// Area percentage (`100.0 * area / total_integrated_area`), summing to `100.0%` across
    /// all reported peaks.
    pub area_pct: f64,
    /// Full width at half maximum (minutes) measured on the baseline-subtracted peak profile.
    pub fwhm_min: Option<f64>,
    /// `true` if this peak shares a valley-drop boundary with an adjacent co-eluting peak.
    pub is_valley_split: bool,
}

/// Compute USP `<621>` / Ph. Eur. 2.2.46 chromatographic resolution from apex retention times
/// and half-height peak widths (FWHM, minutes):
///
/// `R_s = 1.18 * (t_R2 - t_R1) / (w_{0.5,1} + w_{0.5,2})`.
///
/// Returns `None` if any input is non-finite, widths are non-positive, or `t_R2 <= t_R1`.
#[must_use]
pub fn usp_resolution_fwhm(
    rt1_min: f64,
    fwhm1_min: f64,
    rt2_min: f64,
    fwhm2_min: f64,
) -> Option<f64> {
    if !(rt1_min.is_finite()
        && fwhm1_min.is_finite()
        && rt2_min.is_finite()
        && fwhm2_min.is_finite())
    {
        return None;
    }
    let dt = rt2_min - rt1_min;
    let width_sum = fwhm1_min + fwhm2_min;
    if dt <= 0.0 || fwhm1_min <= 0.0 || fwhm2_min <= 0.0 || width_sum <= 0.0 {
        return None;
    }
    let rs = USP_RESOLUTION_FWHM_FACTOR * dt / width_sum;
    rs.is_finite().then_some(rs)
}

/// Deterministically detect and integrate chromatographic peaks from a [`ChromatogramTrace`]
/// using rubber-band lower-convex-hull baseline subtraction, perpendicular valley-drop splitting
/// for partially resolved doublets, FWHM measurement, and area-% purity normalization.
#[must_use]
pub fn integrate_chromatogram_peaks(
    trace: &ChromatogramTrace,
    config: &PeakIntegrationConfig,
) -> Vec<IntegratedChromatogramPeak> {
    let min_rel = if config.min_relative_height.is_finite() {
        config.min_relative_height.clamp(0.0, 1.0)
    } else {
        0.002
    };
    let min_abs = if config.min_absolute_height.is_finite() && config.min_absolute_height > 0.0 {
        config.min_absolute_height
    } else {
        0.0
    };
    let min_area_pct = if config.min_area_pct.is_finite() {
        config.min_area_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let min_dist = if config.min_peak_distance_min.is_finite() && config.min_peak_distance_min >= 0.0
    {
        config.min_peak_distance_min
    } else {
        0.0
    };
    let min_pts = config.min_peak_points.max(2);

    let rt_window = match config.rt_window_min {
        Some((a, b)) if a.is_finite() && b.is_finite() => Some((a.min(b), a.max(b))),
        Some(_) => return Vec::new(),
        None => None,
    };

    // Collect finite points, sorted by ascending retention time.
    let len = trace.rt_min.len().min(trace.intensities.len());
    let mut pts: Vec<(f64, f64)> = Vec::with_capacity(len);
    for i in 0..len {
        let rt = trace.rt_min[i];
        let y = trace.intensities[i];
        if !(rt.is_finite() && y.is_finite()) {
            continue;
        }
        if let Some((lo, hi)) = rt_window
            && (rt < lo || rt > hi)
        {
            continue;
        }
        pts.push((rt, y));
    }
    if pts.len() < 3 {
        return Vec::new();
    }
    if !pts.windows(2).all(|w| w[0].0 <= w[1].0) {
        pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    }

    let n = pts.len();
    let rt: Vec<f64> = pts.iter().map(|&(t, _)| t).collect();
    let y: Vec<f64> = pts.iter().map(|&(_, v)| v).collect();

    // Stage 1: Global lower-convex-hull (rubber-band) baseline removes flat offsets and linear
    // or concave-up gradient drift exactly without distorting peak shapes.
    let all_indices: Vec<usize> = (0..n).collect();
    let global_hull = lower_convex_hull_subset(&rt, &y, &all_indices);
    let global_baseline = eval_hull_baseline(&rt, &y, &global_hull, 0, n - 1);

    let mut y_corr = Vec::with_capacity(n);
    let mut max_corr = 0.0_f64;
    for i in 0..n {
        let diff = (y[i] - global_baseline[i]).max(0.0);
        if diff > max_corr {
            max_corr = diff;
        }
        y_corr.push(diff);
    }
    if max_corr <= 0.0 {
        return Vec::new();
    }

    let height_threshold = min_abs.max(min_rel * max_corr);

    // Stage 2: Find all local maxima (including flat-top plateaus) exceeding `height_threshold`.
    let mut candidates: Vec<usize> = Vec::new();
    let mut i = 1usize;
    while i + 1 < n {
        if y_corr[i] > y_corr[i - 1] {
            let mut j = i;
            while j + 1 < n && y_corr[j + 1] == y_corr[i] {
                j += 1;
            }
            if j + 1 < n && y_corr[j] > y_corr[j + 1] {
                let mid = (i + j) / 2;
                if y_corr[mid] >= height_threshold && y_corr[mid] > 0.0 {
                    candidates.push(mid);
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    if candidates.is_empty() {
        return Vec::new();
    }

    // Greedy non-maximum suppression enforcing `min_peak_distance_min` (tallest peaks win).
    candidates.sort_by(|&a, &b| y_corr[b].total_cmp(&y_corr[a]).then_with(|| a.cmp(&b)));
    let mut apexes: Vec<usize> = Vec::new();
    for idx in candidates {
        if apexes.iter().all(|&kept| (rt[idx] - rt[kept]).abs() >= min_dist) {
            apexes.push(idx);
        }
    }
    apexes.sort_unstable();
    let m = apexes.len();

    // Stage 3: Locate inter-peak valleys and left/right feet for each apex.
    let mut valleys: Vec<usize> = Vec::with_capacity(m.saturating_sub(1));
    for k in 0..m.saturating_sub(1) {
        let lo = apexes[k];
        let hi = apexes[k + 1];
        let mut best_idx = lo;
        let mut best_val = y_corr[lo];
        for (offset, &val) in y_corr[lo..=hi].iter().enumerate() {
            if val < best_val {
                best_val = val;
                best_idx = lo + offset;
            }
        }
        valleys.push(best_idx);
    }

    let mut bounds: Vec<(usize, usize, usize)> = Vec::with_capacity(m); // (start, apex, end)
    for k in 0..m {
        let a = apexes[k];
        let h = y_corr[a];
        let foot_tol = 0.001 * h;
        let rise_tol = 0.05 * h;
        let left_limit = if k == 0 { 0 } else { valleys[k - 1] };
        let right_limit = if k + 1 == m { n - 1 } else { valleys[k] };

        let mut min_idx = a;
        let mut min_val = h;
        let mut l = a;
        while l > left_limit {
            l -= 1;
            let val = y_corr[l];
            if val <= min_val {
                min_val = val;
                min_idx = l;
                if val <= foot_tol {
                    break;
                }
            } else if val > min_val + rise_tol {
                break;
            }
        }
        let start = min_idx;

        let mut min_idx_r = a;
        let mut min_val_r = h;
        let mut r = a;
        while r < right_limit {
            r += 1;
            let val = y_corr[r];
            if val <= min_val_r {
                min_val_r = val;
                min_idx_r = r;
                if val <= foot_tol {
                    break;
                }
            } else if val > min_val_r + rise_tol {
                break;
            }
        }
        let end = min_idx_r;
        bounds.push((start, a, end));
    }

    // Stage 4: Group adjacent peaks sharing a valley boundary into clusters and integrate each
    // peak against the cluster's lower-convex-hull baseline (perpendicular vertical drop).
    let mut integrated: Vec<IntegratedChromatogramPeak> = Vec::with_capacity(m);
    let mut c_lo = 0usize;
    while c_lo < m {
        let mut c_hi = c_lo;
        while c_hi + 1 < m && bounds[c_hi].2 >= bounds[c_hi + 1].0 {
            c_hi += 1;
        }

        let mut anchors: Vec<usize> = Vec::with_capacity((c_hi - c_lo) + 2);
        anchors.push(bounds[c_lo].0);
        for &(_, _, end) in &bounds[c_lo..=c_hi] {
            if anchors.last().copied() != Some(end) {
                anchors.push(end);
            }
        }
        anchors.sort_unstable();
        anchors.dedup();

        let cluster_start = bounds[c_lo].0;
        let cluster_end = bounds[c_hi].2;
        let cluster_hull = lower_convex_hull_subset(&rt, &y, &anchors);
        let cluster_base = eval_hull_baseline(&rt, &y, &cluster_hull, cluster_start, cluster_end);

        for (offset, &(start, apex, end)) in bounds[c_lo..=c_hi].iter().enumerate() {
            let k = c_lo + offset;
            if end <= start || (end - start + 1) < min_pts {
                continue;
            }

            let base_at = |idx: usize| cluster_base[idx - cluster_start];
            let sub_at = |idx: usize| (y[idx] - base_at(idx)).max(0.0);

            let mut area = 0.0_f64;
            for idx in start..end {
                let dt = rt[idx + 1] - rt[idx];
                if dt > 0.0 && dt.is_finite() {
                    area += 0.5 * (sub_at(idx) + sub_at(idx + 1)) * dt;
                }
            }

            let apex_height = sub_at(apex);
            if !(area.is_finite() && area > 0.0 && apex_height.is_finite() && apex_height > 0.0) {
                continue;
            }
            if apex_height < min_abs {
                continue;
            }

            let is_valley_split = k > c_lo || k < c_hi;
            let left_valley_shared = k > c_lo;
            let right_valley_shared = k < c_hi;

            let fwhm_min = compute_baseline_subtracted_fwhm(
                &rt,
                start,
                apex,
                end,
                apex_height,
                sub_at,
                left_valley_shared,
                right_valley_shared,
            );

            integrated.push(IntegratedChromatogramPeak {
                peak_index: 0,
                rt_start_min: rt[start],
                rt_end_min: rt[end],
                apex_rt_min: rt[apex],
                raw_apex_intensity: y[apex],
                apex_height,
                baseline_start: base_at(start),
                baseline_end: base_at(end),
                area,
                area_pct: 0.0,
                fwhm_min,
                is_valley_split,
            });
        }

        c_lo = c_hi + 1;
    }

    if integrated.is_empty() {
        return Vec::new();
    }

    // Stage 5: Filter by `min_area_pct` and normalize remaining peaks so `sum(area_pct) == 100.0`.
    let raw_total: f64 = integrated.iter().map(|p| p.area).sum();
    if !(raw_total.is_finite() && raw_total > 0.0) {
        return Vec::new();
    }
    if min_area_pct > 0.0 {
        integrated.retain(|p| (100.0 * p.area / raw_total) >= min_area_pct);
    }
    if integrated.is_empty() {
        return Vec::new();
    }

    let final_total: f64 = integrated.iter().map(|p| p.area).sum();
    if !(final_total.is_finite() && final_total > 0.0) {
        return Vec::new();
    }
    for (idx, peak) in integrated.iter_mut().enumerate() {
        peak.peak_index = idx + 1;
        peak.area_pct = 100.0 * peak.area / final_total;
    }
    integrated
}

#[allow(clippy::too_many_arguments)]
fn compute_baseline_subtracted_fwhm<F>(
    rt: &[f64],
    start: usize,
    apex: usize,
    end: usize,
    apex_height: f64,
    sub_at: F,
    left_valley_shared: bool,
    right_valley_shared: bool,
) -> Option<f64>
where
    F: Fn(usize) -> f64,
{
    let half = 0.5 * apex_height;
    if !(half.is_finite() && half > 0.0) {
        return None;
    }

    let mut left_rt = None;
    let mut i = apex;
    while i > start {
        let y_prev = sub_at(i - 1);
        let y_curr = sub_at(i);
        if y_prev <= half && y_curr >= half {
            let dy = y_curr - y_prev;
            let frac = if dy > 0.0 { (half - y_prev) / dy } else { 0.0 };
            left_rt = Some(rt[i - 1] + frac * (rt[i] - rt[i - 1]));
            break;
        }
        i -= 1;
    }

    let mut right_rt = None;
    let mut j = apex;
    while j < end {
        let y_curr = sub_at(j);
        let y_next = sub_at(j + 1);
        if y_curr >= half && y_next <= half {
            let dy = y_curr - y_next;
            let frac = if dy > 0.0 { (y_curr - half) / dy } else { 0.0 };
            right_rt = Some(rt[j] + frac * (rt[j + 1] - rt[j]));
            break;
        }
        j += 1;
    }

    match (left_rt, right_rt) {
        (Some(l), Some(r)) if l.is_finite() && r.is_finite() && r > l => Some(r - l),
        // Fused shoulder peak: one side crossed half-max cleanly while the opposite side met
        // an elevated valley above 50% peak height -> symmetric half-width estimate.
        (Some(l), None) if right_valley_shared && l.is_finite() && rt[apex] > l => {
            let w = 2.0 * (rt[apex] - l);
            (w.is_finite() && w > 0.0).then_some(w)
        }
        (None, Some(r)) if left_valley_shared && r.is_finite() && r > rt[apex] => {
            let w = 2.0 * (r - rt[apex]);
            (w.is_finite() && w > 0.0).then_some(w)
        }
        _ => None,
    }
}

/// Andrew's monotone-chain lower convex hull over an ascending subset of indices into `(rt, y)`.
fn lower_convex_hull_subset(rt: &[f64], y: &[f64], indices: &[usize]) -> Vec<usize> {
    let mut hull: Vec<usize> = Vec::new();
    for &idx in indices {
        if let Some(&last) = hull.last()
            && rt[idx] == rt[last]
        {
            if y[idx] < y[last] {
                hull.pop();
            } else {
                continue;
            }
        }
        while hull.len() >= 2 {
            let a = hull[hull.len() - 2];
            let b = hull[hull.len() - 1];
            let cross =
                (rt[b] - rt[a]) * (y[idx] - y[a]) - (y[b] - y[a]) * (rt[idx] - rt[a]);
            if cross <= 0.0 {
                hull.pop();
            } else {
                break;
            }
        }
        hull.push(idx);
    }
    hull
}

/// Evaluate the piecewise-linear lower-hull baseline across indices `start..=end`.
fn eval_hull_baseline(
    rt: &[f64],
    y: &[f64],
    hull: &[usize],
    start: usize,
    end: usize,
) -> Vec<f64> {
    let len = end.saturating_sub(start) + 1;
    let mut out = vec![0.0_f64; len];
    if hull.is_empty() {
        return out;
    }
    if hull.len() == 1 {
        out.fill(y[hull[0]]);
        return out;
    }

    let mut seg = 0usize;
    for (offset, slot) in out.iter_mut().enumerate() {
        let idx = start + offset;
        let t = rt[idx];
        while seg + 2 < hull.len() && rt[hull[seg + 1]] < t {
            seg += 1;
        }
        let a = hull[seg];
        let b = hull[seg + 1];
        let dt = rt[b] - rt[a];
        if dt > 0.0 {
            let frac = ((t - rt[a]) / dt).clamp(0.0, 1.0);
            *slot = y[a] + frac * (y[b] - y[a]);
        } else {
            *slot = y[a].min(y[b]);
        }
    }
    out
}

// ============================================================================
// 2-Trace Racemate-vs-Enantiomer Chiral HPLC/SFC `%ee` / `er` Analyzer
// ============================================================================

/// Origin format of a [`ChiralTrace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChiralTraceSource {
    /// Extracted from an `.mzML` UV-DAD/PDA (or ELSD) chromatogram.
    MzmlChromatogram,
    /// Parsed from a 2-column `.csv`/`.tsv` chiral HPLC/SFC instrument export.
    DelimitedText,
    /// Constructed directly in memory from `(rt_min, intensity)` points.
    InMemory,
}

/// A 1D chiral HPLC/SFC chromatogram trace (UV-DAD `.mzML` or 2-column `.csv`/`.tsv`)
/// ready for racemate-vs-enantiomer `%ee` / `er` quantification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChiralTrace {
    /// Human-readable sample or standard label (e.g. `"racemate_254nm"`, `"sample_254nm"`).
    pub label: String,
    /// Source format from which this trace was constructed.
    pub source: ChiralTraceSource,
    /// Underlying retention-time chromatogram (`rt_min` in minutes vs detector response).
    pub chromatogram: ChromatogramTrace,
}

impl ChiralTrace {
    /// Wrap an existing [`ChromatogramTrace`] (e.g. from [`MzmlRun::uv_chromatogram_at`]).
    #[must_use]
    pub fn from_chromatogram(
        label: impl Into<String>,
        chromatogram: ChromatogramTrace,
    ) -> Self {
        Self {
            label: label.into(),
            source: ChiralTraceSource::MzmlChromatogram,
            chromatogram,
        }
    }

    /// Construct a [`ChiralTrace`] directly from `(rt_min, intensity)` vectors in memory.
    #[must_use]
    pub fn from_points(
        label: impl Into<String>,
        rt_min: Vec<f64>,
        intensities: Vec<f64>,
        wavelength_nm: Option<f64>,
    ) -> Self {
        let lbl = label.into();
        let chromatogram = ChromatogramTrace::from_points(
            lbl.clone(),
            ChromatogramKind::UvAbsorbance,
            rt_min,
            intensities,
            None,
        )
        .with_wavelength_nm(wavelength_nm);
        Self {
            label: lbl,
            source: ChiralTraceSource::InMemory,
            chromatogram,
        }
    }

    /// Extract a UV-DAD/PDA [`ChiralTrace`] from a parsed [`MzmlRun`].
    ///
    /// When `wavelength_nm` is `Some(wl)`, selects the UV chromatogram closest to `wl` within
    /// `±tol_nm` nanometers; when `None`, selects the first non-empty UV-DAD/PDA chromatogram
    /// (falling back to the first non-empty ELSD chromatogram if no UV trace is present).
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if no matching non-empty UV/ELSD chromatogram exists in `run`.
    pub fn from_mzml_uv(
        run: &MzmlRun,
        wavelength_nm: Option<f64>,
        tol_nm: f64,
    ) -> Result<Self, MsCoreError> {
        let trace = if let Some(wl) = wavelength_nm {
            run.uv_chromatogram_at(wl, tol_nm)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| {
                    mzml_err(format!(
                        "no non-empty UV chromatogram matching {wl:.1} ± {tol_nm:.1} nm in mzML run {:?}",
                        run.run_id
                    ))
                })?
        } else {
            run.uv_chromatograms()
                .into_iter()
                .find(|c| !c.is_empty())
                .or_else(|| run.elsd_chromatograms().into_iter().find(|c| !c.is_empty()))
                .ok_or_else(|| {
                    mzml_err(format!(
                        "no non-empty UV-DAD/PDA or ELSD chromatogram found in mzML run {:?}",
                        run.run_id
                    ))
                })?
        };
        let label = if run.run_id.is_empty() {
            trace.id.clone()
        } else {
            format!("{}:{}", run.run_id, trace.id)
        };
        Ok(Self::from_chromatogram(label, trace.clone()))
    }

    /// Read and parse a 2-column `.csv`/`.tsv` chiral HPLC/SFC export from disk (standard
    /// laboratory instrument tabular exports) with a strict
    /// [`MAX_CHIRAL_CSV_BYTES`] file size limit.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O failures, oversized files, invalid UTF-8, or malformed
    /// numeric rows.
    pub fn read_csv(path: impl AsRef<Path>) -> Result<Self, MsCoreError> {
        let path_ref = path.as_ref();
        let bytes = read_file_bounded(path_ref, MAX_CHIRAL_CSV_BYTES)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| mzml_err(format!("chiral CSV/TSV is not valid UTF-8: {e}")))?;
        let label = path_ref
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("chiral_csv")
            .to_string();
        Self::parse_csv_str(label, text)
    }

    /// Parse a 2-column `.csv`/`.tsv` (`rt_min,intensity`) chiral HPLC/SFC export from a string.
    ///
    /// Tolerates UTF-8 BOM, CRLF line endings, leading instrument metadata/header lines, `#`
    /// comments, comma/tab/semicolon delimiters, quoted numeric cells,
    /// and automatic seconds-to-minutes conversion if the column header explicitly declares
    /// seconds (`(s)` / `(sec)` / `second`).
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if the input exceeds [`MAX_CHIRAL_CSV_BYTES`] or
    /// [`MAX_CHIRAL_CSV_POINTS`], contains non-finite values or malformed data rows, or has no
    /// valid `(rt, intensity)` points.
    pub fn parse_csv_str(label: impl Into<String>, content: &str) -> Result<Self, MsCoreError> {
        if content.len() > MAX_CHIRAL_CSV_BYTES {
            return Err(MsCoreError::TooLarge {
                path: PathBuf::from("<chiral:csv>"),
                actual_bytes: content.len() as u64,
                max_bytes: MAX_CHIRAL_CSV_BYTES,
            });
        }

        let lbl = label.into();
        let text = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        let mut wavelength_nm = parse_wavelength_from_id(&lbl);
        let mut time_in_seconds = false;
        let mut started_data = false;
        let mut rt_min: Vec<f64> = Vec::new();
        let mut intensities: Vec<f64> = Vec::new();

        for (line_idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                if wavelength_nm.is_none() {
                    wavelength_nm = parse_wavelength_from_id(line);
                }
                continue;
            }
            // Some HPLC/SFC tabular exports append a `[Peak Table]` section after data rows.
            if started_data && line.starts_with('[') && line.ends_with(']') {
                break;
            }

            let fields = split_delimited_fields(line);
            if !started_data {
                if let Some((t, y)) = try_parse_chiral_pair(&fields)? {
                    started_data = true;
                    rt_min.push(t);
                    intensities.push(y);
                } else {
                    if wavelength_nm.is_none() {
                        wavelength_nm = parse_wavelength_from_id(line);
                    }
                    if let Some(first_col) = fields.first() {
                        let col_l = first_col.to_ascii_lowercase();
                        if !col_l.contains("min")
                            && (col_l.contains("second")
                                || col_l.contains("(sec)")
                                || col_l.contains("(s)")
                                || has_ascii_token(&col_l, "sec"))
                        {
                            time_in_seconds = true;
                        }
                    }
                }
            } else {
                let (t, y) = parse_chiral_pair_strict(&fields, line_idx + 1)?;
                if rt_min.len() >= MAX_CHIRAL_CSV_POINTS {
                    return Err(MsCoreError::TooLarge {
                        path: PathBuf::from("<chiral:csvPoints>"),
                        actual_bytes: (rt_min.len() + 1) as u64,
                        max_bytes: MAX_CHIRAL_CSV_POINTS,
                    });
                }
                rt_min.push(t);
                intensities.push(y);
            }
        }

        if rt_min.is_empty() {
            return Err(mzml_err(
                "chiral CSV/TSV input contains no valid (rt_min, intensity) data rows",
            ));
        }

        if time_in_seconds {
            for t in &mut rt_min {
                *t /= 60.0;
                if !t.is_finite() {
                    return Err(mzml_err(
                        "chiral CSV/TSV retention time overflowed during seconds->minutes conversion",
                    ));
                }
            }
        }

        let chromatogram = ChromatogramTrace::from_points(
            lbl.clone(),
            ChromatogramKind::UvAbsorbance,
            rt_min,
            intensities,
            None,
        )
        .with_wavelength_nm(wavelength_nm);

        Ok(Self {
            label: lbl,
            source: ChiralTraceSource::DelimitedText,
            chromatogram,
        })
    }
}

fn split_delimited_fields(line: &str) -> Vec<&str> {
    let raw: Vec<&str> = if line.contains('\t') {
        line.split('\t').collect()
    } else if line.contains(',') {
        line.split(',').collect()
    } else if line.contains(';') {
        line.split(';').collect()
    } else {
        line.split_whitespace().collect()
    };

    let mut cleaned: Vec<&str> = raw
        .into_iter()
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').trim())
        .collect();
    while cleaned.last().is_some_and(|s| s.is_empty()) {
        cleaned.pop();
    }
    cleaned
}

fn try_parse_chiral_pair(fields: &[&str]) -> Result<Option<(f64, f64)>, MsCoreError> {
    if fields.len() != 2 {
        return Ok(None);
    }
    let Ok(t) = fields[0].parse::<f64>() else {
        return Ok(None);
    };
    let Ok(y) = fields[1].parse::<f64>() else {
        return Ok(None);
    };
    if !(t.is_finite() && y.is_finite()) {
        return Err(mzml_err(
            "non-finite numeric value (NaN/Inf) in chiral CSV/TSV data row",
        ));
    }
    Ok(Some((t, y)))
}

fn parse_chiral_pair_strict(fields: &[&str], line_num: usize) -> Result<(f64, f64), MsCoreError> {
    if fields.len() != 2 {
        return Err(mzml_err(format!(
            "chiral CSV/TSV line {line_num} expected 2 columns (rt_min, intensity), found {}",
            fields.len()
        )));
    }
    let t = fields[0].parse::<f64>().map_err(|_| {
        mzml_err(format!(
            "chiral CSV/TSV line {line_num} invalid retention time {:?}",
            fields[0]
        ))
    })?;
    let y = fields[1].parse::<f64>().map_err(|_| {
        mzml_err(format!(
            "chiral CSV/TSV line {line_num} invalid intensity {:?}",
            fields[1]
        ))
    })?;
    if !(t.is_finite() && y.is_finite()) {
        return Err(mzml_err(format!(
            "chiral CSV/TSV line {line_num} contains non-finite value"
        )));
    }
    Ok((t, y))
}

/// Configuration for 2-trace racemate-vs-enantiomer chiral HPLC/SFC `%ee` / `er` analysis.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChiralAnalysisConfig {
    /// Maximum allowed retention-time drift in minutes between a racemate reference peak and
    /// its corresponding enantiomer peak in the sample trace (default `0.15` min = 9 s).
    pub rt_tolerance_min: f64,
    /// Peak integration settings applied to both the racemate and sample traces.
    pub peak_config: PeakIntegrationConfig,
    /// Warning threshold for apparent `%ee` in the racemic standard itself (default `5.0%`).
    pub racemate_max_ee_warning_pct: f64,
    /// USP baseline chromatographic resolution threshold `R_s` (default `1.5`).
    pub min_usp_resolution: f64,
}

impl Default for ChiralAnalysisConfig {
    fn default() -> Self {
        Self {
            rt_tolerance_min: 0.15,
            peak_config: PeakIntegrationConfig::default(),
            racemate_max_ee_warning_pct: 5.0,
            min_usp_resolution: 1.5,
        }
    }
}

/// Matched enantiomer peak details comparing the racemic reference against the sample trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChiralEnantiomerPeak {
    /// Reference apex retention time in the racemic standard (minutes).
    pub racemate_rt_min: f64,
    /// Baseline-subtracted peak area in the racemic standard.
    pub racemate_area: f64,
    /// Peak area percentage in the racemic standard (`area_pct`).
    pub racemate_area_pct: f64,
    /// Peak FWHM in the racemic standard (minutes), if computable.
    pub racemate_fwhm_min: Option<f64>,
    /// Matched apex retention time in the sample trace (`None` if below detection limit / 100% ee).
    pub sample_rt_min: Option<f64>,
    /// Signed RT shift `sample_rt_min - racemate_rt_min` in minutes, when matched.
    pub rt_delta_min: Option<f64>,
    /// Baseline-subtracted peak area in the sample trace (`0.0` when unmatched).
    pub sample_area: f64,
    /// Normalized enantiomer percentage `100 * A_i / (A_1 + A_2)` within the enantiomer pair.
    pub enantiomer_pct: f64,
    /// Peak FWHM in the sample trace (minutes), when matched and computable.
    pub sample_fwhm_min: Option<f64>,
}

/// Quantitative 2-trace chiral HPLC/SFC `%ee`, `er`, and USP resolution result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChiralEeResult {
    /// Label of the racemic standard trace.
    pub racemate_label: String,
    /// Label of the analyzed enantioenriched sample trace.
    pub sample_label: String,
    /// UV detection wavelength in nanometers, if known from the sample or racemate trace.
    pub wavelength_nm: Option<f64>,
    /// Retention-time matching tolerance used (minutes).
    pub rt_tolerance_min: f64,
    /// Earlier-eluting enantiomer (`E1`, `t_R1 < t_R2`).
    pub enantiomer_1: ChiralEnantiomerPeak,
    /// Later-eluting enantiomer (`E2`, `t_R2 > t_R1`).
    pub enantiomer_2: ChiralEnantiomerPeak,
    /// Which enantiomer is major in the sample (`1` for earlier-eluting, `2` for later-eluting).
    pub major_enantiomer: usize,
    /// Enantiomeric excess: `%ee = |A_1 - A_2| / (A_1 + A_2) * 100` in `[0.0, 100.0]`.
    pub ee_pct: f64,
    /// Major enantiomer percentage in `[50.0, 100.0]`.
    pub er_major_pct: f64,
    /// Minor enantiomer percentage in `[0.0, 50.0]`.
    pub er_minor_pct: f64,
    /// Human-readable enantiomeric ratio string (e.g. `"96.2 : 3.8"`).
    pub er_formatted: String,
    /// Apparent `%ee` of the racemic standard itself (ideally `~0%`).
    pub racemate_ee_pct: f64,
    /// USP resolution `R_s = 1.18 (t_R2 - t_R1) / (w_{0.5,1} + w_{0.5,2})` measured on the racemate.
    pub usp_resolution_racemate: Option<f64>,
    /// USP resolution `R_s` measured directly on the sample when both enantiomers are detected.
    pub usp_resolution_sample: Option<f64>,
    /// Primary USP resolution (`usp_resolution_sample` when available, otherwise `usp_resolution_racemate`).
    pub usp_resolution: Option<f64>,
    /// `true` if `usp_resolution >= config.min_usp_resolution` (default `1.5`, USP baseline resolved).
    pub baseline_resolved: bool,
    /// Fraction of total integrated sample peak area accounted for by the matched enantiomer pair (`%`).
    pub sample_enantiomer_purity_pct: f64,
    /// Analytical QC warnings (e.g. skewed racemate standard, sub-1.5 USP resolution).
    pub warnings: Vec<String>,
    /// Plain-language summary line of `%ee`, `er`, and `R_s`.
    pub summary: String,
}

/// Perform 2-trace racemate-vs-enantiomer chiral HPLC/SFC `%ee` and `er` analysis.
///
/// 1. Integrates both `racemate` and `sample` using [`integrate_chromatogram_peaks`].
/// 2. Identifies the enantiomer peak pair `(E1, E2)` as the two largest peaks by area in the
///    racemic reference (ordered by ascending retention time `t_R1 < t_R2`).
/// 3. Matches sample peaks 1-to-1 against `E1` and `E2` within `±config.rt_tolerance_min`
///    (supporting optically pure single-enantiomer samples where only one peak is present).
/// 4. Computes `%ee = |A_1 - A_2| / (A_1 + A_2) * 100`, `er` ratio (`major : minor`), and
///    USP `<621>` chromatographic resolution `R_s = 1.18 (t_R2 - t_R1) / (w_{0.5,1} + w_{0.5,2})`.
///
/// # Errors
/// Returns [`MsCoreError`] if `rt_tolerance_min` is non-positive/non-finite, the racemate
/// has fewer than 2 integrated peaks, the sample has no integrated peaks, or no sample peak
/// matches either racemate enantiomer within `±rt_tolerance_min`.
pub fn analyze_chiral_ee(
    racemate: &ChiralTrace,
    sample: &ChiralTrace,
    config: &ChiralAnalysisConfig,
) -> Result<ChiralEeResult, MsCoreError> {
    if !config.rt_tolerance_min.is_finite() || config.rt_tolerance_min <= 0.0 {
        return Err(mzml_err(
            "chiral analysis rt_tolerance_min must be finite and > 0",
        ));
    }

    let rac_peaks = integrate_chromatogram_peaks(&racemate.chromatogram, &config.peak_config);
    if rac_peaks.len() < 2 {
        return Err(mzml_err(format!(
            "racemate trace {:?} yielded {} integrated peak(s); at least 2 enantiomer peaks are required",
            racemate.label,
            rac_peaks.len()
        )));
    }

    // Select the two dominant peaks by area in the racemic standard, then order by ascending RT.
    let mut rac_order: Vec<usize> = (0..rac_peaks.len()).collect();
    rac_order.sort_by(|&a, &b| {
        rac_peaks[b]
            .area
            .total_cmp(&rac_peaks[a].area)
            .then_with(|| a.cmp(&b))
    });
    let (idx_a, idx_b) = (rac_order[0], rac_order[1]);
    let (rac_e1, rac_e2) = if rac_peaks[idx_a].apex_rt_min <= rac_peaks[idx_b].apex_rt_min {
        (&rac_peaks[idx_a], &rac_peaks[idx_b])
    } else {
        (&rac_peaks[idx_b], &rac_peaks[idx_a])
    };

    let sample_peaks = integrate_chromatogram_peaks(&sample.chromatogram, &config.peak_config);
    if sample_peaks.is_empty() {
        return Err(mzml_err(format!(
            "sample trace {:?} yielded no integrated chromatographic peaks",
            sample.label
        )));
    }

    let tol = config.rt_tolerance_min;
    let cands_1: Vec<usize> = sample_peaks
        .iter()
        .enumerate()
        .filter(|(_, p)| (p.apex_rt_min - rac_e1.apex_rt_min).abs() <= tol)
        .map(|(i, _)| i)
        .collect();
    let cands_2: Vec<usize> = sample_peaks
        .iter()
        .enumerate()
        .filter(|(_, p)| (p.apex_rt_min - rac_e2.apex_rt_min).abs() <= tol)
        .map(|(i, _)| i)
        .collect();

    #[derive(Clone, Copy)]
    struct MatchAssignment {
        e1_idx: Option<usize>,
        e2_idx: Option<usize>,
        matched: usize,
        dt_sum: f64,
        area_sum: f64,
    }

    // Optimal 1-to-1 order-preserving assignment maximizing matched count, then minimizing
    // total |ΔRT|, then maximizing matched area.
    let mut best_assignment: Option<MatchAssignment> = None;
    let mut consider = |e1_idx: Option<usize>, e2_idx: Option<usize>| {
        let matched = usize::from(e1_idx.is_some()) + usize::from(e2_idx.is_some());
        if matched == 0 {
            return;
        }
        let dt_sum = e1_idx.map_or(0.0, |i| (sample_peaks[i].apex_rt_min - rac_e1.apex_rt_min).abs())
            + e2_idx.map_or(0.0, |j| (sample_peaks[j].apex_rt_min - rac_e2.apex_rt_min).abs());
        let area_sum = e1_idx.map_or(0.0, |i| sample_peaks[i].area)
            + e2_idx.map_or(0.0, |j| sample_peaks[j].area);

        let better = match best_assignment {
            None => true,
            Some(best) => {
                matched > best.matched
                    || (matched == best.matched && dt_sum < best.dt_sum - 1e-12)
                    || (matched == best.matched
                        && (dt_sum - best.dt_sum).abs() <= 1e-12
                        && area_sum > best.area_sum)
            }
        };
        if better {
            best_assignment = Some(MatchAssignment {
                e1_idx,
                e2_idx,
                matched,
                dt_sum,
                area_sum,
            });
        }
    };

    for &i in &cands_1 {
        consider(Some(i), None);
        for &j in &cands_2 {
            if i != j && sample_peaks[i].apex_rt_min < sample_peaks[j].apex_rt_min {
                consider(Some(i), Some(j));
            }
        }
    }
    for &j in &cands_2 {
        consider(None, Some(j));
    }

    let Some(MatchAssignment {
        e1_idx: match_1_idx,
        e2_idx: match_2_idx,
        ..
    }) = best_assignment
    else {
        return Err(mzml_err(format!(
            "no peak in sample {:?} matched racemate enantiomers at {:.3} min / {:.3} min within ±{tol:.3} min",
            sample.label, rac_e1.apex_rt_min, rac_e2.apex_rt_min
        )));
    };

    let s1 = match_1_idx.map(|i| &sample_peaks[i]);
    let s2 = match_2_idx.map(|j| &sample_peaks[j]);

    let area_1 = s1.map_or(0.0, |p| p.area);
    let area_2 = s2.map_or(0.0, |p| p.area);
    let total_enantiomer_area = area_1 + area_2;
    if !(total_enantiomer_area.is_finite() && total_enantiomer_area > 0.0) {
        return Err(mzml_err(
            "matched enantiomer peak area sum is non-positive or non-finite",
        ));
    }

    let e1_pct = (area_1 / total_enantiomer_area) * 100.0;
    let e2_pct = (area_2 / total_enantiomer_area) * 100.0;
    let ee_pct = ((area_1 - area_2).abs() / total_enantiomer_area) * 100.0;
    let major_enantiomer = if area_1 >= area_2 { 1 } else { 2 };
    let (er_major_pct, er_minor_pct) = if e1_pct >= e2_pct {
        (e1_pct, e2_pct)
    } else {
        (e2_pct, e1_pct)
    };
    let er_formatted = format!("{er_major_pct:.1} : {er_minor_pct:.1}");

    let rac_total_pair = rac_e1.area + rac_e2.area;
    let racemate_ee_pct = if rac_total_pair > 0.0 {
        ((rac_e1.area - rac_e2.area).abs() / rac_total_pair) * 100.0
    } else {
        0.0
    };

    let usp_resolution_racemate = rac_e1
        .fwhm_min
        .zip(rac_e2.fwhm_min)
        .and_then(|(w1, w2)| usp_resolution_fwhm(rac_e1.apex_rt_min, w1, rac_e2.apex_rt_min, w2));

    let usp_resolution_sample = s1
        .zip(s2)
        .and_then(|(p1, p2)| {
            p1.fwhm_min
                .zip(p2.fwhm_min)
                .and_then(|(w1, w2)| usp_resolution_fwhm(p1.apex_rt_min, w1, p2.apex_rt_min, w2))
        });

    let usp_resolution = usp_resolution_sample.or(usp_resolution_racemate);
    let min_rs = if config.min_usp_resolution.is_finite() && config.min_usp_resolution > 0.0 {
        config.min_usp_resolution
    } else {
        1.5
    };
    let baseline_resolved = usp_resolution.is_some_and(|rs| rs >= min_rs);

    let total_sample_area: f64 = sample_peaks.iter().map(|p| p.area).sum();
    let sample_enantiomer_purity_pct = if total_sample_area > 0.0 {
        ((total_enantiomer_area / total_sample_area) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let mut warnings = Vec::new();
    let max_rac_ee = if config.racemate_max_ee_warning_pct.is_finite()
        && config.racemate_max_ee_warning_pct >= 0.0
    {
        config.racemate_max_ee_warning_pct
    } else {
        5.0
    };
    if racemate_ee_pct > max_rac_ee {
        warnings.push(format!(
            "racemic standard {:?} deviates from 50:50 ({racemate_ee_pct:.1}% apparent ee > {max_rac_ee:.1}% threshold)",
            racemate.label
        ));
    }
    if let Some(rs) = usp_resolution {
        if rs < min_rs {
            warnings.push(format!(
                "USP chromatographic resolution Rs = {rs:.2} is below baseline threshold {min_rs:.2}"
            ));
        }
    } else {
        warnings.push("USP chromatographic resolution Rs could not be computed from FWHM".to_string());
    }

    let enantiomer_1 = ChiralEnantiomerPeak {
        racemate_rt_min: rac_e1.apex_rt_min,
        racemate_area: rac_e1.area,
        racemate_area_pct: rac_e1.area_pct,
        racemate_fwhm_min: rac_e1.fwhm_min,
        sample_rt_min: s1.map(|p| p.apex_rt_min),
        rt_delta_min: s1.map(|p| p.apex_rt_min - rac_e1.apex_rt_min),
        sample_area: area_1,
        enantiomer_pct: e1_pct,
        sample_fwhm_min: s1.and_then(|p| p.fwhm_min),
    };
    let enantiomer_2 = ChiralEnantiomerPeak {
        racemate_rt_min: rac_e2.apex_rt_min,
        racemate_area: rac_e2.area,
        racemate_area_pct: rac_e2.area_pct,
        racemate_fwhm_min: rac_e2.fwhm_min,
        sample_rt_min: s2.map(|p| p.apex_rt_min),
        rt_delta_min: s2.map(|p| p.apex_rt_min - rac_e2.apex_rt_min),
        sample_area: area_2,
        enantiomer_pct: e2_pct,
        sample_fwhm_min: s2.and_then(|p| p.fwhm_min),
    };

    let wavelength_nm = sample
        .chromatogram
        .wavelength_nm
        .or(racemate.chromatogram.wavelength_nm);

    let rs_text = usp_resolution.map_or_else(|| "N/A".to_string(), |rs| format!("{rs:.2}"));
    let summary = format!(
        "{ee_pct:.1}% ee (er {er_formatted}, major = E{major_enantiomer}, USP Rs = {rs_text})"
    );

    Ok(ChiralEeResult {
        racemate_label: racemate.label.clone(),
        sample_label: sample.label.clone(),
        wavelength_nm,
        rt_tolerance_min: tol,
        enantiomer_1,
        enantiomer_2,
        major_enantiomer,
        ee_pct,
        er_major_pct,
        er_minor_pct,
        er_formatted,
        racemate_ee_pct,
        usp_resolution_racemate,
        usp_resolution_sample,
        usp_resolution,
        baseline_resolved,
        sample_enantiomer_purity_pct,
        warnings,
        summary,
    })
}
