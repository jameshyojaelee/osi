//! 3D Photodiode Array (PDA / DAD) UV-Vis matrix parsing, UV trace extraction, and Beer-Lambert
//! guarded spectral homogeneity analysis.
//!
//! Parses HUPO-PSI `.mzML` absorption spectra (`MS:1000806`) containing a wavelength array
//! (`MS:1000617`) and absorbance/intensity array (`MS:1000618` or `MS:1000515`) into a compact
//! row-major [`PdaMatrix`].

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::MsCoreError;
use crate::io_util::read_file_bounded;
use crate::mzml::{
    ChromatogramKind, ChromatogramTrace, MAX_MZML_BYTES, RawPdaScan, parse_pda_scans_from_mzml,
};

/// Canonical report label for 3D PDA / DAD peak purity evaluation.
pub const PDA_HOMOGENEITY_LABEL: &str = "PDA Spectral Homogeneity (Chromophore Similarity)";

/// Beer-Lambert linearity / detector saturation guard threshold in Absorbance Units (AU).
pub const PDA_SATURATION_THRESHOLD_AU: f64 = 1.2;

/// Permanent scientific caveat attached to every [`PdaHomogeneityReport`].
pub const PDA_HOMOGENEITY_PERMANENT_CAVEAT: &str =
    "PDA Spectral Homogeneity (Chromophore Similarity) measures UV-Vis chromophore consistency only and cannot separate co-eluting enantiomers, diastereomers, or isomers sharing an identical chromophore.";

/// Default minimum cosine similarity across a peak window to classify as chromophore-homogeneous.
pub const DEFAULT_HOMOGENEITY_MIN_COSINE: f64 = 0.995;

fn pda_err(reason: impl Into<String>) -> MsCoreError {
    MsCoreError::missing("pda", reason)
}

/// Compact row-major 3D Photodiode Array (PDA / DAD) UV-Vis absorbance matrix.
///
/// `absorbance_au` has length `retention_times_min.len() * wavelengths_nm.len()`, indexed as
/// `absorbance_au[scan_idx * wavelengths_nm.len() + wl_idx]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdaMatrix {
    /// Scan retention times in **minutes**, sorted ascending (`n_scans`).
    pub retention_times_min: Vec<f64>,
    /// Shared wavelength grid in **nanometers**, sorted ascending (`n_wavelengths`).
    pub wavelengths_nm: Vec<f64>,
    /// Row-major flattened absorbance values in **Absorbance Units (AU)** (`n_scans * n_wavelengths`).
    pub absorbance_au: Vec<f64>,
}

/// Result of [`PdaMatrix::compute_spectral_homogeneity`], guarded for Beer-Lambert saturation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdaHomogeneityReport {
    /// Always [`PDA_HOMOGENEITY_LABEL`] (`"PDA Spectral Homogeneity (Chromophore Similarity)"`).
    pub label: String,
    /// Evaluated retention-time window start in minutes.
    pub start_min: f64,
    /// Evaluated retention-time window end in minutes.
    pub end_min: f64,
    /// Applied absorbance noise floor threshold in AU.
    pub noise_floor_au: f64,
    /// Number of PDA scans in `[start_min, end_min]` exceeding `noise_floor_au`.
    pub evaluated_scans: usize,
    /// Retention time (min) of the reference apex scan within the window.
    pub apex_rt_min: f64,
    /// Maximum absorbance (AU) observed across all wavelengths in `[start_min, end_min]`.
    pub max_absorbance_au: f64,
    /// `true` when `max_absorbance_au > 1.2 AU` (Beer-Lambert linearity/saturation guard).
    pub saturation_warning: bool,
    /// Mean cosine similarity of evaluated scan spectra against the apex spectrum (`[0.0, 1.0]`).
    pub mean_cosine_similarity: f64,
    /// Minimum cosine similarity of evaluated scan spectra against the apex spectrum (`[0.0, 1.0]`).
    pub min_cosine_similarity: f64,
    /// Cosine similarity between representative upslope and downslope spectra (`[0.0, 1.0]`).
    pub upslope_downslope_cosine: f64,
    /// Maximum spectral angle in degrees (`acos(min_cosine_similarity)`).
    pub max_spectral_angle_deg: f64,
    /// Scaled match factor (`mean_cosine_similarity * 1000.0`, range `[0.0, 1000.0]`).
    pub match_factor: f64,
    /// `true` when `min_cosine_similarity >= 0.995`, `evaluated_scans >= 3`, and `!saturation_warning`.
    pub is_homogeneous: bool,
    /// Explicit permanent caveat noting that enantiomers and identical-chromophore isomers cannot
    /// be separated by UV-Vis spectral homogeneity alone.
    pub caveat: String,
    /// Additional analytical warnings (e.g. Beer-Lambert saturation > 1.2 AU, few scans).
    pub warnings: Vec<String>,
}

impl PdaMatrix {
    /// Construct a validated [`PdaMatrix`] from retention times (min), wavelengths (nm), and
    /// row-major absorbance values (AU).
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if dimensions mismatch or any value is non-finite.
    pub fn new(
        retention_times_min: Vec<f64>,
        wavelengths_nm: Vec<f64>,
        absorbance_au: Vec<f64>,
    ) -> Result<Self, MsCoreError> {
        let expected = retention_times_min
            .len()
            .checked_mul(wavelengths_nm.len())
            .ok_or_else(|| pda_err("PDA matrix dimensions overflow usize"))?;
        if absorbance_au.len() != expected {
            return Err(pda_err(format!(
                "PDA absorbance length {} does not match n_scans ({}) * n_wavelengths ({})",
                absorbance_au.len(),
                retention_times_min.len(),
                wavelengths_nm.len()
            )));
        }
        if !retention_times_min.iter().all(|v| v.is_finite()) {
            return Err(pda_err("PDA retention_times_min contains non-finite values"));
        }
        if !wavelengths_nm.iter().all(|v| v.is_finite() && *v > 0.0) {
            return Err(pda_err(
                "PDA wavelengths_nm must contain strictly positive finite values",
            ));
        }
        if !absorbance_au.iter().all(|v| v.is_finite()) {
            return Err(pda_err("PDA absorbance_au contains non-finite values"));
        }

        let mut matrix = Self {
            retention_times_min,
            wavelengths_nm,
            absorbance_au,
        };
        matrix.ensure_sorted();
        Ok(matrix)
    }

    /// Parse all 3D PDA / DAD absorption spectra (`MS:1000806`) from an `.mzML` file on disk
    /// (bounded to [`MAX_MZML_BYTES`]; for larger runs use
    /// [`crate::indexed_mzml::IndexedMzmlReader::extract_pda_matrix`]).
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on I/O, XML, decoding, or matrix assembly failures.
    pub fn read_mzml(path: impl AsRef<Path>) -> Result<Self, MsCoreError> {
        let bytes = read_file_bounded(path.as_ref(), MAX_MZML_BYTES)?;
        Self::parse_mzml_bytes(&bytes)
    }

    /// Parse all 3D PDA / DAD absorption spectra (`MS:1000806`) from raw `.mzML` bytes.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] on XML, decompression, or matrix assembly failures.
    pub fn parse_mzml_bytes(bytes: &[u8]) -> Result<Self, MsCoreError> {
        let scans = parse_pda_scans_from_mzml(bytes)?;
        Self::from_raw_scans(scans)
    }

    pub(crate) fn from_raw_scans(mut scans: Vec<RawPdaScan>) -> Result<Self, MsCoreError> {
        scans.retain(|s| !s.wavelengths_nm.is_empty() && s.wavelengths_nm.len() == s.absorbance_au.len());
        if scans.is_empty() {
            return Ok(Self {
                retention_times_min: Vec::new(),
                wavelengths_nm: Vec::new(),
                absorbance_au: Vec::new(),
            });
        }

        // Sort scans by ascending retention time.
        scans.sort_by(|a, b| {
            a.retention_time_min
                .total_cmp(&b.retention_time_min)
                .then_with(|| a.id.cmp(&b.id))
        });

        // Establish canonical sorted wavelength grid from the first scan.
        let (wl_grid, first_abs) = sort_spectrum_by_wavelength(
            &scans[0].wavelengths_nm,
            &scans[0].absorbance_au,
        )?;
        let n_wl = wl_grid.len();
        let n_scans = scans.len();
        let total = n_scans
            .checked_mul(n_wl)
            .ok_or_else(|| pda_err("PDA matrix size overflow"))?;

        let mut retention_times_min = Vec::with_capacity(n_scans);
        let mut absorbance_au = Vec::with_capacity(total);

        retention_times_min.push(scans[0].retention_time_min);
        absorbance_au.extend_from_slice(&first_abs);

        for scan in &scans[1..] {
            if !scan.retention_time_min.is_finite() {
                return Err(pda_err(format!(
                    "PDA scan {:?} has non-finite retention time",
                    scan.id
                )));
            }
            let (s_wl, s_abs) =
                sort_spectrum_by_wavelength(&scan.wavelengths_nm, &scan.absorbance_au)?;
            retention_times_min.push(scan.retention_time_min);

            if s_wl.len() == n_wl
                && s_wl
                    .iter()
                    .zip(&wl_grid)
                    .all(|(a, b)| (a - b).abs() <= 1e-6)
            {
                absorbance_au.extend_from_slice(&s_abs);
            } else {
                // Resample linearly onto the shared wavelength grid.
                for &target_wl in &wl_grid {
                    absorbance_au.push(interp_linear(&s_wl, &s_abs, target_wl));
                }
            }
        }

        Ok(Self {
            retention_times_min,
            wavelengths_nm: wl_grid,
            absorbance_au,
        })
    }

    /// Number of retention-time scans in the matrix.
    #[must_use]
    pub fn n_scans(&self) -> usize {
        self.retention_times_min.len()
    }

    /// Number of wavelength channels in the matrix.
    #[must_use]
    pub fn n_wavelengths(&self) -> usize {
        self.wavelengths_nm.len()
    }

    /// `true` if either dimension is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.retention_times_min.is_empty() || self.wavelengths_nm.is_empty()
    }

    /// Return absorbance in AU at `(scan_idx, wl_idx)`.
    #[must_use]
    pub fn absorbance_at(&self, scan_idx: usize, wl_idx: usize) -> Option<f64> {
        let n_wl = self.wavelengths_nm.len();
        if scan_idx >= self.retention_times_min.len() || wl_idx >= n_wl {
            return None;
        }
        self.absorbance_au.get(scan_idx * n_wl + wl_idx).copied()
    }

    /// Borrow the full UV-Vis absorbance spectrum slice (length `n_wavelengths`) at `scan_idx`.
    #[must_use]
    pub fn spectrum_at_scan(&self, scan_idx: usize) -> Option<&[f64]> {
        let n_wl = self.wavelengths_nm.len();
        if scan_idx >= self.retention_times_min.len() || n_wl == 0 {
            return None;
        }
        let start = scan_idx * n_wl;
        self.absorbance_au.get(start..start + n_wl)
    }

    /// Extract a 1D UV absorbance chromatogram centered at `wavelength_nm` with full bandwidth
    /// `bandwidth_nm` (`[wavelength_nm - bandwidth_nm/2, wavelength_nm + bandwidth_nm/2]`).
    ///
    /// Uses mean absorbance across channels inside the band (or linear interpolation when
    /// `bandwidth_nm == 0.0` or narrower than the detector pixel pitch).
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if the matrix is empty, inputs are invalid/non-finite, or
    /// `wavelength_nm` lies outside the matrix wavelength coverage.
    pub fn extract_uv_trace(
        &self,
        wavelength_nm: f64,
        bandwidth_nm: f64,
    ) -> Result<ChromatogramTrace, MsCoreError> {
        if self.is_empty() {
            return Err(pda_err("cannot extract UV trace from empty PDA matrix"));
        }
        if !wavelength_nm.is_finite() || wavelength_nm <= 0.0 {
            return Err(pda_err("wavelength_nm must be finite and > 0"));
        }
        if !bandwidth_nm.is_finite() || bandwidth_nm < 0.0 {
            return Err(pda_err("bandwidth_nm must be finite and >= 0"));
        }

        let wl_min = self.wavelengths_nm[0];
        let wl_max = *self.wavelengths_nm.last().expect("non-empty");
        let half_bw = 0.5 * bandwidth_nm;
        let lo = wavelength_nm - half_bw;
        let hi = wavelength_nm + half_bw;
        if hi < wl_min || lo > wl_max {
            return Err(pda_err(format!(
                "requested UV band [{lo:.2}, {hi:.2}] nm is outside PDA coverage [{wl_min:.2}, {wl_max:.2}] nm"
            )));
        }

        let in_band_indices: Vec<usize> = self
            .wavelengths_nm
            .iter()
            .enumerate()
            .filter(|&(_, &w)| w >= lo && w <= hi)
            .map(|(idx, _)| idx)
            .collect();

        let n_scans = self.n_scans();
        let mut intensities = Vec::with_capacity(n_scans);
        for scan_idx in 0..n_scans {
            let row = self.spectrum_at_scan(scan_idx).expect("valid scan_idx");
            let val = if in_band_indices.is_empty() {
                interp_linear(&self.wavelengths_nm, row, wavelength_nm)
            } else if in_band_indices.len() == 1 {
                row[in_band_indices[0]]
            } else {
                // Trapezoidal average over the selected wavelength window.
                let mut area = 0.0_f64;
                let mut span = 0.0_f64;
                for pair in in_band_indices.windows(2) {
                    let i0 = pair[0];
                    let i1 = pair[1];
                    let dw = self.wavelengths_nm[i1] - self.wavelengths_nm[i0];
                    if dw > 0.0 {
                        area += 0.5 * (row[i0] + row[i1]) * dw;
                        span += dw;
                    }
                }
                if span > 0.0 {
                    area / span
                } else {
                    let sum: f64 = in_band_indices.iter().map(|&i| row[i]).sum();
                    sum / in_band_indices.len() as f64
                }
            };
            intensities.push(val);
        }

        let id = if bandwidth_nm > 0.0 {
            format!("UV {wavelength_nm:.1} nm (BW {bandwidth_nm:.1} nm)")
        } else {
            format!("UV {wavelength_nm:.1} nm")
        };

        Ok(ChromatogramTrace::from_points(
            id,
            ChromatogramKind::UvAbsorbance,
            self.retention_times_min.clone(),
            intensities,
            None,
        )
        .with_wavelength_nm(Some(wavelength_nm)))
    }

    /// Evaluate UV-Vis chromophore consistency across a chromatographic peak window
    /// `[start_min, end_min]` above `noise_floor_au`, with a strict `> 1.2 AU` Beer-Lambert
    /// linearity/saturation guard.
    ///
    /// # Errors
    /// Returns [`MsCoreError`] if the matrix is empty, bounds/noise floor are invalid, or fewer
    /// than 2 scans in `[start_min, end_min]` exceed `noise_floor_au`.
    pub fn compute_spectral_homogeneity(
        &self,
        start_min: f64,
        end_min: f64,
        noise_floor_au: f64,
    ) -> Result<PdaHomogeneityReport, MsCoreError> {
        if self.is_empty() {
            return Err(pda_err(
                "cannot compute spectral homogeneity on empty PDA matrix",
            ));
        }
        if !(start_min.is_finite() && end_min.is_finite()) {
            return Err(pda_err("start_min and end_min must be finite"));
        }
        if !noise_floor_au.is_finite() || noise_floor_au < 0.0 {
            return Err(pda_err("noise_floor_au must be finite and >= 0"));
        }

        let (lo, hi) = if start_min <= end_min {
            (start_min, end_min)
        } else {
            (end_min, start_min)
        };

        let mut window_scans: Vec<(usize, f64, f64)> = Vec::new(); // (scan_idx, max_abs, l2_norm)
        let mut max_absorbance_au = 0.0_f64;

        for (scan_idx, &rt) in self.retention_times_min.iter().enumerate() {
            if rt < lo || rt > hi {
                continue;
            }
            let row = self.spectrum_at_scan(scan_idx).expect("valid scan_idx");
            let mut scan_max = 0.0_f64;
            let mut norm_sq = 0.0_f64;
            for &a in row {
                if a.is_finite() {
                    if a > scan_max {
                        scan_max = a;
                    }
                    if a > max_absorbance_au {
                        max_absorbance_au = a;
                    }
                    norm_sq += a * a;
                }
            }
            let norm = norm_sq.sqrt();
            if scan_max > noise_floor_au && norm > 0.0 {
                window_scans.push((scan_idx, scan_max, norm));
            }
        }

        if window_scans.len() < 2 {
            return Err(pda_err(format!(
                "only {} scan(s) exceeded noise_floor_au ({noise_floor_au:.4} AU) in [{lo:.3}, {hi:.3}] min; at least 2 scans required",
                window_scans.len()
            )));
        }

        // Reference spectrum: apex scan with highest absorbance in the window.
        let (apex_pos, &(apex_scan_idx, _, apex_norm)) = window_scans
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.1.total_cmp(&b.1).then_with(|| a.2.total_cmp(&b.2)))
            .expect("window_scans.len() >= 2");
        let apex_row = self.spectrum_at_scan(apex_scan_idx).expect("valid scan_idx");
        let apex_rt_min = self.retention_times_min[apex_scan_idx];

        let mut sum_cos = 0.0_f64;
        let mut min_cos = 1.0_f64;
        for &(scan_idx, _, norm) in &window_scans {
            let row = self.spectrum_at_scan(scan_idx).expect("valid scan_idx");
            let cos = cosine_similarity(row, norm, apex_row, apex_norm);
            sum_cos += cos;
            if cos < min_cos {
                min_cos = cos;
            }
        }
        let mean_cosine_similarity = (sum_cos / window_scans.len() as f64).clamp(0.0, 1.0);
        let min_cosine_similarity = min_cos.clamp(0.0, 1.0);

        // Upslope vs downslope spectrum comparison (sensitive to co-eluting shoulders).
        let upslope_downslope_cosine = if apex_pos > 0 && apex_pos + 1 < window_scans.len() {
            let up_idx = window_scans[apex_pos / 2].0;
            let up_norm = window_scans[apex_pos / 2].2;
            let down_mid = apex_pos + 1 + (window_scans.len() - 1 - apex_pos) / 2;
            let down_idx = window_scans[down_mid].0;
            let down_norm = window_scans[down_mid].2;
            cosine_similarity(
                self.spectrum_at_scan(up_idx).expect("valid"),
                up_norm,
                self.spectrum_at_scan(down_idx).expect("valid"),
                down_norm,
            )
        } else {
            let first = window_scans[0];
            let last = *window_scans.last().expect("non-empty");
            cosine_similarity(
                self.spectrum_at_scan(first.0).expect("valid"),
                first.2,
                self.spectrum_at_scan(last.0).expect("valid"),
                last.2,
            )
        };

        let max_spectral_angle_deg = min_cosine_similarity.clamp(-1.0, 1.0).acos().to_degrees();
        let match_factor = mean_cosine_similarity * 1000.0;
        let saturation_warning = max_absorbance_au > PDA_SATURATION_THRESHOLD_AU;

        let mut warnings = Vec::new();
        if saturation_warning {
            warnings.push(format!(
                "Beer-Lambert saturation guard triggered: max absorbance {max_absorbance_au:.3} AU exceeds {PDA_SATURATION_THRESHOLD_AU:.1} AU linear regime; spectral shape distortion can cause false heterogeneity or mask co-elution"
            ));
        }
        if window_scans.len() < 3 {
            warnings.push(format!(
                "only {} scans exceeded noise floor; homogeneity confidence is limited",
                window_scans.len()
            ));
        }

        let is_homogeneous = !saturation_warning
            && window_scans.len() >= 3
            && min_cosine_similarity >= DEFAULT_HOMOGENEITY_MIN_COSINE
            && upslope_downslope_cosine >= DEFAULT_HOMOGENEITY_MIN_COSINE;

        Ok(PdaHomogeneityReport {
            label: PDA_HOMOGENEITY_LABEL.to_string(),
            start_min: lo,
            end_min: hi,
            noise_floor_au,
            evaluated_scans: window_scans.len(),
            apex_rt_min,
            max_absorbance_au,
            saturation_warning,
            mean_cosine_similarity,
            min_cosine_similarity,
            upslope_downslope_cosine,
            max_spectral_angle_deg,
            match_factor,
            is_homogeneous,
            caveat: PDA_HOMOGENEITY_PERMANENT_CAVEAT.to_string(),
            warnings,
        })
    }

    fn ensure_sorted(&mut self) {
        let n_scans = self.retention_times_min.len();
        let n_wl = self.wavelengths_nm.len();
        if n_scans == 0 || n_wl == 0 {
            return;
        }

        let rt_sorted = self.retention_times_min.windows(2).all(|w| w[0] <= w[1]);
        let wl_sorted = self.wavelengths_nm.windows(2).all(|w| w[0] <= w[1]);
        if rt_sorted && wl_sorted {
            return;
        }

        let mut rt_order: Vec<usize> = (0..n_scans).collect();
        if !rt_sorted {
            rt_order.sort_by(|&a, &b| {
                self.retention_times_min[a].total_cmp(&self.retention_times_min[b])
            });
        }
        let mut wl_order: Vec<usize> = (0..n_wl).collect();
        if !wl_sorted {
            wl_order.sort_by(|&a, &b| self.wavelengths_nm[a].total_cmp(&self.wavelengths_nm[b]));
        }

        let new_rt: Vec<f64> = rt_order
            .iter()
            .map(|&i| self.retention_times_min[i])
            .collect();
        let new_wl: Vec<f64> = wl_order.iter().map(|&j| self.wavelengths_nm[j]).collect();
        let mut new_abs = Vec::with_capacity(self.absorbance_au.len());
        for &r in &rt_order {
            for &c in &wl_order {
                new_abs.push(self.absorbance_au[r * n_wl + c]);
            }
        }
        self.retention_times_min = new_rt;
        self.wavelengths_nm = new_wl;
        self.absorbance_au = new_abs;
    }
}

fn sort_spectrum_by_wavelength(
    wavelengths: &[f64],
    absorbance: &[f64],
) -> Result<(Vec<f64>, Vec<f64>), MsCoreError> {
    if wavelengths.iter().any(|w| !w.is_finite() || *w <= 0.0) {
        return Err(pda_err("PDA wavelength array contains invalid values"));
    }
    if absorbance.iter().any(|a| !a.is_finite()) {
        return Err(pda_err("PDA absorbance array contains non-finite values"));
    }
    if wavelengths.windows(2).all(|w| w[0] <= w[1]) {
        return Ok((wavelengths.to_vec(), absorbance.to_vec()));
    }
    let mut order: Vec<usize> = (0..wavelengths.len()).collect();
    order.sort_by(|&a, &b| wavelengths[a].total_cmp(&wavelengths[b]));
    Ok((
        order.iter().map(|&i| wavelengths[i]).collect(),
        order.iter().map(|&i| absorbance[i]).collect(),
    ))
}

fn interp_linear(xs: &[f64], ys: &[f64], x: f64) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    if x <= xs[0] {
        return ys[0];
    }
    let last = xs.len() - 1;
    if x >= xs[last] {
        return ys[last];
    }
    let idx = xs.partition_point(|&v| v < x);
    let i0 = idx.saturating_sub(1);
    let i1 = idx.min(last);
    let dx = xs[i1] - xs[i0];
    if dx <= 0.0 {
        return ys[i0];
    }
    let frac = (x - xs[i0]) / dx;
    ys[i0] + frac * (ys[i1] - ys[i0])
}

fn cosine_similarity(a: &[f64], norm_a: f64, b: &[f64], norm_b: f64) -> f64 {
    if !(norm_a > 0.0 && norm_b > 0.0) {
        return 0.0;
    }
    let dot: f64 = a.iter().zip(b).map(|(&x, &y)| x * y).sum();
    let cos = dot / (norm_a * norm_b);
    if cos.is_finite() {
        cos.clamp(0.0, 1.0)
    } else {
        0.0
    }
}
