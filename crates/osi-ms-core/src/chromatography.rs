//! Shared certified analytical chromatography DSP for BondSmith and ChromSmith.
//!
//! Provides pharmacopoeia-aligned peak efficiency, symmetry, and resolution math across three
//! explicit [`MethodConvention`] standards, [`PeakSplitMode::ExponentialTangentSkim`] alongside
//! [`PeakSplitMode::PerpendicularDrop`] with automatic rider-peak warning detection, and
//! racemate-verified chiral `%ee` / `er` quantification ([`compute_chiral_ee`]).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::MsCoreError;
use crate::mzml::{
    ChromatogramTrace, IntegratedChromatogramPeak, PeakIntegrationConfig,
    integrate_chromatogram_peaks,
};

/// USP `<621>` / Ph. Eur. 2.2.46 FWHM plate count constant (`5.54 * (t_R / w_0.5)^2`).
pub const USP_621_PLATE_FACTOR: f64 = 5.54;

/// USP `<621>` / Ph. Eur. 2.2.46 FWHM resolution constant (`1.18 * (t_R2 - t_R1) / (w_0.5,1 + w_0.5,2)`).
pub const USP_621_RESOLUTION_FACTOR: f64 = 1.18;

/// Foley-Dorsey (1983) EMG plate count numerator constant (`41.7 * (t_R / w_0.1)^2 / (B/A + 1.25)`).
pub const FOLEY_DORSEY_PLATE_NUMERATOR: f64 = 41.7;

/// Foley-Dorsey (1983) EMG plate count denominator offset (`B/A + 1.25`).
pub const FOLEY_DORSEY_ASYMMETRY_OFFSET: f64 = 1.25;

/// Minimum parent:rider area ratio that triggers the automatic exponential tangent skim recommendation.
pub const RIDER_SKIM_MIN_AREA_RATIO: f64 = 10.0;

/// Minimum valley height fraction of minor peak apex that triggers the automatic exponential tangent
/// skim recommendation (`5%`).
pub const RIDER_SKIM_MIN_VALLEY_FRACTION: f64 = 0.05;

/// Default maximum permitted apparent `|%ee|` in a paired racemic standard (`2.0%`, i.e. `49:51`).
pub const DEFAULT_RACEMATE_MAX_EE_PCT: f64 = 2.0;

/// Default minimum chromatographic resolution `R_s` required for certified chiral `%ee` (`1.5`).
pub const DEFAULT_CERTIFIED_MIN_RESOLUTION: f64 = 1.5;

fn chrom_err(reason: impl Into<String>) -> MsCoreError {
    MsCoreError::missing("chromatography", reason)
}

/// Analytical pharmacopoeia / chromatography calculation convention governing plate count $N$,
/// tailing/asymmetry reporting, and resolution $R_s$.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum MethodConvention {
    /// Harmonized USP `<621>` / Ph. Eur. 2.2.46: half-height width ($W_{0.5}$) for $N$ and $R_s$,
    /// and 5%-height symmetry/tailing factor $T_{5\%} = W_{0.05} / (2f)$.
    #[default]
    Usp621Harmonized,
    /// Legacy USP tangent baseline method: baseline inflection-tangent width ($W_b$) for
    /// $N = 16 (t_R / W_b)^2$ and $R_s = 2 (t_{R2} - t_{R1}) / (W_{b,1} + W_{b,2})$, with $T_{5\%}$.
    UspLegacyTangent,
    /// Foley-Dorsey (1983) Exponentially Modified Gaussian (EMG) method: 10%-height width
    /// ($W_{0.1}$) and asymmetry $A_{s,10\%} = B_{10}/A_{10}$ for
    /// $N = 41.7 (t_R / W_{0.1})^2 / (A_{s,10\%} + 1.25)$.
    FoleyDorseyEmg,
}

impl MethodConvention {
    /// Exact human-readable method convention badge string.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Usp621Harmonized => "USP <621> Harmonized / Ph. Eur. [FWHM, T@5%]",
            Self::UspLegacyTangent => "USP Legacy [Tangent, T@5%]",
            Self::FoleyDorseyEmg => "Foley-Dorsey EMG [As@10%]",
        }
    }
}

impl fmt::Display for MethodConvention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.badge())
    }
}

/// Splitting strategy for partially resolved adjacent chromatographic peaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PeakSplitMode {
    /// Drop a vertical line from the inter-peak valley down to the cluster baseline.
    #[default]
    PerpendicularDrop,
    /// Fit a monotonic exponential tangent skim under a minor rider peak sitting on the tail (or
    /// leading edge) of a much larger parent peak, returning the skimmed tail area to the parent.
    ExponentialTangentSkim,
}

/// Certified chromatographic peak efficiency and symmetry metrics computed under a chosen
/// [`MethodConvention`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeakMetrics {
    /// Retention time at the peak apex (minutes).
    pub apex_rt_min: f64,
    /// Baseline-subtracted peak height at the apex.
    pub apex_height: f64,
    /// Baseline-subtracted trapezoidal peak area (`intensity · min`).
    pub area: f64,
    /// Full width at half maximum ($W_{0.5}$, minutes).
    pub fwhm_min: Option<f64>,
    /// Full width at 10% peak height ($W_{0.1}$, minutes).
    pub width_10_pct_min: Option<f64>,
    /// Full width at 5% peak height ($W_{0.05}$, minutes).
    pub width_05_pct_min: Option<f64>,
    /// Inflection-point tangent baseline width ($W_b$, minutes).
    pub tangent_base_width_min: Option<f64>,
    /// Theoretical plate count $N$ computed strictly according to [`Self::convention`].
    pub plate_count_n: Option<f64>,
    /// USP / Ph. Eur. tailing (symmetry) factor at 5% peak height: $T_{5\%} = W_{0.05} / (2 f)$.
    pub usp_tailing_factor_t5: Option<f64>,
    /// Asymmetry factor at 10% peak height: $A_{s,10\%} = B_{10} / A_{10}$.
    pub asymmetry_factor_as10: Option<f64>,
    /// Selected calculation convention.
    pub convention: MethodConvention,
    /// Human-readable badge string for [`Self::convention`].
    pub convention_badge: String,
}

/// Result of splitting a parent + rider peak pair with either perpendicular drop or exponential
/// tangent skim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiderSkimResult {
    /// Split mode applied to compute `parent_area` and `rider_area`.
    pub split_mode: PeakSplitMode,
    /// Parent peak area using perpendicular drop (`intensity · min`).
    pub parent_area_perpendicular: f64,
    /// Rider peak area using perpendicular drop (`intensity · min`).
    pub rider_area_perpendicular: f64,
    /// Final parent peak area under `split_mode` (includes skimmed tail when using exponential skim).
    pub parent_area: f64,
    /// Final rider peak area under `split_mode`.
    pub rider_area: f64,
    /// Parent tail area transferred from the rider interval back to the parent (`0.0` for perpendicular drop).
    pub skimmed_tail_area: f64,
    /// Ratio `parent_area_perpendicular / rider_area_perpendicular`.
    pub parent_to_rider_area_ratio: f64,
    /// Baseline-subtracted height at the inter-peak valley.
    pub valley_height: f64,
    /// Baseline-subtracted height at the minor (rider) peak apex.
    pub rider_apex_height: f64,
    /// `valley_height / rider_apex_height`.
    pub valley_to_rider_apex_ratio: f64,
    /// `true` when `parent_to_rider_area_ratio > 10.0` AND `valley_to_rider_apex_ratio > 0.05`.
    pub rider_skim_recommended: bool,
    /// Evaluated exponential skim baseline curve across the rider slice (aligned with the rider
    /// sample indices from start to end, empty for perpendicular drop).
    pub skim_curve_y: Vec<f64>,
}

/// Evaluate whether an exponential tangent skim is analytically recommended for a parent/rider pair:
/// `true` when `parent_area / rider_area > 10.0` AND `valley_height / rider_apex_height > 0.05`.
#[must_use]
pub fn is_rider_skim_recommended(
    parent_area: f64,
    rider_area: f64,
    valley_height: f64,
    rider_apex_height: f64,
) -> bool {
    if !(parent_area.is_finite()
        && rider_area.is_finite()
        && valley_height.is_finite()
        && rider_apex_height.is_finite())
    {
        return false;
    }
    if rider_area <= 0.0 || rider_apex_height <= 0.0 || valley_height <= 0.0 {
        return false;
    }
    (parent_area / rider_area) > RIDER_SKIM_MIN_AREA_RATIO
        && (valley_height / rider_apex_height) > RIDER_SKIM_MIN_VALLEY_FRACTION
}

/// Integrate a parent + minor rider peak pair using **Exponential Tangent Skim** (or compute both
/// perpendicular-drop and exponential-skim areas while checking automatic rider warning criteria).
///
/// Works for both **trailing riders** (`rider_apex > parent_apex`, rider sits on `[valley_idx..=rider_outer_idx]`)
/// and **leading riders** (`rider_apex < parent_apex`, rider sits on `[rider_outer_idx..=valley_idx]`).
///
/// Total area is strictly conserved:
/// `parent_area + rider_area == parent_area_perpendicular + rider_area_perpendicular`.
///
/// # Errors
/// Returns [`MsCoreError`] if slices are mismatched, indices are out of range or improperly
/// ordered, or baseline/signal values are non-finite.
#[allow(clippy::too_many_arguments)]
pub fn integrate_rider_exponential_tangent_skim(
    rt_min: &[f64],
    intensities: &[f64],
    parent_outer_idx: usize,
    parent_apex_idx: usize,
    valley_idx: usize,
    rider_apex_idx: usize,
    rider_outer_idx: usize,
    split_mode: PeakSplitMode,
) -> Result<RiderSkimResult, MsCoreError> {
    let n = rt_min.len();
    if n < 5 || intensities.len() != n {
        return Err(chrom_err(
            "integrate_rider_exponential_tangent_skim requires aligned rt_min and intensities with >= 5 points",
        ));
    }
    for &idx in &[
        parent_outer_idx,
        parent_apex_idx,
        valley_idx,
        rider_apex_idx,
        rider_outer_idx,
    ] {
        if idx >= n {
            return Err(chrom_err("peak index out of bounds"));
        }
    }

    let trailing_rider = rider_apex_idx > parent_apex_idx;
    if trailing_rider {
        if !(parent_outer_idx < parent_apex_idx
            && parent_apex_idx < valley_idx
            && valley_idx < rider_apex_idx
            && rider_apex_idx < rider_outer_idx)
        {
            return Err(chrom_err(
                "trailing rider requires parent_outer < parent_apex < valley < rider_apex < rider_outer",
            ));
        }
    } else if !(rider_outer_idx < rider_apex_idx
        && rider_apex_idx < valley_idx
        && valley_idx < parent_apex_idx
        && parent_apex_idx < parent_outer_idx)
    {
        return Err(chrom_err(
            "leading rider requires rider_outer < rider_apex < valley < parent_apex < parent_outer",
        ));
    }

    let cluster_start = parent_outer_idx.min(rider_outer_idx);
    let cluster_end = parent_outer_idx.max(rider_outer_idx);
    let t_s = rt_min[cluster_start];
    let t_e = rt_min[cluster_end];
    let y_s = intensities[cluster_start];
    let y_e = intensities[cluster_end];
    if !(t_s.is_finite() && t_e.is_finite() && y_s.is_finite() && y_e.is_finite() && t_e > t_s) {
        return Err(chrom_err("invalid or non-increasing cluster retention times"));
    }

    // Cluster baseline: if the rider's outer endpoint is still elevated on the parent peak's
    // decaying tail (or leading front) above the parent's own baseline foot, anchor the baseline
    // at the parent's outer foot so the parent tail is preserved for the exponential skim instead
    // of being artificially clipped to zero by an uphill chord.
    let y_parent_outer = intensities[parent_outer_idx];
    let y_rider_outer = intensities[rider_outer_idx];
    let (base_start, base_end) = if y_rider_outer > y_parent_outer {
        (y_parent_outer, y_parent_outer)
    } else {
        (y_s, y_e)
    };
    let base_at = |idx: usize| -> f64 {
        let frac = ((rt_min[idx] - t_s) / (t_e - t_s)).clamp(0.0, 1.0);
        base_start + frac * (base_end - base_start)
    };
    let sub_at = |idx: usize| -> f64 { (intensities[idx] - base_at(idx)).max(0.0) };

    let trap_range = |lo: usize, hi: usize| -> f64 {
        let mut area = 0.0_f64;
        for i in lo..hi {
            let dt = rt_min[i + 1] - rt_min[i];
            if dt.is_finite() && dt > 0.0 {
                area += 0.5 * (sub_at(i) + sub_at(i + 1)) * dt;
            }
        }
        area
    };

    let (parent_lo, parent_hi, rider_lo, rider_hi) = if trailing_rider {
        (parent_outer_idx, valley_idx, valley_idx, rider_outer_idx)
    } else {
        (valley_idx, parent_outer_idx, rider_outer_idx, valley_idx)
    };

    let parent_area_perp = trap_range(parent_lo, parent_hi);
    let rider_area_perp = trap_range(rider_lo, rider_hi);
    let valley_height = sub_at(valley_idx);
    let rider_apex_height = sub_at(rider_apex_idx);

    let parent_to_rider_area_ratio = if rider_area_perp > 0.0 {
        parent_area_perp / rider_area_perp
    } else {
        f64::INFINITY
    };
    let valley_to_rider_apex_ratio = if rider_apex_height > 0.0 {
        valley_height / rider_apex_height
    } else {
        0.0
    };
    let rider_skim_recommended = is_rider_skim_recommended(
        parent_area_perp,
        rider_area_perp,
        valley_height,
        rider_apex_height,
    );

    if split_mode == PeakSplitMode::PerpendicularDrop {
        return Ok(RiderSkimResult {
            split_mode,
            parent_area_perpendicular: parent_area_perp,
            rider_area_perpendicular: rider_area_perp,
            parent_area: parent_area_perp,
            rider_area: rider_area_perp,
            skimmed_tail_area: 0.0,
            parent_to_rider_area_ratio,
            valley_height,
            rider_apex_height,
            valley_to_rider_apex_ratio,
            rider_skim_recommended,
            skim_curve_y: Vec::new(),
        });
    }

    // Build exponential tangent skim curve across `rider_lo..=rider_hi` (above baseline).
    let rider_len = rider_hi - rider_lo + 1;
    let mut skim_sub = vec![0.0_f64; rider_len];

    if valley_height > 0.0 {
        if trailing_rider {
            let t_v = rt_min[valley_idx];
            // Find the tangent touchpoint past the rider apex: the point maximizing decay rate
            // k = ln(y_v / y(t)) / (t - t_v) ensures y_v * exp(-k * (t - t_v)) <= y_sub(t) for
            // every positive point on the rider downslope (strictly tangent from below).
            let mut k_opt: Option<f64> = None;
            let eps_floor = 0.01 * valley_height;
            for (idx, &t_i) in rt_min
                .iter()
                .enumerate()
                .take(rider_outer_idx + 1)
                .skip(rider_apex_idx + 1)
            {
                let dt = t_i - t_v;
                if dt <= 0.0 {
                    continue;
                }
                let y_i = sub_at(idx);
                if y_i > eps_floor && y_i < valley_height {
                    let k = (valley_height / y_i).ln() / dt;
                    if k.is_finite() && k > 0.0 {
                        k_opt = Some(k_opt.map_or(k, |prev| prev.max(k)));
                    }
                } else if y_i <= eps_floor {
                    let k = (valley_height / eps_floor).ln() / dt;
                    if k.is_finite() && k > 0.0 {
                        k_opt = Some(k_opt.map_or(k, |prev| prev.max(k)));
                    }
                    break;
                }
            }
            let k = k_opt.unwrap_or_else(|| {
                let span = (rt_min[rider_outer_idx] - t_v).max(1e-9);
                (1.0_f64 / 1e-3).ln() / span
            });

            for (offset, slot) in skim_sub.iter_mut().enumerate() {
                let idx = rider_lo + offset;
                let dt = (rt_min[idx] - t_v).max(0.0);
                let exp_val = valley_height * (-k * dt).exp();
                *slot = exp_val.min(sub_at(idx)).max(0.0);
            }
        } else {
            // Leading rider mirror image: ascending exponential into valley from outer foot.
            let t_v = rt_min[valley_idx];
            let mut k_opt: Option<f64> = None;
            let eps_floor = 0.01 * valley_height;
            for idx in (rider_outer_idx..rider_apex_idx).rev() {
                let dt = t_v - rt_min[idx];
                if dt <= 0.0 {
                    continue;
                }
                let y_i = sub_at(idx);
                if y_i > eps_floor && y_i < valley_height {
                    let k = (valley_height / y_i).ln() / dt;
                    if k.is_finite() && k > 0.0 {
                        k_opt = Some(k_opt.map_or(k, |prev| prev.max(k)));
                    }
                } else if y_i <= eps_floor {
                    let k = (valley_height / eps_floor).ln() / dt;
                    if k.is_finite() && k > 0.0 {
                        k_opt = Some(k_opt.map_or(k, |prev| prev.max(k)));
                    }
                    break;
                }
            }
            let k = k_opt.unwrap_or_else(|| {
                let span = (t_v - rt_min[rider_outer_idx]).max(1e-9);
                (1.0_f64 / 1e-3).ln() / span
            });

            for (offset, slot) in skim_sub.iter_mut().enumerate() {
                let idx = rider_lo + offset;
                let dt = (t_v - rt_min[idx]).max(0.0);
                let exp_val = valley_height * (-k * dt).exp();
                *slot = exp_val.min(sub_at(idx)).max(0.0);
            }
        }
    }

    let mut skimmed_tail_area = 0.0_f64;
    let mut rider_area_skim = 0.0_f64;
    for offset in 0..(rider_len - 1) {
        let i0 = rider_lo + offset;
        let i1 = i0 + 1;
        let dt = rt_min[i1] - rt_min[i0];
        if dt.is_finite() && dt > 0.0 {
            let s0 = skim_sub[offset];
            let s1 = skim_sub[offset + 1];
            let r0 = (sub_at(i0) - s0).max(0.0);
            let r1 = (sub_at(i1) - s1).max(0.0);
            skimmed_tail_area += 0.5 * (s0 + s1) * dt;
            rider_area_skim += 0.5 * (r0 + r1) * dt;
        }
    }

    let parent_area_skim = parent_area_perp + skimmed_tail_area;
    let skim_curve_y: Vec<f64> = skim_sub
        .iter()
        .enumerate()
        .map(|(offset, &s)| base_at(rider_lo + offset) + s)
        .collect();

    Ok(RiderSkimResult {
        split_mode,
        parent_area_perpendicular: parent_area_perp,
        rider_area_perpendicular: rider_area_perp,
        parent_area: parent_area_skim,
        rider_area: rider_area_skim,
        skimmed_tail_area,
        parent_to_rider_area_ratio,
        valley_height,
        rider_apex_height,
        valley_to_rider_apex_ratio,
        rider_skim_recommended,
        skim_curve_y,
    })
}

/// Compute certified peak efficiency ($N$), USP tailing factor ($T_{5\%}$), asymmetry
/// ($A_{s,10\%}$), and widths strictly according to `convention` on a peak slice.
///
/// # Errors
/// Returns [`MsCoreError`] if indices are invalid, slice lengths mismatch, or peak height is
/// non-positive.
#[allow(clippy::too_many_arguments)]
pub fn compute_peak_metrics(
    rt_min: &[f64],
    intensities: &[f64],
    start_idx: usize,
    apex_idx: usize,
    end_idx: usize,
    baseline_start: f64,
    baseline_end: f64,
    convention: MethodConvention,
) -> Result<PeakMetrics, MsCoreError> {
    if rt_min.len() != intensities.len() || rt_min.len() < 3 {
        return Err(chrom_err(
            "compute_peak_metrics requires aligned rt_min and intensities with >= 3 points",
        ));
    }
    if !(start_idx < apex_idx && apex_idx < end_idx && end_idx < rt_min.len()) {
        return Err(chrom_err(
            "compute_peak_metrics requires start_idx < apex_idx < end_idx < len",
        ));
    }

    let t_s = rt_min[start_idx];
    let t_e = rt_min[end_idx];
    if !(t_s.is_finite()
        && t_e.is_finite()
        && baseline_start.is_finite()
        && baseline_end.is_finite()
        && t_e > t_s)
    {
        return Err(chrom_err("invalid retention time or baseline endpoints"));
    }

    let sub_at = |idx: usize| -> f64 {
        let frac = ((rt_min[idx] - t_s) / (t_e - t_s)).clamp(0.0, 1.0);
        let b = baseline_start + frac * (baseline_end - baseline_start);
        (intensities[idx] - b).max(0.0)
    };

    let apex_rt_min = rt_min[apex_idx];
    let apex_height = sub_at(apex_idx);
    if !(apex_rt_min.is_finite() && apex_height.is_finite() && apex_height > 0.0) {
        return Err(chrom_err("peak apex height must be finite and > 0"));
    }

    let mut area = 0.0_f64;
    for i in start_idx..end_idx {
        let dt = rt_min[i + 1] - rt_min[i];
        if dt.is_finite() && dt > 0.0 {
            area += 0.5 * (sub_at(i) + sub_at(i + 1)) * dt;
        }
    }

    let cross_50 = height_crossings(rt_min, start_idx, apex_idx, end_idx, 0.50 * apex_height, &sub_at);
    let cross_10 = height_crossings(rt_min, start_idx, apex_idx, end_idx, 0.10 * apex_height, &sub_at);
    let cross_05 = height_crossings(rt_min, start_idx, apex_idx, end_idx, 0.05 * apex_height, &sub_at);

    let fwhm_min = cross_50.and_then(|(l, r)| (r > l).then_some(r - l));
    let (width_10_pct_min, asymmetry_factor_as10) = match cross_10 {
        Some((l, r)) if r > l => {
            let a10 = apex_rt_min - l;
            let b10 = r - apex_rt_min;
            let as10 = (a10 > 0.0 && b10 > 0.0).then_some(b10 / a10);
            (Some(r - l), as10)
        }
        _ => (None, None),
    };
    let (width_05_pct_min, usp_tailing_factor_t5) = match cross_05 {
        Some((l, r)) if r > l => {
            let f = apex_rt_min - l;
            let w05 = r - l;
            let t5 = (f > 0.0).then_some(w05 / (2.0 * f));
            (Some(w05), t5)
        }
        _ => (None, None),
    };

    let tangent_base_width_min =
        compute_inflection_tangent_width(rt_min, start_idx, apex_idx, end_idx, &sub_at);

    let plate_count_n = compute_plate_count(
        convention,
        apex_rt_min,
        fwhm_min,
        tangent_base_width_min,
        width_10_pct_min,
        asymmetry_factor_as10,
    );

    Ok(PeakMetrics {
        apex_rt_min,
        apex_height,
        area,
        fwhm_min,
        width_10_pct_min,
        width_05_pct_min,
        tangent_base_width_min,
        plate_count_n,
        usp_tailing_factor_t5,
        asymmetry_factor_as10,
        convention,
        convention_badge: convention.badge().to_string(),
    })
}

/// Compute plate count $N$ strictly according to `convention`.
#[must_use]
pub fn compute_plate_count(
    convention: MethodConvention,
    apex_rt_min: f64,
    fwhm_min: Option<f64>,
    tangent_base_width_min: Option<f64>,
    width_10_pct_min: Option<f64>,
    asymmetry_factor_as10: Option<f64>,
) -> Option<f64> {
    if !apex_rt_min.is_finite() || apex_rt_min <= 0.0 {
        return None;
    }
    let n = match convention {
        MethodConvention::Usp621Harmonized => {
            let w50 = fwhm_min?;
            if !w50.is_finite() || w50 <= 0.0 {
                return None;
            }
            USP_621_PLATE_FACTOR * (apex_rt_min / w50).powi(2)
        }
        MethodConvention::UspLegacyTangent => {
            let wb = tangent_base_width_min?;
            if !wb.is_finite() || wb <= 0.0 {
                return None;
            }
            16.0 * (apex_rt_min / wb).powi(2)
        }
        MethodConvention::FoleyDorseyEmg => {
            let w10 = width_10_pct_min?;
            let as10 = asymmetry_factor_as10?;
            if !(w10.is_finite() && w10 > 0.0 && as10.is_finite() && as10 > 0.0) {
                return None;
            }
            FOLEY_DORSEY_PLATE_NUMERATOR * (apex_rt_min / w10).powi(2)
                / (as10 + FOLEY_DORSEY_ASYMMETRY_OFFSET)
        }
    };
    (n.is_finite() && n > 0.0).then_some(n)
}

/// Compute chromatographic resolution $R_s$ between two peaks strictly according to `convention`.
///
/// - [`MethodConvention::Usp621Harmonized`]: $R_s = 1.18\,(t_{R2} - t_{R1}) / (W_{0.5,1} + W_{0.5,2})$
/// - [`MethodConvention::UspLegacyTangent`]: $R_s = 2\,(t_{R2} - t_{R1}) / (W_{b,1} + W_{b,2})$
/// - [`MethodConvention::FoleyDorseyEmg`]: $R_s = 2\,(t_{R2} - t_{R1}) / (W_{\text{eff},1} + W_{\text{eff},2})$
///   where $W_{\text{eff},i} = 4\,t_{Ri} / \sqrt{N_{\text{FD},i}}$
#[must_use]
pub fn compute_resolution(
    peak1: &PeakMetrics,
    peak2: &PeakMetrics,
    convention: MethodConvention,
) -> Option<f64> {
    let dt = peak2.apex_rt_min - peak1.apex_rt_min;
    if !dt.is_finite() || dt <= 0.0 {
        return None;
    }
    let rs = match convention {
        MethodConvention::Usp621Harmonized => {
            let w1 = peak1.fwhm_min?;
            let w2 = peak2.fwhm_min?;
            if !(w1.is_finite() && w2.is_finite() && w1 > 0.0 && w2 > 0.0) {
                return None;
            }
            USP_621_RESOLUTION_FACTOR * dt / (w1 + w2)
        }
        MethodConvention::UspLegacyTangent => {
            let wb1 = peak1.tangent_base_width_min?;
            let wb2 = peak2.tangent_base_width_min?;
            if !(wb1.is_finite() && wb2.is_finite() && wb1 > 0.0 && wb2 > 0.0) {
                return None;
            }
            2.0 * dt / (wb1 + wb2)
        }
        MethodConvention::FoleyDorseyEmg => {
            let n1 = compute_plate_count(
                MethodConvention::FoleyDorseyEmg,
                peak1.apex_rt_min,
                peak1.fwhm_min,
                peak1.tangent_base_width_min,
                peak1.width_10_pct_min,
                peak1.asymmetry_factor_as10,
            )?;
            let n2 = compute_plate_count(
                MethodConvention::FoleyDorseyEmg,
                peak2.apex_rt_min,
                peak2.fwhm_min,
                peak2.tangent_base_width_min,
                peak2.width_10_pct_min,
                peak2.asymmetry_factor_as10,
            )?;
            let weff1 = 4.0 * peak1.apex_rt_min / n1.sqrt();
            let weff2 = 4.0 * peak2.apex_rt_min / n2.sqrt();
            if !(weff1.is_finite() && weff2.is_finite() && weff1 > 0.0 && weff2 > 0.0) {
                return None;
            }
            2.0 * dt / (weff1 + weff2)
        }
    };
    (rs.is_finite() && rs > 0.0).then_some(rs)
}

/// Configuration for racemate-verified chiral `%ee` & `er` analysis ([`compute_chiral_ee`]).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CertifiedChiralConfig {
    /// Pharmacopoeia / chromatography method convention for $R_s$ and efficiency metrics.
    pub convention: MethodConvention,
    /// Splitting strategy applied when enantiomer peaks share an elevated valley.
    pub split_mode: PeakSplitMode,
    /// Maximum allowed retention-time shift between racemate reference and sample peaks (minutes).
    pub rt_tolerance_min: f64,
    /// Underlying peak integration settings.
    pub peak_config: PeakIntegrationConfig,
    /// Maximum allowed apparent `|%ee|` in the paired racemic standard (default `2.0%`, `49:51` tolerance).
    pub max_racemate_ee_pct: f64,
    /// Minimum required resolution $R_s$ for certification (default `1.5`).
    pub min_resolution_rs: f64,
}

impl Default for CertifiedChiralConfig {
    fn default() -> Self {
        Self {
            convention: MethodConvention::Usp621Harmonized,
            split_mode: PeakSplitMode::PerpendicularDrop,
            rt_tolerance_min: 0.15,
            peak_config: PeakIntegrationConfig::default(),
            max_racemate_ee_pct: DEFAULT_RACEMATE_MAX_EE_PCT,
            min_resolution_rs: DEFAULT_CERTIFIED_MIN_RESOLUTION,
        }
    }
}

/// Racemate-verified chiral `%ee` and `er` report produced by [`compute_chiral_ee`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertifiedChiralEeReport {
    /// Selected method convention.
    pub convention: MethodConvention,
    /// Human-readable convention badge string.
    pub convention_badge: String,
    /// Splitting mode applied to the enantiomer pair.
    pub split_mode: PeakSplitMode,
    /// `true` if a paired racemate reference run was supplied.
    pub has_paired_racemate: bool,
    /// Enantiomeric excess `%ee = |A1 - A2| / (A1 + A2) * 100` in `[0.0, 100.0]`.
    pub ee_pct: f64,
    /// Major enantiomer percentage in `[50.0, 100.0]`.
    pub er_major_pct: f64,
    /// Minor enantiomer percentage in `[0.0, 50.0]`.
    pub er_minor_pct: f64,
    /// Formatted enantiomeric ratio string (`"major : minor"`).
    pub er_formatted: String,
    /// Major enantiomer index (`1` = earlier-eluting, `2` = later-eluting).
    pub major_enantiomer: usize,
    /// Integrated area of earlier-eluting enantiomer `E1`.
    pub enantiomer_1_area: f64,
    /// Integrated area of later-eluting enantiomer `E2`.
    pub enantiomer_2_area: f64,
    /// Matched apex retention time of `E1` in the sample (min), if detected.
    pub enantiomer_1_rt_min: Option<f64>,
    /// Matched apex retention time of `E2` in the sample (min), if detected.
    pub enantiomer_2_rt_min: Option<f64>,
    /// Apparent `%ee` of the paired racemic standard (`None` when no racemate run was provided).
    pub racemate_ee_pct: Option<f64>,
    /// Chromatographic resolution $R_s$ computed strictly under [`Self::convention`].
    pub resolution_rs: Option<f64>,
    /// Peak metrics for `E1` (from sample if detected, otherwise racemate).
    pub enantiomer_1_metrics: Option<PeakMetrics>,
    /// Peak metrics for `E2` (from sample if detected, otherwise racemate).
    pub enantiomer_2_metrics: Option<PeakMetrics>,
    /// `true` if the sample enantiomer pair meets automatic rider skim warning criteria
    /// (`parent:rider area > 10` AND `valley height > 5%` of minor peak apex).
    pub rider_skim_recommended: bool,
    /// `true` ONLY when a paired racemate run was provided, `|racemate_ee| <= max_racemate_ee_pct`
    /// (`2.0%`), AND `resolution_rs >= min_resolution_rs` (`1.5`).
    pub certified: bool,
    /// Explicit analytical QC warnings explaining any uncertified status or rider-skim alert.
    pub warnings: Vec<String>,
    /// Plain-language summary of `%ee`, `er`, $R_s$, convention, and certification state.
    pub summary: String,
}

/// Compute racemate-verified chiral `%ee` and `er` with explicit pharmacopoeia QC gates.
///
/// - Requires a paired `racemate` trace for `certified: true`.
/// - Warns and sets `certified: false` if `|racemate_ee| > config.max_racemate_ee_pct` (default
///   `2.0%`, corresponding to a `49:51` racemate balance tolerance) or if `resolution_rs < 1.5`
///   (or cannot be computed).
/// - Applies [`PeakSplitMode::ExponentialTangentSkim`] when selected on a fused enantiomer pair,
///   and always evaluates `rider_skim_recommended`.
///
/// # Errors
/// Returns [`MsCoreError`] if configuration parameters are invalid, a supplied racemate has fewer
/// than 2 integrated peaks, the sample has no integrated peaks, or no sample peak matches the
/// enantiomer positions within `±rt_tolerance_min`.
pub fn compute_chiral_ee(
    sample: &ChromatogramTrace,
    racemate: Option<&ChromatogramTrace>,
    config: &CertifiedChiralConfig,
) -> Result<CertifiedChiralEeReport, MsCoreError> {
    if !config.rt_tolerance_min.is_finite() || config.rt_tolerance_min <= 0.0 {
        return Err(chrom_err("rt_tolerance_min must be finite and > 0"));
    }
    let max_rac_ee = if config.max_racemate_ee_pct.is_finite() && config.max_racemate_ee_pct >= 0.0
    {
        config.max_racemate_ee_pct
    } else {
        DEFAULT_RACEMATE_MAX_EE_PCT
    };
    let min_rs = if config.min_resolution_rs.is_finite() && config.min_resolution_rs > 0.0 {
        config.min_resolution_rs
    } else {
        DEFAULT_CERTIFIED_MIN_RESOLUTION
    };

    let sample_peaks = integrate_chromatogram_peaks(sample, &config.peak_config);
    if sample_peaks.is_empty() {
        return Err(chrom_err(format!(
            "sample chromatogram {:?} yielded no integrated peaks",
            sample.id
        )));
    }

    let mut warnings: Vec<String> = Vec::new();
    let has_paired_racemate = racemate.is_some();

    let (rac_ee_pct, rac_rs, rac_m1, rac_m2, s1_peak, s2_peak) = if let Some(rac_trace) = racemate {
        let rac_peaks = integrate_chromatogram_peaks(rac_trace, &config.peak_config);
        if rac_peaks.len() < 2 {
            return Err(chrom_err(format!(
                "racemate chromatogram {:?} yielded {} peak(s); at least 2 enantiomer peaks required",
                rac_trace.id,
                rac_peaks.len()
            )));
        }
        let (r1, r2) = select_two_largest_ordered(&rac_peaks);
        let rac_pair_area = r1.area + r2.area;
        let rac_ee = if rac_pair_area > 0.0 {
            ((r1.area - r2.area).abs() / rac_pair_area) * 100.0
        } else {
            0.0
        };
        let rm1 = metrics_for_integrated_peak(rac_trace, r1, config.convention);
        let rm2 = metrics_for_integrated_peak(rac_trace, r2, config.convention);
        let r_rs = rm1
            .as_ref()
            .zip(rm2.as_ref())
            .and_then(|(m1, m2)| compute_resolution(m1, m2, config.convention));

        let (m_s1, m_s2) = match_sample_to_racemate(
            &sample_peaks,
            r1.apex_rt_min,
            r2.apex_rt_min,
            config.rt_tolerance_min,
        )?;
        (Some(rac_ee), r_rs, rm1, rm2, m_s1, m_s2)
    } else {
        warnings.push(
            "no paired racemate reference run supplied; chiral %ee is uncertified (paired racemate required for certified: true)"
                .to_string(),
        );
        if sample_peaks.len() >= 2 {
            let (p1, p2) = select_two_largest_ordered(&sample_peaks);
            (None, None, None, None, Some(p1.clone()), Some(p2.clone()))
        } else {
            (None, None, None, None, Some(sample_peaks[0].clone()), None)
        }
    };

    let mut area_1 = s1_peak.as_ref().map_or(0.0, |p| p.area);
    let mut area_2 = s2_peak.as_ref().map_or(0.0, |p| p.area);
    let mut rider_skim_recommended = false;

    // If both enantiomer peaks are present in the sample and share a valley boundary, evaluate
    // rider skim warning and optionally apply ExponentialTangentSkim.
    if let (Some(p1), Some(p2)) = (s1_peak.as_ref(), s2_peak.as_ref())
        && let Some(skim) = try_split_sample_pair(sample, p1, p2, config.split_mode)
    {
        rider_skim_recommended = skim.rider_skim_recommended;
        if config.split_mode == PeakSplitMode::ExponentialTangentSkim {
            if p1.area >= p2.area {
                area_1 = skim.parent_area;
                area_2 = skim.rider_area;
            } else {
                area_2 = skim.parent_area;
                area_1 = skim.rider_area;
            }
        }
    }

    if rider_skim_recommended && config.split_mode == PeakSplitMode::PerpendicularDrop {
        warnings.push(
            "minor enantiomer rider detected (parent:rider area > 10 and valley > 5% of minor apex); ExponentialTangentSkim is recommended over PerpendicularDrop"
                .to_string(),
        );
    }

    let total = area_1 + area_2;
    if !(total.is_finite() && total > 0.0) {
        return Err(chrom_err(
            "matched enantiomer peak area sum is non-positive or non-finite",
        ));
    }

    let e1_pct = (area_1 / total) * 100.0;
    let e2_pct = (area_2 / total) * 100.0;
    let ee_pct = ((area_1 - area_2).abs() / total) * 100.0;
    let major_enantiomer = if area_1 >= area_2 { 1 } else { 2 };
    let (er_major_pct, er_minor_pct) = if e1_pct >= e2_pct {
        (e1_pct, e2_pct)
    } else {
        (e2_pct, e1_pct)
    };
    let er_formatted = format!("{er_major_pct:.1} : {er_minor_pct:.1}");

    let sample_m1 = s1_peak
        .as_ref()
        .and_then(|p| metrics_for_integrated_peak(sample, p, config.convention));
    let sample_m2 = s2_peak
        .as_ref()
        .and_then(|p| metrics_for_integrated_peak(sample, p, config.convention));

    let sample_rs = sample_m1
        .as_ref()
        .zip(sample_m2.as_ref())
        .and_then(|(m1, m2)| compute_resolution(m1, m2, config.convention));
    let resolution_rs = sample_rs.or(rac_rs);

    let racemate_qc_ok = match rac_ee_pct {
        Some(rac_ee) if rac_ee.abs() <= max_rac_ee => true,
        Some(rac_ee) => {
            warnings.push(format!(
                "racemate reference QC failed: |racemate_ee| = {rac_ee:.2}% exceeds {max_rac_ee:.1}% (49:51) tolerance"
            ));
            false
        }
        None => false,
    };

    let resolution_qc_ok = match resolution_rs {
        Some(rs) if rs >= min_rs => true,
        Some(rs) => {
            warnings.push(format!(
                "chromatographic resolution Rs = {rs:.2} ({}) is below minimum threshold {min_rs:.2}",
                config.convention.badge()
            ));
            false
        }
        None => {
            warnings.push(format!(
                "chromatographic resolution Rs could not be computed under {}",
                config.convention.badge()
            ));
            false
        }
    };

    let certified = has_paired_racemate && racemate_qc_ok && resolution_qc_ok;
    let cert_tag = if certified { "CERTIFIED" } else { "UNCERTIFIED" };
    let rs_text = resolution_rs.map_or_else(|| "N/A".to_string(), |rs| format!("{rs:.2}"));
    let summary = format!(
        "[{cert_tag}] {ee_pct:.1}% ee (er {er_formatted}, major = E{major_enantiomer}, Rs = {rs_text}, {})",
        config.convention.badge()
    );

    Ok(CertifiedChiralEeReport {
        convention: config.convention,
        convention_badge: config.convention.badge().to_string(),
        split_mode: config.split_mode,
        has_paired_racemate,
        ee_pct,
        er_major_pct,
        er_minor_pct,
        er_formatted,
        major_enantiomer,
        enantiomer_1_area: area_1,
        enantiomer_2_area: area_2,
        enantiomer_1_rt_min: s1_peak.as_ref().map(|p| p.apex_rt_min),
        enantiomer_2_rt_min: s2_peak.as_ref().map(|p| p.apex_rt_min),
        racemate_ee_pct: rac_ee_pct,
        resolution_rs,
        enantiomer_1_metrics: sample_m1.or(rac_m1),
        enantiomer_2_metrics: sample_m2.or(rac_m2),
        rider_skim_recommended,
        certified,
        warnings,
        summary,
    })
}

fn select_two_largest_ordered(
    peaks: &[IntegratedChromatogramPeak],
) -> (&IntegratedChromatogramPeak, &IntegratedChromatogramPeak) {
    let mut order: Vec<usize> = (0..peaks.len()).collect();
    order.sort_by(|&a, &b| {
        peaks[b]
            .area
            .total_cmp(&peaks[a].area)
            .then_with(|| a.cmp(&b))
    });
    let (a, b) = (order[0], order[1]);
    if peaks[a].apex_rt_min <= peaks[b].apex_rt_min {
        (&peaks[a], &peaks[b])
    } else {
        (&peaks[b], &peaks[a])
    }
}

fn match_sample_to_racemate(
    sample_peaks: &[IntegratedChromatogramPeak],
    rac_rt1: f64,
    rac_rt2: f64,
    tol: f64,
) -> Result<(Option<IntegratedChromatogramPeak>, Option<IntegratedChromatogramPeak>), MsCoreError> {
    let cands_1: Vec<usize> = sample_peaks
        .iter()
        .enumerate()
        .filter(|(_, p)| (p.apex_rt_min - rac_rt1).abs() <= tol)
        .map(|(i, _)| i)
        .collect();
    let cands_2: Vec<usize> = sample_peaks
        .iter()
        .enumerate()
        .filter(|(_, p)| (p.apex_rt_min - rac_rt2).abs() <= tol)
        .map(|(i, _)| i)
        .collect();

    #[derive(Clone, Copy)]
    struct MatchCandidate {
        e1: Option<usize>,
        e2: Option<usize>,
        matched: usize,
        dt_sum: f64,
        area_sum: f64,
    }

    let mut best: Option<MatchCandidate> = None;
    let mut consider = |i1: Option<usize>, i2: Option<usize>| {
        let matched = usize::from(i1.is_some()) + usize::from(i2.is_some());
        if matched == 0 {
            return;
        }
        let dt_sum = i1.map_or(0.0, |i| (sample_peaks[i].apex_rt_min - rac_rt1).abs())
            + i2.map_or(0.0, |j| (sample_peaks[j].apex_rt_min - rac_rt2).abs());
        let area_sum =
            i1.map_or(0.0, |i| sample_peaks[i].area) + i2.map_or(0.0, |j| sample_peaks[j].area);
        let better = match best {
            None => true,
            Some(b) => {
                matched > b.matched
                    || (matched == b.matched && dt_sum < b.dt_sum - 1e-12)
                    || (matched == b.matched
                        && (dt_sum - b.dt_sum).abs() <= 1e-12
                        && area_sum > b.area_sum)
            }
        };
        if better {
            best = Some(MatchCandidate {
                e1: i1,
                e2: i2,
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

    let Some(MatchCandidate { e1, e2, .. }) = best else {
        return Err(chrom_err(format!(
            "no sample peak matched racemate enantiomers at {rac_rt1:.3} / {rac_rt2:.3} min within ±{tol:.3} min"
        )));
    };
    Ok((
        e1.map(|i| sample_peaks[i].clone()),
        e2.map(|j| sample_peaks[j].clone()),
    ))
}

fn nearest_index(rt: &[f64], target: f64) -> Option<usize> {
    if rt.is_empty() {
        return None;
    }
    let idx = rt.partition_point(|&t| t < target);
    if idx == 0 {
        return Some(0);
    }
    if idx >= rt.len() {
        return Some(rt.len() - 1);
    }
    if (rt[idx] - target).abs() < (target - rt[idx - 1]).abs() {
        Some(idx)
    } else {
        Some(idx - 1)
    }
}

fn metrics_for_integrated_peak(
    trace: &ChromatogramTrace,
    peak: &IntegratedChromatogramPeak,
    convention: MethodConvention,
) -> Option<PeakMetrics> {
    let start_idx = nearest_index(&trace.rt_min, peak.rt_start_min)?;
    let apex_idx = nearest_index(&trace.rt_min, peak.apex_rt_min)?;
    let end_idx = nearest_index(&trace.rt_min, peak.rt_end_min)?;
    if !(start_idx < apex_idx && apex_idx < end_idx) {
        return None;
    }
    compute_peak_metrics(
        &trace.rt_min,
        &trace.intensities,
        start_idx,
        apex_idx,
        end_idx,
        peak.baseline_start,
        peak.baseline_end,
        convention,
    )
    .ok()
}

fn try_split_sample_pair(
    trace: &ChromatogramTrace,
    p1: &IntegratedChromatogramPeak,
    p2: &IntegratedChromatogramPeak,
    split_mode: PeakSplitMode,
) -> Option<RiderSkimResult> {
    let s1 = nearest_index(&trace.rt_min, p1.rt_start_min)?;
    let a1 = nearest_index(&trace.rt_min, p1.apex_rt_min)?;
    let e1 = nearest_index(&trace.rt_min, p1.rt_end_min)?;
    let s2 = nearest_index(&trace.rt_min, p2.rt_start_min)?;
    let a2 = nearest_index(&trace.rt_min, p2.apex_rt_min)?;
    let e2 = nearest_index(&trace.rt_min, p2.rt_end_min)?;

    // Adjacent fused pair shares (or nearly shares) a valley between a1 and a2.
    if s2 > e1 + 1 || !(s1 < a1 && a1 < a2 && a2 < e2) {
        return None;
    }
    let valley_idx = (a1..=a2)
        .min_by(|&i, &j| trace.intensities[i].total_cmp(&trace.intensities[j]))?;
    if !(a1 < valley_idx && valley_idx < a2) {
        return None;
    }

    if p1.area >= p2.area {
        integrate_rider_exponential_tangent_skim(
            &trace.rt_min,
            &trace.intensities,
            s1,
            a1,
            valley_idx,
            a2,
            e2,
            split_mode,
        )
        .ok()
    } else {
        integrate_rider_exponential_tangent_skim(
            &trace.rt_min,
            &trace.intensities,
            e2,
            a2,
            valley_idx,
            a1,
            s1,
            split_mode,
        )
        .ok()
    }
}

fn height_crossings<F>(
    rt: &[f64],
    start: usize,
    apex: usize,
    end: usize,
    level: f64,
    sub_at: &F,
) -> Option<(f64, f64)>
where
    F: Fn(usize) -> f64,
{
    if !(level.is_finite() && level > 0.0) {
        return None;
    }

    let mut left_rt = None;
    let mut i = apex;
    while i > start {
        let y_prev = sub_at(i - 1);
        let y_curr = sub_at(i);
        if y_prev <= level && y_curr >= level {
            let dy = y_curr - y_prev;
            let frac = if dy > 0.0 { (level - y_prev) / dy } else { 0.0 };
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
        if y_curr >= level && y_next <= level {
            let dy = y_curr - y_next;
            let frac = if dy > 0.0 { (y_curr - level) / dy } else { 0.0 };
            right_rt = Some(rt[j] + frac * (rt[j + 1] - rt[j]));
            break;
        }
        j += 1;
    }

    match (left_rt, right_rt) {
        (Some(l), Some(r)) if l.is_finite() && r.is_finite() && r > l => Some((l, r)),
        _ => None,
    }
}

/// Locate left and right inflection points (maximum positive upslope derivative and maximum
/// negative downslope derivative) and extrapolate their tangent lines to baseline `y = 0` to
/// compute legacy USP baseline tangent width `W_b`.
fn compute_inflection_tangent_width<F>(
    rt: &[f64],
    start: usize,
    apex: usize,
    end: usize,
    sub_at: &F,
) -> Option<f64>
where
    F: Fn(usize) -> f64,
{
    // Left inflection point: steepest positive slope on [start, apex].
    let mut best_left: Option<(f64, f64, f64)> = None; // (slope, t_mid, y_mid)
    for i in start..apex {
        let dt = rt[i + 1] - rt[i];
        if dt <= 0.0 {
            continue;
        }
        let y0 = sub_at(i);
        let y1 = sub_at(i + 1);
        let slope = (y1 - y0) / dt;
        if slope.is_finite() && slope > 0.0 && best_left.is_none_or(|(s, _, _)| slope > s) {
            best_left = Some((slope, 0.5 * (rt[i] + rt[i + 1]), 0.5 * (y0 + y1)));
        }
    }

    // Right inflection point: steepest negative slope on [apex, end].
    let mut best_right: Option<(f64, f64, f64)> = None; // (slope < 0, t_mid, y_mid)
    for i in apex..end {
        let dt = rt[i + 1] - rt[i];
        if dt <= 0.0 {
            continue;
        }
        let y0 = sub_at(i);
        let y1 = sub_at(i + 1);
        let slope = (y1 - y0) / dt;
        if slope.is_finite() && slope < 0.0 && best_right.is_none_or(|(s, _, _)| slope < s) {
            best_right = Some((slope, 0.5 * (rt[i] + rt[i + 1]), 0.5 * (y0 + y1)));
        }
    }

    let (m_l, t_l, y_l) = best_left?;
    let (m_r, t_r, y_r) = best_right?;
    let t_base_left = t_l - y_l / m_l;
    let t_base_right = t_r - y_r / m_r;
    let wb = t_base_right - t_base_left;
    (wb.is_finite() && wb > 0.0).then_some(wb)
}
