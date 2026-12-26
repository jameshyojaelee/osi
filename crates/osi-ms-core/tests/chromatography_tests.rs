use osi_ms_core::{
    CertifiedChiralConfig, ChromatogramKind, ChromatogramTrace, MethodConvention, PeakSplitMode,
    compute_chiral_ee, compute_peak_metrics, compute_resolution,
    integrate_rider_exponential_tangent_skim, is_rider_skim_recommended,
};

fn gaussian(t: f64, mu: f64, sigma: f64) -> f64 {
    (-0.5 * ((t - mu) / sigma).powi(2)).exp()
}

fn asymmetric_tailing_peak(t: f64, mu: f64, sigma_left: f64, sigma_right: f64) -> f64 {
    let s = if t <= mu { sigma_left } else { sigma_right };
    (-0.5 * ((t - mu) / s).powi(2)).exp()
}

#[test]
fn all_three_method_conventions_match_exact_gaussian_and_distinguish_tailing() {
    assert_eq!(
        MethodConvention::Usp621Harmonized.badge(),
        "USP <621> Harmonized / Ph. Eur. [FWHM, T@5%]"
    );
    assert_eq!(
        MethodConvention::UspLegacyTangent.badge(),
        "USP Legacy [Tangent, T@5%]"
    );
    assert_eq!(
        MethodConvention::FoleyDorseyEmg.badge(),
        "Foley-Dorsey EMG [As@10%]"
    );

    // Exact symmetric Gaussian: mu = 5.0 min, sigma = 0.10 min => true N = (5 / 0.1)^2 = 2500.
    let n_pts = 2001usize;
    let rt: Vec<f64> = (0..n_pts).map(|i| 4.0 + i as f64 * 0.001).collect();
    let y: Vec<f64> = rt.iter().map(|&t| 100.0 * gaussian(t, 5.0, 0.10)).collect();

    let m_usp = compute_peak_metrics(
        &rt,
        &y,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::Usp621Harmonized,
    )
    .unwrap();
    let m_tan = compute_peak_metrics(
        &rt,
        &y,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::UspLegacyTangent,
    )
    .unwrap();
    let m_fd = compute_peak_metrics(
        &rt,
        &y,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::FoleyDorseyEmg,
    )
    .unwrap();

    // T5% and As10% == 1.00 for symmetric Gaussian
    assert!((m_usp.usp_tailing_factor_t5.unwrap() - 1.0).abs() < 1e-3);
    assert!((m_usp.asymmetry_factor_as10.unwrap() - 1.0).abs() < 1e-3);
    assert!((m_usp.tangent_base_width_min.unwrap() - 0.40).abs() < 2e-3);

    // All 3 conventions agree tightly near N = 2500 on a symmetric Gaussian
    assert!((m_usp.plate_count_n.unwrap() - 2497.6).abs() < 10.0);
    assert!((m_tan.plate_count_n.unwrap() - 2500.0).abs() < 25.0);
    assert!((m_fd.plate_count_n.unwrap() - 2515.0).abs() < 25.0);

    // Two symmetric Gaussians at tR = 5.0 and tR = 5.8 (sigma = 0.10): true Rs = 0.8 / (4*0.1) = 2.0
    let rt2: Vec<f64> = (0..n_pts).map(|i| 4.8 + i as f64 * 0.001).collect();
    let y2: Vec<f64> = rt2.iter().map(|&t| 100.0 * gaussian(t, 5.8, 0.10)).collect();
    let p2_usp = compute_peak_metrics(
        &rt2,
        &y2,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::Usp621Harmonized,
    )
    .unwrap();
    let rs_usp = compute_resolution(&m_usp, &p2_usp, MethodConvention::Usp621Harmonized).unwrap();
    let rs_tan = compute_resolution(&m_usp, &p2_usp, MethodConvention::UspLegacyTangent).unwrap();
    let rs_fd = compute_resolution(&m_usp, &p2_usp, MethodConvention::FoleyDorseyEmg).unwrap();
    assert!((rs_usp - 2.0).abs() < 0.02, "rs_usp={rs_usp}");
    assert!((rs_tan - 2.0).abs() < 0.03, "rs_tan={rs_tan}");
    assert!((rs_fd - 2.0).abs() < 0.03, "rs_fd={rs_fd}");

    // Tailing peak (sigma_right = 2 * sigma_left): T5% = 1.5, As10% = 2.0
    let y_tail: Vec<f64> = rt
        .iter()
        .map(|&t| 100.0 * asymmetric_tailing_peak(t, 5.0, 0.08, 0.16))
        .collect();
    let m_tail_usp = compute_peak_metrics(
        &rt,
        &y_tail,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::Usp621Harmonized,
    )
    .unwrap();
    let m_tail_fd = compute_peak_metrics(
        &rt,
        &y_tail,
        0,
        1000,
        n_pts - 1,
        0.0,
        0.0,
        MethodConvention::FoleyDorseyEmg,
    )
    .unwrap();
    assert!((m_tail_usp.usp_tailing_factor_t5.unwrap() - 1.5).abs() < 0.02);
    assert!((m_tail_fd.asymmetry_factor_as10.unwrap() - 2.0).abs() < 0.02);
    // Foley-Dorsey penalizes tailing asymmetry (lower N than symmetric FWHM formula)
    assert!(m_tail_fd.plate_count_n.unwrap() < m_tail_usp.plate_count_n.unwrap());
}

#[test]
fn exponential_tangent_skim_recovers_true_rider_area_and_triggers_warning() {
    // Ground-truth parent with exponential tail + minor Gaussian rider sitting on the tail:
    // Parent: smooth Gaussian core up to t = 2.15, then exact exponential tail y = A * exp(-k*(t - 2.15))
    // Rider: Gaussian at t = 2.60, sigma = 0.06, amplitude = 5.0 => true rider area = 5.0 * 0.06 * sqrt(2*pi) = 0.75199
    let dt = 0.002;
    let n = 1501usize; // t = 1.0 ..= 4.0
    let rt: Vec<f64> = (0..n).map(|i| 1.0 + i as f64 * dt).collect();
    let k_decay = 3.0_f64;
    let tail_amp = 4.0_f64;
    let t_join = 2.15_f64;

    let mut parent = Vec::with_capacity(n);
    let mut rider = Vec::with_capacity(n);
    for &t in &rt {
        let p = if t <= t_join {
            100.0 * gaussian(t, 1.80, 0.13) + tail_amp * (-k_decay * (t - t_join).abs()).exp() * 0.1
        } else {
            // Smooth exponential decay from valley through rider
            let y_join = 100.0 * gaussian(t_join, 1.80, 0.13) + tail_amp * 0.1;
            y_join * (-k_decay * (t - t_join)).exp()
        };
        let r = 5.0 * gaussian(t, 2.60, 0.06);
        parent.push(p);
        rider.push(r);
    }
    let y: Vec<f64> = parent.iter().zip(&rider).map(|(a, b)| a + b).collect();

    // Find indices: parent_outer = 0, parent_apex near 1.80, valley between 1.80 and 2.60, rider_apex near 2.60, rider_outer = 1100 (t=3.2)
    let parent_apex = (0..600)
        .max_by(|&a, &b| y[a].total_cmp(&y[b]))
        .unwrap();
    let rider_apex = (750..900)
        .max_by(|&a, &b| y[a].total_cmp(&y[b]))
        .unwrap();
    let valley = (parent_apex..=rider_apex)
        .min_by(|&a, &b| y[a].total_cmp(&y[b]))
        .unwrap();
    let rider_outer = 1100usize; // t = 3.20 (rider negligible, parent exponential still positive)

    let true_rider_area: f64 = (valley..rider_outer)
        .map(|i| 0.5 * (rider[i] + rider[i + 1]) * dt)
        .sum();

    let perp = integrate_rider_exponential_tangent_skim(
        &rt,
        &y,
        0,
        parent_apex,
        valley,
        rider_apex,
        rider_outer,
        PeakSplitMode::PerpendicularDrop,
    )
    .unwrap();
    let skim = integrate_rider_exponential_tangent_skim(
        &rt,
        &y,
        0,
        parent_apex,
        valley,
        rider_apex,
        rider_outer,
        PeakSplitMode::ExponentialTangentSkim,
    )
    .unwrap();

    // Automatic rider warning triggers (parent/rider > 10 AND valley > 5% of rider apex)
    assert!(perp.rider_skim_recommended);
    assert!(skim.rider_skim_recommended);
    assert!(perp.parent_to_rider_area_ratio > 10.0);
    assert!(perp.valley_to_rider_apex_ratio > 0.05);

    // Exact area conservation
    let total_perp = perp.parent_area + perp.rider_area;
    let total_skim = skim.parent_area + skim.rider_area;
    assert!((total_perp - total_skim).abs() < 1e-9);

    // Exponential tangent skim accurately recovers the true Gaussian rider area (< 5% error),
    // while perpendicular drop significantly overestimates it.
    let skim_rel_err = ((skim.rider_area - true_rider_area) / true_rider_area).abs();
    let perp_rel_err = ((perp.rider_area - true_rider_area) / true_rider_area).abs();
    assert!(
        skim_rel_err < 0.05,
        "skim rider_area={} vs true={} (err={:.1}%)",
        skim.rider_area,
        true_rider_area,
        skim_rel_err * 100.0
    );
    assert!(perp_rel_err > skim_rel_err * 3.0);

    // Verify rider recommendation threshold boundary directly
    assert!(is_rider_skim_recommended(105.0, 10.0, 0.6, 10.0));
    assert!(!is_rider_skim_recommended(95.0, 10.0, 0.6, 10.0)); // ratio 9.5 <= 10
    assert!(!is_rider_skim_recommended(120.0, 10.0, 0.4, 10.0)); // valley 4% <= 5%
}

#[test]
fn compute_chiral_ee_enforces_paired_racemate_tolerance_and_resolution_qc() {
    let rt: Vec<f64> = (0..1201).map(|i| 4.0 + i as f64 * 0.005).collect(); // 4.0..=10.0 min

    let make_trace = |id: &str, a1: f64, mu1: f64, a2: f64, mu2: f64, sigma: f64| {
        let y: Vec<f64> = rt
            .iter()
            .map(|&t| a1 * gaussian(t, mu1, sigma) + a2 * gaussian(t, mu2, sigma))
            .collect();
        ChromatogramTrace::from_points(id, ChromatogramKind::UvAbsorbance, rt.clone(), y, None)
            .with_wavelength_nm(Some(254.0))
    };

    // 1. Ideal racemate (50.2 : 49.8 -> 0.4% ee <= 2.0%) and well-resolved sample (95:5 -> 90% ee, Rs ~ 2.5)
    let rac_good = make_trace("rac_good", 50.2, 6.0, 49.8, 7.0, 0.10);
    let sample_90 = make_trace("sample_90", 95.0, 6.01, 5.0, 7.01, 0.10);

    let cfg = CertifiedChiralConfig::default();
    let rep_ok = compute_chiral_ee(&sample_90, Some(&rac_good), &cfg).unwrap();
    assert!(rep_ok.certified);
    assert!(rep_ok.has_paired_racemate);
    assert!((rep_ok.ee_pct - 90.0).abs() < 0.2);
    assert_eq!(rep_ok.major_enantiomer, 1);
    assert!(rep_ok.resolution_rs.unwrap() > 2.0);
    assert!(rep_ok.warnings.is_empty());

    // 2. Without paired racemate -> certified MUST be false with warning
    let rep_no_rac = compute_chiral_ee(&sample_90, None, &cfg).unwrap();
    assert!(!rep_no_rac.certified);
    assert!(!rep_no_rac.has_paired_racemate);
    assert!((rep_no_rac.ee_pct - 90.0).abs() < 0.2);
    assert!(
        rep_no_rac
            .warnings
            .iter()
            .any(|w| w.contains("paired racemate"))
    );

    // 3. Skewed racemate (52:48 -> 4.0% ee > 2.0% tolerance) -> certified MUST be false
    let rac_skewed = make_trace("rac_skewed", 52.0, 6.0, 48.0, 7.0, 0.10);
    let rep_skew = compute_chiral_ee(&sample_90, Some(&rac_skewed), &cfg).unwrap();
    assert!(!rep_skew.certified);
    assert!(rep_skew.racemate_ee_pct.unwrap() > 2.0);
    assert!(
        rep_skew
            .warnings
            .iter()
            .any(|w| w.contains("49:51") || w.contains("racemate"))
    );

    // 4. Poorly resolved enantiomers (Rs < 1.5: separation 0.40 min, sigma = 0.10 -> Rs = 1.0) -> certified MUST be false
    let rac_poor = make_trace("rac_poor", 50.0, 6.0, 50.0, 6.40, 0.10);
    let sample_poor = make_trace("sample_poor", 80.0, 6.0, 20.0, 6.40, 0.10);
    let rep_poor = compute_chiral_ee(&sample_poor, Some(&rac_poor), &cfg).unwrap();
    assert!(!rep_poor.certified);
    assert!(rep_poor.resolution_rs.unwrap() < 1.5);
    assert!(rep_poor.warnings.iter().any(|w| w.contains("Rs")));

    // 5. All 3 MethodConventions produce matching certified verdicts on baseline-resolved Gaussian enantiomers
    for conv in [
        MethodConvention::Usp621Harmonized,
        MethodConvention::UspLegacyTangent,
        MethodConvention::FoleyDorseyEmg,
    ] {
        let mut c = cfg;
        c.convention = conv;
        let rep = compute_chiral_ee(&sample_90, Some(&rac_good), &c).unwrap();
        assert!(rep.certified);
        assert_eq!(rep.convention_badge, conv.badge());
        assert!(rep.resolution_rs.unwrap() > 2.0);
    }
}

#[test]
fn leading_rider_exponential_tangent_skim_conserves_area() {
    // Mirror image: minor Gaussian rider on the leading front of a major parent peak.
    let dt = 0.002;
    let n = 1501usize;
    let rt: Vec<f64> = (0..n).map(|i| 1.0 + i as f64 * dt).collect();
    let t_join = 2.85_f64;
    let k_rise = 3.0_f64;

    let mut parent = Vec::with_capacity(n);
    let mut rider = Vec::with_capacity(n);
    for &t in &rt {
        let y_join = 100.0 * gaussian(t_join, 3.20, 0.13) + 0.4;
        let p = if t >= t_join {
            100.0 * gaussian(t, 3.20, 0.13) + 0.4 * (-k_rise * (t - t_join)).exp()
        } else {
            y_join * (-k_rise * (t_join - t)).exp()
        };
        let r = 5.0 * gaussian(t, 2.40, 0.06);
        parent.push(p);
        rider.push(r);
    }
    let y: Vec<f64> = parent.iter().zip(&rider).map(|(a, b)| a + b).collect();

    let rider_outer = 400usize; // t = 1.80
    let rider_apex = (620..780).max_by(|&a, &b| y[a].total_cmp(&y[b])).unwrap();
    let parent_apex = (950..1300).max_by(|&a, &b| y[a].total_cmp(&y[b])).unwrap();
    let valley = (rider_apex..=parent_apex)
        .min_by(|&a, &b| y[a].total_cmp(&y[b]))
        .unwrap();

    let true_rider_area: f64 = (rider_outer..valley)
        .map(|i| 0.5 * (rider[i] + rider[i + 1]) * dt)
        .sum();

    let skim = integrate_rider_exponential_tangent_skim(
        &rt,
        &y,
        n - 1,
        parent_apex,
        valley,
        rider_apex,
        rider_outer,
        PeakSplitMode::ExponentialTangentSkim,
    )
    .unwrap();

    assert!(skim.rider_skim_recommended);
    assert!(
        ((skim.parent_area + skim.rider_area)
            - (skim.parent_area_perpendicular + skim.rider_area_perpendicular))
            .abs()
            < 1e-9
    );
    let rel_err = ((skim.rider_area - true_rider_area) / true_rider_area).abs();
    assert!(rel_err < 0.05, "leading rider rel_err={:.2}%", rel_err * 100.0);
}
