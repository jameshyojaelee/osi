use osi_ms_core::mzml::{MsSpectrum, Polarity, SpectrumRepresentation};
use osi_ms_core::{
    AdductBuildRequest, AdductPanelKind, AdductScreenConfig, ElementalFormula, EsiChargeState,
    NucleophileSite, build_adduct_panel, build_covalent_adduct, isotope_envelope_to_mzml_pairs,
    match_hrms_isotope_envelope, parse_formula, simulate_isotope_envelope,
};

#[test]
fn adductome_formula_isotope_and_hrms_integration_smoke() {
    let f = parse_formula("C10H15N5O4").unwrap();
    assert_eq!(f.format_hill(), "C10H15N5O4");

    let env = simulate_isotope_envelope(&f, EsiChargeState::Protonated(1), 4).unwrap();
    assert!(!env.is_empty());
    let pairs = isotope_envelope_to_mzml_pairs(&env);

    // Build synthetic HRMS spectrum matching the theoretical envelope within 1 ppm
    let spec = MsSpectrum {
        id: "scan=1".to_string(),
        index: 0,
        ms_level: 1,
        retention_time_min: 3.5,
        polarity: Polarity::Positive,
        representation: SpectrumRepresentation::Centroid,
        tic: 1000.0,
        base_peak_mz: Some(pairs[0].0),
        base_peak_intensity: Some(pairs[0].1),
        precursor_mz: None,
        mz: pairs.iter().map(|&(m, _)| m * (1.0 + 0.5e-6)).collect(),
        intensities: pairs.iter().map(|&(_, i)| i * 100.0).collect(),
    };
    let hrms = match_hrms_isotope_envelope(&spec, &pairs, 5.0);
    assert!(hrms.passed);
    assert!(hrms.isotope_cosine > 0.999);

    // Covalent adduct construction + panel builder
    let adduct =
        build_covalent_adduct(&AdductBuildRequest::new(NucleophileSite::Glutathione, "acrolein"))
            .unwrap();
    assert_eq!(
        adduct.adduct_formula,
        ElementalFormula::parse("C13H21N3O7S").unwrap()
    );

    let panel = build_adduct_panel(AdductPanelKind::ProteinCysteineProbes).unwrap();
    assert!(!panel.is_empty());
    let _cfg = AdductScreenConfig::default();
}
