use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use osi_ms_core::{
    IndexedMzmlReader, MzmlRun, PDA_HOMOGENEITY_LABEL, PDA_SATURATION_THRESHOLD_AU, PdaMatrix,
};

fn b64_f64(vals: &[f64]) -> String {
    let mut raw = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    BASE64.encode(raw)
}

fn gaussian(x: f64, mu: f64, sigma: f64) -> f64 {
    (-0.5 * ((x - mu) / sigma).powi(2)).exp()
}

fn build_mixed_ms_and_pda_mzml(coeluting_impurity: bool, peak_scale_au: f64) -> String {
    let wavelengths: Vec<f64> = (0..41).map(|i| 200.0 + i as f64 * 5.0).collect(); // 200..400 nm
    let wl_b64 = b64_f64(&wavelengths);

    let mut doc = String::new();
    doc.push_str(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
  <run id="pda_demo">
    <spectrumList count="22">
"#,
    );

    // One MS1 scan to ensure MS1 and PDA spectra coexist cleanly without breaking MzmlRun
    let ms_mz = b64_f64(&[250.1234, 251.1268]);
    let ms_int = b64_f64(&[10_000.0, 1200.0]);
    doc.push_str(&format!(
        r#"      <spectrum index="0" id="ms=1" defaultArrayLength="2">
        <cvParam cvRef="MS" accession="MS:1000511" value="1"/>
        <scanList count="1"><scan><cvParam cvRef="MS" accession="MS:1000016" value="2.0" unitAccession="UO:0000031"/></scan></scanList>
        <binaryDataArrayList count="2">
          <binaryDataArray><cvParam cvRef="MS" accession="MS:1000514"/><cvParam cvRef="MS" accession="MS:1000523"/><cvParam cvRef="MS" accession="MS:1000576"/><binary>{ms_mz}</binary></binaryDataArray>
          <binaryDataArray><cvParam cvRef="MS" accession="MS:1000515"/><cvParam cvRef="MS" accession="MS:1000523"/><cvParam cvRef="MS" accession="MS:1000576"/><binary>{ms_int}</binary></binaryDataArray>
        </binaryDataArrayList>
      </spectrum>
"#
    ));

    // 21 PDA absorption scans (MS:1000806) across RT 1.0..=3.0 min
    for k in 0..21 {
        let rt = 1.0 + k as f64 * 0.1;
        let conc_main = peak_scale_au * gaussian(rt, 2.0, 0.20);
        let conc_imp = if coeluting_impurity {
            0.35 * peak_scale_au * gaussian(rt, 2.15, 0.20)
        } else {
            0.0
        };
        let abs: Vec<f64> = wavelengths
            .iter()
            .map(|&wl| {
                conc_main * gaussian(wl, 254.0, 18.0) + conc_imp * gaussian(wl, 320.0, 20.0)
            })
            .collect();
        let abs_b64 = b64_f64(&abs);
        // Alternate MS:1000618 and MS:1000515 to verify both CV terms are supported.
        let abs_acc = if k % 2 == 0 { "MS:1000618" } else { "MS:1000515" };
        doc.push_str(&format!(
            r#"      <spectrum index="{}" id="pda={k}" defaultArrayLength="{}">
        <cvParam cvRef="MS" accession="MS:1000806" name="absorption spectrum"/>
        <scanList count="1"><scan><cvParam cvRef="MS" accession="MS:1000016" value="{rt:.3}" unitAccession="UO:0000031"/></scan></scanList>
        <binaryDataArrayList count="2">
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000617" name="wavelength array" unitAccession="UO:0000018" unitName="nanometer"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000576"/>
            <binary>{wl_b64}</binary>
          </binaryDataArray>
          <binaryDataArray>
            <cvParam cvRef="MS" accession="{abs_acc}" name="absorbance array"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000576"/>
            <binary>{abs_b64}</binary>
          </binaryDataArray>
        </binaryDataArrayList>
      </spectrum>
"#,
            k + 1,
            wavelengths.len()
        ));
    }

    doc.push_str("    </spectrumList>\n  </run>\n</mzML>\n");
    doc
}

#[test]
fn pda_matrix_parses_mzml_extracts_uv_trace_and_verifies_homogeneity() {
    let xml = build_mixed_ms_and_pda_mzml(false, 0.8);

    // Eager MzmlRun cleanly keeps only MS1 scan without choking on PDA scans.
    let run = MzmlRun::parse_bytes(xml.as_bytes()).unwrap();
    assert_eq!(run.spectra.len(), 1);
    assert_eq!(run.spectra[0].id, "ms=1");

    // Both direct parse_mzml_bytes and streaming IndexedMzmlReader::extract_pda_matrix match.
    let pda_direct = PdaMatrix::parse_mzml_bytes(xml.as_bytes()).unwrap();
    let mut reader = IndexedMzmlReader::new(Cursor::new(xml.as_bytes())).unwrap();
    let pda_stream = reader.extract_pda_matrix().unwrap();
    assert_eq!(pda_direct, pda_stream);
    assert_eq!(pda_direct.n_scans(), 21);
    assert_eq!(pda_direct.n_wavelengths(), 41);

    let uv254 = pda_direct.extract_uv_trace(254.0, 4.0).unwrap();
    assert!((uv254.apex_rt_min.unwrap() - 2.0).abs() < 1e-6);
    assert!((uv254.apex_intensity.unwrap() - 0.8).abs() < 0.02);

    let report = pda_direct
        .compute_spectral_homogeneity(1.5, 2.5, 0.01)
        .unwrap();
    assert_eq!(report.label, PDA_HOMOGENEITY_LABEL);
    assert!(report.is_homogeneous);
    assert!(!report.saturation_warning);
    assert!(report.max_absorbance_au <= PDA_SATURATION_THRESHOLD_AU);
    assert!(report.min_cosine_similarity > 0.9999);
    assert!(report.caveat.to_ascii_lowercase().contains("enantiomer"));
    assert!(report.caveat.to_ascii_lowercase().contains("isomer"));
}

#[test]
fn pda_homogeneity_flags_coeluting_chromophore_and_beer_lambert_saturation() {
    // 1. Co-eluting distinct chromophore (254 nm + 320 nm shifted by 0.15 min) -> inhomogeneous
    let coel_xml = build_mixed_ms_and_pda_mzml(true, 0.8);
    let pda_coel = PdaMatrix::parse_mzml_bytes(coel_xml.as_bytes()).unwrap();
    let rep_coel = pda_coel
        .compute_spectral_homogeneity(1.5, 2.6, 0.01)
        .unwrap();
    assert!(!rep_coel.is_homogeneous);
    assert!(!rep_coel.saturation_warning);
    assert!(rep_coel.min_cosine_similarity < 0.98);
    assert!(rep_coel.upslope_downslope_cosine < 0.98);

    // 2. Beer-Lambert saturation > 1.2 AU -> saturation_warning == true & not homogeneous
    let sat_xml = build_mixed_ms_and_pda_mzml(false, 1.45);
    let pda_sat = PdaMatrix::parse_mzml_bytes(sat_xml.as_bytes()).unwrap();
    let rep_sat = pda_sat
        .compute_spectral_homogeneity(1.5, 2.5, 0.01)
        .unwrap();
    assert!(rep_sat.saturation_warning);
    assert!(rep_sat.max_absorbance_au > 1.2);
    assert!(!rep_sat.is_homogeneous);
    assert!(
        rep_sat
            .warnings
            .iter()
            .any(|w| w.contains("Beer-Lambert") && w.contains("1.2")),
        "expected Beer-Lambert saturation warning, got {:?}",
        rep_sat.warnings
    );
}

#[test]
fn pda_matrix_handles_mau_scaling_narrow_interpolation_and_invalid_ranges() {
    let wl = b64_f64(&[220.0, 250.0, 280.0]);
    let mau = b64_f64(&[200.0, 600.0, 100.0]); // 0.2, 0.6, 0.1 AU
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
  <run id="mau_run">
    <spectrumList count="1">
      <spectrum index="0" id="pda=0" defaultArrayLength="3">
        <cvParam cvRef="MS" accession="MS:1000806"/>
        <scanList count="1"><scan><cvParam cvRef="MS" accession="MS:1000016" value="1.0" unitAccession="UO:0000031"/></scan></scanList>
        <binaryDataArrayList count="2">
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000617" unitAccession="UO:0000018" unitName="nanometer"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000576"/>
            <binary>{wl}</binary>
          </binaryDataArray>
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000515" unitName="mAU"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000576"/>
            <binary>{mau}</binary>
          </binaryDataArray>
        </binaryDataArrayList>
      </spectrum>
    </spectrumList>
  </run>
</mzML>"#
    );

    let pda = PdaMatrix::parse_mzml_bytes(xml.as_bytes()).unwrap();
    assert!((pda.absorbance_at(0, 1).unwrap() - 0.6).abs() < 1e-12);
    // Midpoint 235 nm between 220 (0.2 AU) and 250 (0.6 AU) interpolates cleanly to 0.4 AU.
    let trace = pda.extract_uv_trace(235.0, 0.0).unwrap();
    assert!((trace.intensities[0] - 0.4).abs() < 1e-12);
    // Out-of-range wavelength returns typed error.
    assert!(pda.extract_uv_trace(500.0, 2.0).is_err());
}
