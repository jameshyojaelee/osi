use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::Write as _;

use osi_ms_core::{
    IndexedMzmlReader, MAX_DECOMPRESSED_ARRAY_BYTES, MsCoreError, MzmlRun,
    encode_numpress_linear, encode_numpress_pic, encode_numpress_slof,
    optimal_linear_fixed_point, optimal_slof_fixed_point,
};

fn b64_f64_raw(vals: &[f64]) -> String {
    let mut raw = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    BASE64.encode(raw)
}

fn b64_f32_zlib(vals: &[f64]) -> String {
    let mut raw = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        raw.extend_from_slice(&(v as f32).to_le_bytes());
    }
    zlib_b64(&raw)
}

fn zlib_b64(raw: &[u8]) -> String {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    let compressed = enc.finish().unwrap();
    BASE64.encode(compressed)
}

/// Build a valid `<indexedmzML>` document with exact byte offsets for all spectra and chromatograms,
/// including a `<referenceableParamGroup>` referenced inside spectra.
fn build_indexed_mzml(with_index: bool) -> String {
    let mut doc = String::new();
    doc.push_str(r#"<?xml version="1.0" encoding="utf-8"?>"#);
    doc.push('\n');
    if with_index {
        doc.push_str(r#"<indexedmzML xmlns="http://psi.hupo.org/ms/mzml">"#);
        doc.push('\n');
    }
    doc.push_str(
        r#"  <mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
    <referenceableParamGroupList count="1">
      <referenceableParamGroup id="CommonMz">
        <cvParam cvRef="MS" accession="MS:1000514" name="m/z array"/>
        <cvParam cvRef="MS" accession="MS:1000523" name="64-bit float"/>
        <cvParam cvRef="MS" accession="MS:1000576" name="no compression"/>
      </referenceableParamGroup>
    </referenceableParamGroupList>
    <run id="run_stream_01" startTimeStamp="2026-04-01T10:00:00Z">
      <spectrumList count="4">
"#,
    );

    let mut spec_offsets: Vec<(String, usize)> = Vec::new();
    let mut chrom_offsets: Vec<(String, usize)> = Vec::new();

    // Spectrum 0: MS1 at 30 s (0.5 min) — uses referenceableParamGroupRef + zlib f32 intensity
    let s0_off = doc.len();
    spec_offsets.push(("scan=1".to_string(), s0_off));
    let mz0 = b64_f64_raw(&[200.1000, 300.1500, 450.2500]);
    let int0 = b64_f32_zlib(&[1000.0, 5000.0, 200.0]);
    doc.push_str(&format!(
        r#"        <spectrum index="0" id="scan=1" defaultArrayLength="3">
          <cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="1"/>
          <cvParam cvRef="MS" accession="MS:1000130" name="positive scan"/>
          <cvParam cvRef="MS" accession="MS:1000127" name="centroid spectrum"/>
          <scanList count="1">
            <scan>
              <cvParam cvRef="MS" accession="MS:1000016" name="scan start time" value="30.0" unitAccession="UO:0000010" unitName="second"/>
            </scan>
          </scanList>
          <binaryDataArrayList count="2">
            <binaryDataArray>
              <referenceableParamGroupRef ref="CommonMz"/>
              <binary>{mz0}</binary>
            </binaryDataArray>
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000515" name="intensity array"/>
              <cvParam cvRef="MS" accession="MS:1000521" name="32-bit float"/>
              <cvParam cvRef="MS" accession="MS:1000574" name="zlib compression"/>
              <binary>{int0}</binary>
            </binaryDataArray>
          </binaryDataArrayList>
        </spectrum>
"#
    ));

    // Spectrum 1: MS1 at 60 s (1.0 min) — Numpress Linear + Zlib (MS:1002746) and Numpress Slof + Zlib (MS:1002748)
    let s1_off = doc.len();
    spec_offsets.push(("scan=2".to_string(), s1_off));
    let mz1_vals = [200.1000, 300.1505, 450.2500];
    let int1_vals = [1200.0, 25_000.0, 350.0];
    let fp_lin = optimal_linear_fixed_point(&mz1_vals);
    let mz1_np_z = zlib_b64(&encode_numpress_linear(&mz1_vals, fp_lin).unwrap());
    let fp_slof = optimal_slof_fixed_point(&int1_vals);
    let int1_np_z = zlib_b64(&encode_numpress_slof(&int1_vals, fp_slof).unwrap());
    doc.push_str(&format!(
        r#"        <spectrum index="1" id="scan=2" defaultArrayLength="3">
          <cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="1"/>
          <scanList count="1">
            <scan>
              <cvParam cvRef="MS" accession="MS:1000016" name="scan start time" value="1.0" unitAccession="UO:0000031" unitName="minute"/>
            </scan>
          </scanList>
          <binaryDataArrayList count="2">
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000514" name="m/z array"/>
              <cvParam cvRef="MS" accession="MS:1002746" name="MS-Numpress linear prediction compression followed by zlib compression"/>
              <binary>{mz1_np_z}</binary>
            </binaryDataArray>
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000515" name="intensity array"/>
              <cvParam cvRef="MS" accession="MS:1002748" name="MS-Numpress short logged float compression followed by zlib compression"/>
              <binary>{int1_np_z}</binary>
            </binaryDataArray>
          </binaryDataArrayList>
        </spectrum>
"#
    ));

    // Spectrum 2: MS2 at 75 s (1.25 min) — must be skipped by extract_eic (MS1 only)
    let s2_off = doc.len();
    spec_offsets.push(("scan=3".to_string(), s2_off));
    let mz2 = b64_f64_raw(&[152.0567, 300.1500]);
    let int2 = BASE64.encode(encode_numpress_pic(&[9999.0, 99_999.0]).unwrap());
    doc.push_str(&format!(
        r#"        <spectrum index="2" id="scan=3" defaultArrayLength="2">
          <cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="2"/>
          <scanList count="1">
            <scan>
              <cvParam cvRef="MS" accession="MS:1000016" name="scan start time" value="75.0" unitAccession="UO:0000010" unitName="second"/>
            </scan>
          </scanList>
          <precursorList count="1">
            <precursor>
              <selectedIonList count="1">
                <selectedIon>
                  <cvParam cvRef="MS" accession="MS:1000744" name="selected ion m/z" value="300.1505"/>
                </selectedIon>
              </selectedIonList>
            </precursor>
          </precursorList>
          <binaryDataArrayList count="2">
            <binaryDataArray>
              <referenceableParamGroupRef ref="CommonMz"/>
              <binary>{mz2}</binary>
            </binaryDataArray>
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000515" name="intensity array"/>
              <cvParam cvRef="MS" accession="MS:1002313" name="MS-Numpress positive integer compression"/>
              <binary>{int2}</binary>
            </binaryDataArray>
          </binaryDataArrayList>
        </spectrum>
"#
    ));

    // Spectrum 3: MS1 at 120 s (2.0 min) — Numpress Linear (MS:1002312) + Numpress Pic + Zlib (MS:1002747)
    let s3_off = doc.len();
    spec_offsets.push(("scan=4".to_string(), s3_off));
    let mz3_vals = [200.1000, 300.1498, 450.2500];
    let int3_vals = [800.0, 4000.0, 150.0];
    let fp3 = optimal_linear_fixed_point(&mz3_vals);
    let mz3_np = BASE64.encode(encode_numpress_linear(&mz3_vals, fp3).unwrap());
    let int3_pic_z = zlib_b64(&encode_numpress_pic(&int3_vals).unwrap());
    doc.push_str(&format!(
        r#"        <spectrum index="3" id="scan=4" defaultArrayLength="3">
          <cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="1"/>
          <scanList count="1">
            <scan>
              <cvParam cvRef="MS" accession="MS:1000016" name="scan start time" value="120.0" unitAccession="UO:0000010" unitName="second"/>
            </scan>
          </scanList>
          <binaryDataArrayList count="2">
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000514" name="m/z array"/>
              <cvParam cvRef="MS" accession="MS:1002312" name="MS-Numpress linear prediction compression"/>
              <binary>{mz3_np}</binary>
            </binaryDataArray>
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000515" name="intensity array"/>
              <cvParam cvRef="MS" accession="MS:1002747" name="MS-Numpress positive integer compression followed by zlib compression"/>
              <binary>{int3_pic_z}</binary>
            </binaryDataArray>
          </binaryDataArrayList>
        </spectrum>
"#
    ));

    doc.push_str("      </spectrumList>\n      <chromatogramList count=\"1\">\n");

    let c0_off = doc.len();
    chrom_offsets.push(("TIC".to_string(), c0_off));
    let t_b64 = b64_f64_raw(&[0.5, 1.0, 2.0]);
    let y_b64 = b64_f64_raw(&[6200.0, 26_550.0, 4950.0]);
    doc.push_str(&format!(
        r#"        <chromatogram index="0" id="TIC" defaultArrayLength="3">
          <cvParam cvRef="MS" accession="MS:1000235" name="total ion current chromatogram"/>
          <binaryDataArrayList count="2">
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000595" name="time array" unitAccession="UO:0000031" unitName="minute"/>
              <cvParam cvRef="MS" accession="MS:1000523" name="64-bit float"/>
              <cvParam cvRef="MS" accession="MS:1000576" name="no compression"/>
              <binary>{t_b64}</binary>
            </binaryDataArray>
            <binaryDataArray>
              <cvParam cvRef="MS" accession="MS:1000515" name="intensity array"/>
              <cvParam cvRef="MS" accession="MS:1000523" name="64-bit float"/>
              <cvParam cvRef="MS" accession="MS:1000576" name="no compression"/>
              <binary>{y_b64}</binary>
            </binaryDataArray>
          </binaryDataArrayList>
        </chromatogram>
"#
    ));

    doc.push_str("      </chromatogramList>\n    </run>\n  </mzML>\n");

    if with_index {
        let index_list_offset = doc.len();
        doc.push_str("  <indexList count=\"2\">\n");
        doc.push_str("    <index name=\"spectrum\">\n");
        for (id, off) in &spec_offsets {
            doc.push_str(&format!("      <offset idRef=\"{id}\">{off}</offset>\n"));
        }
        doc.push_str("    </index>\n    <index name=\"chromatogram\">\n");
        for (id, off) in &chrom_offsets {
            doc.push_str(&format!("      <offset idRef=\"{id}\">{off}</offset>\n"));
        }
        doc.push_str("    </index>\n  </indexList>\n");
        doc.push_str(&format!(
            "  <indexListOffset>{index_list_offset}</indexListOffset>\n"
        ));
        doc.push_str("</indexedmzML>\n");
    }

    doc
}

#[test]
fn indexed_and_unindexed_streaming_match_eager_parser_and_all_numpress_codecs() {
    let indexed_xml = build_indexed_mzml(true);
    let unindexed_xml = build_indexed_mzml(false);

    // Eager parser verifies all 6 Numpress/zlib variants parse cleanly too.
    let eager = MzmlRun::parse_bytes(indexed_xml.as_bytes()).unwrap();
    assert_eq!(eager.run_id, "run_stream_01");
    assert_eq!(eager.spectra.len(), 4);

    for (xml, expect_indexed) in [(&indexed_xml, true), (&unindexed_xml, false)] {
        let mut reader = IndexedMzmlReader::new(Cursor::new(xml.as_bytes())).unwrap();
        assert_eq!(reader.is_indexed(), expect_indexed);
        assert_eq!(reader.run_id(), "run_stream_01");
        assert_eq!(reader.start_time_stamp(), Some("2026-04-01T10:00:00Z"));
        assert_eq!(
            reader.list_spectrum_ids(),
            vec!["scan=1", "scan=2", "scan=3", "scan=4"]
        );
        assert_eq!(reader.list_chromatogram_ids(), vec!["TIC"]);

        // Random-access spectrum reads
        let s1 = reader.read_spectrum_by_id("scan=2").unwrap();
        assert_eq!(s1.ms_level, 1);
        assert!((s1.retention_time_min - 1.0).abs() < 1e-9);
        assert!((s1.mz[1] - 300.1505).abs() < 1e-4);
        assert!((s1.intensities[1] - 25_000.0).abs() < 10.0);

        let s2 = reader.read_spectrum_by_id("scan=3").unwrap();
        assert_eq!(s2.ms_level, 2);
        assert_eq!(s2.precursor_mz, Some(300.1505));
        assert_eq!(s2.intensities, vec![9999.0, 99_999.0]);

        // Missing ID returns typed NotFound
        assert!(matches!(
            reader.read_spectrum_by_id("scan=999"),
            Err(MsCoreError::NotFound { kind: "spectrum", .. })
        ));
        assert!(matches!(
            reader.read_chromatogram_by_id("MISSING"),
            Err(MsCoreError::NotFound {
                kind: "chromatogram",
                ..
            })
        ));

        // Random-access chromatogram read
        let tic = reader.read_chromatogram_by_id("TIC").unwrap();
        assert_eq!(tic.rt_min, vec![0.5, 1.0, 2.0]);
        assert_eq!(tic.intensities, vec![6200.0, 26_550.0, 4950.0]);

        // Streaming RT range in SECONDS: [50.0 s, 90.0 s] should yield scan=2 (60s) and scan=3 (75s)
        let in_range: Vec<_> = reader
            .stream_spectra_in_rt_range(50.0, 90.0)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let range_ids: Vec<&str> = in_range.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(range_ids, vec!["scan=2", "scan=3"]);

        // Streaming EIC at m/z 300.1500 ± 10 ppm (skips MS2 scan=3!)
        let eic = reader.extract_eic(300.1500, 10.0).unwrap();
        assert_eq!(eic.rt_min, vec![0.5, 1.0, 2.0]);
        assert!((eic.intensities[0] - 5000.0).abs() < 1.0);
        assert!((eic.intensities[1] - 25_000.0).abs() < 20.0);
        assert!((eic.intensities[2] - 4000.0).abs() < 1.0);
        assert!((eic.apex_rt_min.unwrap() - 1.0).abs() < 1e-9);
    }
}

#[test]
fn indexed_reader_opens_disk_file_and_supports_slof_plain_cv() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.mzML");
    let slof_vals = [10.0, 250.0, 50_000.0];
    let fp = optimal_slof_fixed_point(&slof_vals);
    let slof_b64 = BASE64.encode(encode_numpress_slof(&slof_vals, fp).unwrap());
    let mz_b64 = b64_f64_raw(&[100.0, 200.0, 300.0]);

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
  <run id="disk_slof">
    <spectrumList count="1">
      <spectrum index="0" id="scan=1" defaultArrayLength="3">
        <cvParam cvRef="MS" accession="MS:1000511" value="1"/>
        <scanList count="1"><scan><cvParam cvRef="MS" accession="MS:1000016" value="1.5" unitAccession="UO:0000031"/></scan></scanList>
        <binaryDataArrayList count="2">
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000514"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000576"/>
            <binary>{mz_b64}</binary>
          </binaryDataArray>
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000515"/>
            <cvParam cvRef="MS" accession="MS:1002314"/>
            <binary>{slof_b64}</binary>
          </binaryDataArray>
        </binaryDataArrayList>
      </spectrum>
    </spectrumList>
  </run>
</mzML>"#
    );
    std::fs::write(&path, xml).unwrap();

    let mut reader = IndexedMzmlReader::open(&path).unwrap();
    assert!(!reader.is_indexed());
    let spec = reader.read_spectrum_by_id("scan=1").unwrap();
    assert!((spec.intensities[2] - 50_000.0).abs() < 25.0);
}

#[test]
fn hostile_decompression_bomb_and_xxe_return_typed_errors() {
    // 1. 65 MiB zero-filled zlib bomb (> MAX_DECOMPRESSED_ARRAY_BYTES = 64 MiB) compresses to ~65 KiB.
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    let zeros = vec![0u8; 1024 * 1024];
    for _ in 0..65 {
        enc.write_all(&zeros).unwrap();
    }
    let bomb_b64 = BASE64.encode(enc.finish().unwrap());
    let bomb_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
  <run id="bomb">
    <spectrumList count="1">
      <spectrum index="0" id="scan=1">
        <cvParam cvRef="MS" accession="MS:1000511" value="1"/>
        <binaryDataArrayList count="1">
          <binaryDataArray>
            <cvParam cvRef="MS" accession="MS:1000514"/>
            <cvParam cvRef="MS" accession="MS:1000523"/>
            <cvParam cvRef="MS" accession="MS:1000574"/>
            <binary>{bomb_b64}</binary>
          </binaryDataArray>
        </binaryDataArrayList>
      </spectrum>
    </spectrumList>
  </run>
</mzML>"#
    );

    let mut reader = IndexedMzmlReader::new(Cursor::new(bomb_xml.as_bytes())).unwrap();
    let err = reader.read_spectrum_by_id("scan=1").unwrap_err();
    assert!(
        matches!(err, MsCoreError::TooLarge { max_bytes, .. } if max_bytes == MAX_DECOMPRESSED_ARRAY_BYTES),
        "expected TooLarge(64 MiB), got {err:?}"
    );

    // 2. XXE DOCTYPE rejection
    let xxe = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><mzML><run id="r"/></mzML>"#;
    assert!(IndexedMzmlReader::new(Cursor::new(xxe.as_slice())).is_err());

    // 3. Truncated stream returns typed error, never panics
    let trunc = b"<mzML><run id=\"t\"><spectrumList><spectrum id=\"s1\"><binary>AAAA";
    assert!(IndexedMzmlReader::new(Cursor::new(trunc.as_slice())).is_err());

    // 4. Corrupt out-of-bounds offset in <indexList> returns typed error
    let bad_index = r#"<?xml version="1.0"?>
<indexedmzML>
  <mzML><run id="bad"><spectrumList count="0"/></run></mzML>
  <indexList count="1">
    <index name="spectrum">
      <offset idRef="scan=1">999999999</offset>
    </index>
  </indexList>
  <indexListOffset>84</indexListOffset>
</indexedmzML>"#;
    assert!(IndexedMzmlReader::new(Cursor::new(bad_index.as_bytes())).is_err());
}

#[test]
fn streaming_hundreds_of_spectra_extracts_exact_eic_without_holding_run() {
    let mut doc = String::new();
    doc.push_str(
        r#"<?xml version="1.0" encoding="utf-8"?>
<indexedmzML xmlns="http://psi.hupo.org/ms/mzml">
  <mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0">
    <run id="large_stream">
      <spectrumList count="250">
"#,
    );
    let mut offsets = Vec::with_capacity(250);
    for i in 0..250usize {
        let rt_s = (i as f64) * 1.0; // 0..249 seconds
        let peak_int = 100.0 + 10_000.0 * (-0.5 * ((rt_s - 120.0) / 8.0).powi(2)).exp();
        let mz_b64 = b64_f64_raw(&[150.0, 312.1234, 500.0]);
        let int_b64 = b64_f32_zlib(&[50.0, peak_int, 25.0]);
        let off = doc.len();
        let id = format!("scan={}", i + 1);
        offsets.push((id.clone(), off));
        doc.push_str(&format!(
            r#"        <spectrum index="{i}" id="{id}" defaultArrayLength="3">
          <cvParam cvRef="MS" accession="MS:1000511" value="1"/>
          <scanList count="1"><scan><cvParam cvRef="MS" accession="MS:1000016" value="{rt_s:.2}" unitAccession="UO:0000010"/></scan></scanList>
          <binaryDataArrayList count="2">
            <binaryDataArray><cvParam cvRef="MS" accession="MS:1000514"/><cvParam cvRef="MS" accession="MS:1000523"/><cvParam cvRef="MS" accession="MS:1000576"/><binary>{mz_b64}</binary></binaryDataArray>
            <binaryDataArray><cvParam cvRef="MS" accession="MS:1000515"/><cvParam cvRef="MS" accession="MS:1000521"/><cvParam cvRef="MS" accession="MS:1000574"/><binary>{int_b64}</binary></binaryDataArray>
          </binaryDataArrayList>
        </spectrum>
"#
        ));
    }
    doc.push_str("      </spectrumList>\n    </run>\n  </mzML>\n");
    let ilo = doc.len();
    doc.push_str("  <indexList count=\"1\">\n    <index name=\"spectrum\">\n");
    for (id, off) in &offsets {
        doc.push_str(&format!("      <offset idRef=\"{id}\">{off}</offset>\n"));
    }
    doc.push_str("    </index>\n  </indexList>\n");
    doc.push_str(&format!("  <indexListOffset>{ilo}</indexListOffset>\n</indexedmzML>\n"));

    let mut reader = IndexedMzmlReader::new(Cursor::new(doc.as_bytes())).unwrap();
    assert!(reader.is_indexed());
    assert_eq!(reader.spectrum_count(), 250);

    let eic = reader.extract_eic(312.1234, 5.0).unwrap();
    assert_eq!(eic.len(), 250);
    assert!((eic.apex_rt_min.unwrap() - 2.0).abs() < 1e-6);

    let slice: Vec<_> = reader
        .stream_spectra_in_rt_range(115.0, 125.0)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(slice.len(), 11);
    assert_eq!(slice.first().unwrap().id, "scan=116");
    assert_eq!(slice.last().unwrap().id, "scan=126");
}
