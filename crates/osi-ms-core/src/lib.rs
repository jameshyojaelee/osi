#![forbid(unsafe_code)]
//! # osi-ms-core
//!
//! Pure-Rust, zero-`unsafe`, MIT-licensed LC-MS / HRMS, 3D PDA/DAD, and analytical chromatography
//! foundation shared across **BondSmith** and **ChromSmith**:
//!
//! - [`mzml`]: HUPO-PSI `.mzML` parser, all 6 PSI-MS Numpress (`MS:1002312..1002314`) and
//!   combined `zlib + Numpress` (`MS:1002746..1002748`) codecs, HRMS isotope envelope matching,
//!   deterministic peak integration, and 2-trace chiral trace utilities.
//! - [`indexed_mzml`]: Streaming `Read + Seek`-backed [`IndexedMzmlReader`] supporting
//!   `<indexedmzML>` byte-offset seeking and bounded streaming fallback for unindexed `.mzML` runs.
//! - [`pda`]: 3D Photodiode Array (PDA / DAD) UV-Vis matrix (`MS:1000806`), UV trace extraction,
//!   and Beer-Lambert (`> 1.2 AU`) guarded spectral homogeneity analysis.
//! - [`chromatography`]: Shared pharmacopoeia chromatography DSP (`USP <621> Harmonized`,
//!   `USP Legacy Tangent`, `Foley-Dorsey EMG`), exponential tangent skim vs. perpendicular drop
//!   with automatic rider detection, and racemate-verified [`compute_chiral_ee`].
//! - [`adductome`]: Exact IUPAC formula algebra, high-resolution isotope simulation, covalent
//!   adduct construction, and batch `.mzML` MS1/MS2 adductomics screening.

// Browser build: `std::fs` & co. resolve to the in-memory stand-in `osi-memfs`.
#[cfg(target_arch = "wasm32")]
extern crate osi_memfs as std;

pub mod adductome;
pub mod chromatography;
pub mod error;
pub mod indexed_mzml;
pub mod io_util;
pub mod mzml;
pub mod pda;

pub use adductome::{
    ADE_PROTONATED_MZ, AdductBuildRequest, AdductConfidenceTier, AdductMechanism, AdductPanelKind,
    AdductScreenConfig, AdductScreenHit, AdductScreenReport, AdductomeError, CYT_PROTONATED_MZ,
    ChargeStateEnvelope, CovalentAdductSpec, CustomElectrophile, CustomNucleophile,
    DEOXYRIBOSE_NEUTRAL_LOSS_DA, DiagnosticMs2Rule, DiagnosticRuleKind, ELECTRON_MASS_DA,
    ElectrophileCategory, ElectrophileInput, ElectrophilePreset, Element, ElementalFormula,
    EsiChargeState, FORMIC_ACID_NEUTRAL_LOSS_DA, GSH_GLYCINE_NEUTRAL_LOSS_DA, GSH_PROTONATED_MZ,
    GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA, GUA_PROTONATED_MZ, MAX_ADDUCT_STOICHIOMETRY,
    MAX_ESI_CHARGE, MAX_FORMULA_DEPTH, MAX_FORMULA_LEN, MAX_ISOTOPE_OFFSET, MAX_SCREEN_CANDIDATES,
    MAX_TOTAL_ATOMS, MatchedMs2Diagnostic, NucleophileClass, NucleophileInput, NucleophilePreset,
    NucleophileSite, PROTON_MASS_DA, RIBOSE_NEUTRAL_LOSS_DA, SODIUM_ION_MASS_DA, THY_PROTONATED_MZ,
    TheoreticalIsotopePeak, average_molecular_weight, build_adduct_panel, build_covalent_adduct,
    builtin_electrophiles, builtin_nucleophiles, exact_monoisotopic_mass, format_formula_hill,
    isotope_envelope_to_mzml_pairs, lookup_electrophile, lookup_nucleophile, nucleophile_preset,
    parse_formula, screen_mzml_for_adducts, simulate_isotope_envelope,
};
pub use chromatography::{
    CertifiedChiralConfig, CertifiedChiralEeReport, DEFAULT_CERTIFIED_MIN_RESOLUTION,
    DEFAULT_RACEMATE_MAX_EE_PCT, FOLEY_DORSEY_ASYMMETRY_OFFSET, FOLEY_DORSEY_PLATE_NUMERATOR,
    MethodConvention, PeakMetrics, PeakSplitMode, RIDER_SKIM_MIN_AREA_RATIO,
    RIDER_SKIM_MIN_VALLEY_FRACTION, RiderSkimResult, USP_621_PLATE_FACTOR,
    USP_621_RESOLUTION_FACTOR, compute_chiral_ee, compute_peak_metrics, compute_plate_count,
    compute_resolution, integrate_rider_exponential_tangent_skim, is_rider_skim_recommended,
};
pub use error::{MsCoreError, SpectraIoError};
pub use indexed_mzml::{IndexedMzmlReader, SpectrumRangeIter};
pub use io_util::sha256_hex;
pub use mzml::{
    ChiralAnalysisConfig, ChiralEeResult, ChiralEnantiomerPeak, ChiralTrace, ChiralTraceSource,
    ChromatogramKind, ChromatogramPeak, ChromatogramTrace, DEFAULT_MIN_ISOTOPE_COSINE,
    EicTolerance, HrmsMatchReport, IntegratedChromatogramPeak, IsotopePeakMatch, MAX_ARRAY_BYTES,
    MAX_CHIRAL_CSV_BYTES, MAX_CHIRAL_CSV_POINTS, MAX_CHROMATOGRAMS, MAX_DECOMPRESSED_ARRAY_BYTES,
    MAX_MZML_BYTES, MAX_NUMPRESS_VALUES, MAX_PARAM_GROUP_BYTES, MAX_SPECTRA, MAX_SPECTRA_COUNT,
    MAX_TOTAL_DECODED_BYTES, MAX_TOTAL_EXPANDED_BYTES, MAX_TOTAL_EXPANDED_PARAMS, MAX_XML_DEPTH,
    MAX_XML_RECORD_BYTES, MsSpectrum, MzmlRun, PeakIntegrationConfig, Polarity,
    SpectrumRepresentation, USP_RESOLUTION_FWHM_FACTOR, analyze_chiral_ee, decode_numpress_linear,
    decode_numpress_pic, decode_numpress_slof, encode_numpress_linear, encode_numpress_pic,
    encode_numpress_slof, integrate_chromatogram_peaks, match_hrms_isotope_envelope,
    optimal_linear_fixed_point, optimal_slof_fixed_point, usp_resolution_fwhm,
};
pub use pda::{
    DEFAULT_HOMOGENEITY_MIN_COSINE, PDA_HOMOGENEITY_LABEL, PDA_HOMOGENEITY_PERMANENT_CAVEAT,
    PDA_SATURATION_THRESHOLD_AU, PdaHomogeneityReport, PdaMatrix,
};
