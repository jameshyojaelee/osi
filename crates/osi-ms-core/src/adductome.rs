//! Pure-Rust LC-HRMS/MS Adductomics Builder and `.mzML` Diagnostic Fragment Screener.
//!
//! Provides exact IUPAC elemental formula algebra, polynomial-convolution high-resolution
//! isotope envelope simulation (up to `M+8`, directly compatible with
//! [`crate::mzml::match_hrms_isotope_envelope`]), curated biological nucleophile and reactive
//! electrophile/microplastic libraries, exact covalent adduct construction with multi-charge
//! ESI `m/z` tables and MS/MS diagnostic fragment rules, and batch `.mzML` MS1 + MS2
//! screening with tiered confidence assignment.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::MsCoreError;
use crate::mzml::{
    ChromatogramKind, ChromatogramTrace, HrmsMatchReport, MsSpectrum, MzmlRun, Polarity,
    match_hrms_isotope_envelope,
};

// ============================================================================
// Physical & Diagnostic Mass Constants (IUPAC / AME2020)
// ============================================================================

/// Exact monoisotopic mass of a proton (`H+`) in Daltons.
pub const PROTON_MASS_DA: f64 = 1.007_276_466_621;

/// Exact monoisotopic mass of a sodium ion (`Na+`, `23Na - e-`) in Daltons.
pub const SODIUM_ION_MASS_DA: f64 = 22.989_220_702;

/// Exact rest mass of an electron in Daltons.
pub const ELECTRON_MASS_DA: f64 = 0.000_548_579_909;

/// Exact monoisotopic neutral loss of 2'-deoxyribose (`C5H8O3`) in Daltons.
pub const DEOXYRIBOSE_NEUTRAL_LOSS_DA: f64 = 116.047_344;

/// Exact monoisotopic neutral loss of ribose (`C5H8O4`) in Daltons.
pub const RIBOSE_NEUTRAL_LOSS_DA: f64 = 132.042_259;

/// Exact monoisotopic neutral loss of pyroglutamic acid (`C5H7NO3`) from glutathione adducts.
pub const GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA: f64 = 129.042_593;

/// Exact monoisotopic neutral loss of glycine (`C2H5NO2`) from glutathione adducts.
pub const GSH_GLYCINE_NEUTRAL_LOSS_DA: f64 = 75.032_028;

/// Exact monoisotopic neutral loss of formic acid (`CH2O2`) producing amino-acid immonium ions.
pub const FORMIC_ACID_NEUTRAL_LOSS_DA: f64 = 46.005_479;

/// Exact `m/z` of protonated guanine (`[Gua+H]+`, `C5H6N5O+`).
pub const GUA_PROTONATED_MZ: f64 = 152.056_69;

/// Exact `m/z` of protonated adenine (`[Ade+H]+`, `C5H6N5+`).
pub const ADE_PROTONATED_MZ: f64 = 136.061_77;

/// Exact `m/z` of protonated cytosine (`[Cyt+H]+`, `C4H6N3O+`).
pub const CYT_PROTONATED_MZ: f64 = 112.050_54;

/// Exact `m/z` of protonated thymine (`[Thy+H]+`, `C5H7N2O2+`).
pub const THY_PROTONATED_MZ: f64 = 127.050_20;

/// Exact `m/z` of protonated glutathione (`[GSH+H]+`, `C10H18N3O6S+`).
pub const GSH_PROTONATED_MZ: f64 = 308.091_083;

/// Maximum input byte length accepted by [`parse_formula`].
pub const MAX_FORMULA_LEN: usize = 256;

/// Maximum parenthesis nesting depth accepted by [`parse_formula`].
pub const MAX_FORMULA_DEPTH: usize = 8;

/// Maximum cumulative atom count allowed in a single [`ElementalFormula`].
pub const MAX_TOTAL_ATOMS: u32 = 50_000;

/// Maximum nominal isotopologue offset above the monoisotopic peak (`M+8`).
pub const MAX_ISOTOPE_OFFSET: usize = 8;

/// Maximum charge state magnitude supported for multi-charge ESI ions (`[M+6H]6+`).
pub const MAX_ESI_CHARGE: u8 = 6;

/// Maximum electrophile stoichiometry supported in [`AdductBuildRequest`].
pub const MAX_ADDUCT_STOICHIOMETRY: u8 = 6;

/// Maximum number of adduct candidates accepted in a single [`screen_mzml_for_adducts`] batch.
pub const MAX_SCREEN_CANDIDATES: usize = 256;

/// Minimum relative abundance (base peak = 100.0) retained in simulated isotope envelopes.
const MIN_ISOTOPE_RELATIVE_INTENSITY: f64 = 0.05;

/// Internal upper cap on active shifted-window convolution bins to bound CPU and memory.
const MAX_CONVOLUTION_WINDOW: usize = 256;

/// Relative tail-pruning threshold applied only when a raw convolution span exceeds
/// [`MAX_CONVOLUTION_WINDOW`].
const CONVOLUTION_PRUNE_REL_EPS: f64 = 1e-15;

// ============================================================================
// Error Type
// ============================================================================

/// Structured errors returned by the adductomics builder and `.mzML` screener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum AdductomeError {
    /// Chemical formula syntax, length, depth, or element symbol is invalid.
    #[error("invalid elemental formula: {0}")]
    InvalidFormula(String),

    /// Formula subtraction would produce a negative atom count.
    #[error(
        "impossible formula subtraction for {element}: have {available}, cannot subtract {required}"
    )]
    NegativeAtomCount {
        /// Element that would become negative.
        element: String,
        /// Available count before subtraction.
        available: u32,
        /// Requested count to subtract.
        required: u32,
    },

    /// Formula atom count exceeded [`MAX_TOTAL_ATOMS`] or arithmetic overflowed.
    #[error("elemental formula atom count overflow: {0}")]
    AtomCountOverflow(String),

    /// Unknown built-in nucleophile identifier.
    #[error("unknown nucleophile preset: {0}")]
    UnknownNucleophile(String),

    /// Unknown built-in electrophile identifier.
    #[error("unknown electrophile preset: {0}")]
    UnknownElectrophile(String),

    /// Invalid or non-finite configuration parameter.
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    /// Candidate count exceeded [`MAX_SCREEN_CANDIDATES`].
    #[error("too many adduct candidates ({actual}): maximum allowed is {max}")]
    TooManyCandidates {
        /// Number of candidates supplied.
        actual: usize,
        /// Hard upper limit.
        max: usize,
    },
}

impl From<AdductomeError> for MsCoreError {
    fn from(err: AdductomeError) -> Self {
        MsCoreError::MissingParameter {
            file: "adductome",
            key: err.to_string(),
        }
    }
}

// ============================================================================
// 1. Elemental Formula Algebra & Exact Isotope Envelope Simulator
// ============================================================================

/// Supported IUPAC chemical elements and explicit heavy-isotope labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Element {
    /// Carbon (natural abundance `12C`/`13C`).
    C,
    /// Hydrogen (natural abundance `1H`/`2H`).
    H,
    /// Nitrogen (natural abundance `14N`/`15N`).
    N,
    /// Oxygen (natural abundance `16O`/`17O`/`18O`).
    O,
    /// Sulfur (natural abundance `32S`/`33S`/`34S`).
    S,
    /// Phosphorus (`31P`).
    P,
    /// Fluorine (`19F`).
    F,
    /// Chlorine (natural abundance `35Cl`/`37Cl`).
    Cl,
    /// Bromine (natural abundance `79Br`/`81Br`).
    Br,
    /// Iodine (`127I`).
    I,
    /// Silicon (natural abundance `28Si`/`29Si`/`30Si`).
    Si,
    /// Boron (natural abundance `10B`/`11B`).
    B,
    /// Sodium (`23Na`).
    Na,
    /// Potassium (natural abundance `39K`/`40K`/`41K`).
    K,
    /// Platinum (natural abundance `192Pt`/`194Pt`/`195Pt`/`196Pt`/`198Pt`).
    Pt,
    /// Selenium (natural abundance `74Se`/`76Se`/`77Se`/`78Se`/`80Se`/`82Se`).
    Se,
    /// Pure deuterium (`2H` / `D`).
    D,
    /// Pure carbon-13 (`13C`).
    C13,
    /// Pure nitrogen-15 (`15N`).
    N15,
}

#[derive(Debug, Clone, Copy)]
struct IsotopeSpec {
    /// Nominal nucleon shift relative to the lightest modeled isotope of this element.
    shift: usize,
    /// Exact IUPAC/AME2020 atomic mass in Daltons.
    mass: f64,
    /// Normalized natural fractional abundance in `(0.0, 1.0]`.
    abundance: f64,
}

const ISO_C: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 12.000_000_0, abundance: 0.9893 },
    IsotopeSpec { shift: 1, mass: 13.003_354_835_07, abundance: 0.0107 },
];

const ISO_H: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 1.007_825_032_23, abundance: 0.999_885 },
    IsotopeSpec { shift: 1, mass: 2.014_101_778_12, abundance: 0.000_115 },
];

const ISO_N: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 14.003_074_004_43, abundance: 0.996_36 },
    IsotopeSpec { shift: 1, mass: 15.000_108_898_88, abundance: 0.003_64 },
];

const ISO_O: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 15.994_914_619_57, abundance: 0.997_57 },
    IsotopeSpec { shift: 1, mass: 16.999_131_756_50, abundance: 0.000_38 },
    IsotopeSpec { shift: 2, mass: 17.999_159_612_86, abundance: 0.002_05 },
];

const ISO_S: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 31.972_071_174_4, abundance: 0.950_0 },
    IsotopeSpec { shift: 1, mass: 32.971_458_909_8, abundance: 0.007_5 },
    IsotopeSpec { shift: 2, mass: 33.967_867_004, abundance: 0.042_5 },
];

const ISO_P: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 30.973_761_998_42,
    abundance: 1.0,
}];

const ISO_F: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 18.998_403_162_73,
    abundance: 1.0,
}];

const ISO_CL: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 34.968_852_682, abundance: 0.7576 },
    IsotopeSpec { shift: 2, mass: 36.965_902_602, abundance: 0.2424 },
];

const ISO_BR: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 78.918_337_6, abundance: 0.5069 },
    IsotopeSpec { shift: 2, mass: 80.916_289_7, abundance: 0.4931 },
];

const ISO_I: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 126.904_471_9,
    abundance: 1.0,
}];

const ISO_SI: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 27.976_926_534_65, abundance: 0.922_23 },
    IsotopeSpec { shift: 1, mass: 28.976_494_664_90, abundance: 0.046_85 },
    IsotopeSpec { shift: 2, mass: 29.973_770_136, abundance: 0.030_92 },
];

const ISO_B: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 10.012_936_95, abundance: 0.199 },
    IsotopeSpec { shift: 1, mass: 11.009_305_36, abundance: 0.801 },
];

const ISO_NA: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 22.989_769_282_0,
    abundance: 1.0,
}];

const ISO_K: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 38.963_706_486_4, abundance: 0.932_581 },
    IsotopeSpec { shift: 1, mass: 39.963_998_166, abundance: 0.000_117 },
    IsotopeSpec { shift: 2, mass: 40.961_825_257_9, abundance: 0.067_302 },
];

// Normalized over the five naturally occurring isotopes >= 0.05% relative intensity:
// 192Pt, 194Pt, 195Pt (monoisotopic), 196Pt, 198Pt (CIAAW / AME2020; mean = 195.085 Da).
const ISO_PT: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 191.961_038_0, abundance: 0.007_820_9 },
    IsotopeSpec { shift: 2, mass: 193.962_680_3, abundance: 0.328_679_4 },
    IsotopeSpec { shift: 3, mass: 194.964_791_1, abundance: 0.337_790_5 },
    IsotopeSpec { shift: 4, mass: 195.964_951_5, abundance: 0.252_140_4 },
    IsotopeSpec { shift: 6, mass: 197.967_893, abundance: 0.073_568_8 },
];

// CIAAW 2013/2021 standard abundances (weighted mean = 78.971 Da).
const ISO_SE: &[IsotopeSpec] = &[
    IsotopeSpec { shift: 0, mass: 73.922_475_934, abundance: 0.0086 },
    IsotopeSpec { shift: 2, mass: 75.919_213_704, abundance: 0.0923 },
    IsotopeSpec { shift: 3, mass: 76.919_914_154, abundance: 0.0760 },
    IsotopeSpec { shift: 4, mass: 77.917_309_28, abundance: 0.2369 },
    IsotopeSpec { shift: 6, mass: 79.916_521_8, abundance: 0.4980 },
    IsotopeSpec { shift: 8, mass: 81.916_699_5, abundance: 0.0882 },
];

const ISO_D: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 2.014_101_778_12,
    abundance: 1.0,
}];

const ISO_C13: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 13.003_354_835_07,
    abundance: 1.0,
}];

const ISO_N15: &[IsotopeSpec] = &[IsotopeSpec {
    shift: 0,
    mass: 15.000_108_898_88,
    abundance: 1.0,
}];

impl Element {
    /// Canonical chemical symbol used in Hill notation.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::C => "C",
            Self::H => "H",
            Self::N => "N",
            Self::O => "O",
            Self::S => "S",
            Self::P => "P",
            Self::F => "F",
            Self::Cl => "Cl",
            Self::Br => "Br",
            Self::I => "I",
            Self::Si => "Si",
            Self::B => "B",
            Self::Na => "Na",
            Self::K => "K",
            Self::Pt => "Pt",
            Self::Se => "Se",
            Self::D => "D",
            Self::C13 => "[13C]",
            Self::N15 => "[15N]",
        }
    }

    /// Exact IUPAC monoisotopic atomic mass (most abundant natural isotope) in Daltons.
    #[must_use]
    pub const fn monoisotopic_mass(self) -> f64 {
        match self {
            Self::C => 12.000_000_0,
            Self::H => 1.007_825_032_23,
            Self::N => 14.003_074_004_43,
            Self::O => 15.994_914_619_57,
            Self::S => 31.972_071_174_4,
            Self::P => 30.973_761_998_42,
            Self::F => 18.998_403_162_73,
            Self::Cl => 34.968_852_682,
            Self::Br => 78.918_337_6,
            Self::I => 126.904_471_9,
            Self::Si => 27.976_926_534_65,
            Self::B => 11.009_305_36,
            Self::Na => 22.989_769_282_0,
            Self::K => 38.963_706_486_4,
            Self::Pt => 194.964_791_1,
            Self::Se => 79.916_521_8,
            Self::D => 2.014_101_778_12,
            Self::C13 => 13.003_354_835_07,
            Self::N15 => 15.000_108_898_88,
        }
    }

    /// IUPAC standard atomic weight (average molecular weight) in Daltons.
    #[must_use]
    pub const fn average_atomic_weight(self) -> f64 {
        match self {
            Self::C => 12.010_7,
            Self::H => 1.007_94,
            Self::N => 14.006_7,
            Self::O => 15.999_4,
            Self::S => 32.065,
            Self::P => 30.973_762,
            Self::F => 18.998_403,
            Self::Cl => 35.453,
            Self::Br => 79.904,
            Self::I => 126.904_47,
            Self::Si => 28.085_5,
            Self::B => 10.811,
            Self::Na => 22.989_769,
            Self::K => 39.098_3,
            Self::Pt => 195.084,
            Self::Se => 78.971,
            Self::D => 2.014_101_78,
            Self::C13 => 13.003_354_84,
            Self::N15 => 15.000_108_90,
        }
    }

    const fn isotopes(self) -> &'static [IsotopeSpec] {
        match self {
            Self::C => ISO_C,
            Self::H => ISO_H,
            Self::N => ISO_N,
            Self::O => ISO_O,
            Self::S => ISO_S,
            Self::P => ISO_P,
            Self::F => ISO_F,
            Self::Cl => ISO_CL,
            Self::Br => ISO_BR,
            Self::I => ISO_I,
            Self::Si => ISO_SI,
            Self::B => ISO_B,
            Self::Na => ISO_NA,
            Self::K => ISO_K,
            Self::Pt => ISO_PT,
            Self::Se => ISO_SE,
            Self::D => ISO_D,
            Self::C13 => ISO_C13,
            Self::N15 => ISO_N15,
        }
    }

    /// Nominal shift of the most abundant natural isotope relative to the lightest modeled isotope.
    const fn monoisotopic_shift_from_lightest(self) -> usize {
        match self {
            Self::B => 1,
            Self::Pt => 3,
            Self::Se => 6,
            _ => 0,
        }
    }

    fn from_two_char_symbol(sym: &str) -> Option<Self> {
        match sym {
            "Cl" => Some(Self::Cl),
            "Br" => Some(Self::Br),
            "Si" => Some(Self::Si),
            "Na" => Some(Self::Na),
            "Pt" => Some(Self::Pt),
            "Se" => Some(Self::Se),
            _ => None,
        }
    }

    fn from_one_char_symbol(ch: char) -> Option<Self> {
        match ch {
            'C' => Some(Self::C),
            'H' => Some(Self::H),
            'N' => Some(Self::N),
            'O' => Some(Self::O),
            'S' => Some(Self::S),
            'P' => Some(Self::P),
            'F' => Some(Self::F),
            'I' => Some(Self::I),
            'B' => Some(Self::B),
            'K' => Some(Self::K),
            'D' => Some(Self::D),
            _ => None,
        }
    }

    /// Sort key for Hill notation among non-carbon, non-hydrogen elements.
    const fn hill_alpha_key(self) -> (&'static str, u8) {
        match self {
            Self::B => ("B", 0),
            Self::Br => ("Br", 0),
            Self::C => ("C", 0),
            Self::C13 => ("C", 1),
            Self::Cl => ("Cl", 0),
            Self::D => ("D", 0),
            Self::F => ("F", 0),
            Self::H => ("H", 0),
            Self::I => ("I", 0),
            Self::K => ("K", 0),
            Self::N => ("N", 0),
            Self::N15 => ("N", 1),
            Self::Na => ("Na", 0),
            Self::O => ("O", 0),
            Self::P => ("P", 0),
            Self::Pt => ("Pt", 0),
            Self::S => ("S", 0),
            Self::Se => ("Se", 0),
            Self::Si => ("Si", 0),
        }
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.symbol())
    }
}

/// Exact elemental composition backed by a deterministic sorted map of non-zero atom counts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct ElementalFormula {
    counts: BTreeMap<Element, u32>,
}

impl ElementalFormula {
    /// Construct an empty elemental formula.
    #[must_use]
    pub fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
        }
    }

    /// Construct a formula from an iterator of `(Element, count)` pairs, checking bounds.
    ///
    /// # Errors
    /// Returns [`AdductomeError::AtomCountOverflow`] if cumulative atoms exceed [`MAX_TOTAL_ATOMS`].
    pub fn from_counts(
        entries: impl IntoIterator<Item = (Element, u32)>,
    ) -> Result<Self, AdductomeError> {
        let mut formula = Self::new();
        for (el, count) in entries {
            if count == 0 {
                continue;
            }
            formula.add_element(el, count)?;
        }
        Ok(formula)
    }

    /// Parse a chemical formula string (supporting parentheses and heavy-isotope labels).
    ///
    /// # Errors
    /// Returns [`AdductomeError::InvalidFormula`] or [`AdductomeError::AtomCountOverflow`].
    pub fn parse(input: &str) -> Result<Self, AdductomeError> {
        parse_formula(input)
    }

    /// Return the atom count for a specific [`Element`].
    #[must_use]
    pub fn count(&self, element: Element) -> u32 {
        self.counts.get(&element).copied().unwrap_or(0)
    }

    /// Read-only view of all non-zero element counts.
    #[must_use]
    pub fn counts(&self) -> &BTreeMap<Element, u32> {
        &self.counts
    }

    /// Total number of atoms in this formula.
    #[must_use]
    pub fn total_atoms(&self) -> u32 {
        self.counts.values().copied().fold(0u32, u32::saturating_add)
    }

    /// Returns `true` if this formula contains no atoms (including maps with only zero counts).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total_atoms() == 0
    }

    /// Increment the count of `element` by `delta`, enforcing [`MAX_TOTAL_ATOMS`].
    ///
    /// # Errors
    /// Returns [`AdductomeError::AtomCountOverflow`] on overflow or bound violation.
    pub fn add_element(&mut self, element: Element, delta: u32) -> Result<(), AdductomeError> {
        if delta == 0 {
            return Ok(());
        }
        let new_total = self
            .total_atoms()
            .checked_add(delta)
            .ok_or_else(|| AdductomeError::AtomCountOverflow("u32 total atom overflow".into()))?;
        if new_total > MAX_TOTAL_ATOMS {
            return Err(AdductomeError::AtomCountOverflow(format!(
                "total atoms {new_total} exceeds maximum {MAX_TOTAL_ATOMS}"
            )));
        }
        let entry = self.counts.entry(element).or_insert(0);
        *entry = entry.checked_add(delta).ok_or_else(|| {
            AdductomeError::AtomCountOverflow(format!("element {element} count overflow"))
        })?;
        Ok(())
    }

    /// Add two formulas, enforcing [`MAX_TOTAL_ATOMS`].
    ///
    /// # Errors
    /// Returns [`AdductomeError::AtomCountOverflow`] if total atoms exceed [`MAX_TOTAL_ATOMS`].
    pub fn checked_add(&self, rhs: &Self) -> Result<Self, AdductomeError> {
        let mut out = self.clone();
        for (&el, &cnt) in &rhs.counts {
            out.add_element(el, cnt)?;
        }
        Ok(out)
    }

    /// Subtract `rhs` from `self`, rejecting any element that would become negative.
    ///
    /// # Errors
    /// Returns [`AdductomeError::NegativeAtomCount`] if `self` lacks enough atoms of any element.
    pub fn checked_sub(&self, rhs: &Self) -> Result<Self, AdductomeError> {
        let mut out = self.clone();
        for (&el, &req) in &rhs.counts {
            let avail = out.count(el);
            if avail < req {
                return Err(AdductomeError::NegativeAtomCount {
                    element: el.symbol().to_string(),
                    available: avail,
                    required: req,
                });
            }
            let rem = avail - req;
            if rem == 0 {
                out.counts.remove(&el);
            } else {
                out.counts.insert(el, rem);
            }
        }
        Ok(out)
    }

    /// Multiply every element count by `factor`, enforcing [`MAX_TOTAL_ATOMS`].
    ///
    /// # Errors
    /// Returns [`AdductomeError::AtomCountOverflow`] on overflow or bound violation.
    pub fn checked_mul(&self, factor: u32) -> Result<Self, AdductomeError> {
        if factor == 0 {
            return Ok(Self::new());
        }
        let total = self
            .total_atoms()
            .checked_mul(factor)
            .ok_or_else(|| AdductomeError::AtomCountOverflow("multiplication overflow".into()))?;
        if total > MAX_TOTAL_ATOMS {
            return Err(AdductomeError::AtomCountOverflow(format!(
                "scaled total atoms {total} exceeds maximum {MAX_TOTAL_ATOMS}"
            )));
        }
        let mut out = Self::new();
        for (&el, &cnt) in &self.counts {
            let scaled = cnt.checked_mul(factor).ok_or_else(|| {
                AdductomeError::AtomCountOverflow(format!("element {el} multiplication overflow"))
            })?;
            if scaled > 0 {
                out.counts.insert(el, scaled);
            }
        }
        Ok(out)
    }

    /// Apply a reaction stoichiometry step: `(self + add) - sub`.
    ///
    /// # Errors
    /// Returns [`AdductomeError::AtomCountOverflow`] or [`AdductomeError::NegativeAtomCount`].
    pub fn apply_delta(&self, add: &Self, sub: &Self) -> Result<Self, AdductomeError> {
        let combined = self.checked_add(add)?;
        combined.checked_sub(sub)
    }

    /// Format this formula in canonical IUPAC Hill notation.
    #[must_use]
    pub fn format_hill(&self) -> String {
        format_formula_hill(self)
    }

    /// Exact monoisotopic neutral mass in Daltons.
    #[must_use]
    pub fn monoisotopic_mass(&self) -> f64 {
        exact_monoisotopic_mass(self)
    }

    /// IUPAC average molecular weight in Daltons.
    #[must_use]
    pub fn average_molecular_weight(&self) -> f64 {
        average_molecular_weight(self)
    }
}

impl fmt::Display for ElementalFormula {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_formula_hill(self))
    }
}

/// Parse a chemical formula string into an [`ElementalFormula`].
///
/// Supports standard element symbols (`C`, `H`, `N`, `O`, `S`, `P`, `F`, `Cl`, `Br`, `I`, `Si`,
/// `B`, `Na`, `K`, `Pt`, `Se`), heavy isotopes (`D`, `[2H]`, `[13C]`, `[15N]`, and leading
/// `2H`/`13C`/`15N`), nested parentheses with multipliers (e.g. `Pt(NH3)2Cl2`), and optional
/// whitespace. Rejects empty strings, zero counts, negative counts, malformed brackets,
/// excessive nesting, and formulas exceeding [`MAX_FORMULA_LEN`] or [`MAX_TOTAL_ATOMS`].
///
/// # Errors
/// Returns [`AdductomeError::InvalidFormula`] or [`AdductomeError::AtomCountOverflow`].
pub fn parse_formula(input: &str) -> Result<ElementalFormula, AdductomeError> {
    if input.len() > MAX_FORMULA_LEN {
        return Err(AdductomeError::InvalidFormula(format!(
            "formula length {} exceeds maximum {MAX_FORMULA_LEN}",
            input.len()
        )));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AdductomeError::InvalidFormula(
            "formula string is empty".to_string(),
        ));
    }

    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    let formula = parse_group(bytes, &mut pos, 0, false)?;
    if pos != bytes.len() {
        return Err(AdductomeError::InvalidFormula(format!(
            "unexpected trailing token at byte {pos} in '{trimmed}'"
        )));
    }
    if formula.is_empty() {
        return Err(AdductomeError::InvalidFormula(format!(
            "formula '{trimmed}' contains no elements"
        )));
    }
    Ok(formula)
}

fn parse_group(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
    expect_close_paren: bool,
) -> Result<ElementalFormula, AdductomeError> {
    if depth > MAX_FORMULA_DEPTH {
        return Err(AdductomeError::InvalidFormula(format!(
            "parenthesis nesting depth exceeds maximum {MAX_FORMULA_DEPTH}"
        )));
    }

    let mut acc = ElementalFormula::new();
    let mut parsed_any = false;

    while *pos < bytes.len() {
        skip_ascii_ws(bytes, pos);
        if *pos >= bytes.len() {
            break;
        }
        let b = bytes[*pos];
        if b == b')' {
            if !expect_close_paren {
                return Err(AdductomeError::InvalidFormula(format!(
                    "unmatched ')' at byte {}",
                    *pos
                )));
            }
            if !parsed_any {
                return Err(AdductomeError::InvalidFormula(
                    "empty parenthesized group '()'".to_string(),
                ));
            }
            *pos += 1;
            return Ok(acc);
        }

        if b == b'(' {
            *pos += 1;
            let sub = parse_group(bytes, pos, depth + 1, true)?;
            let mult = parse_optional_positive_u32(bytes, pos)?;
            let scaled = sub.checked_mul(mult)?;
            acc = acc.checked_add(&scaled)?;
            parsed_any = true;
            continue;
        }

        if b == b'[' {
            let (el, inner_count) = parse_bracket_isotope(bytes, pos)?;
            let outer_count = parse_optional_positive_u32(bytes, pos)?;
            let total = inner_count.checked_mul(outer_count).ok_or_else(|| {
                AdductomeError::AtomCountOverflow("isotope multiplier overflow".into())
            })?;
            acc.add_element(el, total)?;
            parsed_any = true;
            continue;
        }

        if b.is_ascii_digit() {
            let el = parse_leading_isotope_prefix(bytes, pos)?;
            let count = parse_optional_positive_u32(bytes, pos)?;
            acc.add_element(el, count)?;
            parsed_any = true;
            continue;
        }

        if b.is_ascii_uppercase() {
            let el = parse_element_symbol(bytes, pos)?;
            let count = parse_optional_positive_u32(bytes, pos)?;
            acc.add_element(el, count)?;
            parsed_any = true;
            continue;
        }

        let bad_ch = std::str::from_utf8(&bytes[*pos..])
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        return Err(AdductomeError::InvalidFormula(format!(
            "unexpected character '{bad_ch}' at byte {}",
            *pos
        )));
    }

    if expect_close_paren {
        return Err(AdductomeError::InvalidFormula(
            "unclosed '(' in formula".to_string(),
        ));
    }
    Ok(acc)
}

fn skip_ascii_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_element_symbol(bytes: &[u8], pos: &mut usize) -> Result<Element, AdductomeError> {
    let start = *pos;
    if start + 1 < bytes.len() && bytes[start + 1].is_ascii_lowercase() {
        let two = std::str::from_utf8(&bytes[start..start + 2])
            .map_err(|_| AdductomeError::InvalidFormula("non-UTF8 element symbol".into()))?;
        if let Some(el) = Element::from_two_char_symbol(two) {
            *pos += 2;
            return Ok(el);
        }
        return Err(AdductomeError::InvalidFormula(format!(
            "unsupported element symbol '{two}'"
        )));
    }

    let ch = bytes[start] as char;
    if let Some(el) = Element::from_one_char_symbol(ch) {
        *pos += 1;
        return Ok(el);
    }
    Err(AdductomeError::InvalidFormula(format!(
        "unsupported element symbol '{ch}'"
    )))
}

fn parse_leading_isotope_prefix(bytes: &[u8], pos: &mut usize) -> Result<Element, AdductomeError> {
    let rest = &bytes[*pos..];
    if rest.starts_with(b"13C") {
        *pos += 3;
        return Ok(Element::C13);
    }
    if rest.starts_with(b"15N") {
        *pos += 3;
        return Ok(Element::N15);
    }
    if rest.starts_with(b"2H") {
        *pos += 2;
        return Ok(Element::D);
    }
    Err(AdductomeError::InvalidFormula(format!(
        "unexpected numeric token at byte {} (only 2H, 13C, 15N isotope prefixes are supported)",
        *pos
    )))
}

fn parse_bracket_isotope(bytes: &[u8], pos: &mut usize) -> Result<(Element, u32), AdductomeError> {
    debug_assert_eq!(bytes[*pos], b'[');
    *pos += 1;
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos] != b']' {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return Err(AdductomeError::InvalidFormula(
            "unclosed '[' isotope bracket".to_string(),
        ));
    }
    let content = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| AdductomeError::InvalidFormula("non-UTF8 isotope bracket".into()))?
        .trim();
    *pos += 1; // consume ']'

    let (el, tail) = if let Some(t) = content.strip_prefix("13C") {
        (Element::C13, t)
    } else if let Some(t) = content.strip_prefix("15N") {
        (Element::N15, t)
    } else if let Some(t) = content.strip_prefix("2H") {
        (Element::D, t)
    } else if let Some(t) = content.strip_prefix('D') {
        (Element::D, t)
    } else {
        return Err(AdductomeError::InvalidFormula(format!(
            "unsupported bracketed isotope '[{content}]'"
        )));
    };

    if tail.is_empty() {
        return Ok((el, 1));
    }
    let inner_count = parse_strict_positive_u32(tail)?;
    Ok((el, inner_count))
}

fn parse_optional_positive_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, AdductomeError> {
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Ok(1);
    }
    let slice = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| AdductomeError::InvalidFormula("invalid numeric count".into()))?;
    parse_strict_positive_u32(slice)
}

fn parse_strict_positive_u32(digits: &str) -> Result<u32, AdductomeError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AdductomeError::InvalidFormula(format!(
            "invalid atom count '{digits}'"
        )));
    }
    if digits == "0" {
        return Err(AdductomeError::InvalidFormula(
            "zero atom count is not permitted".to_string(),
        ));
    }
    if digits.starts_with('0') {
        return Err(AdductomeError::InvalidFormula(format!(
            "leading zero in atom count '{digits}' is not permitted"
        )));
    }
    let val: u32 = digits.parse().map_err(|_| {
        AdductomeError::AtomCountOverflow(format!("atom count '{digits}' exceeds u32"))
    })?;
    if val == 0 {
        return Err(AdductomeError::InvalidFormula(
            "zero atom count is not permitted".to_string(),
        ));
    }
    if val > MAX_TOTAL_ATOMS {
        return Err(AdductomeError::AtomCountOverflow(format!(
            "atom count {val} exceeds maximum {MAX_TOTAL_ATOMS}"
        )));
    }
    Ok(val)
}

/// Format an [`ElementalFormula`] in canonical Hill system order.
///
/// When carbon (`C` or `[13C]`) is present: `C` (and `[13C]`), then `H` (and `D`), then all
/// remaining elements alphabetically. When carbon is absent: all elements alphabetically.
#[must_use]
pub fn format_formula_hill(formula: &ElementalFormula) -> String {
    let has_carbon = formula.count(Element::C) > 0 || formula.count(Element::C13) > 0;
    let mut ordered: Vec<(Element, u32)> = Vec::with_capacity(formula.counts.len());

    if has_carbon {
        for el in [Element::C, Element::C13, Element::H, Element::D] {
            let cnt = formula.count(el);
            if cnt > 0 {
                ordered.push((el, cnt));
            }
        }
        let mut rest: Vec<(Element, u32)> = formula
            .counts
            .iter()
            .filter(|&(&el, &cnt)| {
                cnt > 0
                    && !matches!(el, Element::C | Element::C13 | Element::H | Element::D)
            })
            .map(|(&el, &cnt)| (el, cnt))
            .collect();
        rest.sort_by_key(|&(el, _)| el.hill_alpha_key());
        ordered.extend(rest);
    } else {
        let mut all: Vec<(Element, u32)> = formula
            .counts
            .iter()
            .filter(|&(_, &cnt)| cnt > 0)
            .map(|(&el, &cnt)| (el, cnt))
            .collect();
        all.sort_by_key(|&(el, _)| el.hill_alpha_key());
        ordered.extend(all);
    }

    let mut out = String::new();
    for (el, cnt) in ordered {
        out.push_str(el.symbol());
        if cnt > 1 {
            out.push_str(&cnt.to_string());
        }
    }
    out
}

/// Exact IUPAC monoisotopic neutral mass of `formula` in Daltons.
#[must_use]
pub fn exact_monoisotopic_mass(formula: &ElementalFormula) -> f64 {
    formula
        .counts
        .iter()
        .map(|(&el, &cnt)| f64::from(cnt) * el.monoisotopic_mass())
        .sum()
}

/// IUPAC average molecular weight of `formula` in Daltons.
#[must_use]
pub fn average_molecular_weight(formula: &ElementalFormula) -> f64 {
    formula
        .counts
        .iter()
        .map(|(&el, &cnt)| f64::from(cnt) * el.average_atomic_weight())
        .sum()
}

/// ESI ionization / charge state for mass calculation and `.mzML` screening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EsiChargeState {
    /// Neutral molecule (charge `0`; neutral exact mass in Daltons).
    Neutral,
    /// Multi-protonated positive ESI ion `[M + zH]z+` (`z` in `1..=6`).
    Protonated(u8),
    /// Sodiated positive ESI adduct ion `[M + Na]+` (`z = +1`).
    Sodiated,
    /// Deprotonated negative ESI ion `[M - H]-` (`z = -1`).
    Deprotonated,
}

impl EsiChargeState {
    /// Standard `[M+H]+` positive ESI charge state.
    pub const MH_PLUS: Self = Self::Protonated(1);

    /// Standard full ESI charge-state table (`[M+H]+`..`[M+6H]6+`, `[M+Na]+`, `[M-H]-`).
    #[must_use]
    pub fn standard_esi_states() -> Vec<Self> {
        vec![
            Self::Protonated(1),
            Self::Protonated(2),
            Self::Protonated(3),
            Self::Protonated(4),
            Self::Protonated(5),
            Self::Protonated(6),
            Self::Sodiated,
            Self::Deprotonated,
        ]
    }

    /// Signed integer charge (`0`, `+1..=+6`, or `-1`), clamped to [`MAX_ESI_CHARGE`] so
    /// unvalidated `Protonated(z)` values never wrap negative.
    #[must_use]
    pub const fn charge(self) -> i8 {
        match self {
            Self::Neutral => 0,
            Self::Protonated(z) => {
                if z > MAX_ESI_CHARGE {
                    MAX_ESI_CHARGE as i8
                } else {
                    z as i8
                }
            }
            Self::Sodiated => 1,
            Self::Deprotonated => -1,
        }
    }

    /// Absolute charge magnitude (`0` for neutral, `1..=6` for ESI ions).
    #[must_use]
    pub const fn abs_charge(self) -> u8 {
        match self {
            Self::Neutral => 0,
            Self::Protonated(z) => z,
            Self::Sodiated | Self::Deprotonated => 1,
        }
    }

    /// Ionization polarity corresponding to this charge state.
    #[must_use]
    pub const fn polarity(self) -> Polarity {
        match self {
            Self::Neutral => Polarity::Unknown,
            Self::Protonated(_) | Self::Sodiated => Polarity::Positive,
            Self::Deprotonated => Polarity::Negative,
        }
    }

    /// Human-readable adduct ion notation (e.g. `"[M+H]+"`, `"[M+2H]2+"`, `"[M+Na]+"`, `"[M-H]-"`).
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Neutral => "M".to_string(),
            Self::Protonated(1) => "[M+H]+".to_string(),
            Self::Protonated(z) => format!("[M+{z}H]{z}+"),
            Self::Sodiated => "[M+Na]+".to_string(),
            Self::Deprotonated => "[M-H]-".to_string(),
        }
    }

    /// Validate that the charge state is within supported bounds (`1..=6` for protonated).
    ///
    /// # Errors
    /// Returns [`AdductomeError::InvalidParameter`] if `Protonated(z)` has `z == 0` or `z > 6`.
    pub fn validate(self) -> Result<(), AdductomeError> {
        if let Self::Protonated(z) = self
            && (z == 0 || z > MAX_ESI_CHARGE)
        {
            return Err(AdductomeError::InvalidParameter(format!(
                "protonated charge state z={z} must be in 1..={MAX_ESI_CHARGE}"
            )));
        }
        Ok(())
    }

    /// Compute exact ion `m/z` (or neutral mass for [`Self::Neutral`]) from a neutral exact mass.
    ///
    /// # Errors
    /// Returns [`AdductomeError::InvalidParameter`] if `neutral_mass` is non-finite or non-positive,
    /// or if the resulting `m/z` is non-positive.
    pub fn ion_mz(self, neutral_mass: f64) -> Result<f64, AdductomeError> {
        self.validate()?;
        if !neutral_mass.is_finite() || neutral_mass <= 0.0 {
            return Err(AdductomeError::InvalidParameter(
                "neutral_mass must be finite and positive".to_string(),
            ));
        }
        let mz = match self {
            Self::Neutral => neutral_mass,
            Self::Protonated(z) => {
                let zf = f64::from(z);
                (neutral_mass + zf * PROTON_MASS_DA) / zf
            }
            Self::Sodiated => neutral_mass + SODIUM_ION_MASS_DA,
            Self::Deprotonated => neutral_mass - PROTON_MASS_DA,
        };
        if !mz.is_finite() || mz <= 0.0 {
            return Err(AdductomeError::InvalidParameter(format!(
                "computed ion m/z ({mz}) is not finite and positive"
            )));
        }
        Ok(mz)
    }
}

/// A single simulated isotopologue peak produced by [`simulate_isotope_envelope`].
///
/// Directly convertible to `(m/z, relative_intensity)` pairs for
/// [`crate::mzml::match_hrms_isotope_envelope`] via [`Self::as_mzml_pair`] or
/// [`isotope_envelope_to_mzml_pairs`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TheoreticalIsotopePeak {
    /// Nominal mass offset relative to the monoisotopic (most abundant element isotope) peak
    /// (`0 = M`, `1 = M+1`, ..., `8 = M+8`; negative values such as `-1` occur for lighter
    /// isotopes like `194Pt` or `10B`).
    pub nominal_offset: i16,
    /// Exact ion `m/z` (or neutral isotopologue mass in Daltons when charge state is `Neutral`).
    pub mz: f64,
    /// Relative abundance normalized so the base peak equals `100.0`.
    pub relative_intensity: f64,
    /// Absolute isotopic probability fraction in `(0.0, 1.0]`.
    pub probability: f64,
}

impl TheoreticalIsotopePeak {
    /// Convert to `(m/z, relative_intensity)` for [`crate::mzml::match_hrms_isotope_envelope`].
    #[must_use]
    pub const fn as_mzml_pair(self) -> (f64, f64) {
        (self.mz, self.relative_intensity)
    }
}

/// Convert a simulated isotope envelope slice into `(m/z, relative_intensity)` tuples for
/// [`crate::mzml::match_hrms_isotope_envelope`].
#[must_use]
pub fn isotope_envelope_to_mzml_pairs(peaks: &[TheoreticalIsotopePeak]) -> Vec<(f64, f64)> {
    peaks.iter().map(|p| p.as_mzml_pair()).collect()
}

/// Deterministic, FFT-free polynomial convolution isotope envelope simulator up to `M+8`.
///
/// Tracks exact probability-weighted mass defects per nominal nucleon bin so every peak centroid
/// reflects true IUPAC isotopic mass defects (including `13C`, `15N`, `17O`/`18O`, `33S`/`34S`,
/// `35Cl`/`37Cl`, `79Br`/`81Br`, `194/195/196/198Pt`, `28/29/30Si`, `10B`/`11B`, and `Se`),
/// normalized to base peak `100.0`.
///
/// # Errors
/// Returns [`AdductomeError`] if `formula` is empty, `charge_state` is invalid or cannot
/// deprotonate a hydrogen-free formula, or `max_offset > MAX_ISOTOPE_OFFSET`.
pub fn simulate_isotope_envelope(
    formula: &ElementalFormula,
    charge_state: EsiChargeState,
    max_offset: usize,
) -> Result<Vec<TheoreticalIsotopePeak>, AdductomeError> {
    charge_state.validate()?;
    let total_atoms = formula.total_atoms();
    if total_atoms == 0 {
        return Err(AdductomeError::InvalidFormula(
            "cannot simulate isotope envelope for an empty formula".to_string(),
        ));
    }
    if total_atoms > MAX_TOTAL_ATOMS {
        return Err(AdductomeError::AtomCountOverflow(format!(
            "total atoms {total_atoms} exceeds maximum {MAX_TOTAL_ATOMS}"
        )));
    }
    if max_offset > MAX_ISOTOPE_OFFSET {
        return Err(AdductomeError::InvalidParameter(format!(
            "max_offset {max_offset} exceeds maximum {MAX_ISOTOPE_OFFSET}"
        )));
    }

    // Build exact ion elemental counts with MAX_ESI_CHARGE headroom so valid formulas at
    // MAX_TOTAL_ATOMS succeed under Protonated(z) and Sodiated ionization.
    let ion_atom_cap = MAX_TOTAL_ATOMS.saturating_add(u32::from(MAX_ESI_CHARGE));
    let mut ion_counts: BTreeMap<Element, u32> = formula
        .counts
        .iter()
        .filter(|&(_, &cnt)| cnt > 0)
        .map(|(&el, &cnt)| (el, cnt))
        .collect();
    match charge_state {
        EsiChargeState::Neutral => {}
        EsiChargeState::Protonated(z) => {
            let add_h = u32::from(z);
            let new_total = total_atoms.checked_add(add_h).ok_or_else(|| {
                AdductomeError::AtomCountOverflow("ion total atom overflow".to_string())
            })?;
            if new_total > ion_atom_cap {
                return Err(AdductomeError::AtomCountOverflow(format!(
                    "ion total atoms {new_total} exceeds maximum {ion_atom_cap}"
                )));
            }
            let entry = ion_counts.entry(Element::H).or_insert(0);
            *entry = entry.checked_add(add_h).ok_or_else(|| {
                AdductomeError::AtomCountOverflow("element H count overflow".to_string())
            })?;
        }
        EsiChargeState::Sodiated => {
            let new_total = total_atoms.checked_add(1).ok_or_else(|| {
                AdductomeError::AtomCountOverflow("ion total atom overflow".to_string())
            })?;
            if new_total > ion_atom_cap {
                return Err(AdductomeError::AtomCountOverflow(format!(
                    "ion total atoms {new_total} exceeds maximum {ion_atom_cap}"
                )));
            }
            let entry = ion_counts.entry(Element::Na).or_insert(0);
            *entry = entry.checked_add(1).ok_or_else(|| {
                AdductomeError::AtomCountOverflow("element Na count overflow".to_string())
            })?;
        }
        EsiChargeState::Deprotonated => {
            let avail_h = ion_counts.get(&Element::H).copied().unwrap_or(0);
            if avail_h == 0 {
                return Err(AdductomeError::NegativeAtomCount {
                    element: "H".to_string(),
                    available: 0,
                    required: 1,
                });
            }
            if avail_h == 1 {
                ion_counts.remove(&Element::H);
            } else {
                ion_counts.insert(Element::H, avail_h - 1);
            }
        }
    }

    // Nominal bin of the monoisotopic peak (using most abundant isotope of each element)
    // measured from the lightest modeled isotope across the neutral formula.
    let mut mono_k: usize = 0;
    let mut lightest_neutral_mass = 0.0_f64;
    for (&el, &cnt) in &formula.counts {
        if cnt == 0 {
            continue;
        }
        let isos = el.isotopes();
        lightest_neutral_mass += f64::from(cnt) * isos[0].mass;
        let el_shift = (cnt as usize)
            .checked_mul(el.monoisotopic_shift_from_lightest())
            .ok_or_else(|| {
                AdductomeError::InvalidParameter(
                    "monoisotopic isotope bin offset overflow".to_string(),
                )
            })?;
        mono_k = mono_k.checked_add(el_shift).ok_or_else(|| {
            AdductomeError::InvalidParameter(
                "monoisotopic isotope bin offset overflow".to_string(),
            )
        })?;
    }
    if mono_k > usize::from(i16::MAX as u16) {
        return Err(AdductomeError::InvalidParameter(format!(
            "monoisotopic isotope offset ({mono_k}) exceeds supported i16 bound ({})",
            i16::MAX
        )));
    }
    let max_k = mono_k.checked_add(max_offset).ok_or_else(|| {
        AdductomeError::InvalidParameter("maximum isotope bin offset overflow".to_string())
    })?;

    // Exact mass of the lightest-isotope ion anchored directly to PROTON_MASS_DA / SODIUM_ION_MASS_DA
    // so that monoisotopic m/z agrees bit-for-bit with EsiChargeState::ion_mz.
    let lightest_ion_mass = match charge_state {
        EsiChargeState::Neutral => lightest_neutral_mass,
        EsiChargeState::Protonated(z) => lightest_neutral_mass + f64::from(z) * PROTON_MASS_DA,
        EsiChargeState::Sodiated => lightest_neutral_mass + SODIUM_ION_MASS_DA,
        EsiChargeState::Deprotonated => lightest_neutral_mass - PROTON_MASS_DA,
    };
    if !lightest_ion_mass.is_finite() || lightest_ion_mass <= 0.0 {
        return Err(AdductomeError::InvalidParameter(
            "ion lightest-isotope mass is not finite and positive".to_string(),
        ));
    }

    // Shifted-window distribution state: (probability, probability * mass_defect_from_lightest).
    let mut dist = ShiftedDist {
        origin: 0,
        bins: vec![(1.0, 0.0)],
    };

    for (&el, &cnt) in &ion_counts {
        if cnt == 0 {
            continue;
        }
        let isos = el.isotopes();
        if isos.len() == 1 {
            // Monoisotopic element contributes zero probability spread and zero relative defect.
            continue;
        }
        let base_mass = isos[0].mass;
        let max_shift = isos.iter().map(|iso| iso.shift).max().unwrap_or(0);
        let mut single_bins = vec![(0.0_f64, 0.0_f64); max_shift + 1];
        for iso in isos {
            let p = iso.abundance;
            let dm = iso.mass - base_mass;
            single_bins[iso.shift].0 += p;
            single_bins[iso.shift].1 += p * dm;
        }
        let single = ShiftedDist {
            origin: 0,
            bins: single_bins,
        };
        let elem_dist = convolve_power(&single, cnt)?;
        dist = convolve_pair(&dist, &elem_dist)?;
    }

    let z_div = match charge_state {
        EsiChargeState::Neutral => 1.0,
        _ => f64::from(charge_state.abs_charge()),
    };

    let max_prob = dist
        .bins
        .iter()
        .enumerate()
        .filter_map(|(i, &(p, _))| {
            let k = dist.origin.checked_add(i)?;
            (k <= max_k && p.is_finite() && p > 0.0).then_some(p)
        })
        .fold(0.0_f64, f64::max);

    if max_prob <= 0.0 || !max_prob.is_finite() {
        return Err(AdductomeError::InvalidParameter(
            "simulated isotope distribution has zero total probability within requested offset window".to_string(),
        ));
    }

    let mono_i64 = i64::try_from(mono_k).map_err(|_| {
        AdductomeError::InvalidParameter("monoisotopic offset exceeds i64 range".to_string())
    })?;

    let mut peaks = Vec::new();
    for (i, &(p, w_dm)) in dist.bins.iter().enumerate() {
        let k = dist.origin.checked_add(i).ok_or_else(|| {
            AdductomeError::InvalidParameter("isotope bin index overflow".to_string())
        })?;
        if k > max_k {
            break;
        }
        if !p.is_finite() || p <= 0.0 {
            continue;
        }
        let rel = (p / max_prob) * 100.0;
        if !rel.is_finite() {
            continue;
        }
        let is_mono_bin = k == mono_k;
        if rel < MIN_ISOTOPE_RELATIVE_INTENSITY && !is_mono_bin {
            continue;
        }
        let delta_mass = w_dm / p;
        let mz = (lightest_ion_mass + delta_mass) / z_div;
        if !mz.is_finite() || mz <= 0.0 {
            continue;
        }
        let k_i64 = i64::try_from(k).map_err(|_| {
            AdductomeError::InvalidParameter("isotope bin index exceeds i64 range".to_string())
        })?;
        let offset_i64 = k_i64 - mono_i64;
        let nominal_offset = i16::try_from(offset_i64).map_err(|_| {
            AdductomeError::InvalidParameter(format!(
                "isotopologue nominal offset {offset_i64} exceeds i16 range"
            ))
        })?;
        peaks.push(TheoreticalIsotopePeak {
            nominal_offset,
            mz,
            relative_intensity: rel,
            probability: p,
        });
    }

    if peaks.is_empty() {
        return Err(AdductomeError::InvalidParameter(
            "simulated isotope envelope produced no valid peaks".to_string(),
        ));
    }

    // Ensure the strongest peak is normalized to exactly 100.0.
    if let Some(best) = peaks
        .iter_mut()
        .max_by(|a, b| a.relative_intensity.total_cmp(&b.relative_intensity))
    {
        best.relative_intensity = 100.0;
    }

    Ok(peaks)
}

#[derive(Debug, Clone)]
struct ShiftedDist {
    origin: usize,
    bins: Vec<(f64, f64)>,
}

fn convolve_pair(a: &ShiftedDist, b: &ShiftedDist) -> Result<ShiftedDist, AdductomeError> {
    if a.bins.is_empty() || b.bins.is_empty() {
        return Err(AdductomeError::InvalidParameter(
            "empty isotope distribution during convolution".to_string(),
        ));
    }
    let origin = a.origin.checked_add(b.origin).ok_or_else(|| {
        AdductomeError::InvalidParameter("isotope bin origin overflow".to_string())
    })?;
    let raw_len = a
        .bins
        .len()
        .checked_add(b.bins.len())
        .and_then(|n| n.checked_sub(1))
        .ok_or_else(|| {
            AdductomeError::InvalidParameter("isotope convolution length overflow".to_string())
        })?;

    let mut raw = vec![(0.0_f64, 0.0_f64); raw_len];
    for (i, &(pa, wa)) in a.bins.iter().enumerate() {
        if pa == 0.0 {
            continue;
        }
        for (j, &(pb, wb)) in b.bins.iter().enumerate() {
            if pb == 0.0 {
                continue;
            }
            let k = i + j;
            raw[k].0 += pa * pb;
            raw[k].1 += wa * pb + pa * wb;
        }
    }

    let peak_p = raw
        .iter()
        .map(|&(p, _)| p)
        .filter(|p| p.is_finite() && *p > 0.0)
        .fold(0.0_f64, f64::max);
    if peak_p <= 0.0 || !peak_p.is_finite() {
        return Err(AdductomeError::InvalidParameter(
            "isotope convolution underflowed to zero probability".to_string(),
        ));
    }

    let threshold = if raw_len > MAX_CONVOLUTION_WINDOW {
        peak_p * CONVOLUTION_PRUNE_REL_EPS
    } else {
        0.0
    };
    let first = raw.iter().position(|&(p, _)| p > threshold).unwrap_or(0);
    let last = raw
        .iter()
        .rposition(|&(p, _)| p > threshold)
        .unwrap_or(first);
    let trimmed_len = last - first + 1;
    if trimmed_len > MAX_CONVOLUTION_WINDOW {
        return Err(AdductomeError::InvalidParameter(format!(
            "isotope distribution width ({trimmed_len} bins) exceeds maximum window ({MAX_CONVOLUTION_WINDOW})"
        )));
    }

    let new_origin = origin.checked_add(first).ok_or_else(|| {
        AdductomeError::InvalidParameter("isotope bin origin overflow".to_string())
    })?;
    Ok(ShiftedDist {
        origin: new_origin,
        bins: raw[first..=last].to_vec(),
    })
}

fn convolve_power(base: &ShiftedDist, mut exp: u32) -> Result<ShiftedDist, AdductomeError> {
    let mut result = ShiftedDist {
        origin: 0,
        bins: vec![(1.0, 0.0)],
    };
    let mut cur = base.clone();
    while exp > 0 {
        if exp & 1 == 1 {
            result = convolve_pair(&result, &cur)?;
        }
        exp >>= 1;
        if exp > 0 {
            cur = convolve_pair(&cur, &cur)?;
        }
    }
    Ok(result)
}

// ============================================================================
// 2. Biological Nucleophile Site Library
// ============================================================================

/// High-level biological class of a nucleophilic adduct target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NucleophileClass {
    /// Protein side-chain, N-terminal, or peptide/tripeptide thiol/amine/hydroxyl site.
    #[serde(alias = "ProteinPeptide")]
    ProteinPeptide,
    /// Intact 2'-deoxyribonucleoside (`dG`, `dA`, `dC`, `dT`).
    #[serde(alias = "DnaNucleoside")]
    DnaNucleoside,
    /// Depurinated DNA nucleobase (e.g. `N7-R-Gua` released after glycosidic bond cleavage).
    #[serde(alias = "DnaDepurinatedBase")]
    DnaDepurinatedBase,
    /// Intact ribonucleoside (`rG`, `rA`, `rC`).
    #[serde(alias = "RnaNucleoside")]
    RnaNucleoside,
    /// User-defined biological or synthetic nucleophile.
    #[serde(alias = "Custom")]
    Custom,
}

/// Built-in biological nucleophile modification sites across proteins, peptides, DNA, and RNA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NucleophileSite {
    /// Cysteine thiol (`Cys-SH`, free L-cysteine `C3H7NO2S`).
    CysSh,
    /// Reduced glutathione tripeptide thiol (`GSH`, `C10H17N3O6S`).
    Glutathione,
    /// Lysine epsilon-amine (`Lys-epsilon-NH2`, `C6H14N2O2`).
    LysNh2,
    /// Histidine imidazole nitrogen (`His-Ntau/Npi`, `C6H9N3O2`).
    HisN,
    /// Arginine guanidinium group (`Arg-guanidino`, `C6H14N4O2`).
    ArgGuanidino,
    /// Protein N-terminal alpha-amine (modeled as Hb N-terminal Valine `C5H11NO2`).
    NTermNh2,
    /// Tyrosine phenolic hydroxyl (`Tyr-OH`, `C9H11NO3`).
    TyrOh,
    /// Serine side-chain hydroxyl (`Ser-OH`, `C3H7NO3`).
    SerOh,
    /// 2'-Deoxyguanosine exocyclic `N2` amine (`dG_N2`, intact `C10H13N5O4`).
    DgN2,
    /// 2'-Deoxyguanosine imidazole `N7` (`dG_N7`, intact `C10H13N5O4`).
    DgN7,
    /// Depurinated guanine `N7` variant (`Gua_N7`, base `C5H5N5O` after glycosidic cleavage).
    DgN7Depurinated,
    /// 2'-Deoxyguanosine `O6` carbonyl oxygen (`dG_O6`, intact `C10H13N5O4`).
    DgO6,
    /// 2'-Deoxyadenosine exocyclic `N6` amine (`dA_N6`, intact `C10H13N5O3`).
    DaN6,
    /// 2'-Deoxycytidine exocyclic `N4` amine (`dC_N4`, intact `C9H13N3O4`).
    DcN4,
    /// Thymidine `O4` carbonyl oxygen (`dT_O4`, intact `C10H14N2O5`).
    DtO4,
    /// Guanosine `N7` ribonucleoside (`rG_N7`, intact `C10H13N5O5`).
    RgN7,
    /// Adenosine `N6` ribonucleoside (`rA_N6`, intact `C10H13N5O4`).
    RaN6,
    /// Cytidine `N4` ribonucleoside (`rC_N4`, intact `C9H13N3O5`).
    RcN4,
}

/// Curated preset record describing a built-in biological nucleophile site.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NucleophilePreset {
    /// Enum identifier for the site.
    pub site: NucleophileSite,
    /// Canonical short code (e.g. `"CysSh"`, `"dG_N2"`, `"dG_N7_depurinated"`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Biological nucleophile class.
    pub class: NucleophileClass,
    /// Canonical Hill formula string.
    pub formula_str: String,
    /// Parsed exact elemental formula.
    pub formula: ElementalFormula,
    /// Optional isomeric SMILES.
    pub smiles: Option<String>,
    /// Signature neutral losses in Daltons associated with this nucleophile class.
    pub diagnostic_neutral_losses_da: Vec<f64>,
    /// Optional unmodified diagnostic protonated base / precursor ion `m/z`.
    pub diagnostic_base_ion_mz: Option<f64>,
    /// Short scientific description.
    pub description: String,
}

/// User-defined biological or synthetic nucleophile target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomNucleophile {
    /// Human-readable nucleophile name.
    pub name: String,
    /// Exact elemental composition.
    pub formula: ElementalFormula,
    /// Optional SMILES string.
    pub smiles: Option<String>,
    /// Biological class for diagnostic rule synthesis.
    pub class: NucleophileClass,
    /// Optional custom MS/MS diagnostic neutral losses in Daltons.
    pub diagnostic_neutral_losses_da: Vec<f64>,
    /// Optional custom MS/MS diagnostic product ion `m/z` values.
    pub diagnostic_product_ions_mz: Vec<f64>,
}

/// Input selector allowing either a built-in [`NucleophileSite`] or a [`CustomNucleophile`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum NucleophileInput {
    /// One of the curated biological nucleophile presets.
    Builtin(NucleophileSite),
    /// A custom user-specified nucleophile.
    Custom(CustomNucleophile),
}

impl From<NucleophileSite> for NucleophileInput {
    fn from(site: NucleophileSite) -> Self {
        Self::Builtin(site)
    }
}

impl From<CustomNucleophile> for NucleophileInput {
    fn from(custom: CustomNucleophile) -> Self {
        Self::Custom(custom)
    }
}

struct RawNucleophileDef {
    site: NucleophileSite,
    id: &'static str,
    name: &'static str,
    aliases: &'static [&'static str],
    class: NucleophileClass,
    formula: &'static str,
    smiles: &'static str,
    neutral_losses: &'static [f64],
    base_ion_mz: Option<f64>,
    description: &'static str,
}

const BUILTIN_NUCLEOPHILE_DEFS: &[RawNucleophileDef] = &[
    // --- Protein / Peptide sites (8) ---
    RawNucleophileDef {
        site: NucleophileSite::CysSh,
        id: "CysSh",
        name: "Cys-SH (L-Cysteine)",
        aliases: &["cys", "cysteine", "cys-sh", "cyssh", "thiol"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C3H7NO2S",
        smiles: "N[C@@H](CS)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "Free L-cysteine thiol model for protein/peptide Cys-SH covalent adducts.",
    },
    RawNucleophileDef {
        site: NucleophileSite::Glutathione,
        id: "Glutathione",
        name: "Glutathione (GSH)",
        aliases: &["gsh", "glutathione", "gamma-glu-cys-gly"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C10H17N3O6S",
        smiles: "N[C@@H](CCC(=O)N[C@@H](CS)C(=O)NCC(=O)O)C(=O)O",
        neutral_losses: &[GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA, GSH_GLYCINE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(GSH_PROTONATED_MZ),
        description: "Reduced tripeptide glutathione (GSH) with hallmark -129.0426 Da pyroglutamate loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::LysNh2,
        id: "LysNh2",
        name: "Lys-epsilon-NH2 (L-Lysine)",
        aliases: &["lys", "lysine", "lys-nh2", "lysnh2", "lys-epsilon-nh2"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C6H14N2O2",
        smiles: "NCCCC[C@H](N)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "L-Lysine side-chain epsilon-amine target for Schiff bases, Michael adducts, and acylation.",
    },
    RawNucleophileDef {
        site: NucleophileSite::HisN,
        id: "HisN",
        name: "His-Ntau/Npi (L-Histidine)",
        aliases: &["his", "histidine", "his-n", "hisn", "his-ntau", "his-npi"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C6H9N3O2",
        smiles: "N[C@@H](Cc1c[nH]cn1)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "L-Histidine imidazole nitrogen target for 4-HNE, acrolein, and epoxide adducts.",
    },
    RawNucleophileDef {
        site: NucleophileSite::ArgGuanidino,
        id: "ArgGuanidino",
        name: "Arg-Guanidino (L-Arginine)",
        aliases: &["arg", "arginine", "arg-guanidino", "argguanidino"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C6H14N4O2",
        smiles: "N=C(N)NCCC[C@H](N)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "L-Arginine guanidinium target for glyoxal and methylglyoxal hydroimidazolones.",
    },
    RawNucleophileDef {
        site: NucleophileSite::NTermNh2,
        id: "NTermNh2",
        name: "N-Term-NH2 (Hb Valine Model)",
        aliases: &["nterm", "n-term", "ntermnh2", "n-term-nh2", "hb-val", "valine"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C5H11NO2",
        smiles: "CC(C)[C@H](N)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "N-terminal alpha-amine modeled as hemoglobin N-terminal L-valine (C5H11NO2).",
    },
    RawNucleophileDef {
        site: NucleophileSite::TyrOh,
        id: "TyrOh",
        name: "Tyr-OH (L-Tyrosine)",
        aliases: &["tyr", "tyrosine", "tyr-oh", "tyroh"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C9H11NO3",
        smiles: "N[C@@H](Cc1ccc(O)cc1)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "L-Tyrosine phenolic hydroxyl target for reactive esters, quinones, and acylators.",
    },
    RawNucleophileDef {
        site: NucleophileSite::SerOh,
        id: "SerOh",
        name: "Ser-OH (L-Serine)",
        aliases: &["ser", "serine", "ser-oh", "seroh"],
        class: NucleophileClass::ProteinPeptide,
        formula: "C3H7NO3",
        smiles: "N[C@@H](CO)C(=O)O",
        neutral_losses: &[FORMIC_ACID_NEUTRAL_LOSS_DA],
        base_ion_mz: None,
        description: "L-Serine side-chain hydroxyl target for esterification and active-site covalent probes.",
    },
    // --- DNA / RNA Nucleoside & Base sites (9 core sites + depurinating Gua_N7 variant) ---
    RawNucleophileDef {
        site: NucleophileSite::DgN2,
        id: "dG_N2",
        name: "2'-Deoxyguanosine (dG-N2)",
        aliases: &["dg_n2", "dg-n2", "dgn2", "n2-dg"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C10H13N5O4",
        smiles: "Nc1nc2c(ncn2[C@H]2C[C@H](O)[C@@H](CO)O2)c(=O)[nH]1",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(GUA_PROTONATED_MZ),
        description: "Intact 2'-deoxyguanosine exocyclic N2 site; hallmark -116.0473 Da deoxyribose loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DgN7,
        id: "dG_N7",
        name: "2'-Deoxyguanosine (dG-N7 intact)",
        aliases: &["dg_n7", "dg-n7", "dgn7", "n7-dg", "dg"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C10H13N5O4",
        smiles: "Nc1nc2c(ncn2[C@H]2C[C@H](O)[C@@H](CO)O2)c(=O)[nH]1",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(GUA_PROTONATED_MZ),
        description: "Intact 2'-deoxyguanosine N7 site; hallmark -116.0473 Da deoxyribose loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DgN7Depurinated,
        id: "dG_N7_depurinated",
        name: "Guanine (Gua-N7 depurinated)",
        aliases: &[
            "gua_n7",
            "gua-n7",
            "n7-gua",
            "dg_n7_depurinated",
            "dg-n7-depurinated",
            "guanine",
            "gua",
        ],
        class: NucleophileClass::DnaDepurinatedBase,
        formula: "C5H5N5O",
        smiles: "Nc1nc2[nH]cnc2c(=O)[nH]1",
        neutral_losses: &[],
        base_ion_mz: Some(GUA_PROTONATED_MZ),
        description: "Depurinated guanine N7 adduct base released after N7-alkylation glycosidic cleavage.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DgO6,
        id: "dG_O6",
        name: "2'-Deoxyguanosine (dG-O6)",
        aliases: &["dg_o6", "dg-o6", "dgo6", "o6-dg"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C10H13N5O4",
        smiles: "Nc1nc2c(ncn2[C@H]2C[C@H](O)[C@@H](CO)O2)c(=O)[nH]1",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(GUA_PROTONATED_MZ),
        description: "Intact 2'-deoxyguanosine O6 mutagenic alkylation site; -116.0473 Da loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DaN6,
        id: "dA_N6",
        name: "2'-Deoxyadenosine (dA-N6)",
        aliases: &["da_n6", "da-n6", "dan6", "n6-da", "da"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C10H13N5O3",
        smiles: "Nc1ncnc2c1ncn2[C@H]1C[C@H](O)[C@@H](CO)O1",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(ADE_PROTONATED_MZ),
        description: "Intact 2'-deoxyadenosine exocyclic N6 site; -116.0473 Da loss and m/z 136.0618 [Ade+H]+.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DcN4,
        id: "dC_N4",
        name: "2'-Deoxycytidine (dC-N4)",
        aliases: &["dc_n4", "dc-n4", "dcn4", "n4-dc", "dc"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C9H13N3O4",
        smiles: "Nc1ccn([C@H]2C[C@H](O)[C@@H](CO)O2)c(=O)n1",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(CYT_PROTONATED_MZ),
        description: "Intact 2'-deoxycytidine exocyclic N4 site; -116.0473 Da loss and m/z 112.0505 [Cyt+H]+.",
    },
    RawNucleophileDef {
        site: NucleophileSite::DtO4,
        id: "dT_O4",
        name: "Thymidine (dT-O4)",
        aliases: &["dt_o4", "dt-o4", "dto4", "o4-dt", "dt", "thymidine"],
        class: NucleophileClass::DnaNucleoside,
        formula: "C10H14N2O5",
        smiles: "Cc1cn([C@H]2C[C@H](O)[C@@H](CO)O2)c(=O)[nH]c1=O",
        neutral_losses: &[DEOXYRIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(THY_PROTONATED_MZ),
        description: "Intact thymidine O4 site; -116.0473 Da loss and m/z 127.0502 [Thy+H]+.",
    },
    RawNucleophileDef {
        site: NucleophileSite::RgN7,
        id: "rG_N7",
        name: "Guanosine (rG-N7)",
        aliases: &["rg_n7", "rg-n7", "rgn7", "n7-rg", "rg", "guanosine"],
        class: NucleophileClass::RnaNucleoside,
        formula: "C10H13N5O5",
        smiles: "Nc1nc2c(ncn2[C@@H]2O[C@H](CO)[C@@H](O)[C@H]2O)c(=O)[nH]1",
        neutral_losses: &[RIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(GUA_PROTONATED_MZ),
        description: "Intact RNA guanosine N7 site; hallmark -132.0423 Da ribose loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::RaN6,
        id: "rA_N6",
        name: "Adenosine (rA-N6)",
        aliases: &["ra_n6", "ra-n6", "ran6", "n6-ra", "ra", "adenosine"],
        class: NucleophileClass::RnaNucleoside,
        formula: "C10H13N5O4",
        smiles: "Nc1ncnc2c1ncn2[C@@H]1O[C@H](CO)[C@@H](O)[C@H]1O",
        neutral_losses: &[RIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(ADE_PROTONATED_MZ),
        description: "Intact RNA adenosine N6 site; hallmark -132.0423 Da ribose loss.",
    },
    RawNucleophileDef {
        site: NucleophileSite::RcN4,
        id: "rC_N4",
        name: "Cytidine (rC-N4)",
        aliases: &["rc_n4", "rc-n4", "rcn4", "n4-rc", "rc", "cytidine"],
        class: NucleophileClass::RnaNucleoside,
        formula: "C9H13N3O5",
        smiles: "Nc1ccn([C@@H]2O[C@H](CO)[C@@H](O)[C@H]2O)c(=O)n1",
        neutral_losses: &[RIBOSE_NEUTRAL_LOSS_DA],
        base_ion_mz: Some(CYT_PROTONATED_MZ),
        description: "Intact RNA cytidine N4 site; hallmark -132.0423 Da ribose loss.",
    },
];

fn build_nucleophile_preset(def: &RawNucleophileDef) -> NucleophilePreset {
    let formula = parse_formula(def.formula).expect("builtin nucleophile formula must be valid");
    NucleophilePreset {
        site: def.site,
        id: def.id.to_string(),
        name: def.name.to_string(),
        class: def.class,
        formula_str: format_formula_hill(&formula),
        formula,
        smiles: Some(def.smiles.to_string()),
        diagnostic_neutral_losses_da: def.neutral_losses.to_vec(),
        diagnostic_base_ion_mz: def.base_ion_mz,
        description: def.description.to_string(),
    }
}

/// Return all built-in curated biological nucleophile presets (8 protein/peptide + 10 DNA/RNA
/// including both intact `dG_N7` and depurinating `Gua_N7` variants).
#[must_use]
pub fn builtin_nucleophiles() -> Vec<NucleophilePreset> {
    BUILTIN_NUCLEOPHILE_DEFS
        .iter()
        .map(build_nucleophile_preset)
        .collect()
}

/// Look up a built-in nucleophile preset by [`NucleophileSite`] enum variant.
#[must_use]
pub fn nucleophile_preset(site: NucleophileSite) -> NucleophilePreset {
    let def = BUILTIN_NUCLEOPHILE_DEFS
        .iter()
        .find(|d| d.site == site)
        .expect("every NucleophileSite variant must exist in BUILTIN_NUCLEOPHILE_DEFS");
    build_nucleophile_preset(def)
}

/// Look up a built-in nucleophile preset by canonical ID, display name, or alias
/// (case-insensitive, ignoring hyphens, underscores, spaces, and parentheses).
#[must_use]
pub fn lookup_nucleophile(query: &str) -> Option<NucleophilePreset> {
    let key = normalize_lookup_key(query);
    if key.is_empty() {
        return None;
    }
    for def in BUILTIN_NUCLEOPHILE_DEFS {
        if normalize_lookup_key(def.id) == key
            || normalize_lookup_key(def.name) == key
            || def.aliases.iter().any(|a| normalize_lookup_key(a) == key)
        {
            return Some(build_nucleophile_preset(def));
        }
    }
    None
}

// ============================================================================
// 3. Reactive Electrophile, Xenobiotic & Microplastic/Polymer-Additive Library
// ============================================================================

/// Covalent reaction mechanism determining exact stoichiometric gain/loss between nucleophile
/// and electrophile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdductMechanism {
    /// 1,4-conjugate (Michael) addition: net stoichiometric loss = `0`.
    #[serde(alias = "MichaelAddition")]
    MichaelAddition,
    /// Nucleophilic epoxide ring opening: net stoichiometric loss = `0`.
    #[serde(alias = "EpoxideRingOpening")]
    EpoxideRingOpening,
    /// Imine / Schiff base condensation: net stoichiometric loss = `-H2O`.
    #[serde(alias = "SchiffBaseImine", alias = "schiff_base")]
    SchiffBaseImine,
    /// Acylation or esterification / transesterification with neutral leaving group (e.g. `"H2O"`, `"HCl"`, `"C2H6O2"`, or `""`).
    #[serde(alias = "AcylationEsterification", alias = "acylation")]
    AcylationEsterification {
        /// Leaving-group chemical formula lost per addition (empty string for ring-opening lactam acylation).
        leaving_group: String,
    },
    /// SN2 nucleophilic substitution / alkylation (e.g. `"HCl"`, `"HI"`, `"HBr"`, or `""` for aziridines/epoxides).
    #[serde(alias = "Sn2Alkylation")]
    Sn2Alkylation {
        /// Leaving-group chemical formula lost per alkylation step.
        leaving_group: String,
    },
    /// Bifunctional crosslinking or metal coordination with configurable bridging loss (e.g. `"H2"`, `"H2O"`, `"H4O2"`, `"H2Cl2"`, or `""`).
    #[serde(alias = "Crosslink")]
    Crosslink {
        /// Formula lost during crosslinking or coordination (empty string for zero net loss).
        bridging_loss: String,
    },
}

impl AdductMechanism {
    /// Parse the neutral formula lost per stoichiometric reaction event (empty formula for `+0`).
    ///
    /// # Errors
    /// Returns [`AdductomeError::InvalidFormula`] if a configured leaving or bridging group is
    /// syntactically invalid.
    pub fn loss_formula(&self) -> Result<ElementalFormula, AdductomeError> {
        let raw = match self {
            Self::MichaelAddition | Self::EpoxideRingOpening => "",
            Self::SchiffBaseImine => "H2O",
            Self::AcylationEsterification { leaving_group } => leaving_group.as_str(),
            Self::Sn2Alkylation { leaving_group } => leaving_group.as_str(),
            Self::Crosslink { bridging_loss } => bridging_loss.as_str(),
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(ElementalFormula::new());
        }
        parse_formula(trimmed)
    }

    /// Deterministic lowercase slug identifying this mechanism and its canonical Hill loss formula.
    #[must_use]
    pub fn canonical_slug(&self) -> String {
        let loss_slug = |raw: &str| -> String {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            parse_formula(trimmed)
                .map(|f| normalize_lookup_key(&format_formula_hill(&f)))
                .unwrap_or_else(|_| normalize_lookup_key(trimmed))
        };
        match self {
            Self::MichaelAddition => "michael_addition".to_string(),
            Self::EpoxideRingOpening => "epoxide_ring_opening".to_string(),
            Self::SchiffBaseImine => "schiff_base".to_string(),
            Self::AcylationEsterification { leaving_group } => {
                let s = loss_slug(leaving_group);
                if s.is_empty() {
                    "acylation".to_string()
                } else {
                    format!("acylation_minus_{s}")
                }
            }
            Self::Sn2Alkylation { leaving_group } => {
                let s = loss_slug(leaving_group);
                if s.is_empty() {
                    "sn2_alkylation".to_string()
                } else {
                    format!("sn2_minus_{s}")
                }
            }
            Self::Crosslink { bridging_loss } => {
                let s = loss_slug(bridging_loss);
                if s.is_empty() {
                    "crosslink".to_string()
                } else {
                    format!("crosslink_minus_{s}")
                }
            }
        }
    }

    /// Short plain-English label for this mechanism.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::MichaelAddition => "Michael addition (+0)".to_string(),
            Self::EpoxideRingOpening => "Epoxide ring opening (+0)".to_string(),
            Self::SchiffBaseImine => "Schiff base / imine (-H2O)".to_string(),
            Self::AcylationEsterification { leaving_group } if leaving_group.trim().is_empty() => {
                "Ring-opening acylation (+0)".to_string()
            }
            Self::AcylationEsterification { leaving_group } => {
                format!("Acylation / esterification (-{})", leaving_group.trim())
            }
            Self::Sn2Alkylation { leaving_group } if leaving_group.trim().is_empty() => {
                "SN2 ring-opening alkylation (+0)".to_string()
            }
            Self::Sn2Alkylation { leaving_group } => {
                format!("SN2 alkylation (-{})", leaving_group.trim())
            }
            Self::Crosslink { bridging_loss } if bridging_loss.trim().is_empty() => {
                "Crosslink / coordination (+0)".to_string()
            }
            Self::Crosslink { bridging_loss } => {
                format!("Crosslink (-{})", bridging_loss.trim())
            }
        }
    }
}

/// Curated source domain category of an electrophile or xenobiotic reactant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElectrophileCategory {
    /// Endogenous oxidative stress and lipid peroxidation aldehydes / dicarbonyls.
    #[serde(alias = "OxidativeLipidPeroxidation", alias = "oxidative_stress")]
    OxidativeLipidPeroxidation,
    /// Microplastic monomers, epoxy/PET/PVC/Nylon-6 additives, and phthalate plasticizers.
    #[serde(alias = "MicroplasticPolymerAdditive", alias = "microplastics_additives")]
    MicroplasticPolymerAdditive,
    /// Environmental carcinogens, clinical alkylators/platinating agents, and proteomics probes.
    #[serde(alias = "EnvironmentalClinicalProbe", alias = "probes_crosslinkers")]
    EnvironmentalClinicalProbe,
    /// User-defined reactive electrophile.
    #[serde(alias = "Custom")]
    Custom,
}

/// Curated reactive electrophile preset entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElectrophilePreset {
    /// Canonical lowercase slug identifier (e.g. `"acrolein"`, `"styrene-oxide"`, `"badge"`).
    pub id: String,
    /// Human-readable compound name.
    pub name: String,
    /// Chemical source category.
    pub category: ElectrophileCategory,
    /// Canonical Hill formula string of the reactive electrophile.
    pub formula_str: String,
    /// Parsed exact elemental formula.
    pub formula: ElementalFormula,
    /// Exact monoisotopic neutral mass of the free electrophile in Daltons.
    pub monoisotopic_mass: f64,
    /// Optional isomeric SMILES.
    pub smiles: Option<String>,
    /// Default covalent adduct reaction mechanism.
    pub default_mechanism: AdductMechanism,
    /// Exact net mass delta (`electrophile - leaving_group`) in Daltons under `default_mechanism`.
    pub default_delta_mass_da: f64,
    /// Short scientific context note.
    pub description: String,
}

/// User-defined reactive electrophile specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomElectrophile {
    /// Human-readable compound name.
    pub name: String,
    /// Exact elemental formula of the electrophile reagent.
    pub formula: ElementalFormula,
    /// Optional SMILES string.
    pub smiles: Option<String>,
    /// Category tag (defaults to [`ElectrophileCategory::Custom`]).
    pub category: ElectrophileCategory,
    /// Default covalent adduct mechanism.
    pub default_mechanism: AdductMechanism,
}

/// Input selector allowing either a built-in electrophile slug/name or a [`CustomElectrophile`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ElectrophileInput {
    /// Built-in preset identifier or alias (resolved via [`lookup_electrophile`]).
    Builtin(String),
    /// User-defined reactive electrophile.
    Custom(CustomElectrophile),
}

impl From<&str> for ElectrophileInput {
    fn from(s: &str) -> Self {
        Self::Builtin(s.to_string())
    }
}

impl From<String> for ElectrophileInput {
    fn from(s: String) -> Self {
        Self::Builtin(s)
    }
}

impl From<CustomElectrophile> for ElectrophileInput {
    fn from(c: CustomElectrophile) -> Self {
        Self::Custom(c)
    }
}

enum RawMechanism {
    Michael,
    Epoxide,
    SchiffBase,
    Acylation(&'static str),
    Sn2(&'static str),
    Crosslink(&'static str),
}

impl RawMechanism {
    fn to_mechanism(&self) -> AdductMechanism {
        match self {
            Self::Michael => AdductMechanism::MichaelAddition,
            Self::Epoxide => AdductMechanism::EpoxideRingOpening,
            Self::SchiffBase => AdductMechanism::SchiffBaseImine,
            Self::Acylation(lg) => AdductMechanism::AcylationEsterification {
                leaving_group: (*lg).to_string(),
            },
            Self::Sn2(lg) => AdductMechanism::Sn2Alkylation {
                leaving_group: (*lg).to_string(),
            },
            Self::Crosslink(loss) => AdductMechanism::Crosslink {
                bridging_loss: (*loss).to_string(),
            },
        }
    }
}

struct RawElectrophileDef {
    id: &'static str,
    name: &'static str,
    aliases: &'static [&'static str],
    category: ElectrophileCategory,
    formula: &'static str,
    smiles: &'static str,
    mechanism: RawMechanism,
    description: &'static str,
}

const BUILTIN_ELECTROPHILE_DEFS: &[RawElectrophileDef] = &[
    // --- Oxidative / Endogenous Lipid Peroxidation (8) ---
    RawElectrophileDef {
        id: "acrolein",
        name: "Acrolein",
        aliases: &["acrolein", "2-propenal", "propenal"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C3H4O",
        smiles: "C=CC=O",
        mechanism: RawMechanism::Michael,
        description: "Endogenous lipid peroxidation and combustion alpha,beta-unsaturated aldehyde (1,N2-propano-dG and Cys/GSH Michael adducts).",
    },
    RawElectrophileDef {
        id: "4-hne",
        name: "4-HNE (4-Hydroxynonenal)",
        aliases: &["4-hne", "4hne", "hne", "4-hydroxynonenal", "4-hydroxy-2-nonenal"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C9H16O2",
        smiles: "CCCCCC(O)/C=C/C=O",
        mechanism: RawMechanism::Michael,
        description: "Major omega-6 PUFA lipid peroxidation aldehyde forming Cys, His, Lys, GSH, and dG Michael adducts.",
    },
    RawElectrophileDef {
        id: "mda",
        name: "MDA (Malondialdehyde)",
        aliases: &["mda", "malondialdehyde", "malonaldehyde"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C3H4O2",
        smiles: "O=CCC=O",
        mechanism: RawMechanism::SchiffBase,
        description: "Lipid peroxidation dialdehyde forming Schiff base (-H2O) enamine adducts on Lys and DNA.",
    },
    RawElectrophileDef {
        id: "glyoxal",
        name: "Glyoxal",
        aliases: &["glyoxal", "ethanedial", "go"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C2H2O2",
        smiles: "O=CC=O",
        mechanism: RawMechanism::SchiffBase,
        description: "Endogenous alpha-oxoaldehyde driving glycation and hydroimidazolone (G-H1) formation (-H2O).",
    },
    RawElectrophileDef {
        id: "methylglyoxal",
        name: "Methylglyoxal",
        aliases: &["methylglyoxal", "mgo", "2-oxopropanal", "pyruvaldehyde"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C3H4O2",
        smiles: "CC(=O)C=O",
        mechanism: RawMechanism::SchiffBase,
        description: "Glycolytic dicarbonyl forming MG-H1 arginine hydroimidazolone and carboxyethyl-dG adducts (-H2O).",
    },
    RawElectrophileDef {
        id: "formaldehyde",
        name: "Formaldehyde",
        aliases: &["formaldehyde", "methanal", "fa"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "CH2O",
        smiles: "C=O",
        mechanism: RawMechanism::SchiffBase,
        description: "Endogenous one-carbon aldehyde forming imine (-H2O, +12.0000 Da) or hydroxymethyl (+30.0106 Da) adducts.",
    },
    RawElectrophileDef {
        id: "acetaldehyde",
        name: "Acetaldehyde",
        aliases: &["acetaldehyde", "ethanal"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C2H4O",
        smiles: "CC=O",
        mechanism: RawMechanism::SchiffBase,
        description: "Ethanol metabolite forming N2-ethylidene-dG and lysine Schiff base adducts (-H2O).",
    },
    RawElectrophileDef {
        id: "crotonaldehyde",
        name: "Crotonaldehyde",
        aliases: &["crotonaldehyde", "2-butenal", "butenal"],
        category: ElectrophileCategory::OxidativeLipidPeroxidation,
        formula: "C4H6O",
        smiles: "C/C=C/C=O",
        mechanism: RawMechanism::Michael,
        description: "Alpha,beta-unsaturated aldehyde forming propano-dG and thiol Michael adducts (+70.0419 Da).",
    },
    // --- Microplastics, Monomers & Polymer Additives (12) ---
    RawElectrophileDef {
        id: "styrene-oxide",
        name: "Styrene oxide",
        aliases: &["styrene oxide", "styrene-oxide", "styrene-7,8-oxide", "so", "polystyrene"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C8H8O",
        smiles: "c1ccc(C2CO2)cc1",
        mechanism: RawMechanism::Epoxide,
        description: "Reactive epoxide metabolite of polystyrene monomer styrene; forms dG-N7, GSH, and Hb-Val adducts.",
    },
    RawElectrophileDef {
        id: "badge",
        name: "BADGE (Bisphenol A diglycidyl ether)",
        aliases: &["badge", "bisphenol a diglycidyl ether", "bpa diglycidyl ether"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C21H24O4",
        smiles: "CC(C)(c1ccc(OCC2CO2)cc1)c1ccc(OCC2CO2)cc1",
        mechanism: RawMechanism::Epoxide,
        description: "Epoxy resin and food-contact coating diepoxide monomer forming covalent thiol and DNA adducts.",
    },
    RawElectrophileDef {
        id: "bpa-o-quinone",
        name: "BPA-o-quinone",
        aliases: &["bpa-o-quinone", "bpa-3,4-quinone", "bisphenol a quinone", "bpa quinone"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C15H14O3",
        smiles: "CC(C)(c1ccc(O)cc1)C1=CC(=O)C(=O)C=C1",
        mechanism: RawMechanism::Michael,
        description: "Oxidized ortho-quinone metabolite of polycarbonate monomer bisphenol A (Michael acceptor).",
    },
    RawElectrophileDef {
        id: "bhet",
        name: "BHET (Bis(2-hydroxyethyl) terephthalate)",
        aliases: &[
            "bhet",
            "bhet_pet",
            "bis(2-hydroxyethyl) terephthalate",
            "pet monomer",
        ],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C12H14O6",
        smiles: "OCCOC(=O)c1ccc(C(=O)OCCO)cc1",
        mechanism: RawMechanism::Acylation("C2H6O2"),
        description: "PET microplastic depolymerization monomer reacting via transesterification/aminolysis (-ethylene glycol).",
    },
    RawElectrophileDef {
        id: "terephthalic-acid",
        name: "Terephthalic acid",
        aliases: &["terephthalic acid", "terephthalic-acid", "tpa", "pet acid"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C8H6O4",
        smiles: "O=C(O)c1ccc(C(=O)O)cc1",
        mechanism: RawMechanism::Acylation("H2O"),
        description: "PET polymer aromatic dicarboxylic acid monomer forming acyl/ester conjugates (-H2O).",
    },
    RawElectrophileDef {
        id: "mehp",
        name: "MEHP (Mono(2-ethylhexyl) phthalate)",
        aliases: &["mehp", "mono(2-ethylhexyl) phthalate", "dehp monoester"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C16H22O4",
        smiles: "CCCCC(CC)COC(=O)c1ccccc1C(=O)O",
        mechanism: RawMechanism::Acylation("H2O"),
        description: "Primary bioactive monoester metabolite of PVC plasticizer DEHP (-H2O acylation).",
    },
    RawElectrophileDef {
        id: "dbp",
        name: "DBP (Dibutyl phthalate)",
        aliases: &["dbp", "dibutyl phthalate", "di-n-butyl phthalate"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C16H22O4",
        smiles: "CCCCOC(=O)c1ccccc1C(=O)OCCCC",
        mechanism: RawMechanism::Acylation("C4H10O"),
        description: "PVC and polymer phthalate diester plasticizer undergoing aminolysis (-1-butanol).",
    },
    RawElectrophileDef {
        id: "epsilon-caprolactam",
        name: "Epsilon-caprolactam",
        aliases: &[
            "epsilon-caprolactam",
            "caprolactam",
            "e-caprolactam",
            "nylon-6",
            "nylon 6",
        ],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C6H11NO",
        smiles: "O=C1CCCCCN1",
        mechanism: RawMechanism::Acylation(""),
        description: "Nylon-6 polyamide cyclic lactam monomer undergoing ring-opening acylation (+0).",
    },
    RawElectrophileDef {
        id: "acrylamide",
        name: "Acrylamide",
        aliases: &["acrylamide", "2-propenamide", "aa"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C3H5NO",
        smiles: "C=CC(=O)N",
        mechanism: RawMechanism::Michael,
        description: "Polyacrylamide monomer and thermal food toxicant forming propionamide Michael adducts (+71.0371 Da).",
    },
    RawElectrophileDef {
        id: "vinyl-chloride-epoxide",
        name: "Vinyl chloride epoxide",
        aliases: &[
            "vinyl chloride epoxide",
            "vinyl-chloride-epoxide",
            "chloroethylene oxide",
            "ceo",
            "pvc epoxide",
        ],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C2H3ClO",
        smiles: "ClC1CO1",
        mechanism: RawMechanism::Sn2("HCl"),
        description: "PVC monomer CYP2E1 epoxide metabolite forming 2-oxoethyl adducts (-HCl, +42.0106 Da).",
    },
    RawElectrophileDef {
        id: "ethylene-oxide",
        name: "Ethylene oxide",
        aliases: &["ethylene oxide", "ethylene-oxide", "oxirane", "eo"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C2H4O",
        smiles: "C1CO1",
        mechanism: RawMechanism::Epoxide,
        description: "Polymer/glycol precursor and sterilant forming 2-hydroxyethyl adducts on dG-N7 and Hb-Val (+44.0262 Da).",
    },
    RawElectrophileDef {
        id: "propylene-oxide",
        name: "Propylene oxide",
        aliases: &["propylene oxide", "propylene-oxide", "methyloxirane", "po"],
        category: ElectrophileCategory::MicroplasticPolymerAdditive,
        formula: "C3H6O",
        smiles: "CC1CO1",
        mechanism: RawMechanism::Epoxide,
        description: "Polyurethane/polyether monomer forming 2-hydroxypropyl adducts on DNA and proteins (+58.0419 Da).",
    },
    // --- Environmental / Clinical / Proteomics Probes (6) ---
    RawElectrophileDef {
        id: "bpde",
        name: "BPDE (Benzo[a]pyrene diol epoxide)",
        aliases: &[
            "bpde",
            "benzo[a]pyrene diol epoxide",
            "benzo(a)pyrene diol epoxide",
            "anti-bpde",
        ],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "C20H14O3",
        smiles: "O[C@@H]1[C@H](O)[C@H]2O[C@H]2c2c1cc1ccc3cccc4ccc2c1c34",
        mechanism: RawMechanism::Epoxide,
        description: "Ultimate carcinogenic PAH epoxide metabolite forming bulky dG-N2 DNA adducts (+302.0943 Da).",
    },
    RawElectrophileDef {
        id: "nem",
        name: "N-Ethylmaleimide (NEM)",
        aliases: &["nem", "n-ethylmaleimide", "ethylmaleimide"],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "C6H7NO2",
        smiles: "CCN1C(=O)C=CC1=O",
        mechanism: RawMechanism::Michael,
        description: "Proteomics thiol-alkylating maleimide probe adding +125.0477 Da to cysteine and GSH.",
    },
    RawElectrophileDef {
        id: "iam",
        name: "Iodoacetamide (IAM)",
        aliases: &["iam", "iodoacetamide", "carbamidomethyl", "cam"],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "C2H4INO",
        smiles: "NC(=O)CI",
        mechanism: RawMechanism::Sn2("HI"),
        description: "Proteomics cysteine carbamidomethylation reagent (-HI, exact +57.021464 Da).",
    },
    RawElectrophileDef {
        id: "4-vinylpyridine",
        name: "4-Vinylpyridine",
        aliases: &["4-vinylpyridine", "4vp", "vinylpyridine"],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "C7H7N",
        smiles: "C=Cc1ccncc1",
        mechanism: RawMechanism::Michael,
        description: "Proteomics S-pyridylethylation cysteine blocking reagent (+105.0578 Da).",
    },
    RawElectrophileDef {
        id: "cisplatin",
        name: "Cisplatin [Pt(NH3)2]",
        aliases: &[
            "cisplatin",
            "cisplatin [pt(nh3)2]",
            "pt(nh3)2",
            "pth6n2",
            "diammineplatinum",
        ],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "PtH6N2",
        smiles: "[NH3][Pt][NH3]",
        mechanism: RawMechanism::Crosslink("H2"),
        description: "Aquated cisplatin [Pt(II)(NH3)2] DNA crosslinker/monoadduct (-H2 redox/proton stoichiometry) with diagnostic 192/194/195/196/198Pt isotope pattern.",
    },
    RawElectrophileDef {
        id: "chlorambucil",
        name: "Chlorambucil (Nitrogen mustard)",
        aliases: &[
            "chlorambucil",
            "nitrogen mustard",
            "chlorambucil / nitrogen mustard",
            "mustard",
        ],
        category: ElectrophileCategory::EnvironmentalClinicalProbe,
        formula: "C14H19Cl2NO2",
        smiles: "O=C(O)CCCc1ccc(N(CCCl)CCCl)cc1",
        mechanism: RawMechanism::Sn2("HCl"),
        description: "Clinical bifunctional nitrogen mustard alkylator (-HCl monoadduct retains a 35Cl/37Cl doublet).",
    },
];

fn build_electrophile_preset(def: &RawElectrophileDef) -> ElectrophilePreset {
    let formula = parse_formula(def.formula).expect("builtin electrophile formula must be valid");
    let mechanism = def.mechanism.to_mechanism();
    let loss = mechanism
        .loss_formula()
        .expect("builtin electrophile mechanism loss must be valid");
    let mono = exact_monoisotopic_mass(&formula);
    let delta = mono - exact_monoisotopic_mass(&loss);
    ElectrophilePreset {
        id: def.id.to_string(),
        name: def.name.to_string(),
        category: def.category,
        formula_str: format_formula_hill(&formula),
        formula,
        monoisotopic_mass: mono,
        smiles: Some(def.smiles.to_string()),
        default_mechanism: mechanism,
        default_delta_mass_da: delta,
        description: def.description.to_string(),
    }
}

/// Return all 26 curated reactive electrophiles, microplastic/polymer additives, and clinical
/// or proteomics probes.
#[must_use]
pub fn builtin_electrophiles() -> Vec<ElectrophilePreset> {
    BUILTIN_ELECTROPHILE_DEFS
        .iter()
        .map(build_electrophile_preset)
        .collect()
}

/// Look up a built-in electrophile preset by slug, display name, or alias
/// (case-insensitive, ignoring hyphens, underscores, spaces, and punctuation).
#[must_use]
pub fn lookup_electrophile(query: &str) -> Option<ElectrophilePreset> {
    let key = normalize_lookup_key(query);
    if key.is_empty() {
        return None;
    }
    for def in BUILTIN_ELECTROPHILE_DEFS {
        if normalize_lookup_key(def.id) == key
            || normalize_lookup_key(def.name) == key
            || def.aliases.iter().any(|a| normalize_lookup_key(a) == key)
        {
            return Some(build_electrophile_preset(def));
        }
    }
    None
}

fn normalize_lookup_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == 'ε' || ch == 'Ε' {
            out.push_str("epsilon");
        } else if ch == 'α' || ch == 'Α' {
            out.push_str("alpha");
        } else if ch == 'β' || ch == 'Β' {
            out.push_str("beta");
        }
    }
    out
}

// ============================================================================
// 4. Exact Covalent Adduct Constructor & Curated Screening Panels
// ============================================================================

/// Kind of MS/MS diagnostic rule evaluated against tandem spectra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticRuleKind {
    /// Constant neutral loss: `(precursor_mz - fragment_mz) * z == target_da_or_mz`.
    #[serde(alias = "NeutralLoss")]
    NeutralLoss,
    /// Diagnostic product ion exact `m/z`: `fragment_mz == target_da_or_mz`.
    #[serde(alias = "ProductIon")]
    ProductIon,
}

/// Exact MS/MS diagnostic neutral-loss or product-ion rule for covalent adduct confirmation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticMs2Rule {
    /// Human-readable diagnostic rule label (e.g. `"2'-deoxyribose neutral loss (-dR)"`).
    pub label: String,
    /// Whether this rule matches a neutral loss (Da) or an exact product ion (`m/z`).
    pub kind: DiagnosticRuleKind,
    /// Expected neutral loss in Daltons or product ion `m/z`.
    pub target_da_or_mz: f64,
    /// Polarity applicability (`Polarity::Unknown` applies to both positive and negative MS2).
    pub polarity: Polarity,
    /// `true` for hallmark/mandatory adduct-class transitions (e.g. `-116.0473 Da` for DNA).
    pub is_signature: bool,
    /// Optional chemical formula of the lost neutral or product ion.
    pub formula: Option<String>,
    /// Optional ESI adduct/charge-state restriction (`None` applies to any charge state with
    /// matching `polarity`; `Some(Protonated(_))` applies to `[M+zH]z+` but not `[M+Na]+`;
    /// `Some(Sodiated)` applies specifically to `[M+Na]+`; `Some(Deprotonated)` to `[M-H]-`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charge_state: Option<EsiChargeState>,
}

impl DiagnosticMs2Rule {
    /// Returns `true` if this diagnostic rule applies to `charge_state`.
    #[must_use]
    pub fn applies_to(&self, charge_state: EsiChargeState) -> bool {
        let expected_polarity = charge_state.polarity();
        if self.polarity != Polarity::Unknown && self.polarity != expected_polarity {
            return false;
        }
        match (self.charge_state, charge_state) {
            (None, _) => true,
            (Some(EsiChargeState::Protonated(_)), EsiChargeState::Protonated(_)) => true,
            (Some(req), actual) => req == actual,
        }
    }
}

/// Multi-charge ESI `m/z` entry paired with its simulated high-resolution isotope envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChargeStateEnvelope {
    /// ESI charge / adduct state (`[M+H]+`..`[M+6H]6+`, `[M+Na]+`, `[M-H]-`).
    pub charge_state: EsiChargeState,
    /// Human-readable adduct ion label (e.g. `"[M+H]+"`).
    pub label: String,
    /// Signed integer charge.
    pub charge: i8,
    /// Ionization polarity.
    pub polarity: Polarity,
    /// Exact monoisotopic `m/z` for this charge state.
    pub exact_mz: f64,
    /// Simulated HRMS isotope envelope normalized to base peak `100.0`.
    pub isotope_envelope: Vec<TheoreticalIsotopePeak>,
}

/// Request parameters for constructing an exact covalent adduct specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdductBuildRequest {
    /// Biological nucleophile target (built-in preset or custom).
    pub nucleophile: NucleophileInput,
    /// Reactive electrophile reactant (built-in preset or custom).
    pub electrophile: ElectrophileInput,
    /// Optional reaction mechanism override; defaults to the electrophile's canonical mechanism.
    pub mechanism: Option<AdductMechanism>,
    /// Number of electrophile equivalents added (`1..=6`, defaults to `1`).
    pub stoichiometry: u8,
    /// Maximum nominal isotopologue offset simulated (`0..=8`, defaults to `8`).
    pub max_isotope_offset: usize,
    /// Charge states to generate; when empty, computes the full standard ESI table
    /// (`[M+H]+`..`[M+6H]6+`, `[M+Na]+`, `[M-H]-`).
    pub charge_states: Vec<EsiChargeState>,
}

impl AdductBuildRequest {
    /// Create a request with default mechanism, stoichiometry `1`, `M+8` isotope envelope, and
    /// full standard ESI charge-state table.
    #[must_use]
    pub fn new(
        nucleophile: impl Into<NucleophileInput>,
        electrophile: impl Into<ElectrophileInput>,
    ) -> Self {
        Self {
            nucleophile: nucleophile.into(),
            electrophile: electrophile.into(),
            mechanism: None,
            stoichiometry: 1,
            max_isotope_offset: MAX_ISOTOPE_OFFSET,
            charge_states: Vec::new(),
        }
    }

    /// Override the covalent adduct mechanism.
    #[must_use]
    pub fn with_mechanism(mut self, mechanism: AdductMechanism) -> Self {
        self.mechanism = Some(mechanism);
        self
    }

    /// Set the electrophile stoichiometry (`1..=6`).
    #[must_use]
    pub fn with_stoichiometry(mut self, stoichiometry: u8) -> Self {
        self.stoichiometry = stoichiometry;
        self
    }

    /// Set the maximum isotopologue offset (`0..=8`).
    #[must_use]
    pub fn with_max_isotope_offset(mut self, max_offset: usize) -> Self {
        self.max_isotope_offset = max_offset;
        self
    }

    /// Override the generated ESI charge-state list.
    #[must_use]
    pub fn with_charge_states(mut self, charge_states: Vec<EsiChargeState>) -> Self {
        self.charge_states = charge_states;
        self
    }
}

/// Complete, exact LC-HRMS/MS covalent adduct specification ready for `.mzML` screening.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CovalentAdductSpec {
    /// Deterministic identifier slug (e.g. `"dG_N2+acrolein"`).
    pub id: String,
    /// Human-readable adduct name (e.g. `"dG-N2 + Acrolein"`).
    pub name: String,
    /// Nucleophile display name.
    pub nucleophile_name: String,
    /// Biological nucleophile class.
    pub nucleophile_class: NucleophileClass,
    /// Unmodified nucleophile elemental formula.
    pub nucleophile_formula: ElementalFormula,
    /// Electrophile display name.
    pub electrophile_name: String,
    /// Electrophile category.
    pub electrophile_category: ElectrophileCategory,
    /// Free electrophile elemental formula.
    pub electrophile_formula: ElementalFormula,
    /// Stoichiometry count applied (`1..=6`).
    pub stoichiometry: u8,
    /// Covalent mechanism applied.
    pub mechanism: AdductMechanism,
    /// Exact elemental formula of the covalent adduct.
    pub adduct_formula: ElementalFormula,
    /// Canonical Hill formula string of the covalent adduct.
    pub adduct_formula_hill: String,
    /// Exact monoisotopic mass delta (`adduct - nucleophile`) in Daltons.
    pub delta_mass_da: f64,
    /// Exact monoisotopic neutral mass of the covalent adduct in Daltons.
    pub monoisotopic_neutral_mass: f64,
    /// IUPAC average molecular weight of the covalent adduct in Daltons.
    pub average_molecular_weight: f64,
    /// Multi-charge ESI `m/z` and simulated isotope envelope table.
    pub charge_envelopes: Vec<ChargeStateEnvelope>,
    /// Synthesized MS/MS diagnostic neutral-loss and product-ion rules.
    pub diagnostic_rules: Vec<DiagnosticMs2Rule>,
}

impl CovalentAdductSpec {
    /// Return the precomputed [`ChargeStateEnvelope`] for `charge_state`, if present.
    #[must_use]
    pub fn envelope_for(&self, charge_state: EsiChargeState) -> Option<&ChargeStateEnvelope> {
        self.charge_envelopes
            .iter()
            .find(|e| e.charge_state == charge_state)
    }

    /// Return the exact monoisotopic `m/z` for `charge_state`, if present.
    #[must_use]
    pub fn mz_for(&self, charge_state: EsiChargeState) -> Option<f64> {
        self.envelope_for(charge_state).map(|e| e.exact_mz)
    }
}

struct ResolvedNucleophile {
    id: String,
    name: String,
    site: Option<NucleophileSite>,
    class: NucleophileClass,
    formula: ElementalFormula,
    custom_neutral_losses: Vec<f64>,
    custom_product_ions: Vec<f64>,
    base_ion_mz: Option<f64>,
}

struct ResolvedElectrophile {
    id: String,
    name: String,
    category: ElectrophileCategory,
    formula: ElementalFormula,
    default_mechanism: AdductMechanism,
}

/// Construct an exact [`CovalentAdductSpec`] from a nucleophile, electrophile, and mechanism.
///
/// Computes exact formula stoichiometry (`nucleophile + n*electrophile - n*loss`) with strict
/// negative-count rejection, exact monoisotopic delta mass, neutral exact mass, average MW,
/// multi-charge ESI `m/z` + isotope envelopes, and class-specific MS/MS diagnostic rules.
///
/// # Errors
/// Returns [`AdductomeError`] on unknown preset names, invalid stoichiometry or charge states,
/// non-finite custom diagnostic masses, or impossible negative-atom-count mechanism losses.
pub fn build_covalent_adduct(
    request: &AdductBuildRequest,
) -> Result<CovalentAdductSpec, AdductomeError> {
    if request.stoichiometry == 0 || request.stoichiometry > MAX_ADDUCT_STOICHIOMETRY {
        return Err(AdductomeError::InvalidParameter(format!(
            "stoichiometry {} must be in 1..={MAX_ADDUCT_STOICHIOMETRY}",
            request.stoichiometry
        )));
    }
    if request.max_isotope_offset > MAX_ISOTOPE_OFFSET {
        return Err(AdductomeError::InvalidParameter(format!(
            "max_isotope_offset {} exceeds maximum {MAX_ISOTOPE_OFFSET}",
            request.max_isotope_offset
        )));
    }

    let nuc = resolve_nucleophile(&request.nucleophile)?;
    let elec = resolve_electrophile(&request.electrophile)?;
    let mechanism = request
        .mechanism
        .clone()
        .unwrap_or_else(|| elec.default_mechanism.clone());

    let single_loss = mechanism.loss_formula()?;
    let added = elec.formula.checked_mul(u32::from(request.stoichiometry))?;
    let lost = single_loss.checked_mul(u32::from(request.stoichiometry))?;
    let adduct_formula = nuc.formula.apply_delta(&added, &lost)?;

    if adduct_formula.is_empty() {
        return Err(AdductomeError::InvalidFormula(
            "resulting covalent adduct formula is empty".to_string(),
        ));
    }

    let nuc_mono = exact_monoisotopic_mass(&nuc.formula);
    let adduct_mono = exact_monoisotopic_mass(&adduct_formula);
    let delta_mass_da = adduct_mono - nuc_mono;
    let avg_mw = average_molecular_weight(&adduct_formula);

    if !(adduct_mono.is_finite() && delta_mass_da.is_finite() && avg_mw.is_finite()) {
        return Err(AdductomeError::InvalidParameter(
            "computed adduct mass is non-finite".to_string(),
        ));
    }

    let explicit_charge_states = !request.charge_states.is_empty();
    let charge_states = if explicit_charge_states {
        let mut deduped = Vec::with_capacity(request.charge_states.len());
        let mut seen = BTreeSet::new();
        for &cs in &request.charge_states {
            if seen.insert(cs) {
                deduped.push(cs);
            }
        }
        deduped
    } else {
        EsiChargeState::standard_esi_states()
    };

    let mut charge_envelopes = Vec::with_capacity(charge_states.len());
    for cs in charge_states {
        cs.validate()?;
        if cs == EsiChargeState::Deprotonated && adduct_formula.count(Element::H) == 0 {
            if explicit_charge_states {
                return Err(AdductomeError::NegativeAtomCount {
                    element: "H".to_string(),
                    available: 0,
                    required: 1,
                });
            }
            continue;
        }
        let exact_mz = cs.ion_mz(adduct_mono)?;
        let isotope_envelope =
            simulate_isotope_envelope(&adduct_formula, cs, request.max_isotope_offset)?;
        charge_envelopes.push(ChargeStateEnvelope {
            charge_state: cs,
            label: cs.label(),
            charge: cs.charge(),
            polarity: cs.polarity(),
            exact_mz,
            isotope_envelope,
        });
    }

    let diagnostic_rules = build_diagnostic_rules(
        &nuc,
        &elec,
        &adduct_formula,
        adduct_mono,
        delta_mass_da,
        request.stoichiometry,
    )?;

    let non_default_mech = mechanism != elec.default_mechanism;
    let mech_id_suffix = if non_default_mech {
        format!("__{}", mechanism.canonical_slug())
    } else {
        String::new()
    };
    let mech_name_suffix = if non_default_mech {
        format!(" [{}]", mechanism.label())
    } else {
        String::new()
    };
    let stoich_name_suffix = if request.stoichiometry > 1 {
        format!(" (x{})", request.stoichiometry)
    } else {
        String::new()
    };
    let stoich_id_suffix = if request.stoichiometry > 1 {
        format!("_x{}", request.stoichiometry)
    } else {
        String::new()
    };
    let id = format!(
        "{}+{}{}{}",
        nuc.id, elec.id, mech_id_suffix, stoich_id_suffix
    );
    let name = format!(
        "{} + {}{}{}",
        nuc.name, elec.name, mech_name_suffix, stoich_name_suffix
    );

    Ok(CovalentAdductSpec {
        id,
        name,
        nucleophile_name: nuc.name,
        nucleophile_class: nuc.class,
        nucleophile_formula: nuc.formula,
        electrophile_name: elec.name,
        electrophile_category: elec.category,
        electrophile_formula: elec.formula,
        stoichiometry: request.stoichiometry,
        mechanism,
        adduct_formula_hill: format_formula_hill(&adduct_formula),
        adduct_formula,
        delta_mass_da,
        monoisotopic_neutral_mass: adduct_mono,
        average_molecular_weight: avg_mw,
        charge_envelopes,
        diagnostic_rules,
    })
}

fn resolve_nucleophile(input: &NucleophileInput) -> Result<ResolvedNucleophile, AdductomeError> {
    match input {
        NucleophileInput::Builtin(site) => {
            let preset = nucleophile_preset(*site);
            Ok(ResolvedNucleophile {
                id: preset.id,
                name: preset.name,
                site: Some(*site),
                class: preset.class,
                formula: preset.formula,
                custom_neutral_losses: Vec::new(),
                custom_product_ions: Vec::new(),
                base_ion_mz: preset.diagnostic_base_ion_mz,
            })
        }
        NucleophileInput::Custom(custom) => {
            let name = custom.name.trim();
            if name.is_empty() {
                return Err(AdductomeError::InvalidParameter(
                    "custom nucleophile name cannot be empty".to_string(),
                ));
            }
            if custom.formula.is_empty() {
                return Err(AdductomeError::InvalidFormula(
                    "custom nucleophile formula cannot be empty".to_string(),
                ));
            }
            if custom.formula.total_atoms() > MAX_TOTAL_ATOMS {
                return Err(AdductomeError::AtomCountOverflow(format!(
                    "custom nucleophile total atoms {} exceeds maximum {MAX_TOTAL_ATOMS}",
                    custom.formula.total_atoms()
                )));
            }
            for &loss in &custom.diagnostic_neutral_losses_da {
                if !loss.is_finite() || loss <= 0.0 {
                    return Err(AdductomeError::InvalidParameter(format!(
                        "custom diagnostic neutral loss ({loss}) must be finite and positive"
                    )));
                }
            }
            for &mz in &custom.diagnostic_product_ions_mz {
                if !mz.is_finite() || mz <= 0.0 {
                    return Err(AdductomeError::InvalidParameter(format!(
                        "custom diagnostic product ion m/z ({mz}) must be finite and positive"
                    )));
                }
            }
            let slug = normalize_lookup_key(name);
            Ok(ResolvedNucleophile {
                id: if slug.is_empty() {
                    "custom_nuc".to_string()
                } else {
                    slug
                },
                name: name.to_string(),
                site: None,
                class: custom.class,
                formula: custom.formula.clone(),
                custom_neutral_losses: custom.diagnostic_neutral_losses_da.clone(),
                custom_product_ions: custom.diagnostic_product_ions_mz.clone(),
                base_ion_mz: None,
            })
        }
    }
}

fn resolve_electrophile(input: &ElectrophileInput) -> Result<ResolvedElectrophile, AdductomeError> {
    match input {
        ElectrophileInput::Builtin(query) => {
            let preset = lookup_electrophile(query)
                .ok_or_else(|| AdductomeError::UnknownElectrophile(query.clone()))?;
            Ok(ResolvedElectrophile {
                id: preset.id,
                name: preset.name,
                category: preset.category,
                formula: preset.formula,
                default_mechanism: preset.default_mechanism,
            })
        }
        ElectrophileInput::Custom(custom) => {
            let name = custom.name.trim();
            if name.is_empty() {
                return Err(AdductomeError::InvalidParameter(
                    "custom electrophile name cannot be empty".to_string(),
                ));
            }
            if custom.formula.is_empty() {
                return Err(AdductomeError::InvalidFormula(
                    "custom electrophile formula cannot be empty".to_string(),
                ));
            }
            if custom.formula.total_atoms() > MAX_TOTAL_ATOMS {
                return Err(AdductomeError::AtomCountOverflow(format!(
                    "custom electrophile total atoms {} exceeds maximum {MAX_TOTAL_ATOMS}",
                    custom.formula.total_atoms()
                )));
            }
            let slug = normalize_lookup_key(name);
            Ok(ResolvedElectrophile {
                id: if slug.is_empty() {
                    "custom_elec".to_string()
                } else {
                    slug
                },
                name: name.to_string(),
                category: custom.category,
                formula: custom.formula.clone(),
                default_mechanism: custom.default_mechanism.clone(),
            })
        }
    }
}

fn build_diagnostic_rules(
    nuc: &ResolvedNucleophile,
    elec: &ResolvedElectrophile,
    adduct_formula: &ElementalFormula,
    adduct_mono: f64,
    delta_mass_da: f64,
    stoichiometry: u8,
) -> Result<Vec<DiagnosticMs2Rule>, AdductomeError> {
    let mut rules = Vec::new();
    let mh_plus = adduct_mono + PROTON_MASS_DA;
    let m_na_plus = adduct_mono + SODIUM_ION_MASS_DA;
    let m_neg = (adduct_formula.count(Element::H) >= 1)
        .then_some(adduct_mono - PROTON_MASS_DA)
        .filter(|&v| v.is_finite() && v > 0.0);

    match nuc.class {
        NucleophileClass::DnaNucleoside => {
            let dr_formula = parse_formula("C5H8O3")?;
            rules.push(DiagnosticMs2Rule {
                label: "2'-Deoxyribose neutral loss (-dR, 116.0473 Da)".to_string(),
                kind: DiagnosticRuleKind::NeutralLoss,
                target_da_or_mz: DEOXYRIBOSE_NEUTRAL_LOSS_DA,
                polarity: Polarity::Unknown,
                is_signature: true,
                formula: Some("C5H8O3".to_string()),
                charge_state: None,
            });

            if let Ok(mod_base_formula) = adduct_formula.checked_sub(&dr_formula) {
                let mod_base_neutral = exact_monoisotopic_mass(&mod_base_formula);
                let mod_base_hill = format_formula_hill(&mod_base_formula);
                let mod_base_mh = mod_base_neutral + PROTON_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("[Base+{}+H]+ ([M+H - dR]+)", elec.name),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: mod_base_mh,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(mod_base_hill.clone()),
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let mod_base_na = mod_base_neutral + SODIUM_ION_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("[Base+{}+Na]+ ([M+Na - dR]+)", elec.name),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: mod_base_na,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(mod_base_hill.clone()),
                    charge_state: Some(EsiChargeState::Sodiated),
                });
                if mod_base_formula.count(Element::H) >= 1 {
                    let mod_base_neg = mod_base_neutral - PROTON_MASS_DA;
                    if mod_base_neg > 0.0 {
                        rules.push(DiagnosticMs2Rule {
                            label: format!("[Base+{}-H]- ([M-H - dR]-)", elec.name),
                            kind: DiagnosticRuleKind::ProductIon,
                            target_da_or_mz: mod_base_neg,
                            polarity: Polarity::Negative,
                            is_signature: true,
                            formula: Some(mod_base_hill),
                            charge_state: Some(EsiChargeState::Deprotonated),
                        });
                    }
                }
            }

            if let Some(base_mz) = nuc.base_ion_mz {
                rules.push(DiagnosticMs2Rule {
                    label: format!("Unmodified nucleobase [Base+H]+ ({base_mz:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: base_mz,
                    polarity: Polarity::Positive,
                    is_signature: false,
                    formula: None,
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let base_na_mz = nuc
                    .formula
                    .checked_sub(&dr_formula)
                    .map(|f| exact_monoisotopic_mass(&f) + SODIUM_ION_MASS_DA)
                    .unwrap_or(base_mz - PROTON_MASS_DA + SODIUM_ION_MASS_DA);
                if base_na_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Unmodified nucleobase [Base+Na]+ ({base_na_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: base_na_mz,
                        polarity: Polarity::Positive,
                        is_signature: false,
                        formula: None,
                        charge_state: Some(EsiChargeState::Sodiated),
                    });
                }
            }
        }
        NucleophileClass::DnaDepurinatedBase => {
            let base_neutral = exact_monoisotopic_mass(&nuc.formula);
            let base_hill = format_formula_hill(&nuc.formula);
            if let Some(base_mz) = nuc.base_ion_mz {
                rules.push(DiagnosticMs2Rule {
                    label: format!("Depurinated base [Gua+H]+ ({base_mz:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: base_mz,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(base_hill.clone()),
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let base_na_mz = base_neutral + SODIUM_ION_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("Depurinated base [Gua+Na]+ ({base_na_mz:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: base_na_mz,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(base_hill.clone()),
                    charge_state: Some(EsiChargeState::Sodiated),
                });
                if nuc.formula.count(Element::H) >= 1 && base_neutral > PROTON_MASS_DA {
                    let base_neg_mz = base_neutral - PROTON_MASS_DA;
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Depurinated base [Gua-H]- ({base_neg_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: base_neg_mz,
                        polarity: Polarity::Negative,
                        is_signature: true,
                        formula: Some(base_hill.clone()),
                        charge_state: Some(EsiChargeState::Deprotonated),
                    });
                }
            }
            if base_neutral > 0.0 && adduct_mono > base_neutral + 10.0 {
                rules.push(DiagnosticMs2Rule {
                    label: format!(
                        "Nucleobase neutral loss (-{base_hill}, {base_neutral:.4} Da)"
                    ),
                    kind: DiagnosticRuleKind::NeutralLoss,
                    target_da_or_mz: base_neutral,
                    polarity: Polarity::Unknown,
                    is_signature: true,
                    formula: Some(base_hill),
                    charge_state: None,
                });
            }
        }
        NucleophileClass::RnaNucleoside => {
            let rib_formula = parse_formula("C5H8O4")?;
            rules.push(DiagnosticMs2Rule {
                label: "Ribose neutral loss (-Rib, 132.0423 Da)".to_string(),
                kind: DiagnosticRuleKind::NeutralLoss,
                target_da_or_mz: RIBOSE_NEUTRAL_LOSS_DA,
                polarity: Polarity::Unknown,
                is_signature: true,
                formula: Some("C5H8O4".to_string()),
                charge_state: None,
            });

            if let Ok(mod_base_formula) = adduct_formula.checked_sub(&rib_formula) {
                let mod_base_neutral = exact_monoisotopic_mass(&mod_base_formula);
                let mod_base_hill = format_formula_hill(&mod_base_formula);
                let mod_base_mh = mod_base_neutral + PROTON_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("[Base+{}+H]+ ([M+H - Rib]+)", elec.name),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: mod_base_mh,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(mod_base_hill.clone()),
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let mod_base_na = mod_base_neutral + SODIUM_ION_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("[Base+{}+Na]+ ([M+Na - Rib]+)", elec.name),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: mod_base_na,
                    polarity: Polarity::Positive,
                    is_signature: true,
                    formula: Some(mod_base_hill.clone()),
                    charge_state: Some(EsiChargeState::Sodiated),
                });
                if mod_base_formula.count(Element::H) >= 1 {
                    let mod_base_neg = mod_base_neutral - PROTON_MASS_DA;
                    if mod_base_neg > 0.0 {
                        rules.push(DiagnosticMs2Rule {
                            label: format!("[Base+{}-H]- ([M-H - Rib]-)", elec.name),
                            kind: DiagnosticRuleKind::ProductIon,
                            target_da_or_mz: mod_base_neg,
                            polarity: Polarity::Negative,
                            is_signature: true,
                            formula: Some(mod_base_hill),
                            charge_state: Some(EsiChargeState::Deprotonated),
                        });
                    }
                }
            }

            if let Some(base_mz) = nuc.base_ion_mz {
                rules.push(DiagnosticMs2Rule {
                    label: format!("Unmodified nucleobase [Base+H]+ ({base_mz:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: base_mz,
                    polarity: Polarity::Positive,
                    is_signature: false,
                    formula: None,
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let base_na_mz = nuc
                    .formula
                    .checked_sub(&rib_formula)
                    .map(|f| exact_monoisotopic_mass(&f) + SODIUM_ION_MASS_DA)
                    .unwrap_or(base_mz - PROTON_MASS_DA + SODIUM_ION_MASS_DA);
                if base_na_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Unmodified nucleobase [Base+Na]+ ({base_na_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: base_na_mz,
                        polarity: Polarity::Positive,
                        is_signature: false,
                        formula: None,
                        charge_state: Some(EsiChargeState::Sodiated),
                    });
                }
            }
        }
        NucleophileClass::ProteinPeptide => {
            if nuc.site == Some(NucleophileSite::Glutathione) {
                rules.push(DiagnosticMs2Rule {
                    label: "GSH pyroglutamic acid neutral loss (-129.0426 Da)".to_string(),
                    kind: DiagnosticRuleKind::NeutralLoss,
                    target_da_or_mz: GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA,
                    polarity: Polarity::Unknown,
                    is_signature: true,
                    formula: Some("C5H7NO3".to_string()),
                    charge_state: None,
                });
                let y2_mz = mh_plus - GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA;
                if y2_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Modified GSH y2 ion [M+H - 129.0426]+ ({y2_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: y2_mz,
                        polarity: Polarity::Positive,
                        is_signature: true,
                        formula: None,
                        charge_state: Some(EsiChargeState::Protonated(1)),
                    });
                }
                let y2_na_mz = m_na_plus - GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA;
                if y2_na_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Modified GSH y2 ion [M+Na - 129.0426]+ ({y2_na_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: y2_na_mz,
                        polarity: Polarity::Positive,
                        is_signature: true,
                        formula: None,
                        charge_state: Some(EsiChargeState::Sodiated),
                    });
                }
                if let Some(m_minus_h) = m_neg {
                    let y2_neg_mz = m_minus_h - GSH_PYROGLUTAMATE_NEUTRAL_LOSS_DA;
                    if y2_neg_mz > 0.0 {
                        rules.push(DiagnosticMs2Rule {
                            label: format!("Modified GSH y2 ion [M-H - 129.0426]- ({y2_neg_mz:.4})"),
                            kind: DiagnosticRuleKind::ProductIon,
                            target_da_or_mz: y2_neg_mz,
                            polarity: Polarity::Negative,
                            is_signature: true,
                            formula: None,
                            charge_state: Some(EsiChargeState::Deprotonated),
                        });
                    }
                }
                rules.push(DiagnosticMs2Rule {
                    label: "GSH glycine neutral loss (-75.0320 Da)".to_string(),
                    kind: DiagnosticRuleKind::NeutralLoss,
                    target_da_or_mz: GSH_GLYCINE_NEUTRAL_LOSS_DA,
                    polarity: Polarity::Unknown,
                    is_signature: false,
                    formula: Some("C2H5NO2".to_string()),
                    charge_state: None,
                });
                let b2_mz = mh_plus - GSH_GLYCINE_NEUTRAL_LOSS_DA;
                if b2_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Modified GSH b2 ion [M+H - 75.0320]+ ({b2_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: b2_mz,
                        polarity: Polarity::Positive,
                        is_signature: false,
                        formula: None,
                        charge_state: Some(EsiChargeState::Protonated(1)),
                    });
                }
                let b2_na_mz = m_na_plus - GSH_GLYCINE_NEUTRAL_LOSS_DA;
                if b2_na_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Modified GSH b2 ion [M+Na - 75.0320]+ ({b2_na_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: b2_na_mz,
                        polarity: Polarity::Positive,
                        is_signature: false,
                        formula: None,
                        charge_state: Some(EsiChargeState::Sodiated),
                    });
                }
                if let Some(m_minus_h) = m_neg {
                    let b2_neg_mz = m_minus_h - GSH_GLYCINE_NEUTRAL_LOSS_DA;
                    if b2_neg_mz > 0.0 {
                        rules.push(DiagnosticMs2Rule {
                            label: format!("Modified GSH b2 ion [M-H - 75.0320]- ({b2_neg_mz:.4})"),
                            kind: DiagnosticRuleKind::ProductIon,
                            target_da_or_mz: b2_neg_mz,
                            polarity: Polarity::Negative,
                            is_signature: false,
                            formula: None,
                            charge_state: Some(EsiChargeState::Deprotonated),
                        });
                    }
                }
                rules.push(DiagnosticMs2Rule {
                    label: format!("Unmodified [GSH+H]+ ({GSH_PROTONATED_MZ:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: GSH_PROTONATED_MZ,
                    polarity: Polarity::Positive,
                    is_signature: false,
                    formula: Some("C10H17N3O6S".to_string()),
                    charge_state: Some(EsiChargeState::Protonated(1)),
                });
                let gsh_na_mz = exact_monoisotopic_mass(&nuc.formula) + SODIUM_ION_MASS_DA;
                rules.push(DiagnosticMs2Rule {
                    label: format!("Unmodified [GSH+Na]+ ({gsh_na_mz:.4})"),
                    kind: DiagnosticRuleKind::ProductIon,
                    target_da_or_mz: gsh_na_mz,
                    polarity: Polarity::Positive,
                    is_signature: false,
                    formula: Some("C10H17N3O6S".to_string()),
                    charge_state: Some(EsiChargeState::Sodiated),
                });
                let gsh_neg_mz = exact_monoisotopic_mass(&nuc.formula) - PROTON_MASS_DA;
                if gsh_neg_mz > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!("Unmodified [GSH-H]- ({gsh_neg_mz:.4})"),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: gsh_neg_mz,
                        polarity: Polarity::Negative,
                        is_signature: false,
                        formula: Some("C10H17N3O6S".to_string()),
                        charge_state: Some(EsiChargeState::Deprotonated),
                    });
                }
            } else {
                // Amino-acid immonium ion and formic-acid loss (-46.0055 Da) for modified Cys/Lys/His/etc.
                rules.push(DiagnosticMs2Rule {
                    label: "Formic acid neutral loss (-HCOOH, 46.0055 Da)".to_string(),
                    kind: DiagnosticRuleKind::NeutralLoss,
                    target_da_or_mz: FORMIC_ACID_NEUTRAL_LOSS_DA,
                    polarity: Polarity::Unknown,
                    is_signature: true,
                    formula: Some("CH2O2".to_string()),
                    charge_state: None,
                });
                let mod_immonium = mh_plus - FORMIC_ACID_NEUTRAL_LOSS_DA;
                if mod_immonium > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!(
                            "Modified {} immonium ion ({mod_immonium:.4})",
                            nuc.id
                        ),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: mod_immonium,
                        polarity: Polarity::Positive,
                        is_signature: true,
                        formula: None,
                        charge_state: Some(EsiChargeState::Protonated(1)),
                    });
                }
                let mod_immonium_na = m_na_plus - FORMIC_ACID_NEUTRAL_LOSS_DA;
                if mod_immonium_na > 0.0 {
                    rules.push(DiagnosticMs2Rule {
                        label: format!(
                            "Modified {} [M+Na - HCOOH]+ ion ({mod_immonium_na:.4})",
                            nuc.id
                        ),
                        kind: DiagnosticRuleKind::ProductIon,
                        target_da_or_mz: mod_immonium_na,
                        polarity: Polarity::Positive,
                        is_signature: true,
                        formula: None,
                        charge_state: Some(EsiChargeState::Sodiated),
                    });
                }
                if nuc.site == Some(NucleophileSite::CysSh) && delta_mass_da > 0.0 {
                    // Modified thiol neutral loss (R-SH = delta + H2S) leaving dehydroalanine [C3H6NO2]+ (88.0393).
                    let h2s_mass = exact_monoisotopic_mass(&parse_formula("H2S")?);
                    let rsh_loss = delta_mass_da + h2s_mass;
                    if rsh_loss < adduct_mono - 50.0 {
                        rules.push(DiagnosticMs2Rule {
                            label: format!(
                                "Modified Cys thiol neutral loss (-RSH, {rsh_loss:.4} Da)"
                            ),
                            kind: DiagnosticRuleKind::NeutralLoss,
                            target_da_or_mz: rsh_loss,
                            polarity: Polarity::Unknown,
                            is_signature: false,
                            formula: None,
                            charge_state: None,
                        });
                    }
                }
            }
        }
        NucleophileClass::Custom => {}
    }

    // Add any custom user-specified neutral losses and product ions.
    for (idx, &loss_da) in nuc.custom_neutral_losses.iter().enumerate() {
        rules.push(DiagnosticMs2Rule {
            label: format!("Custom neutral loss #{} (-{loss_da:.4} Da)", idx + 1),
            kind: DiagnosticRuleKind::NeutralLoss,
            target_da_or_mz: loss_da,
            polarity: Polarity::Unknown,
            is_signature: true,
            formula: None,
            charge_state: None,
        });
    }
    for (idx, &prod_mz) in nuc.custom_product_ions.iter().enumerate() {
        rules.push(DiagnosticMs2Rule {
            label: format!("Custom product ion #{} ({prod_mz:.4})", idx + 1),
            kind: DiagnosticRuleKind::ProductIon,
            target_da_or_mz: prod_mz,
            polarity: Polarity::Unknown,
            is_signature: true,
            formula: None,
            charge_state: None,
        });
    }

    // Diagnostic protonated electrophile moiety ion [Electrophile_delta + H]+ using single-equivalent
    // mass delta (so stoichiometry > 1 emits [E+H]+ rather than [n*E+H]+).
    let single_delta_da = delta_mass_da / f64::from(stoichiometry.max(1));
    if single_delta_da >= 20.0 {
        let elec_ion_mz = single_delta_da + PROTON_MASS_DA;
        rules.push(DiagnosticMs2Rule {
            label: format!(
                "Electrophile diagnostic ion [{}+H]+ ({elec_ion_mz:.4})",
                elec.name
            ),
            kind: DiagnosticRuleKind::ProductIon,
            target_da_or_mz: elec_ion_mz,
            polarity: Polarity::Positive,
            is_signature: false,
            formula: None,
            charge_state: Some(EsiChargeState::Protonated(1)),
        });
    }

    Ok(rules)
}

/// Curated multi-adduct screening panels for one-click `.mzML` adductomics workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdductPanelKind {
    /// Intact DNA nucleoside and depurinating guanine adducts across aldehydes, epoxides, PAHs, and chemotherapeutics.
    #[serde(alias = "DnaAdductome")]
    DnaAdductome,
    /// Microplastic monomers, epoxy resins (BADGE, BPA-o-quinone), PET (BHET, TPA), phthalates (MEHP, DBP), Nylon-6, and styrene/PVC/EO/PO adducts.
    #[serde(
        rename = "microplastics_polymer",
        alias = "microplastic_polymer_additives",
        alias = "MicroplasticPolymerAdditives"
    )]
    MicroplasticPolymerAdditives,
    /// Endogenous oxidative stress and lipid peroxidation adducts (Acrolein, 4-HNE, M1dG, Glyoxal, CEdG, Crotonaldehyde, etc.).
    #[serde(alias = "OxidativeLipidStress")]
    OxidativeLipidStress,
    /// Proteomics cysteine and glutathione reactive thiol probe panel (IAM, NEM, 4-VP, Acrylamide, 4-HNE, BADGE, Acrolein).
    #[serde(alias = "ProteinCysteineProbes")]
    ProteinCysteineProbes,
}

/// Build a curated multi-adduct panel ready to pass directly into [`screen_mzml_for_adducts`].
///
/// # Errors
/// Returns [`AdductomeError`] if any panel entry fails construction.
pub fn build_adduct_panel(kind: AdductPanelKind) -> Result<Vec<CovalentAdductSpec>, AdductomeError> {
    let entries: Vec<(NucleophileSite, &str, Option<AdductMechanism>)> = match kind {
        AdductPanelKind::DnaAdductome => vec![
            (NucleophileSite::DgN2, "acrolein", None),
            (NucleophileSite::DgN2, "4-hne", None),
            (NucleophileSite::DgN2, "crotonaldehyde", None),
            (NucleophileSite::DgN2, "acetaldehyde", None),
            (NucleophileSite::DgN2, "bpde", None),
            // Canonical cyclized M1dG (-2 H2O, C13H13N5O4, +36.0000 Da).
            (
                NucleophileSite::DgN2,
                "mda",
                Some(AdductMechanism::Crosslink {
                    bridging_loss: "H4O2".to_string(),
                }),
            ),
            // Canonical N2-(1-carboxyethyl)-dG (CEdG, +C3H4O2, +72.0211 Da).
            (
                NucleophileSite::DgN2,
                "methylglyoxal",
                Some(AdductMechanism::MichaelAddition),
            ),
            (NucleophileSite::DgN7, "styrene-oxide", None),
            (NucleophileSite::DgN7Depurinated, "styrene-oxide", None),
            (NucleophileSite::DgN7, "ethylene-oxide", None),
            (NucleophileSite::DgN7Depurinated, "ethylene-oxide", None),
            (NucleophileSite::DgO6, "ethylene-oxide", None),
            (NucleophileSite::DgN7, "propylene-oxide", None),
            (NucleophileSite::DgN7, "vinyl-chloride-epoxide", None),
            (NucleophileSite::DgN7, "cisplatin", None),
            (NucleophileSite::DgN7, "chlorambucil", None),
            (NucleophileSite::DaN6, "formaldehyde", None),
            (NucleophileSite::DaN6, "styrene-oxide", None),
            (NucleophileSite::DcN4, "acrolein", None),
        ],
        AdductPanelKind::MicroplasticPolymerAdditives => vec![
            (NucleophileSite::DgN7, "styrene-oxide", None),
            (NucleophileSite::Glutathione, "styrene-oxide", None),
            (NucleophileSite::NTermNh2, "styrene-oxide", None),
            (NucleophileSite::CysSh, "badge", None),
            (NucleophileSite::Glutathione, "badge", None),
            (NucleophileSite::DgN2, "badge", None),
            (NucleophileSite::Glutathione, "bpa-o-quinone", None),
            (NucleophileSite::DgN7, "bpa-o-quinone", None),
            (NucleophileSite::LysNh2, "bhet", None),
            (NucleophileSite::LysNh2, "terephthalic-acid", None),
            (NucleophileSite::LysNh2, "mehp", None),
            (NucleophileSite::LysNh2, "dbp", None),
            (NucleophileSite::LysNh2, "epsilon-caprolactam", None),
            (NucleophileSite::CysSh, "acrylamide", None),
            (NucleophileSite::Glutathione, "acrylamide", None),
            (NucleophileSite::NTermNh2, "acrylamide", None),
            (NucleophileSite::DgN7, "vinyl-chloride-epoxide", None),
            (NucleophileSite::DgN7, "ethylene-oxide", None),
            (NucleophileSite::NTermNh2, "ethylene-oxide", None),
            (NucleophileSite::DgN7, "propylene-oxide", None),
        ],
        AdductPanelKind::OxidativeLipidStress => vec![
            (NucleophileSite::Glutathione, "acrolein", None),
            (NucleophileSite::DgN2, "acrolein", None),
            (NucleophileSite::LysNh2, "acrolein", None),
            (NucleophileSite::Glutathione, "4-hne", None),
            (NucleophileSite::CysSh, "4-hne", None),
            (NucleophileSite::HisN, "4-hne", None),
            (NucleophileSite::DgN2, "4-hne", None),
            (NucleophileSite::LysNh2, "mda", None),
            // Canonical cyclized M1dG (-2 H2O, C13H13N5O4, +36.0000 Da).
            (
                NucleophileSite::DgN2,
                "mda",
                Some(AdductMechanism::Crosslink {
                    bridging_loss: "H4O2".to_string(),
                }),
            ),
            (NucleophileSite::ArgGuanidino, "glyoxal", None),
            (NucleophileSite::LysNh2, "glyoxal", None),
            (NucleophileSite::ArgGuanidino, "methylglyoxal", None),
            // Canonical N2-(1-carboxyethyl)-dG (CEdG, +C3H4O2, +72.0211 Da).
            (
                NucleophileSite::DgN2,
                "methylglyoxal",
                Some(AdductMechanism::MichaelAddition),
            ),
            (NucleophileSite::LysNh2, "formaldehyde", None),
            (NucleophileSite::DaN6, "formaldehyde", None),
            (NucleophileSite::DgN2, "acetaldehyde", None),
            (NucleophileSite::Glutathione, "crotonaldehyde", None),
            (NucleophileSite::DgN2, "crotonaldehyde", None),
        ],
        AdductPanelKind::ProteinCysteineProbes => vec![
            (NucleophileSite::CysSh, "iam", None),
            (NucleophileSite::Glutathione, "iam", None),
            (NucleophileSite::CysSh, "nem", None),
            (NucleophileSite::Glutathione, "nem", None),
            (NucleophileSite::CysSh, "4-vinylpyridine", None),
            (NucleophileSite::Glutathione, "4-vinylpyridine", None),
            (NucleophileSite::CysSh, "acrylamide", None),
            (NucleophileSite::Glutathione, "acrylamide", None),
            (NucleophileSite::CysSh, "4-hne", None),
            (NucleophileSite::Glutathione, "4-hne", None),
            (NucleophileSite::CysSh, "badge", None),
            (NucleophileSite::Glutathione, "badge", None),
            (NucleophileSite::CysSh, "acrolein", None),
            (NucleophileSite::Glutathione, "acrolein", None),
        ],
    };

    let mut panel = Vec::with_capacity(entries.len());
    for (site, elec_slug, mech_override) in entries {
        let mut req = AdductBuildRequest::new(site, elec_slug);
        if let Some(mech) = mech_override {
            req = req.with_mechanism(mech);
        }
        panel.push(build_covalent_adduct(&req)?);
    }
    Ok(panel)
}

// ============================================================================
// 5. Batch .mzML MS1 + MS2 Adductomics Screener
// ============================================================================

/// Configuration parameters for batch `.mzML` MS1 + MS2 covalent adduct screening.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdductScreenConfig {
    /// MS1 exact-mass matching tolerance in ppm (default `5.0`, finite in `(0.0, 1000.0]`).
    #[serde(alias = "ms1_tol_ppm")]
    pub ms1_ppm_tol: f64,
    /// MS2 diagnostic fragment / neutral-loss tolerance in ppm (default `10.0`, finite in `(0.0, 1000.0]`).
    #[serde(alias = "ms2_tol_ppm")]
    pub ms2_ppm_tol: f64,
    /// Precursor isolation half-window in Daltons for matching MS2 `precursor_mz` (default `1.0`).
    pub precursor_isolation_da: f64,
    /// Chromatographic retention-time half-window in minutes around the MS1 apex for MS2 lookup (default `0.5`).
    pub rt_window_min: f64,
    /// Minimum MS1 apex peak intensity required to retain a hit (default `100.0`).
    pub min_ms1_intensity: f64,
    /// Minimum MS2 fragment peak intensity required to match a diagnostic rule (default `0.0`).
    pub min_ms2_intensity: f64,
    /// Minimum HRMS isotope envelope cosine similarity for Tier 1 and Tier 2 confirmation (default `0.90`).
    pub min_isotope_cosine: f64,
    /// ESI charge states evaluated per candidate (default `[M+H]+` and `[M+Na]+`).
    pub charge_states: Vec<EsiChargeState>,
    /// Polarity filter (`Polarity::Unknown` screens all polarities; `Positive`/`Negative` restricts scans and ions).
    pub polarity: Polarity,
}

impl Default for AdductScreenConfig {
    fn default() -> Self {
        Self {
            ms1_ppm_tol: 5.0,
            ms2_ppm_tol: 10.0,
            precursor_isolation_da: 1.0,
            rt_window_min: 0.5,
            min_ms1_intensity: 100.0,
            min_ms2_intensity: 0.0,
            min_isotope_cosine: crate::mzml::DEFAULT_MIN_ISOTOPE_COSINE,
            charge_states: vec![EsiChargeState::Protonated(1), EsiChargeState::Sodiated],
            polarity: Polarity::Unknown,
        }
    }
}

impl AdductScreenConfig {
    /// Validate all numerical tolerances and charge states, rejecting `NaN`/`Inf` and out-of-range values.
    ///
    /// # Errors
    /// Returns [`AdductomeError::InvalidParameter`] on any invalid configuration field.
    pub fn validate(&self) -> Result<(), AdductomeError> {
        if !self.ms1_ppm_tol.is_finite() || self.ms1_ppm_tol <= 0.0 || self.ms1_ppm_tol > 1000.0 {
            return Err(AdductomeError::InvalidParameter(format!(
                "ms1_ppm_tol ({}) must be finite and in (0, 1000]",
                self.ms1_ppm_tol
            )));
        }
        if !self.ms2_ppm_tol.is_finite() || self.ms2_ppm_tol <= 0.0 || self.ms2_ppm_tol > 1000.0 {
            return Err(AdductomeError::InvalidParameter(format!(
                "ms2_ppm_tol ({}) must be finite and in (0, 1000]",
                self.ms2_ppm_tol
            )));
        }
        if !self.precursor_isolation_da.is_finite()
            || self.precursor_isolation_da <= 0.0
            || self.precursor_isolation_da > 50.0
        {
            return Err(AdductomeError::InvalidParameter(format!(
                "precursor_isolation_da ({}) must be finite and in (0, 50]",
                self.precursor_isolation_da
            )));
        }
        if !self.rt_window_min.is_finite()
            || self.rt_window_min <= 0.0
            || self.rt_window_min > 60.0
        {
            return Err(AdductomeError::InvalidParameter(format!(
                "rt_window_min ({}) must be finite and in (0, 60]",
                self.rt_window_min
            )));
        }
        if !self.min_ms1_intensity.is_finite() || self.min_ms1_intensity < 0.0 {
            return Err(AdductomeError::InvalidParameter(format!(
                "min_ms1_intensity ({}) must be finite and >= 0",
                self.min_ms1_intensity
            )));
        }
        if !self.min_ms2_intensity.is_finite() || self.min_ms2_intensity < 0.0 {
            return Err(AdductomeError::InvalidParameter(format!(
                "min_ms2_intensity ({}) must be finite and >= 0",
                self.min_ms2_intensity
            )));
        }
        if !self.min_isotope_cosine.is_finite()
            || self.min_isotope_cosine < 0.0
            || self.min_isotope_cosine > 1.0
        {
            return Err(AdductomeError::InvalidParameter(format!(
                "min_isotope_cosine ({}) must be finite and in [0, 1]",
                self.min_isotope_cosine
            )));
        }
        if self.charge_states.is_empty() {
            return Err(AdductomeError::InvalidParameter(
                "charge_states must contain at least one ESI charge state".to_string(),
            ));
        }
        let mut seen_charges = BTreeSet::new();
        for &cs in &self.charge_states {
            cs.validate()?;
            if cs == EsiChargeState::Neutral {
                return Err(AdductomeError::InvalidParameter(
                    "charge_states for .mzML screening cannot include Neutral".to_string(),
                ));
            }
            if !seen_charges.insert(cs) {
                return Err(AdductomeError::InvalidParameter(format!(
                    "duplicate charge state {} in charge_states",
                    cs.label()
                )));
            }
        }
        Ok(())
    }
}

/// Confidence tier assigned to a detected `.mzML` adductomics hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdductConfidenceTier {
    /// MS1 exact mass pass + HRMS isotope envelope pass + >= 1 signature diagnostic MS2 transition matched (or any rule when no signature rule applies).
    #[serde(alias = "Tier1Confirmed")]
    Tier1Confirmed,
    /// MS1 exact mass pass + HRMS isotope envelope pass (no qualifying diagnostic MS2 confirmation).
    #[serde(alias = "Tier2Putative")]
    Tier2Putative,
    /// MS1 exact mass chromatographic apex hit only (isotope envelope below threshold).
    #[serde(alias = "Tier3Ms1Only")]
    Tier3Ms1Only,
}

impl AdductConfidenceTier {
    /// Plain-English tier label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tier1Confirmed => "Tier 1 (Confirmed MS1 + Isotope + MS2)",
            Self::Tier2Putative => "Tier 2 (Putative MS1 + Isotope)",
            Self::Tier3Ms1Only => "Tier 3 (MS1 Exact Mass Only)",
        }
    }
}

/// Details of a single matched MS/MS diagnostic neutral loss or product ion peak.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchedMs2Diagnostic {
    /// Name of the matched [`DiagnosticMs2Rule`].
    pub rule_label: String,
    /// Rule kind (`NeutralLoss` or `ProductIon`).
    pub kind: DiagnosticRuleKind,
    /// Whether this rule is a signature/hallmark adduct transition.
    pub is_signature: bool,
    /// Spectrum index (`MsSpectrum::index`) of the matching MS2 scan.
    pub scan_index: usize,
    /// Native spectrum ID (`MsSpectrum::id`) of the matching MS2 scan.
    pub scan_id: String,
    /// Retention time of the matching MS2 scan in minutes.
    pub retention_time_min: f64,
    /// Precursor `m/z` isolated for this MS2 scan.
    pub precursor_mz: f64,
    /// Observed fragment `m/z` in the MS2 scan.
    pub fragment_mz: f64,
    /// Observed fragment intensity in the MS2 scan.
    pub fragment_intensity: f64,
    /// Expected neutral loss (Da) or product ion `m/z`.
    pub expected_da_or_mz: f64,
    /// Observed neutral loss `(precursor_mz - fragment_mz) * z` (Da) or fragment `m/z`.
    pub observed_da_or_mz: f64,
    /// Signed error in Daltons (`observed_da_or_mz - expected_da_or_mz`).
    pub error_da: f64,
    /// Signed MS2 fragment mass error in ppm (`(fragment_mz - expected_fragment_mz) / expected_fragment_mz * 1e6`).
    pub error_ppm: f64,
}

/// Ranked screening hit for one `(CovalentAdductSpec, EsiChargeState)` pair in an `.mzML` run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdductScreenHit {
    /// Candidate adduct identifier.
    pub adduct_id: String,
    /// Candidate adduct display name.
    pub adduct_name: String,
    /// Canonical Hill formula of the covalent adduct.
    pub adduct_formula_hill: String,
    /// Nucleophile display name.
    pub nucleophile_name: String,
    /// Electrophile display name.
    pub electrophile_name: String,
    /// Matched ESI charge state.
    pub charge_state: EsiChargeState,
    /// Matched ESI ion notation label.
    pub charge_label: String,
    /// Theoretical monoisotopic `m/z`.
    pub theoretical_mz: f64,
    /// Observed monoisotopic `m/z` at the MS1 apex scan.
    pub observed_mz: f64,
    /// Signed MS1 mass error in ppm.
    pub ms1_error_ppm: f64,
    /// Signed MS1 mass error in milliDaltons.
    pub ms1_error_mda: f64,
    /// Chromatographic EIC apex retention time in minutes.
    pub apex_rt_min: f64,
    /// Zero-based spectrum index of the apex MS1 scan.
    pub apex_scan_index: usize,
    /// Native spectrum ID of the apex MS1 scan.
    pub apex_scan_id: String,
    /// MS1 EIC intensity at the apex scan.
    pub apex_intensity: f64,
    /// Integrated EIC peak area (`intensity * min`).
    pub eic_area: f64,
    /// HRMS isotope envelope cosine similarity in `[0.0, 1.0]`.
    pub isotope_cosine: f64,
    /// Number of theoretical isotope peaks matched within `ms1_ppm_tol`.
    pub matched_isotope_peaks: usize,
    /// Total theoretical isotope peaks evaluated.
    pub total_isotope_peaks: usize,
    /// Full [`HrmsMatchReport`] returned by [`crate::mzml::match_hrms_isotope_envelope`].
    pub hrms_report: HrmsMatchReport,
    /// Number of MS2 scans within the RT and precursor isolation window evaluated for this hit.
    pub ms2_scans_evaluated: usize,
    /// Deduplicated best-matched MS/MS diagnostic neutral-loss and product-ion confirmations.
    pub matched_ms2_diagnostics: Vec<MatchedMs2Diagnostic>,
    /// Assigned confidence tier.
    pub confidence_tier: AdductConfidenceTier,
    /// Bounded deterministic composite score in `[0.0, 1.0]`.
    pub composite_score: f64,
}

/// Complete batch screening report returned by [`screen_mzml_for_adducts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdductScreenReport {
    /// Run identifier from `MzmlRun::run_id`.
    pub run_id: String,
    /// SHA-256 digest of the source `.mzML` input bytes.
    pub run_sha256: String,
    /// Total MS1 scans present in the `.mzML` run.
    pub ms1_scan_count: usize,
    /// Total MS2 scans (`ms_level == 2`) present in the `.mzML` run.
    pub ms2_scan_count: usize,
    /// Number of candidate adducts screened.
    pub candidates_screened: usize,
    /// Count of [`AdductConfidenceTier::Tier1Confirmed`] hits.
    pub tier1_confirmed_count: usize,
    /// Count of [`AdductConfidenceTier::Tier2Putative`] hits.
    pub tier2_putative_count: usize,
    /// Count of [`AdductConfidenceTier::Tier3Ms1Only`] hits.
    pub tier3_ms1_only_count: usize,
    /// Deterministically ranked screening hits (Tier -> composite score -> |ppm error| -> name).
    pub hits: Vec<AdductScreenHit>,
    /// Concise plain-English summary of the screening outcome.
    pub summary: String,
}

/// Batch screen an `.mzML` LC-HRMS/MS run for a panel of up to `256` covalent adduct candidates.
///
/// For each candidate and charge state:
/// 1. Builds a polarity-filtered MS1 EIC across polarity-compatible MS1 scans to locate the
///    chromatographic apex and integrate peak area without opposite-polarity interference.
/// 2. Evaluates the HRMS isotope envelope at the apex MS1 scan via
///    [`crate::mzml::match_hrms_isotope_envelope`] and reconciles `hrms_report` against the
///    monoisotopic (`M+0`) index and `config.min_isotope_cosine`.
/// 3. Evaluates all MS2 scans (`ms_level == 2`) within `+/-rt_window_min` and
///    `+/-precursor_isolation_da` against every charge-state-applicable [`DiagnosticMs2Rule`]
///    (both `(precursor_mz - frag_mz) * z` neutral losses and exact product ions within `ms2_ppm_tol`).
/// 4. Assigns [`AdductConfidenceTier`] (`Tier1Confirmed`, `Tier2Putative`, or `Tier3Ms1Only`) and
///    deterministically ranks all hits with zero `NaN`/`Inf`.
///
/// # Errors
/// Returns [`AdductomeError::TooManyCandidates`] if `candidates.len() > MAX_SCREEN_CANDIDATES`,
/// or [`AdductomeError::InvalidParameter`] if `config` contains invalid or non-finite parameters.
pub fn screen_mzml_for_adducts(
    run: &MzmlRun,
    candidates: &[CovalentAdductSpec],
    config: &AdductScreenConfig,
) -> Result<AdductScreenReport, AdductomeError> {
    if candidates.len() > MAX_SCREEN_CANDIDATES {
        return Err(AdductomeError::TooManyCandidates {
            actual: candidates.len(),
            max: MAX_SCREEN_CANDIDATES,
        });
    }
    config.validate()?;

    let ms1_spectra: Vec<&MsSpectrum> = run.ms1_spectra().collect();
    let ms2_spectra: Vec<&MsSpectrum> = run
        .ms2_spectra()
        .filter(|spec| spec.ms_level == 2)
        .collect();

    let mut hits = Vec::new();

    if !ms1_spectra.is_empty() && !candidates.is_empty() {
        for candidate in candidates {
            for &charge_state in &config.charge_states {
                if config.polarity != Polarity::Unknown
                    && charge_state.polarity() != config.polarity
                {
                    continue;
                }
                if let Some(hit) =
                    evaluate_candidate_charge(&ms1_spectra, &ms2_spectra, candidate, charge_state, config)
                {
                    hits.push(hit);
                }
            }
        }
    }

    // Deterministic total ranking: Tier -> composite score -> |MS1 ppm| -> name -> id -> formula -> charge -> scan -> m/z.
    hits.sort_by(|a, b| {
        a.confidence_tier
            .cmp(&b.confidence_tier)
            .then_with(|| b.composite_score.total_cmp(&a.composite_score))
            .then_with(|| a.ms1_error_ppm.abs().total_cmp(&b.ms1_error_ppm.abs()))
            .then_with(|| a.adduct_name.cmp(&b.adduct_name))
            .then_with(|| a.adduct_id.cmp(&b.adduct_id))
            .then_with(|| a.adduct_formula_hill.cmp(&b.adduct_formula_hill))
            .then_with(|| a.charge_state.cmp(&b.charge_state))
            .then_with(|| a.apex_scan_index.cmp(&b.apex_scan_index))
            .then_with(|| a.theoretical_mz.total_cmp(&b.theoretical_mz))
    });

    let mut tier1_confirmed_count = 0usize;
    let mut tier2_putative_count = 0usize;
    let mut tier3_ms1_only_count = 0usize;
    for h in &hits {
        match h.confidence_tier {
            AdductConfidenceTier::Tier1Confirmed => tier1_confirmed_count += 1,
            AdductConfidenceTier::Tier2Putative => tier2_putative_count += 1,
            AdductConfidenceTier::Tier3Ms1Only => tier3_ms1_only_count += 1,
        }
    }

    let summary = format!(
        "Screened {} candidates across {} MS1 and {} MS2 scans: {} total hits ({} Tier 1 confirmed, {} Tier 2 putative, {} Tier 3 MS1-only).",
        candidates.len(),
        ms1_spectra.len(),
        ms2_spectra.len(),
        hits.len(),
        tier1_confirmed_count,
        tier2_putative_count,
        tier3_ms1_only_count
    );

    Ok(AdductScreenReport {
        run_id: run.run_id.clone(),
        run_sha256: run.sha256.clone(),
        ms1_scan_count: ms1_spectra.len(),
        ms2_scan_count: ms2_spectra.len(),
        candidates_screened: candidates.len(),
        tier1_confirmed_count,
        tier2_putative_count,
        tier3_ms1_only_count,
        hits,
        summary,
    })
}

fn evaluate_candidate_charge(
    ms1_spectra: &[&MsSpectrum],
    ms2_spectra: &[&MsSpectrum],
    candidate: &CovalentAdductSpec,
    charge_state: EsiChargeState,
    config: &AdductScreenConfig,
) -> Option<AdductScreenHit> {
    // Resolve exact m/z and simulated isotope envelope for this charge state.
    let (exact_mz, envelope): (f64, Vec<TheoreticalIsotopePeak>) =
        if let Some(env) = candidate.envelope_for(charge_state) {
            (env.exact_mz, env.isotope_envelope.clone())
        } else {
            let exact_mz = charge_state.ion_mz(candidate.monoisotopic_neutral_mass).ok()?;
            let env =
                simulate_isotope_envelope(&candidate.adduct_formula, charge_state, MAX_ISOTOPE_OFFSET)
                    .ok()?;
            (exact_mz, env)
        };

    if !exact_mz.is_finite() || exact_mz <= 0.0 || envelope.is_empty() {
        return None;
    }

    // Use the exact monoisotopic nominal peak centroid (nominal_offset == 0; identical to exact_mz
    // for all C/H/N/O/S/P/F/Cl/Br/I/Si molecules and equal to the true coalesced centroid for Pt/B/Se).
    let mono_idx = envelope
        .iter()
        .position(|p| p.nominal_offset == 0)
        .unwrap_or_else(|| {
            envelope
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    (a.mz - exact_mz)
                        .abs()
                        .total_cmp(&(b.mz - exact_mz).abs())
                })
                .map_or(0, |(i, _)| i)
        });
    let target_mz = envelope[mono_idx].mz;
    if !target_mz.is_finite() || target_mz <= 0.0 {
        return None;
    }

    let expected_polarity = charge_state.polarity();
    let half_da = target_mz * (config.ms1_ppm_tol * 1e-6);
    if !half_da.is_finite() || half_da <= 0.0 {
        return None;
    }

    // Step 1: Build polarity-filtered EIC points and locate the apex MS1 scan in a single pass
    // so polarity-switching runs never inject opposite-polarity zeros or foreign peaks into EIC area.
    let mut eic_rt_min = Vec::new();
    let mut eic_intensities = Vec::new();
    let mut best_apex: Option<(&MsSpectrum, f64)> = None;
    for &spec in ms1_spectra {
        if !spec.retention_time_min.is_finite() {
            continue;
        }
        if spec.polarity != Polarity::Unknown && spec.polarity != expected_polarity {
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
        let scan_inten = if sum.is_finite() && sum >= 0.0 {
            sum
        } else {
            0.0
        };
        eic_rt_min.push(spec.retention_time_min);
        eic_intensities.push(scan_inten);

        if scan_inten > 0.0 {
            let replace = match best_apex {
                None => true,
                Some((prev_spec, prev_sum)) => {
                    scan_inten > prev_sum
                        || (scan_inten == prev_sum && spec.index < prev_spec.index)
                }
            };
            if replace {
                best_apex = Some((spec, scan_inten));
            }
        }
    }

    let (apex_spec, apex_intensity) = best_apex?;
    if !apex_intensity.is_finite() || apex_intensity < config.min_ms1_intensity {
        return None;
    }
    let apex_rt_min = apex_spec.retention_time_min;

    let eic = ChromatogramTrace::from_points(
        format!("EIC {target_mz:.4} +/- {:.2} ppm", config.ms1_ppm_tol),
        ChromatogramKind::Eic,
        eic_rt_min,
        eic_intensities,
        Some(target_mz),
    );

    // Step 2: Match full HRMS isotope envelope on the apex MS1 spectrum.
    let theo_pairs = isotope_envelope_to_mzml_pairs(&envelope);
    let mut hrms_report = match_hrms_isotope_envelope(apex_spec, &theo_pairs, config.ms1_ppm_tol);

    let mono_match = hrms_report.peak_matches.get(mono_idx)?;
    let observed_mz = mono_match.observed_mz?;
    let ms1_error_ppm = mono_match.mass_error_ppm?;
    let ms1_error_mda = mono_match.mass_error_mda?;
    if !(observed_mz.is_finite() && ms1_error_ppm.is_finite() && ms1_error_mda.is_finite()) {
        return None;
    }

    let strongest_matched = hrms_report
        .peak_matches
        .iter()
        .max_by(|a, b| a.theoretical_intensity.total_cmp(&b.theoretical_intensity))
        .is_some_and(|m| m.observed_mz.is_some());
    let mono_matched = hrms_report
        .peak_matches
        .get(mono_idx)
        .is_some_and(|m| m.observed_mz.is_some());

    let isotope_cosine = if hrms_report.isotope_cosine.is_finite() {
        hrms_report.isotope_cosine.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let isotope_pass = if theo_pairs.len() == 1 {
        hrms_report.matched_peaks == 1
    } else {
        strongest_matched
            && mono_matched
            && hrms_report.matched_peaks >= 2
            && isotope_cosine >= config.min_isotope_cosine
    };

    // Reconcile hrms_report against mono_idx (for Pt/Se/B where index 0 is lighter than M+0)
    // and config.min_isotope_cosine so hrms_report always agrees with AdductScreenHit.
    hrms_report.monoisotopic_error_ppm = Some(ms1_error_ppm);
    hrms_report.passed = isotope_pass;
    hrms_report.summary = if isotope_pass {
        format!(
            "PASS: matched {}/{} isotope peaks within +/-{:.2} ppm (mean |dm| = {:.3} ppm, cosine = {:.4}, threshold {:.2})",
            hrms_report.matched_peaks,
            hrms_report.total_peaks,
            config.ms1_ppm_tol,
            hrms_report.mean_abs_error_ppm.unwrap_or(0.0),
            isotope_cosine,
            config.min_isotope_cosine
        )
    } else {
        format!(
            "FAIL: matched {}/{} peaks within +/-{:.2} ppm, isotope cosine = {:.4} (threshold {:.2})",
            hrms_report.matched_peaks,
            hrms_report.total_peaks,
            config.ms1_ppm_tol,
            isotope_cosine,
            config.min_isotope_cosine
        )
    };

    // Step 3: Screen MS2 scans within +/-rt_window_min and +/-precursor_isolation_da.
    let qualifying_ms2: Vec<&MsSpectrum> = ms2_spectra
        .iter()
        .copied()
        .filter(|spec| {
            if !spec.retention_time_min.is_finite()
                || (spec.retention_time_min - apex_rt_min).abs() > config.rt_window_min
            {
                return false;
            }
            if spec.polarity != Polarity::Unknown && spec.polarity != expected_polarity {
                return false;
            }
            spec.precursor_mz.is_some_and(|pmz| {
                pmz.is_finite() && (pmz - exact_mz).abs() <= config.precursor_isolation_da
            })
        })
        .collect();

    let matched_ms2_diagnostics = match_ms2_rules(
        &qualifying_ms2,
        &candidate.diagnostic_rules,
        charge_state,
        apex_rt_min,
        config,
    );

    // Step 4: Assign confidence tier. Require at least one signature diagnostic MS2 match
    // whenever signature rules apply to this charge state (preventing background unmodified
    // ions such as [Gua+H]+ or [GSH+H]+ alone from awarding Tier1Confirmed).
    let has_applicable_signature_rule = candidate
        .diagnostic_rules
        .iter()
        .any(|r| r.is_signature && r.applies_to(charge_state));
    let has_signature_ms2_match = matched_ms2_diagnostics.iter().any(|m| m.is_signature);
    let ms2_confirmed = if has_applicable_signature_rule {
        has_signature_ms2_match
    } else {
        !matched_ms2_diagnostics.is_empty()
    };

    let confidence_tier = if isotope_pass && ms2_confirmed {
        AdductConfidenceTier::Tier1Confirmed
    } else if isotope_pass {
        AdductConfidenceTier::Tier2Putative
    } else {
        AdductConfidenceTier::Tier3Ms1Only
    };

    // Step 5: Compute bounded finite composite score in [0.0, 1.0].
    let ms1_mass_score = (1.0 - (ms1_error_ppm.abs() / config.ms1_ppm_tol)).clamp(0.0, 1.0);
    let ms2_score = if matched_ms2_diagnostics.is_empty() {
        0.0
    } else {
        let applicable_rules = candidate
            .diagnostic_rules
            .iter()
            .filter(|r| r.applies_to(charge_state))
            .count()
            .max(1);
        let rule_frac =
            (matched_ms2_diagnostics.len() as f64 / applicable_rules as f64).clamp(0.0, 1.0);
        let sig_bonus = if has_signature_ms2_match { 0.35 } else { 0.0 };
        let mean_ms2_acc = matched_ms2_diagnostics
            .iter()
            .map(|m| (1.0 - (m.error_ppm.abs() / config.ms2_ppm_tol)).clamp(0.0, 1.0))
            .sum::<f64>()
            / matched_ms2_diagnostics.len() as f64;
        (0.45 * rule_frac + sig_bonus + 0.20 * mean_ms2_acc).clamp(0.0, 1.0)
    };
    let raw_composite = 0.30 * ms1_mass_score + 0.35 * isotope_cosine + 0.35 * ms2_score;
    let composite_score = if raw_composite.is_finite() {
        raw_composite.clamp(0.0, 1.0)
    } else {
        0.0
    };

    let eic_area = eic.main_peak().map_or(eic.total_area, |p| p.area);
    let eic_area = if eic_area.is_finite() && eic_area >= 0.0 {
        eic_area
    } else {
        0.0
    };

    Some(AdductScreenHit {
        adduct_id: candidate.id.clone(),
        adduct_name: candidate.name.clone(),
        adduct_formula_hill: candidate.adduct_formula_hill.clone(),
        nucleophile_name: candidate.nucleophile_name.clone(),
        electrophile_name: candidate.electrophile_name.clone(),
        charge_state,
        charge_label: charge_state.label(),
        theoretical_mz: target_mz,
        observed_mz,
        ms1_error_ppm,
        ms1_error_mda,
        apex_rt_min,
        apex_scan_index: apex_spec.index,
        apex_scan_id: apex_spec.id.clone(),
        apex_intensity,
        eic_area,
        isotope_cosine,
        matched_isotope_peaks: hrms_report.matched_peaks,
        total_isotope_peaks: hrms_report.total_peaks,
        hrms_report,
        ms2_scans_evaluated: qualifying_ms2.len(),
        matched_ms2_diagnostics,
        confidence_tier,
        composite_score,
    })
}

fn match_ms2_rules(
    ms2_scans: &[&MsSpectrum],
    rules: &[DiagnosticMs2Rule],
    charge_state: EsiChargeState,
    apex_rt_min: f64,
    config: &AdductScreenConfig,
) -> Vec<MatchedMs2Diagnostic> {
    if ms2_scans.is_empty() || rules.is_empty() {
        return Vec::new();
    }
    let z = f64::from(charge_state.abs_charge());
    let mut matched = Vec::new();

    for rule in rules {
        if !rule.target_da_or_mz.is_finite() || rule.target_da_or_mz <= 0.0 {
            continue;
        }
        if !rule.applies_to(charge_state) {
            continue;
        }

        let mut best: Option<MatchedMs2Diagnostic> = None;

        for &spec in ms2_scans {
            let Some(prec_mz) = spec.precursor_mz else {
                continue;
            };
            if !prec_mz.is_finite() || prec_mz <= 0.0 {
                continue;
            }

            for (&frag_mz, &frag_inten) in spec.mz.iter().zip(&spec.intensities) {
                if !frag_mz.is_finite()
                    || frag_mz <= 0.0
                    || !frag_inten.is_finite()
                    || frag_inten <= 0.0
                    || frag_inten < config.min_ms2_intensity
                {
                    continue;
                }

                let candidate_match = match rule.kind {
                    DiagnosticRuleKind::NeutralLoss => {
                        let expected_loss = rule.target_da_or_mz;
                        let expected_frag_mz = prec_mz - (expected_loss / z);
                        if !expected_frag_mz.is_finite() || expected_frag_mz <= 0.0 {
                            continue;
                        }
                        let half_da = expected_frag_mz * (config.ms2_ppm_tol * 1e-6);
                        if (frag_mz - expected_frag_mz).abs() > half_da {
                            continue;
                        }
                        let observed_loss = (prec_mz - frag_mz) * z;
                        let error_da = observed_loss - expected_loss;
                        // Signed MS2 fragment mass error: positive when observed fragment_mz > expected_frag_mz,
                        // matching ProductIon's sign convention.
                        let error_ppm = ((frag_mz - expected_frag_mz) / expected_frag_mz) * 1e6;
                        if !(observed_loss.is_finite()
                            && error_da.is_finite()
                            && error_ppm.is_finite())
                        {
                            continue;
                        }
                        MatchedMs2Diagnostic {
                            rule_label: rule.label.clone(),
                            kind: rule.kind,
                            is_signature: rule.is_signature,
                            scan_index: spec.index,
                            scan_id: spec.id.clone(),
                            retention_time_min: spec.retention_time_min,
                            precursor_mz: prec_mz,
                            fragment_mz: frag_mz,
                            fragment_intensity: frag_inten,
                            expected_da_or_mz: expected_loss,
                            observed_da_or_mz: observed_loss,
                            error_da,
                            error_ppm,
                        }
                    }
                    DiagnosticRuleKind::ProductIon => {
                        let expected_mz = rule.target_da_or_mz;
                        let half_da = expected_mz * (config.ms2_ppm_tol * 1e-6);
                        if (frag_mz - expected_mz).abs() > half_da {
                            continue;
                        }
                        let error_da = frag_mz - expected_mz;
                        let error_ppm = (error_da / expected_mz) * 1e6;
                        if !(error_da.is_finite() && error_ppm.is_finite()) {
                            continue;
                        }
                        MatchedMs2Diagnostic {
                            rule_label: rule.label.clone(),
                            kind: rule.kind,
                            is_signature: rule.is_signature,
                            scan_index: spec.index,
                            scan_id: spec.id.clone(),
                            retention_time_min: spec.retention_time_min,
                            precursor_mz: prec_mz,
                            fragment_mz: frag_mz,
                            fragment_intensity: frag_inten,
                            expected_da_or_mz: expected_mz,
                            observed_da_or_mz: frag_mz,
                            error_da,
                            error_ppm,
                        }
                    }
                };

                let replace = match &best {
                    None => true,
                    Some(prev) => prev
                        .fragment_intensity
                        .total_cmp(&candidate_match.fragment_intensity)
                        .then_with(|| {
                            candidate_match
                                .error_ppm
                                .abs()
                                .total_cmp(&prev.error_ppm.abs())
                        })
                        .then_with(|| {
                            (candidate_match.retention_time_min - apex_rt_min)
                                .abs()
                                .total_cmp(&(prev.retention_time_min - apex_rt_min).abs())
                        })
                        .then_with(|| candidate_match.scan_index.cmp(&prev.scan_index))
                        .then_with(|| candidate_match.fragment_mz.total_cmp(&prev.fragment_mz))
                        .is_lt(),
                };
                if replace {
                    best = Some(candidate_match);
                }
            }
        }

        if let Some(m) = best {
            matched.push(m);
        }
    }

    // Sort matched diagnostics deterministically: signature -> intensity -> label -> scan -> m/z.
    matched.sort_by(|a, b| {
        b.is_signature
            .cmp(&a.is_signature)
            .then_with(|| b.fragment_intensity.total_cmp(&a.fragment_intensity))
            .then_with(|| a.rule_label.cmp(&b.rule_label))
            .then_with(|| a.scan_index.cmp(&b.scan_index))
            .then_with(|| a.fragment_mz.total_cmp(&b.fragment_mz))
    });
    matched
}
