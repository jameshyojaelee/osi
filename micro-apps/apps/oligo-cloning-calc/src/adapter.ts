import {
  calculateCloningMix,
  calculateOligoResuspension,
  calculateSerialDilution,
  convertNucleicAcidUnits,
  normalizeOligoSequence,
  type CloningMixInput,
  type CloningMixResult,
  type NucleicAcidConversionResult,
  type OligoResuspensionResult,
  type SerialDilutionStep,
} from '@engine/pstash-thermodynamics';
import { toCsv } from '@openscienceinfra/plate-kit';
import {
  finiteOrNull,
  invalid,
  measured,
  overallQc,
  record,
  refused,
  resultsFor,
  type EnginePlan,
  type QcCheck,
  type Quantity,
} from '@openscienceinfra/app-kit';

/** All thermodynamic, molarity, resuspension, dilution, and assembly math belongs to pStash. */
export type PolymeraseChoice = 'q5' | 'phusion' | 'taq' | 'basic';

export interface PrimerThermoInput {
  sequence: string;
  pairSequence?: string;
  polymerase: PolymeraseChoice;
  primerConcentrationNm?: number;
  monovalentMm?: number;
  mg2Mm?: number;
  dntpMm?: number;
}

export interface PreparedPrimerThermo {
  input: PrimerThermoInput;
  normalizedForward: string;
  normalizedReverse: string | null;
  plan: EnginePlan;
}

function checkSequence(raw: string, label: string): string {
  const clean = normalizeOligoSequence(raw);
  if (clean.length < 5) invalid(`${label} needs at least 5 DNA/RNA bases`);
  return clean;
}

function checkPositive(value: number | undefined, label: string): number | undefined {
  if (value === undefined) return undefined;
  if (!(Number.isFinite(value) && value > 0)) invalid(`${label} must be a finite number above 0`);
  return value;
}

function checkNonNegative(value: number | undefined, label: string): number | undefined {
  if (value === undefined) return undefined;
  if (!(Number.isFinite(value) && value >= 0)) invalid(`${label} must be a finite number of at least 0`);
  return value;
}

/** Build a pStash engine plan delegating primer thermodynamics to `pstash.oligo_thermodynamics`. */
export function preparePrimerThermo(input: PrimerThermoInput): PreparedPrimerThermo {
  const normalizedForward = checkSequence(input.sequence, 'Forward sequence');
  const normalizedReverse =
    input.pairSequence && input.pairSequence.trim().length > 0
      ? checkSequence(input.pairSequence, 'Reverse sequence')
      : null;

  const args: Record<string, unknown> = {
    sequence: normalizedForward,
    polymerase: input.polymerase,
    ...(normalizedReverse ? { pairSequence: normalizedReverse } : {}),
    ...(checkPositive(input.primerConcentrationNm, 'Primer concentration') !== undefined
      ? { primerConcentrationNm: input.primerConcentrationNm }
      : {}),
    ...(checkNonNegative(input.monovalentMm, 'Monovalent salt') !== undefined
      ? { monovalentMm: input.monovalentMm }
      : {}),
    ...(checkNonNegative(input.mg2Mm, 'Mg2+ concentration') !== undefined
      ? { mg2Mm: input.mg2Mm }
      : {}),
    ...(checkNonNegative(input.dntpMm, 'dNTP concentration') !== undefined
      ? { dntpMm: input.dntpMm }
      : {}),
  };

  return {
    input,
    normalizedForward,
    normalizedReverse,
    plan: {
      schemaVersion: 'osi-engine-plan.v1',
      app: 'oligo-cloning-calc',
      engine: 'pstash',
      session: 'one_engine_session',
      files: [],
      steps: [{ id: 'thermo', capability: 'pstash.oligo_thermodynamics', args }],
    },
  };
}

export interface PrimerThermoReport {
  schemaVersion: 'oligo-cloning-calc.thermo.v1';
  engine: { app: string; version: string | null; via: string };
  polymerase: PolymeraseChoice;
  sequence: string;
  pairSequence: string | null;
  lengthNt: number;
  tm: Quantity;
  tmBasic: Quantity;
  gcPercent: Quantity;
  molecularWeightDa: Quantity;
  extinctionCoeff260: Quantity;
  deltaH: Quantity;
  deltaS: Quantity;
  deltaG: Quantity;
  hasGcClamp: boolean;
  maxHomopolymer: number;
  hairpinDg: Quantity;
  homodimerDg: Quantity;
  heterodimerDg: Quantity;
  recommendedTa: Quantity;
  tmDiff: Quantity;
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

export function finishPrimerThermo(prepared: PreparedPrimerThermo, input: unknown): PrimerThermoReport {
  const { results, engine } = resultsFor(prepared.plan, input);
  const raw = record(results.thermo, 'The primer thermodynamics result');

  const tm = measured(finiteOrNull(raw.tm), '°C', 'a finite Tm from pStash');
  const tmBasic = measured(finiteOrNull(raw.tmBasic), '°C', 'a finite basic Tm from pStash');
  const gcPercent = measured(finiteOrNull(raw.gcPercent), '%', 'GC content from pStash');
  const molecularWeightDa = measured(finiteOrNull(raw.molecularWeightDa), 'Da', 'molecular weight from pStash');
  const extinctionCoeff260 = measured(finiteOrNull(raw.extinctionCoeff260), 'L/(mol·cm)', 'extinction coefficient from pStash');
  const deltaH = measured(finiteOrNull(raw.deltaH), 'kcal/mol', 'deltaH from pStash');
  const deltaS = measured(finiteOrNull(raw.deltaS), 'cal/(mol·K)', 'deltaS from pStash');
  const deltaG = measured(finiteOrNull(raw.deltaG), 'kcal/mol', 'deltaG from pStash');
  const hairpinDg = measured(finiteOrNull(raw.hairpinDg), 'kcal/mol', 'hairpin deltaG from pStash');
  const homodimerDg = measured(finiteOrNull(raw.homodimerDg), 'kcal/mol', 'homodimer deltaG from pStash');

  const hasPair = prepared.normalizedReverse !== null;
  const heterodimerDg = hasPair
    ? measured(finiteOrNull(raw.heterodimerDg), 'kcal/mol', 'heterodimer deltaG from pStash')
    : refused('kcal/mol', 'a reverse primer sequence');
  const recommendedTa = hasPair
    ? measured(finiteOrNull(raw.recommendedTa ?? raw.pairTa), '°C', 'recommended Ta from pStash')
    : refused('°C', 'a reverse primer sequence');
  const tmDiff = hasPair
    ? measured(finiteOrNull(raw.tmDiff), '°C', 'primer Tm difference from pStash')
    : refused('°C', 'a reverse primer sequence');

  const hasGcClamp = Boolean(raw.hasGcClamp);
  const maxHomopolymer = finiteOrNull(raw.maxHomopolymer) ?? 0;
  const checks: QcCheck[] = [];

  if (gcPercent.status === 'measured') {
    const ok = gcPercent.value >= 40 && gcPercent.value <= 60;
    checks.push({
      id: 'gc_content',
      status: ok ? 'pass' : 'flagged',
      detail: `GC content is ${gcPercent.value.toFixed(1)}% (typical target 40–60%)`,
    });
  } else {
    checks.push({ id: 'gc_content', status: 'refused', detail: 'GC content was not returned by pStash' });
  }

  checks.push({
    id: 'gc_clamp',
    status: hasGcClamp ? 'pass' : 'flagged',
    detail: hasGcClamp ? '3′ end has a balanced GC clamp' : '3′ end lacks a balanced 1–2 G/C clamp',
  });

  checks.push({
    id: 'homopolymer',
    status: maxHomopolymer <= 4 ? 'pass' : 'flagged',
    detail: `Longest homopolymer run is ${maxHomopolymer} nt (limit 4 nt)`,
  });

  if (hairpinDg.status === 'measured') {
    checks.push({
      id: 'hairpin',
      status: hairpinDg.value > -6 ? 'pass' : 'flagged',
      detail: `Hairpin ΔG is ${hairpinDg.value.toFixed(2)} kcal/mol (flag below -6 kcal/mol)`,
    });
  }

  if (homodimerDg.status === 'measured') {
    checks.push({
      id: 'homodimer',
      status: homodimerDg.value > -6 ? 'pass' : 'flagged',
      detail: `Self-dimer ΔG is ${homodimerDg.value.toFixed(2)} kcal/mol (flag below -6 kcal/mol)`,
    });
  }

  if (hasPair) {
    if (tmDiff.status === 'measured') {
      checks.push({
        id: 'tm_match',
        status: tmDiff.value <= 3 ? 'pass' : 'flagged',
        detail: `Primer pair ΔTm is ${tmDiff.value.toFixed(1)} °C (target ≤ 3 °C)`,
      });
    }
    if (heterodimerDg.status === 'measured') {
      checks.push({
        id: 'heterodimer',
        status: heterodimerDg.value > -6 ? 'pass' : 'flagged',
        detail: `Heterodimer ΔG is ${heterodimerDg.value.toFixed(2)} kcal/mol (flag below -6 kcal/mol)`,
      });
    }
  } else {
    checks.push({
      id: 'pair_ta',
      status: 'not_evaluated',
      detail: 'No reverse primer supplied, so pair Ta and heterodimer were not evaluated',
    });
  }

  return {
    schemaVersion: 'oligo-cloning-calc.thermo.v1',
    engine,
    polymerase: prepared.input.polymerase,
    sequence: prepared.normalizedForward,
    pairSequence: prepared.normalizedReverse,
    lengthNt: prepared.normalizedForward.length,
    tm,
    tmBasic,
    gcPercent,
    molecularWeightDa,
    extinctionCoeff260,
    deltaH,
    deltaS,
    deltaG,
    hasGcClamp,
    maxHomopolymer,
    hairpinDg,
    homodimerDg,
    heterodimerDg,
    recommendedTa,
    tmDiff,
    checks,
    qc: overallQc(checks),
  };
}

export interface MolarityReport {
  schemaVersion: 'oligo-cloning-calc.molarity.v1';
  engine: { app: 'pstash'; via: string };
  result: NucleicAcidConversionResult;
  ngPerUl: Quantity;
  nM: Quantity;
  pmolPerUl: Quantity;
  copiesPerUl: Quantity;
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

/** Delegates dsDNA / ssDNA / RNA molarity conversion directly to pStash bio-core. */
export function computeMolarity(params: {
  molecule: 'dsDNA' | 'ssDNA' | 'RNA';
  lengthNt: number;
  value: number;
  unit: 'ng_per_ul' | 'nM';
}): MolarityReport {
  if (!(Number.isFinite(params.lengthNt) && params.lengthNt > 0)) invalid('Length must be above 0 nt/bp');
  if (!(Number.isFinite(params.value) && params.value > 0)) invalid('Concentration must be above 0');
  const result = convertNucleicAcidUnits(params);
  const checks: QcCheck[] = [
    {
      id: 'molecular_weight',
      status: 'pass',
      detail: `Computed ${result.molecule} MW = ${result.molecularWeightDa.toLocaleString()} Da via pStash bio-core`,
    },
  ];
  return {
    schemaVersion: 'oligo-cloning-calc.molarity.v1',
    engine: { app: 'pstash', via: 'linked bio-core module' },
    result,
    ngPerUl: measured(result.ngPerUl, 'ng/µL'),
    nM: measured(result.nM, 'nM'),
    pmolPerUl: measured(result.pmolPerUl, 'pmol/µL'),
    copiesPerUl: measured(result.copiesPerUl, 'copies/µL'),
    checks,
    qc: overallQc(checks),
  };
}

export interface DilutionPlanReport {
  schemaVersion: 'oligo-cloning-calc.dilution.v1';
  engine: { app: 'pstash'; via: string };
  resuspension: OligoResuspensionResult | null;
  serialSteps: SerialDilutionStep[];
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

/** Delegates oligo resuspension and serial dilution planning directly to pStash bio-core. */
export function planDilutions(params: {
  resuspension?: { yieldNmol: number; targetStockUm: number; workingStockUm: number; workingTotalUl: number };
  serial?: { startConcentration: number; dilutionFactor: number; steps: number; finalVolumePerStepUl: number };
}): DilutionPlanReport {
  if (!params.resuspension && !params.serial) invalid('Provide a resuspension or serial dilution specification');
  const checks: QcCheck[] = [];
  let resuspension: OligoResuspensionResult | null = null;
  if (params.resuspension) {
    const r = params.resuspension;
    if (!(Number.isFinite(r.yieldNmol) && r.yieldNmol > 0)) invalid('Oligo yield (nmol) must be above 0');
    resuspension = calculateOligoResuspension(r.yieldNmol, r.targetStockUm, r.workingStockUm, r.workingTotalUl);
    checks.push({
      id: 'resuspension_pipetting',
      status: resuspension.workingStockTransferUl >= 0.5 ? 'pass' : 'flagged',
      detail: `Working aliquot transfer is ${resuspension.workingStockTransferUl} µL (flag below 0.5 µL)`,
    });
  }

  let serialSteps: SerialDilutionStep[] = [];
  if (params.serial) {
    const s = params.serial;
    if (!(Number.isFinite(s.startConcentration) && s.startConcentration > 0)) invalid('Start concentration must be above 0');
    if (!(Number.isFinite(s.dilutionFactor) && s.dilutionFactor > 1)) invalid('Dilution factor must be above 1');
    if (!(Number.isFinite(s.finalVolumePerStepUl) && s.finalVolumePerStepUl > 0)) invalid('Final volume per step must be above 0');
    serialSteps = calculateSerialDilution(s);
    const minTransfer = Math.min(...serialSteps.slice(1).map((step) => step.transferFromPrevUl));
    checks.push({
      id: 'serial_pipetting',
      status: minTransfer >= 1 ? 'pass' : 'flagged',
      detail: `Minimum serial transfer volume is ${minTransfer} µL (flag below 1 µL)`,
    });
  }

  return {
    schemaVersion: 'oligo-cloning-calc.dilution.v1',
    engine: { app: 'pstash', via: 'linked bio-core module' },
    resuspension,
    serialSteps,
    checks,
    qc: overallQc(checks),
  };
}

export interface AssemblyReport {
  schemaVersion: 'oligo-cloning-calc.assembly.v1';
  engine: { app: 'pstash'; via: string };
  result: CloningMixResult;
  vectorPmol: Quantity;
  totalDnaPmol: Quantity;
  waterPerRxnUl: Quantity;
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

/** Delegates Gibson / Golden Gate / Ligation molar stoichiometry directly to pStash bio-core. */
export function computeAssembly(input: CloningMixInput): AssemblyReport {
  if (input.inserts.length === 0) invalid('Provide at least one insert fragment');
  const result = calculateCloningMix(input);
  const checks: QcCheck[] =
    result.warnings.length === 0
      ? [{ id: 'assembly_stoichiometry', status: 'pass', detail: 'All DNA masses, molar ratios, and pipetting volumes are within target limits' }]
      : result.warnings.map((w, i) => ({ id: `assembly_warning_${i + 1}`, status: 'flagged' as const, detail: w }));

  return {
    schemaVersion: 'oligo-cloning-calc.assembly.v1',
    engine: { app: 'pstash', via: 'linked bio-core module' },
    result,
    vectorPmol: measured(result.vectorPmol, 'pmol'),
    totalDnaPmol: measured(result.totalDnaPmol, 'pmol'),
    waterPerRxnUl: measured(result.waterPerRxnUl, 'µL'),
    checks,
    qc: overallQc(checks),
  };
}

export function assemblyToCsv(report: AssemblyReport): string {
  return toCsv([
    ['reagent', 'required_mass_ng', 'pmol', 'volume_per_rxn_ul', 'total_master_mix_ul', 'warning'],
    ...report.result.lines.map((l) => [
      l.reagent,
      l.requiredMassNg ?? null,
      l.pmol ?? null,
      l.volumePerRxnUl,
      l.totalMasterMixUl,
      l.warning ?? null,
    ]),
  ]);
}
