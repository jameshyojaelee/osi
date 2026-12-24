declare module '@engine/pstash-thermodynamics' {
  export type PolymeraseId = 'q5' | 'phusion' | 'taq' | 'basic';

  export interface ThermoParams {
    polymerase?: PolymeraseId;
    primerConcentrationNm?: number;
    monovalentMm?: number;
    mg2Mm?: number;
    dntpMm?: number;
    temperatureC?: number;
  }

  export interface TmResult {
    sequence: string;
    length: number;
    tm: number;
    tmBasic: number;
    gcPercent: number;
    deltaH: number;
    deltaS: number;
    deltaG: number;
    molecularWeightDa: number;
    extinctionCoeff260: number;
    hasGcClamp: boolean;
    maxHomopolymer: number;
    polymerase: PolymeraseId;
  }

  export interface PairTaResult {
    polymerase: PolymeraseId;
    forwardTm: TmResult;
    reverseTm: TmResult;
    tmDiff: number;
    recommendedTa: number;
    warnings: string[];
  }

  export interface SecondaryStructureResult {
    kind: 'hairpin' | 'self_dimer' | 'hetero_dimer';
    deltaG: number;
    tm: number;
    stemLength: number;
    involves3PrimeEnd: boolean;
    alignmentDiagram: string;
    severity: 'none' | 'low' | 'warning' | 'critical';
  }

  export interface SecondaryStructureBundle {
    hairpin: SecondaryStructureResult;
    selfDimer: SecondaryStructureResult;
  }

  export interface CloningMixInsertInput {
    name: string;
    lengthBp: number;
    concentrationNgUl: number;
    molarRatio: number;
  }

  export interface CloningMixInput {
    method: 'gibson' | 'golden_gate' | 'ligation';
    vectorName: string;
    vectorLengthBp: number;
    vectorMassNg: number;
    vectorConcentrationNgUl: number;
    inserts: CloningMixInsertInput[];
    totalReactionVolumeUl?: number;
    reactionCount?: number;
    includeTenPercentOverage?: boolean;
  }

  export interface CloningMixLine {
    reagent: string;
    requiredMassNg?: number;
    pmol?: number;
    volumePerRxnUl: number;
    totalMasterMixUl: number;
    warning?: string;
  }

  export interface CloningMixResult {
    method: CloningMixInput['method'];
    vectorPmol: number;
    totalDnaPmol: number;
    scaleFactor: number;
    waterPerRxnUl: number;
    lines: CloningMixLine[];
    warnings: string[];
  }

  export interface NucleicAcidConversionResult {
    molecule: 'dsDNA' | 'ssDNA' | 'RNA';
    lengthNt: number;
    molecularWeightDa: number;
    ngPerUl: number;
    nM: number;
    pmolPerUl: number;
    copiesPerUl: number;
  }

  export interface OligoResuspensionResult {
    yieldNmol: number;
    targetStockUm: number;
    bufferToAddUl: number;
    workingStockUm: number;
    workingStockTransferUl: number;
    workingWaterUl: number;
  }

  export interface SerialDilutionStep {
    step: number;
    label: string;
    concentration: number;
    transferFromPrevUl: number;
    diluentUl: number;
    finalVolumeUl: number;
  }

  export function normalizeOligoSequence(seq: string): string;
  export function calculateTm(seq: string, params?: ThermoParams): TmResult;
  export function calculatePairTa(fwdSeq: string, revSeq: string, params?: PolymeraseId | ThermoParams): PairTaResult;
  export function analyzeSecondaryStructure(seq: string, params?: ThermoParams): SecondaryStructureBundle;
  export function analyzeHeteroDimer(seqA: string, seqB: string, params?: ThermoParams): SecondaryStructureResult;
  export function calculateCloningMix(input: CloningMixInput): CloningMixResult;
  export function convertNucleicAcidUnits(params: {
    molecule: 'dsDNA' | 'ssDNA' | 'RNA';
    lengthNt: number;
    value: number;
    unit: 'ng_per_ul' | 'nM';
  }): NucleicAcidConversionResult;
  export function calculateOligoResuspension(
    yieldNmol: number,
    targetStockUm?: number,
    workingStockUm?: number,
    workingTotalUl?: number,
  ): OligoResuspensionResult;
  export function calculateSerialDilution(params: {
    startConcentration: number;
    dilutionFactor: number;
    steps: number;
    finalVolumePerStepUl: number;
  }): SerialDilutionStep[];
}
