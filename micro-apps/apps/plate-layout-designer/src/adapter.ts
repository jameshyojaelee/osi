import {
  assertPlate,
  plateIssues,
  plateToCsv,
  plateToDesign,
  plateToJson,
  type DesignV1,
  type PlateDocument,
  type PlateIssue,
  type WellRole,
} from '@openscienceinfra/plate-kit';
import {
  overallQc,
  plateHandoff,
  type HandoffEnvelope,
  type QcCheck,
} from '@openscienceinfra/app-kit';

export const DOWNSTREAM_TARGETS = {
  elisalab: 'ElisaLab (ELISA 4PL/5PL assay)',
  'qpcr-abs-quant': 'qPCR Abs Quant (QuantStudio absolute quantification)',
  sigcurve: 'SigCurve (statistical curves & tables)',
  'lab-skills': 'Lab Skills (Python assay runners)',
} as const;
export type DownstreamTarget = keyof typeof DOWNSTREAM_TARGETS;

export interface PlateSummary {
  schemaVersion: 'plate-layout-designer.summary.v1';
  plateId: string;
  label: string;
  format: PlateDocument['format'];
  counts: Record<WellRole, number>;
  occupiedWells: number;
  biologicalUnits: string[];
  conditions: string[];
  replicateGroups: Array<{
    replicateGroup: string;
    role: WellRole;
    wells: string[];
    unitId: string | null;
    condition: string | null;
  }>;
  standardLevels: number;
  standardUnit: string | null;
  issues: PlateIssue[];
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

export function summarizePlate(plate: PlateDocument): PlateSummary {
  const issues = plateIssues(plate);
  const counts: Record<WellRole, number> = {
    sample: 0,
    standard: 0,
    blank: 0,
    control_pos: 0,
    control_neg: 0,
    empty: 0,
  };
  const unitSet = new Set<string>();
  const conditionSet = new Set<string>();
  const standardConcs = new Set<number>();
  let standardUnit: string | null = null;
  const groups = new Map<
    string,
    {
      replicateGroup: string;
      role: WellRole;
      wells: string[];
      unitId: string | null;
      condition: string | null;
    }
  >();

  for (const w of plate.wells) {
    counts[w.role] += 1;
    if (w.unitId) unitSet.add(w.unitId);
    if (w.condition) conditionSet.add(w.condition);
    if (w.role === 'standard' && w.concentration !== null) {
      standardConcs.add(w.concentration);
      if (standardUnit === null && w.concentrationUnit) standardUnit = w.concentrationUnit;
    }
    if (w.replicateGroup) {
      const existing = groups.get(w.replicateGroup);
      if (existing) {
        existing.wells.push(w.well);
      } else {
        groups.set(w.replicateGroup, {
          replicateGroup: w.replicateGroup,
          role: w.role,
          wells: [w.well],
          unitId: w.unitId,
          condition: w.condition,
        });
      }
    }
  }

  const occupiedWells = plate.wells.length - counts.empty;
  const checks: QcCheck[] = [];

  if (issues.length > 0) {
    checks.push({
      id: 'plate_schema',
      status: 'refused',
      detail: `${issues.length} validation issue${issues.length === 1 ? '' : 's'} must be fixed before handoff`,
    });
  } else {
    checks.push({
      id: 'plate_schema',
      status: 'pass',
      detail: `All ${plate.format} wells satisfy osi.plate/1 rules`,
    });
  }

  if (occupiedWells === 0) {
    checks.push({
      id: 'occupied_wells',
      status: 'flagged',
      detail: 'Plate has no assigned wells yet',
    });
  } else {
    checks.push({
      id: 'occupied_wells',
      status: 'pass',
      detail: `${occupiedWells} of ${plate.format} wells assigned`,
    });
  }

  if (counts.blank === 0 && (counts.standard > 0 || counts.sample > 0)) {
    checks.push({
      id: 'blank_wells',
      status: 'missing_evidence',
      detail: 'No blank wells assigned; downstream assays will skip blank subtraction',
    });
  } else if (counts.blank > 0) {
    checks.push({
      id: 'blank_wells',
      status: 'pass',
      detail: `${counts.blank} blank well${counts.blank === 1 ? '' : 's'} assigned`,
    });
  }

  const singletons = [...groups.values()].filter((g) => g.role !== 'blank' && g.wells.length < 2);
  if (singletons.length > 0) {
    checks.push({
      id: 'replicate_coverage',
      status: 'missing_evidence',
      detail: `${singletons.length} replicate group${singletons.length === 1 ? '' : 's'} have only 1 well, so within-plate CV cannot be checked`,
    });
  } else if (groups.size > 0) {
    checks.push({
      id: 'replicate_coverage',
      status: 'pass',
      detail: `All ${groups.size} replicate groups have at least 2 wells`,
    });
  }

  if (counts.sample > 0) {
    checks.push({
      id: 'biological_units',
      status: 'pass',
      detail: `${unitSet.size} biological unit${unitSet.size === 1 ? '' : 's'} across ${counts.sample} sample well${counts.sample === 1 ? '' : 's'}`,
    });
  }

  return {
    schemaVersion: 'plate-layout-designer.summary.v1',
    plateId: plate.plateId,
    label: plate.label,
    format: plate.format,
    counts,
    occupiedWells,
    biologicalUnits: [...unitSet].sort(),
    conditions: [...conditionSet].sort(),
    replicateGroups: [...groups.values()],
    standardLevels: standardConcs.size,
    standardUnit,
    issues,
    checks,
    qc: overallQc(checks),
  };
}

export function buildPlateHandoff(
  plate: PlateDocument,
  toApp: string,
): { envelope: HandoffEnvelope; bytes: Uint8Array; canonicalJson: string } {
  const valid = assertPlate(plate);
  const { envelope, bytes } = plateHandoff(valid, 'plate-layout-designer', toApp);
  return { envelope, bytes, canonicalJson: plateToJson(valid) };
}

export function exportPlateDesign(
  plate: PlateDocument,
  answer: { experimentalUnit: string; unitVsCondition: 'nested' | 'crossed'; confirmedByUser: boolean },
): DesignV1 {
  return plateToDesign(plate, answer);
}

export function exportPlateCsv(plate: PlateDocument): string {
  return plateToCsv(plate);
}
