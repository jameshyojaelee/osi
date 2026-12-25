import { ID_PATTERN, type PlateDocument, type WellRole } from './schema.ts';
import { assertPlate, PlateError } from './validate.ts';

export interface DesignV1 {
  schemaVersion: 'design.v1';
  experimentalUnit: string;
  unitVsCondition: 'nested' | 'crossed';
  source: 'user_confirmed';
  samples: Array<{
    sampleId: string;
    unitId: string;
    condition: string;
    role: 'test' | 'control_baseline' | 'control_treatment';
    technicalRepOf: string | null;
  }>;
}

const DESIGN_ROLE: Partial<Record<WellRole, DesignV1['samples'][number]['role']>> = {
  sample: 'test',
  control_neg: 'control_baseline',
  control_pos: 'control_treatment',
};

/**
 * Turn a plate into a design.v1 that a person has confirmed. All repeat wells and dilutions of the same biological
 * unit in the same condition/role point `technicalRepOf` at its first well, so they never inflate biological n.
 */
export function plateToDesign(
  plate: PlateDocument,
  answer: { experimentalUnit: string; unitVsCondition: 'nested' | 'crossed'; confirmedByUser: boolean },
): DesignV1 {
  if (!answer.confirmedByUser) {
    throw new PlateError([{ at: 'design', message: 'a person has to confirm the experimental unit first' }]);
  }
  if (typeof answer.experimentalUnit !== 'string' || !ID_PATTERN.test(answer.experimentalUnit)) {
    throw new PlateError([
      {
        at: 'experimentalUnit',
        message: 'must start with a letter and use only letters, digits, _ and - (64 at most)',
      },
    ]);
  }
  if (answer.unitVsCondition !== 'nested' && answer.unitVsCondition !== 'crossed') {
    throw new PlateError([{ at: 'unitVsCondition', message: 'must be nested or crossed' }]);
  }

  const firstByUnitObservation = new Map<string, string>();
  const samples: DesignV1['samples'] = [];
  const conditions = new Map<string, Set<string>>();
  for (const w of assertPlate(plate).wells) {
    const role = DESIGN_ROLE[w.role];
    if (!role || !w.unitId) continue;
    const sampleId = `${plate.plateId.slice(0, 59)}_${w.well}`;
    const bioKey = `${w.unitId}\0${w.condition!}\0${role}`;
    const primaryId = firstByUnitObservation.get(bioKey) ?? null;
    samples.push({
      sampleId,
      unitId: w.unitId,
      condition: w.condition!,
      role,
      technicalRepOf: primaryId,
    });
    if (primaryId === null) firstByUnitObservation.set(bioKey, sampleId);
    conditions.set(w.unitId, (conditions.get(w.unitId) ?? new Set()).add(w.condition!));
  }
  if (samples.length === 0) throw new PlateError([{ at: 'design', message: 'no well names a unitId' }]);
  if (answer.unitVsCondition === 'nested') {
    const crossed = [...conditions].find(([, set]) => set.size > 1);
    if (crossed) {
      throw new PlateError([{ at: crossed[0], message: 'appears under several conditions, so the design is crossed, not nested' }]);
    }
  }
  return {
    schemaVersion: 'design.v1',
    experimentalUnit: answer.experimentalUnit,
    unitVsCondition: answer.unitVsCondition,
    source: 'user_confirmed',
    samples,
  };
}
