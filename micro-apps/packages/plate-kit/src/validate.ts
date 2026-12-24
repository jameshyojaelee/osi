import {
  allWells,
  ID_PATTERN,
  PLATE_FORMATS,
  PLATE_SCHEMA_VERSION,
  WELL_ROLES,
  type PlateDocument,
  type PlateFormat,
  type PlateWell,
  type WellRole,
} from './schema.ts';

export interface PlateIssue {
  /** Well name, or the field of the document. */
  at: string;
  message: string;
}

export class PlateError extends Error {
  constructor(readonly issues: PlateIssue[]) {
    const shown = issues.slice(0, 5).map((i) => `${i.at}: ${i.message}`);
    const more = issues.length > 5 ? ` (and ${issues.length - 5} more)` : '';
    super(shown.join('; ') + more);
    this.name = 'PlateError';
  }
}

const DOCUMENT_KEYS = ['schemaVersion', 'plateId', 'label', 'format', 'wells'];
const WELL_KEYS = [
  'well', 'role', 'unitId', 'condition', 'dilutionFactor', 'replicateGroup', 'concentration', 'concentrationUnit',
] as const;
type DetailKey = Exclude<(typeof WELL_KEYS)[number], 'well' | 'role'>;

/** What each role must state, and what it may state. Everything else has to be null. */
const RULES: Record<WellRole, { needs: DetailKey[]; may: DetailKey[] }> = {
  sample: { needs: ['unitId', 'condition', 'dilutionFactor', 'replicateGroup'], may: [] },
  standard: { needs: ['replicateGroup', 'concentration', 'concentrationUnit'], may: ['condition'] },
  blank: { needs: [], may: ['condition', 'replicateGroup'] },
  control_pos: {
    needs: ['condition', 'dilutionFactor', 'replicateGroup'],
    may: ['unitId', 'concentration', 'concentrationUnit'],
  },
  control_neg: { needs: ['condition', 'dilutionFactor', 'replicateGroup'], may: ['unitId'] },
  empty: { needs: [], may: [] },
};

const HINTS: Partial<Record<DetailKey, string>> = {
  dilutionFactor: 'state the fold dilution; write 1 for undiluted',
  unitId: 'name the animal, donor or culture the sample came from',
};

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isText = (v: unknown, max: number): v is string =>
  typeof v === 'string' && v.trim() === v && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);

function checkValue(key: DetailKey, value: unknown): string | null {
  switch (key) {
    case 'unitId':
    case 'replicateGroup':
      return typeof value === 'string' && ID_PATTERN.test(value)
        ? null
        : 'must start with a letter and use only letters, digits, _ and - (64 at most)';
    case 'condition':
      return isText(value, 128) ? null : 'must be 1 to 128 printable characters without outer spaces';
    case 'concentrationUnit':
      return isText(value, 32) ? null : 'must be 1 to 32 printable characters without outer spaces';
    case 'dilutionFactor':
      return typeof value === 'number' && Number.isFinite(value) && value >= 1 ? null : 'must be a number of at least 1';
    case 'concentration':
      return typeof value === 'number' && Number.isFinite(value) && value > 0
        ? null
        : 'must be a number above 0; a zero standard is a blank';
  }
}

function checkWell(raw: unknown, at: string, issues: PlateIssue[]): PlateWell | null {
  if (!isRecord(raw)) {
    issues.push({ at, message: 'is not an object' });
    return null;
  }
  const before = issues.length;
  for (const key of Object.keys(raw)) {
    if (!(WELL_KEYS as readonly string[]).includes(key)) issues.push({ at, message: `unknown field ${key}` });
  }
  const role = raw.role as WellRole;
  if (!WELL_ROLES.includes(role)) {
    issues.push({ at, message: `role must be one of ${WELL_ROLES.join(', ')}` });
    return null;
  }
  const { needs, may } = RULES[role];
  for (const key of WELL_KEYS) {
    if (key === 'well' || key === 'role') continue;
    const value = raw[key];
    if (value === undefined) {
      issues.push({ at, message: `${key} is missing; write null when it does not apply` });
    } else if (value === null) {
      if (needs.includes(key)) {
        issues.push({ at, message: `${role} needs ${key}${HINTS[key] ? ` (${HINTS[key]})` : ''}` });
      }
    } else if (!needs.includes(key) && !may.includes(key)) {
      issues.push({ at, message: `${role} cannot have ${key}` });
    } else {
      const problem = checkValue(key, value);
      if (problem) issues.push({ at, message: `${key} ${problem}` });
    }
  }
  if ((raw.concentration === null) !== (raw.concentrationUnit === null)) {
    issues.push({ at, message: 'concentration and concentrationUnit go together' });
  }
  return issues.length === before ? (raw as unknown as PlateWell) : null;
}

/** Wells that claim to repeat each other must describe the same preparation. */
function checkGroups(wells: PlateWell[], issues: PlateIssue[]): void {
  const first = new Map<string, PlateWell>();
  const units = new Set<string>();
  for (const w of wells) {
    if (w.role === 'standard') units.add(w.concentrationUnit!);
    if (!w.replicateGroup) continue;
    const other = first.get(w.replicateGroup);
    if (!other) {
      first.set(w.replicateGroup, w);
      continue;
    }
    for (const key of ['role', 'unitId', 'condition', 'concentration', 'concentrationUnit'] as const) {
      if (w[key] !== other[key]) {
        issues.push({ at: w.well, message: `${key} differs from ${other.well} in replicateGroup ${w.replicateGroup}` });
      }
    }
  }
  if (units.size > 1) issues.push({ at: 'wells', message: `standards mix units: ${[...units].join(', ')}` });
}

export function plateIssues(input: unknown): PlateIssue[] {
  const issues: PlateIssue[] = [];
  if (!isRecord(input)) return [{ at: 'plate', message: 'is not an object' }];
  for (const key of Object.keys(input)) {
    if (!DOCUMENT_KEYS.includes(key)) issues.push({ at: 'plate', message: `unknown field ${key}` });
  }
  if (input.schemaVersion !== PLATE_SCHEMA_VERSION) {
    issues.push({ at: 'schemaVersion', message: `must be ${PLATE_SCHEMA_VERSION}` });
  }
  if (typeof input.plateId !== 'string' || !ID_PATTERN.test(input.plateId)) {
    issues.push({ at: 'plateId', message: 'must start with a letter and use only letters, digits, _ and -' });
  }
  if (!isText(input.label, 256)) issues.push({ at: 'label', message: 'must be 1 to 256 printable characters' });
  if (typeof input.format !== 'number' || !(input.format in PLATE_FORMATS)) {
    issues.push({ at: 'format', message: 'must be 24, 96 or 384' });
    return issues;
  }
  if (!Array.isArray(input.wells)) {
    issues.push({ at: 'wells', message: 'must be a list' });
    return issues;
  }
  const expected = allWells(input.format as PlateFormat);
  if (input.wells.length !== expected.length) {
    issues.push({ at: 'wells', message: `must list all ${expected.length} wells; found ${input.wells.length}` });
  }
  const good: PlateWell[] = [];
  input.wells.forEach((raw: unknown, i) => {
    const name = isRecord(raw) && typeof raw.well === 'string' ? raw.well : `wells[${i}]`;
    if (i < expected.length && name !== expected[i]) {
      issues.push({ at: name, message: `expected ${expected[i]} here; wells go in row order, each once` });
    }
    const well = checkWell(raw, name, issues);
    if (well) good.push(well);
  });
  checkGroups(good, issues);
  return issues;
}

/** Returns the plate, or throws a PlateError that names every problem. */
export function assertPlate(input: unknown): PlateDocument {
  const issues = plateIssues(input);
  if (issues.length > 0) throw new PlateError(issues);
  return input as PlateDocument;
}
