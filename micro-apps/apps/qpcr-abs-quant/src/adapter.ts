import { parseCsv, parseWell, toCsv, type PlateDocument, type PlateFormat, type PlateWell } from '@openscienceinfra/plate-kit';
import {
  AppError, bound, cvPercent, finiteOrNull, invalid, list, meanOf, measured, overallQc, readPath, record, refused,
  resultsFor, sha256Hex, type EnginePlan, type QcCheck, type Quantity,
} from '@openscienceinfra/app-kit';

/** The standard curve, copy numbers, melt check and bead statistics belong to the qpcr-quant lab skill. */
export const COPIES = 'copies/well';

export interface QpcrInput {
  plate: PlateDocument;
  /** Path of the QuantStudio export inside the vault. */
  exportPath: string;
  outDir: string;
  /** Without an expected product Tm the melt curve is not judged. */
  melt: { productTm: number; tolerance: number } | null;
  /** Wells that hold single beads, named by replicateGroup. */
  singleBead: Array<{ replicateGroup: string; plannedBeadsPerWell: number }>;
  /** Eluate released from counted beads. Its sample wells use dilutionFactor for the dilution of the eluate. */
  bulk: { templateUl: number; eluateUl: number; beadsReleased: Record<string, number> } | null;
}

export interface PreparedQpcr {
  input: QpcrInput;
  plan: EnginePlan;
}

const positive = (value: number, name: string) => {
  if (!(Number.isFinite(value) && value > 0)) invalid(`${name} must be a number above 0`);
  return value;
};

function validateVaultPath(raw: string, label: string, requireStatsPrefix: boolean): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    invalid(`${label} must be a non-empty relative path`);
  }
  if (raw.includes('\\') || /[\u0000-\u001f\u007f]/.test(raw)) {
    invalid(`${label} may not contain backslashes or control characters`);
  }
  if (raw.startsWith('/') || raw.startsWith('~/') || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(raw)) {
    invalid(`${label} must be relative to the workspace`);
  }
  const segments = raw.split('/');
  if (segments.some((seg) => seg === '..' || (seg.length > 0 && seg.startsWith('.')))) {
    invalid(`${label} may not contain .. traversal or hidden dot-prefixed segments`);
  }
  const clean = segments.filter((seg) => seg.length > 0).join('/');
  if (!clean || clean.startsWith('../') || clean.startsWith('/')) {
    invalid(`${label} escapes the workspace`);
  }
  if (requireStatsPrefix && (!clean.startsWith('Stats/') || clean === 'Stats')) {
    invalid(`${label} must stay below Stats/`);
  }
  return clean;
}

/** The skill splits names at commas and ranges, so the wells go in one by one. */
function layout(input: QpcrInput): Record<string, unknown> {
  const { plate } = input;
  const byGroup = (role: PlateWell['role']) => {
    const out = new Map<string, PlateWell[]>();
    for (const w of plate.wells) if (w.role === role) out.set(w.replicateGroup ?? 'none', [...(out.get(w.replicateGroup ?? 'none') ?? []), w]);
    return out;
  };
  const names = (wells: PlateWell[]) => wells.map((w) => w.well);

  const standards = [...byGroup('standard').values()];
  const unit = standards[0]?.[0]!.concentrationUnit;
  if (standards.length < 3) invalid('The standard curve needs at least 3 levels');
  const distinctStandardConcs = new Set(standards.map((wells) => wells[0]!.concentration));
  if (distinctStandardConcs.size < 3) invalid('The standard curve needs at least 3 distinct concentrations');
  if (unit !== COPIES) invalid(`Give the standards in ${COPIES}; this plate uses ${unit}`);
  const samples = byGroup('sample');
  if (samples.size === 0) invalid('The plate has no sample wells');
  const templateFree = plate.wells.filter((w) => w.role === 'blank');
  const negatives = byGroup('control_neg');

  const single = input.singleBead.map((g) => {
    const wells = samples.get(g.replicateGroup) ?? invalid(`No sample wells are in replicateGroup ${g.replicateGroup}`);
    return { name: g.replicateGroup, wells: names(wells), threshold: 'auto', lambda_planned: positive(g.plannedBeadsPerWell, 'Planned beads per well') };
  });
  const singleNames = new Set(input.singleBead.map((g) => g.replicateGroup));

  let bulk: Record<string, unknown> | undefined;
  if (input.bulk) {
    const { templateUl, eluateUl, beadsReleased } = input.bulk;
    bulk = {
      template_ul: positive(templateUl, 'Template volume'),
      eluate_ul: positive(eluateUl, 'Eluate volume'),
      samples: Object.entries(beadsReleased).map(([name, beads]) => {
        const wells = samples.get(name) ?? invalid(`No sample wells are in replicateGroup ${name}`);
        if (singleNames.has(name)) invalid(`${name} cannot be both single-bead and bulk`);
        const dilutions = new Map<number, string[]>();
        for (const w of wells) dilutions.set(w.dilutionFactor!, [...(dilutions.get(w.dilutionFactor!) ?? []), w.well]);
        return { name, beads: positive(beads, `Beads released for ${name}`), dilutions: [...dilutions].map(([fold, list]) => ({ fold, wells: list })) };
      }),
    };
  }
  return {
    standards: { levels: standards.map((wells) => ({ wells: names(wells), copies: wells[0]!.concentration })) },
    ...(input.melt ? { melt: { product_tm: positive(input.melt.productTm, 'Product Tm'), tolerance: positive(input.melt.tolerance, 'Tm tolerance') } } : {}),
    ...(single.length > 0 ? { single_bead: single } : {}),
    controls: [
      ...(templateFree.length > 0 ? [{ name: 'NTC', wells: names(templateFree) }] : []),
      ...[...negatives].map(([name, wells]) => ({ name, wells: names(wells) })),
    ],
    ...(bulk ? { bulk } : {}),
  };
}

export function prepareQpcr(input: QpcrInput): PreparedQpcr {
  const cleanOutDir = validateVaultPath(input.outDir, 'outDir', true);
  const cleanExportPath = validateVaultPath(input.exportPath, 'exportPath', false);
  // JSON is valid YAML, and it keeps names such as NO or 1E5 as text.
  const config = `${JSON.stringify(layout(input), null, 2)}\n`;
  const folder = `${cleanOutDir}/${sha256Hex(config).slice(0, 12)}`;
  return {
    input: { ...input, outDir: cleanOutDir, exportPath: cleanExportPath },
    plan: {
      schemaVersion: 'osi-engine-plan.v1',
      app: 'qpcr-abs-quant',
      engine: 'lab-skills',
      session: 'one_engine_session',
      files: [{ path: `${folder}/qpcr.yaml`, mediaType: 'application/x-yaml', content: config }],
      steps: [{
        id: 'quantify',
        capability: 'lab-skills.qpcr_quant',
        args: { config: `${folder}/qpcr.yaml`, export: cleanExportPath, outdir: `${folder}/engine`, no_plots: false },
      }],
    },
  };
}

type MeltStatus = 'pass' | 'fail' | 'missing_evidence' | 'import_error' | 'not_evaluated';

export interface QpcrWell {
  well: string;
  replicateGroup: string;
  unitId: string | null;
  condition: string | null;
  dilutionFactor: number | null;
  ct: number | null;
  tm: number | null;
  melt: MeltStatus;
  copies: Quantity;
}

export interface QpcrReport {
  schemaVersion: 'qpcr-abs-quant.report.v1';
  engine: { app: string; version: string | null; via: string };
  curve: { slope: number; intercept: number; r2: number; efficiencyPercent: number; wells: number; rangeCopies: [number, number] };
  wells: QpcrWell[];
  groups: Array<{ replicateGroup: string; unitId: string | null; condition: string | null; dilutionFactor: number | null; wells: number; copies: Quantity; cvPercent: number | null }>;
  /** Copies per bead, as the engine reports them, with its own limits. */
  beads: Array<{ replicateGroup: string; kind: 'single_bead' | 'bulk'; copiesPerBead: Quantity; beadsPerWell: Quantity | null }>;
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

const COPIES_UNIT = 'copies';
const MELT: MeltStatus[] = ['pass', 'fail', 'missing_evidence', 'import_error', 'not_evaluated'];

function wellTable(csv: string, format: PlateFormat): Map<string, Record<string, string>> {
  const [head = [], ...rows] = parseCsv(csv);
  for (const name of ['well', 'Ct', 'Tm', 'copies', 'melt_status']) {
    if (!head.includes(name)) throw new AppError('COUNT_MISMATCH', `wells.csv has no ${name} column`);
  }
  const wellIdx = head.indexOf('well');
  const out = new Map<string, Record<string, string>>();
  for (let i = 0; i < rows.length; i += 1) {
    const r = rows[i]!;
    const rawWell = r[wellIdx] ?? '';
    const parsed = parseWell(rawWell, format);
    if (!parsed) {
      throw new AppError('COUNT_MISMATCH', `wells.csv row ${i + 2} has an invalid ${format}-well coordinate "${rawWell}"`);
    }
    if (out.has(parsed.well)) {
      throw new AppError('COUNT_MISMATCH', `wells.csv contains duplicate entries for well ${parsed.well}`);
    }
    out.set(parsed.well, Object.fromEntries(head.map((h, idx) => [h, r[idx] ?? ''])));
  }
  return out;
}
const isBlankOrUndetermined = (text: string | undefined) => {
  if (text === undefined) return true;
  const t = text.trim().toLowerCase();
  return t === '' || t === 'undetermined';
};
const cell = (text: string | undefined) => (text === undefined || text.trim() === '' ? null : finiteOrNull(Number(text)));

/** A number the engine marked with its own status and limit. */
function engineMetric(summary: Record<string, unknown>, metric: string, sample: string, unit: string): Quantity {
  const found = list(summary.metrics, 'The engine metrics')
    .map((raw) => record(raw, 'An engine metric'))
    .find((m) => m.metric === metric && m.sample === sample);
  if (!found) return refused(unit, `the engine metric ${metric}`);
  const value = finiteOrNull(found.value);
  if (found.status === 'refused' || value === null) {
    return refused(unit, ...(Array.isArray(found.missing) && found.missing.length > 0 ? found.missing.map(String) : ['a value from the engine']));
  }
  if (found.status !== 'bound') return measured(value, unit);
  const rawOp = found.boundOp ?? found.bound;
  const op = typeof rawOp === 'string' ? rawOp : '';
  if (op.startsWith('>')) return bound('>=', value, unit);
  return op.startsWith('<') ? bound('<=', value, unit) : refused(unit, 'a limit with a direction');
}

/** `wellsCsv` is `wells.csv` from the engine's output folder. */
export function finishQpcr(prepared: PreparedQpcr, input: unknown, wellsCsv: string): QpcrReport {
  const { results, engine } = resultsFor(prepared.plan, input);
  const { plate, singleBead, bulk, melt } = prepared.input;
  const summary = record(readPath(results.quantify, 'summary'), 'The engine summary');
  const fit = record(summary.standard_curve, 'The standard curve');
  const number = (key: string) => finiteOrNull(fit[key]) ?? invalid(`The standard curve has no ${key}`);
  const slope = number('slope');
  if (!(slope < 0)) invalid('The standard curve slope must be negative');
  const [low, high] = list(fit.range_copies, 'The standard range', 2).map((v) => finiteOrNull(v) ?? invalid('The standard range is not a number')) as [number, number];
  if (!(low > 0 && high > low)) invalid('The standard curve range must satisfy 0 < low < high');
  const efficiencyPercent = number('efficiency') * 100;

  const table = wellTable(wellsCsv, plate.format);
  const wells = plate.wells.filter((w) => w.role === 'sample').map((w): QpcrWell => {
    const row = table.get(w.well);
    if (!row) throw new AppError('COUNT_MISMATCH', `The export has no result for ${w.well}`);
    const baseStatus = MELT.includes(row.melt_status as MeltStatus) ? (row.melt_status as MeltStatus) : 'import_error';
    const [ct, copies] = [cell(row.Ct), cell(row.copies)];
    const corruptCt = ct === null && !isBlankOrUndetermined(row.Ct);
    const status: MeltStatus = corruptCt ? 'import_error' : baseStatus;
    let q: Quantity;
    if (corruptCt) q = refused(COPIES_UNIT, 'a valid numeric Ct or Undetermined');
    else if (ct === null) q = bound('<=', low, COPIES_UNIT); // No amplification: at most the lowest standard.
    else if (status === 'fail') q = refused(COPIES_UNIT, 'a melt peak at the product Tm');
    else if (copies === null || !(copies >= 0)) q = refused(COPIES_UNIT, 'a finite copy number from the standard curve');
    else if (copies > high) q = bound('>=', high, COPIES_UNIT);
    else if (copies < low) q = bound('<=', low, COPIES_UNIT);
    else q = measured(copies, COPIES_UNIT);
    return {
      well: w.well, replicateGroup: w.replicateGroup!, unitId: w.unitId, condition: w.condition, dilutionFactor: w.dilutionFactor,
      ct, tm: cell(row.Tm), melt: status, copies: q,
    };
  });

  const singleNames = new Set(singleBead.map((g) => g.replicateGroup));
  const grouped = new Map<string, QpcrWell[]>();
  // Single-bead wells are not repeats of each other: each holds its own bead or none.
  for (const w of wells.filter((x) => !singleNames.has(x.replicateGroup))) {
    const key = `${w.replicateGroup}@${w.dilutionFactor}`;
    grouped.set(key, [...(grouped.get(key) ?? []), w]);
  }
  const groups = [...grouped.values()].map((rows) => {
    const exact = rows.flatMap((r) => (r.copies.status === 'measured' ? [r.copies.value] : []));
    const { replicateGroup, unitId, condition, dilutionFactor } = rows[0]!;
    return { replicateGroup, unitId, condition, dilutionFactor, wells: rows.length, copies: meanOf(rows.map((r) => r.copies), COPIES_UNIT), cvPercent: exact.length === rows.length ? cvPercent(exact) : null };
  });

  const beads: QpcrReport['beads'] = [
    ...singleBead.map((g) => ({
      replicateGroup: g.replicateGroup,
      kind: 'single_bead' as const,
      copiesPerBead: engineMetric(summary, 'copies_per_bead_median', g.replicateGroup, 'copies/bead'),
      beadsPerWell: engineMetric(summary, 'beads_per_well_lambda', g.replicateGroup, 'beads/well'),
    })),
    ...Object.keys(bulk?.beadsReleased ?? {}).map((name) => ({
      replicateGroup: name,
      kind: 'bulk' as const,
      copiesPerBead: engineMetric(summary, 'copies_per_bead_mean', name, 'copies/bead'),
      beadsPerWell: null,
    })),
  ];

  // The engine's own checks, unchanged in meaning: import_error counts as missing evidence, never as a pass.
  const checks: QcCheck[] = list(summary.qcChecks, 'The engine checks').map((raw) => {
    const c = record(raw, 'An engine check');
    const status = String(c.status);
    return {
      id: String(c.id),
      status: status === 'pass' || status === 'flagged' || status === 'not_evaluated' ? status : 'missing_evidence',
      detail: `${CHECK_NAMES[String(c.id)] ?? String(c.id)}${c.detail ? ` (${String(c.detail)})` : ''}`,
      ...(c.sample ? { subject: String(c.sample) } : {}),
    };
  });
  for (const w of wells) {
    if (w.copies.status === 'measured') continue;
    checks.push({
      id: 'well_range', status: 'flagged', subject: w.well,
      detail: w.copies.status === 'refused'
        ? `needs ${w.copies.missing.join(', ')}`
        : w.ct === null ? 'did not amplify, so only an upper limit is given' : 'lies outside the standards, so only a limit is given',
    });
  }
  if (!melt) checks.push({ id: 'melt_not_set', status: 'not_evaluated', detail: 'No product Tm was given, so the melt curves were not judged' });

  return {
    schemaVersion: 'qpcr-abs-quant.report.v1',
    engine,
    curve: { slope, intercept: number('intercept'), r2: number('r2'), efficiencyPercent, wells: number('n'), rangeCopies: [low, high] },
    wells,
    groups,
    beads,
    checks,
    qc: overallQc(checks),
  };
}

const CHECK_NAMES: Record<string, string> = {
  standard_efficiency: 'Amplification efficiency',
  standard_r2: 'Fit of the standard curve',
  melt: 'Melt peak at the product Tm',
  control_without_product: 'Controls are free of product',
  standard_range: 'Values lie inside the standards',
  bulk_dilution: 'Two dilutions agree',
};

/** One line per group for a notebook or message. */
export function summaryLines(report: QpcrReport, format: (q: Quantity) => string): string[] {
  return [
    `Standard curve: slope ${report.curve.slope.toFixed(3)}, efficiency ${report.curve.efficiencyPercent.toFixed(1)}%, R\u00b2 ${report.curve.r2.toFixed(4)}, ${report.curve.wells} wells`,
    ...report.groups.map((g) => `${g.replicateGroup} (1:${g.dilutionFactor}): ${format(g.copies)} per well, ${g.wells} well${g.wells === 1 ? '' : 's'}`),
    ...report.beads.map((b) => `${b.replicateGroup}: ${format(b.copiesPerBead)}, ${b.kind === 'bulk' ? 'bulk release' : `single beads, ${format(b.beadsPerWell!)}`}`),
  ];
}

export function qpcrToCsv(report: QpcrReport): string {
  return toCsv([
    ['well', 'replicateGroup', 'unitId', 'condition', 'dilutionFactor', 'ct', 'tm', 'melt', 'status', 'bound', 'copies_per_well'],
    ...report.wells.map((w) => [
      w.well, w.replicateGroup, w.unitId, w.condition, w.dilutionFactor, w.ct, w.tm, w.melt, w.copies.status,
      w.copies.status === 'bound' ? (w.copies.boundOp === '>=' ? 'at_least' : 'at_most') : null, w.copies.value,
    ]),
  ]);
}
