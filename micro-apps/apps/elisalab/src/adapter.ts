import { toCsv, type PlateDocument, type PlateWell, type Reading } from '@openscienceinfra/plate-kit';
import {
  AppError, bound, cvPercent, finiteOrNull, invalid, list, meanOf, measured, overallQc, readPath, record, refused,
  resultsFor, scale, sha256Hex, type EnginePlan, type QcCheck, type Quantity,
} from '@openscienceinfra/app-kit';

/** Curve fitting and reading concentrations off the curve belong to SigCurve. */
export const MODELS = {
  '4pl': { equationId: 'log_agonist_4pl', label: 'Four-parameter logistic (4PL)', parameters: 4 },
  '5pl': { equationId: 'asymmetric_5pl', label: 'Five-parameter logistic (5PL)', parameters: 5 },
} as const;
export type Model = keyof typeof MODELS;

export interface ElisaOptions {
  model: Model;
  weighting: 'none' | '1/Y' | '1/Y2';
  /** Repeat wells above this CV are flagged. */
  maxCvPercent: number;
  /** Each standard, read back from the curve, should fall inside this range of its known value. */
  recoveryPercent: [number, number];
}
export const DEFAULT_OPTIONS: ElisaOptions = { model: '4pl', weighting: 'none', maxCvPercent: 20, recoveryPercent: [80, 120] };

export interface ElisaInput {
  plate: PlateDocument;
  readings: ReadonlyMap<string, Reading>;
  options: ElisaOptions;
}

/** Repeat wells of one preparation at one dilution. */
interface Group {
  key: string;
  role: PlateWell['role'];
  replicateGroup: string;
  unitId: string | null;
  condition: string | null;
  dilutionFactor: number | null;
  concentration: number | null;
  wells: string[];
  /** Blank-corrected signals of wells that were not clipped. */
  signals: number[];
  signal: number;
  clipped: boolean;
  cv: number | null;
}

export interface PreparedElisa {
  plan: EnginePlan;
  unit: string;
  blank: { status: 'measured' | 'not_performed'; mean: number; n: number };
  standards: Group[];
  unknowns: Group[];
  options: ElisaOptions;
}

const mean = (v: readonly number[]) => v.reduce((a, b) => a + b, 0) / v.length;

function groupWells(input: ElisaInput, blankMean: number): Group[] {
  const groups = new Map<string, PlateWell[]>();
  for (const w of input.plate.wells) {
    if (w.role === 'empty' || w.role === 'blank') continue;
    const key = `${w.replicateGroup}@${w.dilutionFactor ?? 'std'}`;
    groups.set(key, [...(groups.get(key) ?? []), w]);
  }
  return [...groups].map(([key, wells]) => {
    const first = wells[0]!;
    const readings = wells.map((w) => input.readings.get(w.well)!);
    // A clipped value is a lower limit. It stays in the mean as that limit, and the mean becomes a limit too.
    const raw = readings.flatMap((r) => (r.value === null ? [] : [r.value]));
    const signals = raw.map((v) => v - blankMean);
    return {
      key,
      role: first.role,
      replicateGroup: first.replicateGroup!,
      unitId: first.unitId,
      condition: first.condition,
      dilutionFactor: first.dilutionFactor,
      concentration: first.concentration,
      wells: wells.map((w) => w.well),
      signals,
      signal: raw.length > 0 ? mean(raw) - blankMean : Number.NaN,
      clipped: readings.some((r) => r.clipped),
      cv: readings.some((r) => r.clipped) ? null : cvPercent(signals),
    };
  });
}

/** Plate and reader values in, engine plan out. Nothing is fitted here. */
export function prepareElisa(input: ElisaInput): PreparedElisa {
  const { plate, readings, options } = input;
  const [low, high] = options.recoveryPercent;
  if (!(options.maxCvPercent > 0) || !(low > 0 && low < 100 && high > 100)) {
    invalid('The CV limit must be above 0 and the recovery range must include 100%');
  }
  const model = MODELS[options.model];
  const used = plate.wells.filter((w) => w.role !== 'empty');
  const unread = used.filter((w) => !readings.has(w.well)).map((w) => w.well);
  if (unread.length > 0) {
    throw new AppError('MISSING_REQUIRED_ARGUMENT', `No reading for ${unread.slice(0, 8).join(', ')}${unread.length > 8 ? ' and others' : ''}`);
  }
  const blanks = used.filter((w) => w.role === 'blank').map((w) => readings.get(w.well)!);
  if (blanks.some((b) => b.clipped || b.value === null)) invalid('A blank well is off the scale of the reader');
  const blankMean = blanks.length > 0 ? mean(blanks.map((b) => b.value!)) : 0;

  const groups = groupWells(input, blankMean);
  const standards = groups.filter((g) => g.role === 'standard').sort((a, b) => a.concentration! - b.concentration!);
  const unknowns = groups.filter((g) => g.role !== 'standard');
  const fitted = standards.filter((g) => !g.clipped);
  const levels = new Set(fitted.map((g) => g.concentration)).size;
  if (levels <= model.parameters) {
    invalid(`${model.label} needs at least ${model.parameters + 1} standard concentrations inside the reader range; found ${levels}`);
  }
  if (unknowns.length === 0) invalid('The plate has no sample or control wells');

  const unit = plate.wells.find((w) => w.role === 'standard')!.concentrationUnit!;
  // One row per well. SigCurve reads repeated x values as repeats; separate columns would become separate curves.
  const rows = fitted.flatMap((g) => g.signals.map((y) => [Math.log10(g.concentration!), y]));
  const content = toCsv([['log10_concentration', 'signal'], ...rows]);
  const file = `Stats/elisalab/${plate.plateId}-${sha256Hex(content).slice(0, 12)}/standards.csv`;
  const values = [...fitted, ...unknowns].flatMap((g) => (Number.isFinite(g.signal) ? [g.signal] : []));
  return {
    unit,
    blank: { status: blanks.length > 0 ? 'measured' : 'not_performed', mean: blankMean, n: blanks.length },
    standards,
    unknowns,
    options,
    plan: {
      schemaVersion: 'osi-engine-plan.v1',
      app: 'elisalab',
      engine: 'sigcurve',
      session: 'one_engine_session',
      files: [{ path: file, mediaType: 'text/csv', content }],
      steps: [
        { id: 'import', capability: 'sigcurve.import_file', args: { filePath: file, tableKind: 'xy' } },
        {
          id: 'fit',
          capability: 'sigcurve.fit_curve',
          args: {
            id: 'elisalab-standards',
            equationId: model.equationId,
            weighting: options.weighting,
            ciMethod: 'asymptotic',
            alpha: 0.05,
            saveAnalysis: true,
          },
          bind: { sourceId: 'import.tableIds.0' },
        },
        {
          id: 'read',
          capability: 'sigcurve.interpolate_unknowns',
          args: { direction: 'x_from_y', values },
          bind: { analysisId: 'fit.analysisId' },
        },
      ],
    },
  };
}

export interface CurveReport {
  model: string;
  equation: string;
  rSquared: number | null;
  points: number;
  parameters: Array<{ name: string; value: number | null; ciLower: number | null; ciUpper: number | null }>;
}

export interface SampleReport {
  replicateGroup: string;
  role: PlateWell['role'];
  unitId: string | null;
  condition: string | null;
  wells: string[];
  dilutionFactor: number;
  signal: Quantity;
  cvPercent: number | null;
  /** In the well, as read from the curve. */
  inWell: Quantity;
  /** In the original sample: the well value times the dilution. */
  inSample: Quantity;
  ci95: [number, number] | null;
}

export interface ElisaReport {
  schemaVersion: 'elisalab.report.v1';
  engine: { app: string; version: string | null; via: string };
  curve: CurveReport;
  blank: PreparedElisa['blank'];
  standards: Array<{ replicateGroup: string; nominal: number; unit: string; cvPercent: number | null; recoveryPercent: Quantity }>;
  samples: SampleReport[];
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

interface Read {
  log10: number | null;
  ci: [number, number] | null;
  extrapolated: boolean;
}

function readings(result: unknown, sent: number[]): Read[] {
  const points = list(readPath(result, 'interpolated'), 'The interpolated values', sent.length);
  return points.map((raw, i) => {
    const p = record(raw, 'An interpolated value');
    if (finiteOrNull(p.input) === null || Math.abs((p.input as number) - sent[i]!) > 1e-9 * Math.max(1, Math.abs(sent[i]!))) {
      throw new AppError('COUNT_MISMATCH', 'The engine answered for other signals than were sent');
    }
    const [low, high] = [finiteOrNull(p.ciLower), finiteOrNull(p.ciUpper)];
    return { log10: finiteOrNull(p.interpolated), ci: low === null || high === null ? null : [low, high], extrapolated: p.extrapolated !== false };
  });
}

/** Engine results in, report out. Values outside the standards become limits or are refused. */
export function finishElisa(prepared: PreparedElisa, input: unknown): ElisaReport {
  const { plan, unit, options } = prepared;
  const { results, engine } = resultsFor(plan, input);
  const fits = list(readPath(results.fit, 'result.fits'), 'The curve fit', 1);
  const fit = record(fits[0], 'The curve fit');
  const checks: QcCheck[] = [];
  const add = (id: string, ok: boolean, detail: string, subject?: string) =>
    checks.push({ id, status: ok ? 'pass' : 'flagged', detail, ...(subject ? { subject } : {}) });

  const fitted = prepared.standards.filter((g) => !g.clipped);
  const expected = fitted.reduce((n, g) => n + g.signals.length, 0);
  if (fit.nPoints !== expected) {
    throw new AppError('COUNT_MISMATCH', `The curve used ${String(fit.nPoints)} points, but the plate has ${expected} standard wells`);
  }
  const bottom = fitted[0]!;
  const top = fitted.at(-1)!;
  const flatCurve =
    !Number.isFinite(top.signal) ||
    !Number.isFinite(bottom.signal) ||
    Math.abs(top.signal - bottom.signal) <= 1e-12;
  const usable = fit.converged === true && fit.ambiguous !== true && !flatCurve;
  checks.push({
    id: 'curve_fit',
    status: usable ? 'pass' : 'refused',
    detail: usable
      ? 'The standard curve converged'
      : flatCurve
        ? 'The standard curve has zero signal span across standards, so no concentration is reported'
        : 'The standard curve did not converge to one answer, so no concentration is reported',
  });
  if (usable && fit.illConditioned === true) {
    checks.push({
      id: 'curve_conditioning',
      status: 'flagged',
      detail: 'The curve covariance matrix is ill-conditioned; parameter confidence intervals may be wide',
    });
  }

  const asked = [...fitted, ...prepared.unknowns].filter((g) => Number.isFinite(g.signal));
  const answers = readings(results.read, asked.map((g) => g.signal));
  const answerFor = new Map(asked.map((g, i) => [g.key, answers[i]!]));

  const rising = top.signal > bottom.signal;
  const signals = fitted.map((g) => g.signal);
  const [minSignal, maxSignal] = [Math.min(...signals), Math.max(...signals)];
  const above = bound('>=', top.concentration!, unit);
  const below = bound('<=', bottom.concentration!, unit);

  /** Outside the standards the curve gives no number, only which end the sample lies beyond. */
  const place = (g: Group): Quantity => {
    if (!usable) return refused(unit, 'a standard curve that converged');
    if (g.clipped) return rising ? above : below;
    const read = answerFor.get(g.key);
    if (!read) return refused(unit, 'a finite well signal');
    const { log10, extrapolated } = read;
    if (log10 !== null && !extrapolated) return measured(10 ** log10, unit);
    if (log10 !== null) return log10 > Math.log10(top.concentration!) ? above : below;
    if (g.signal > maxSignal) return rising ? above : below;
    if (g.signal < minSignal) return rising ? below : above;
    return refused(unit, 'a signal the curve can read');
  };

  const [lowest, highest] = options.recoveryPercent;
  const standards = prepared.standards.map((g) => {
    const read = answerFor.get(g.key);
    const recovery = usable && read?.log10 !== null && read !== undefined
      ? measured((100 * 10 ** read.log10) / g.concentration!, '%')
      : refused('%', g.clipped ? 'a signal inside the reader range' : 'a signal the curve can read');
    const ok = recovery.status === 'measured' && recovery.value >= lowest && recovery.value <= highest;
    add('standard_recovery', ok, recovery.status === 'measured'
      ? `reads back at ${recovery.value.toFixed(0)}% of its known value (limit ${lowest} to ${highest}%)`
      : g.clipped ? 'is off the scale of the reader and was left out of the curve' : 'cannot be read back from the curve', g.replicateGroup);
    return { replicateGroup: g.replicateGroup, nominal: g.concentration!, unit, cvPercent: g.cv, recoveryPercent: recovery };
  });

  const samples = prepared.unknowns.map((g): SampleReport => {
    const inWell = place(g);
    const read = answerFor.get(g.key);
    const ci = inWell.status === 'measured' && read?.ci ? read.ci : null;
    const factor = g.dilutionFactor!;
    let ci95: [number, number] | null = null;
    if (ci) {
      const lo = 10 ** ci[0] * factor;
      const hi = 10 ** ci[1] * factor;
      if (Number.isFinite(lo) && Number.isFinite(hi)) {
        ci95 = [lo, hi];
      }
    }
    if (inWell.status !== 'measured') {
      add('standard_range', false, inWell.status === 'bound'
        ? `lies ${inWell.boundOp === '>=' ? 'above the highest' : 'below the lowest'} standard, so only a limit is given`
        : `has no concentration; it needs ${inWell.missing.join(', ')}`, `${g.replicateGroup} at 1:${factor}`);
    }
    return {
      replicateGroup: g.replicateGroup,
      role: g.role,
      unitId: g.unitId,
      condition: g.condition,
      wells: g.wells,
      dilutionFactor: factor,
      signal: g.clipped ? (Number.isFinite(g.signal) ? bound('>=', g.signal, 'OD') : refused('OD', 'a reading inside the reader range')) : measured(g.signal, 'OD'),
      cvPercent: g.cv,
      inWell,
      inSample: scale(inWell, factor),
      ci95,
    };
  });

  for (const g of [...prepared.standards, ...prepared.unknowns]) {
    const subject = g.dilutionFactor === null ? g.replicateGroup : `${g.replicateGroup} at 1:${g.dilutionFactor}`;
    if (g.wells.length < 2) checks.push({ id: 'replicate_cv', status: 'missing_evidence', detail: 'has one well, so repeatability is unknown', subject });
    else if (g.cv === null) checks.push({ id: 'replicate_cv', status: 'not_evaluated', detail: 'has no CV, because a well is off scale or the mean is not above 0', subject });
    else add('replicate_cv', g.cv <= options.maxCvPercent, `wells differ by ${g.cv.toFixed(1)}% CV (limit ${options.maxCvPercent}%)`, subject);
  }
  checks.push(prepared.blank.status === 'measured'
    ? { id: 'blank', status: 'pass', detail: `Subtracted the mean of ${prepared.blank.n} blank wells` }
    : { id: 'blank', status: 'missing_evidence', detail: 'The plate has no blank wells, so nothing was subtracted' });

  return {
    schemaVersion: 'elisalab.report.v1',
    engine,
    curve: {
      model: MODELS[options.model].label,
      equation: String(readPath(results.fit, 'result.equationFormula')),
      rSquared: finiteOrNull(fit.rSquared),
      points: expected,
      parameters: list(fit.parameters, 'The curve parameters').map((raw) => {
        const p = record(raw, 'A curve parameter');
        return { name: String(p.name), value: finiteOrNull(p.value), ciLower: finiteOrNull(p.ciLower), ciUpper: finiteOrNull(p.ciUpper) };
      }),
    },
    blank: prepared.blank,
    standards,
    samples,
    checks,
    qc: overallQc(checks),
  };
}

/** One value per biological unit and condition, from its in-range dilutions. Wells and dilutions never add to n. */
export function perUnit(report: ElisaReport): Array<{ unitId: string; condition: string; concentration: Quantity; dilutions: number }> {
  const groups = new Map<string, SampleReport[]>();
  for (const s of report.samples) {
    if (!s.unitId || s.role !== 'sample') continue;
    const key = JSON.stringify([s.unitId, s.condition]);
    groups.set(key, [...(groups.get(key) ?? []), s]);
  }
  return [...groups.values()].map((rows) => {
    const exact = rows.filter((r) => r.inSample.status === 'measured');
    const from = exact.length > 0 ? exact : rows;
    const unit = rows[0]!.inSample.unit;
    return { unitId: rows[0]!.unitId!, condition: rows[0]!.condition!, concentration: meanOf(from.map((r) => r.inSample), unit), dilutions: from.length };
  });
}

/** osi.table/1 as CSV. A limit keeps its sign in its own column, so nobody reads it as a value. */
export function reportToCsv(report: ElisaReport): string {
  return toCsv([
    ['replicateGroup', 'role', 'unitId', 'condition', 'dilutionFactor', 'wells', 'status', 'bound', 'concentration', 'unit', 'ci95_low', 'ci95_high', 'cv_percent'],
    ...report.samples.map((s) => [
      s.replicateGroup, s.role, s.unitId, s.condition, s.dilutionFactor, s.wells.join(' '), s.inSample.status,
      s.inSample.status === 'bound' ? (s.inSample.boundOp === '>=' ? 'at_least' : 'at_most') : null,
      s.inSample.value, s.inSample.unit, s.ci95?.[0] ?? null, s.ci95?.[1] ?? null, s.cvPercent,
    ]),
  ]);
}
