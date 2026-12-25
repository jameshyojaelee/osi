import { ID_PATTERN, toCsv } from '@openscienceinfra/plate-kit';
import {
  AppError, bound, calibrationFrom, finiteOrNull, invalid, list, measured, overallQc, ratioLimit, readPath, record,
  refused, resultsFor, type BoundOp, type Calibration, type EnginePlan, type QcCheck, type Quantity,
} from '@openscienceinfra/app-kit';

/** Finding and measuring bands, and normalizing them, belong to Pixelogy. */
export interface BlotLane {
  /** Position on the image from the left, starting at 1. */
  laneIndex: number;
  use: 'sample' | 'ladder' | 'skip';
  label: string;
  unitId: string | null;
  condition: string | null;
}

/** The part of the image, in pixels from the top, where the band of interest lies. */
export interface BandWindow {
  fromPx: number;
  toPx: number;
}

export interface BlotInput {
  /** Path of the raw image inside the vault. */
  imagePath: string;
  laneCount: number;
  lanes: BlotLane[];
  target: { channelIndex: number; window: BandWindow };
  normalizer: { channelIndex: number; window: BandWindow; method: 'housekeeping' | 'total_protein' };
  referenceLane: number;
}

function check(input: BlotInput): BlotLane[] {
  if (
    typeof input.imagePath !== 'string' ||
    input.imagePath.trim().length === 0 ||
    input.imagePath.includes('\\') ||
    /[\u0000-\u001f\u007f]/.test(input.imagePath) ||
    input.imagePath.startsWith('/') ||
    input.imagePath.startsWith('~/') ||
    /^[A-Za-z][A-Za-z0-9+.-]*:/.test(input.imagePath) ||
    input.imagePath.split('/').some((seg) => seg === '..' || (seg.length > 0 && seg.startsWith('.')))
  ) {
    invalid('imagePath must be a non-empty relative path inside the workspace without hidden dot-prefixed segments');
  }
  if (!Number.isInteger(input.laneCount) || input.laneCount < 1 || input.laneCount > 24) invalid('A blot has 1 to 24 lanes');
  if (!Array.isArray(input.lanes)) invalid('lanes must be an array');
  const seen = new Set<number>();
  for (const lane of input.lanes) {
    if (!Number.isInteger(lane.laneIndex) || lane.laneIndex < 1 || lane.laneIndex > input.laneCount) invalid(`There is no lane ${lane.laneIndex}`);
    if (seen.has(lane.laneIndex)) invalid(`Lane ${lane.laneIndex} is described twice`);
    seen.add(lane.laneIndex);
    if (lane.use !== 'sample') continue;
    if (!lane.unitId || !ID_PATTERN.test(lane.unitId)) invalid(`Lane ${lane.laneIndex} needs a unitId: the animal, donor or culture it came from`);
    if (!lane.condition || !lane.condition.trim()) invalid(`Lane ${lane.laneIndex} needs a condition`);
  }
  if (seen.size !== input.laneCount) invalid('Describe every lane; use skip for a lane you do not want');
  if (!input.target || !Number.isInteger(input.target.channelIndex) || input.target.channelIndex < 0) {
    invalid('The target channelIndex must be a non-negative integer');
  }
  if (!input.normalizer || !Number.isInteger(input.normalizer.channelIndex) || input.normalizer.channelIndex < 0) {
    invalid('The normalizer channelIndex must be a non-negative integer');
  }
  if (input.normalizer.method !== 'housekeeping' && input.normalizer.method !== 'total_protein') {
    invalid('The normalizer method must be housekeeping or total_protein');
  }
  for (const [name, win] of [['target', input.target.window], ['normalizer', input.normalizer.window]] as const) {
    if (!win || !Number.isFinite(win.fromPx) || !Number.isFinite(win.toPx) || !(win.fromPx >= 0 && win.toPx > win.fromPx)) {
      invalid(`The ${name} window needs finite bounds with 0 <= fromPx < toPx`);
    }
  }
  const samples = input.lanes.filter((l) => l.use === 'sample').sort((a, b) => a.laneIndex - b.laneIndex);
  if (!samples.some((l) => l.laneIndex === input.referenceLane)) invalid('The reference lane must be a sample lane');
  return samples;
}

/** First plan: open the image and measure every band in both channels. */
export function prepareBands(input: BlotInput): EnginePlan {
  check(input);
  const measure = (id: string, channelIndex: number) => ({
    id,
    capability: 'pixelogy.quantify_bands',
    args: { channelIndex, expectedLaneCount: input.laneCount },
    bind: { assetId: 'image.assetId' },
  });
  return {
    schemaVersion: 'osi-engine-plan.v1',
    app: 'western-blot-quant',
    engine: 'pixelogy',
    session: 'one_engine_session',
    files: [],
    steps: [
      { id: 'image', capability: 'pixelogy.inspect_image', args: { filePath: input.imagePath } },
      measure('target', input.target.channelIndex),
      measure('normalizer', input.normalizer.channelIndex),
    ],
  };
}

export interface Band {
  density: Quantity;
  saturatedPixels: number | null;
}

export interface LaneBands {
  lane: BlotLane;
  target: Band;
  normalizer: Band;
}

export interface PreparedNormalization {
  calibration: Calibration;
  lanes: LaneBands[];
  /** Lanes whose two bands can go into a ratio, in the order they are sent. */
  sent: LaneBands[];
  plan: EnginePlan | null;
}

const UNIT = 'density';

/** The one band of a lane inside the window. None or several is refused, because picking one would be a guess. */
function pickBand(result: unknown, lane: number, window: BandWindow): Band {
  const inside = list(readPath(result, 'bands'), 'The bands')
    .map((raw) => record(raw, 'A band'))
    .filter((b) => b.laneIndex === lane)
    .filter((b) => typeof b.yCenterPx === 'number' && b.yCenterPx >= window.fromPx && b.yCenterPx <= window.toPx);
  if (inside.length === 0) return { density: refused(UNIT, 'a band inside the window'), saturatedPixels: null };
  if (inside.length > 1) return { density: refused(UNIT, `a window that holds one band, not ${inside.length}`), saturatedPixels: null };
  const band = inside[0]!;
  const value = finiteOrNull(band.backgroundSubtractedDensity);
  const saturated = finiteOrNull(band.saturatedPixels);
  if (value === null || saturated === null) throw new AppError('COUNT_MISMATCH', 'A band has no density or no count of clipped pixels');
  if (value <= 0) return { density: refused(UNIT, 'a band above its background'), saturatedPixels: saturated };
  return { density: saturated > 0 ? bound('>=', value, UNIT) : measured(value, UNIT), saturatedPixels: saturated };
}

/** Second plan: normalize the chosen bands. It is null when no reference ratio exists. */
export function prepareNormalization(input: BlotInput, bandResults: unknown): PreparedNormalization {
  const samples = check(input);
  const { results } = resultsFor(prepareBands(input), bandResults);
  const image = record(results.image, 'The image');
  const lanes = samples.map((lane): LaneBands => ({
    lane,
    target: pickBand(results.target, lane.laneIndex, input.target.window),
    normalizer: pickBand(results.normalizer, lane.laneIndex, input.normalizer.window),
  }));
  const sent = lanes.filter((l) => l.target.density.status !== 'refused' && l.normalizer.density.status !== 'refused');
  const reference = sent.findIndex((l) => l.lane.laneIndex === input.referenceLane);
  return {
    calibration: calibrationFrom(finiteOrNull(image.um_per_px)),
    lanes,
    sent,
    plan: reference < 0 ? null : {
      schemaVersion: 'osi-engine-plan.v1',
      app: 'western-blot-quant',
      engine: 'pixelogy',
      session: 'one_engine_session',
      files: [],
      steps: [{
        id: 'normalize',
        capability: 'pixelogy.normalize_blot',
        args: {
          targetSignals: sent.map((l) => l.target.density.value),
          normalizerSignals: sent.map((l) => l.normalizer.density.value),
          method: input.normalizer.method,
          referenceLaneIndex: reference + 1,
          laneLabels: sent.map((l) => `lane_${l.lane.laneIndex}`),
        },
      }],
    },
  };
}

export interface BlotRow {
  lane: BlotLane;
  target: Quantity;
  normalizer: Quantity;
  clippedPixels: { target: number | null; normalizer: number | null };
  ratio: Quantity;
  foldChange: Quantity;
}

export interface BlotReport {
  schemaVersion: 'western-blot-quant.report.v1';
  engine: { app: string; version: string | null; via: string };
  method: 'housekeeping' | 'total_protein';
  calibration: Calibration;
  referenceLane: number;
  normalizerCvPercent: Quantity;
  rows: BlotRow[];
  /** Independent units per condition. Several lanes of one unit count once. */
  units: Array<{ condition: string; n: number; lanes: number }>;
  checks: QcCheck[];
  qc: 'pass' | 'flagged' | 'refused';
}

const limitOf = (q: Quantity): BoundOp | null => (q.status === 'bound' ? q.boundOp : null);

function limited(value: number | null, op: BoundOp | null | 'unknown', unit: string): Quantity {
  if (op === 'unknown') return refused(unit, 'an exposure where at most one of the two bands is clipped');
  if (value === null || value <= 0) return refused(unit, 'a ratio the engine can resolve');
  return op ? bound(op, value, unit) : measured(value, unit);
}

export function finishBlot(input: BlotInput, prepared: PreparedNormalization, normalizeResults: unknown): BlotReport {
  if (!prepared.plan) {
    throw new AppError('MISSING_REQUIRED_ARGUMENT', 'The reference lane has no usable target and normalizer band');
  }
  const { results, engine } = resultsFor(prepared.plan, normalizeResults);
  const answer = record(results.normalize, 'The normalization');
  const answered = list(answer.normalizedLanes, 'The normalized lanes', prepared.sent.length).map((raw, i) => {
    const row = record(raw, 'A normalized lane');
    if (row.label !== `lane_${prepared.sent[i]!.lane.laneIndex}`) throw new AppError('COUNT_MISMATCH', 'The engine returned the lanes in another order');
    return row;
  });

  const limits = new Map(prepared.sent.map((l) => [l.lane.laneIndex, ratioLimit(limitOf(l.target.density), limitOf(l.normalizer.density))]));
  const referenceLimit = limits.get(input.referenceLane)!;
  const checks: QcCheck[] = [];

  const rows = prepared.lanes.map((l): BlotRow => {
    const { laneIndex, label } = l.lane;
    const subject = `Lane ${laneIndex}${label ? ` (${label})` : ''}`;
    const base = {
      lane: l.lane,
      target: l.target.density,
      normalizer: l.normalizer.density,
      clippedPixels: { target: l.target.saturatedPixels, normalizer: l.normalizer.saturatedPixels },
    };
    for (const [name, band] of [['target', l.target], ['normalizer', l.normalizer]] as const) {
      if (band.density.status === 'refused') {
        checks.push({ id: `${name}_band`, status: 'flagged', subject, detail: `the ${name} band needs ${band.density.missing.join(', ')}` });
      } else if (band.density.status === 'bound') {
        checks.push({ id: `${name}_clipping`, status: 'flagged', subject, detail: `${band.saturatedPixels} pixels of the ${name} band are clipped, so its density is only a lower limit` });
      }
    }
    const index = prepared.sent.indexOf(l);
    if (index < 0) {
      const missing = [l.target.density, l.normalizer.density].flatMap((q) => (q.status === 'refused' ? q.missing : []));
      return { ...base, ratio: refused('ratio', ...missing), foldChange: refused('fold', ...missing) };
    }
    const row = answered[index]!;
    const limit = limits.get(laneIndex)!;
    const isReference = laneIndex === input.referenceLane;
    // The reference is 1 by definition. Any other lane also inherits the limit of the reference, reversed.
    const foldLimit = isReference
      ? null
      : limit === 'unknown' || referenceLimit === 'unknown' ? 'unknown' : ratioLimit(limit, referenceLimit);
    return {
      ...base,
      ratio: limited(finiteOrNull(row.ratio), limit, 'ratio'),
      foldChange: limited(finiteOrNull(row.foldChangeVsReference), foldLimit, 'fold'),
    };
  });

  const clippedNormalizer = prepared.sent.some((l) => l.normalizer.density.status === 'bound');
  const cv = clippedNormalizer
    ? refused('%', 'normalizer bands without clipped pixels')
    : prepared.sent.length < 2 ? refused('%', 'two lanes') : measured(finiteOrNull(answer.normalizerCvPct), '%');
  checks.push(cv.status === 'measured'
    ? { id: 'normalizer_cv', status: cv.value <= 15 ? 'pass' : 'flagged', detail: `The normalizer varies by ${cv.value.toFixed(1)}% CV between lanes (limit 15%)` }
    : { id: 'normalizer_cv', status: 'not_evaluated', detail: `The normalizer CV needs ${cv.status === 'refused' ? cv.missing.join(', ') : ''}` });
  checks.push({ id: 'linear_range', status: 'not_evaluated', detail: 'This blot does not show that both bands are in the linear range. A dilution series does' });
  if (!rows.some((r) => r.target.status === 'bound' || r.normalizer.status === 'bound')) {
    checks.push({ id: 'clipping', status: 'pass', detail: 'No measured band has clipped pixels' });
  }

  const units = new Map<string, { ids: Set<string>; lanes: number }>();
  for (const { lane, ratio } of rows) {
    if (ratio.status === 'refused') continue;
    const entry = units.get(lane.condition!) ?? { ids: new Set<string>(), lanes: 0 };
    entry.ids.add(lane.unitId!);
    entry.lanes += 1;
    units.set(lane.condition!, entry);
  }
  return {
    schemaVersion: 'western-blot-quant.report.v1',
    engine,
    method: input.normalizer.method,
    calibration: prepared.calibration,
    referenceLane: input.referenceLane,
    normalizerCvPercent: cv,
    rows,
    units: [...units].map(([condition, { ids, lanes }]) => ({ condition, n: ids.size, lanes })),
    checks,
    qc: overallQc(checks),
  };
}

export function blotToCsv(report: BlotReport): string {
  const cells = (q: Quantity) => [q.status, q.status === 'bound' ? (q.boundOp === '>=' ? 'at_least' : 'at_most') : null, q.value];
  return toCsv([
    ['lane', 'label', 'unitId', 'condition', 'target_status', 'target_bound', 'target_density', 'normalizer_status', 'normalizer_bound', 'normalizer_density', 'ratio_status', 'ratio_bound', 'ratio', 'fold_status', 'fold_bound', 'fold_change'],
    ...report.rows.map((r) => [r.lane.laneIndex, r.lane.label, r.lane.unitId, r.lane.condition, ...cells(r.target), ...cells(r.normalizer), ...cells(r.ratio), ...cells(r.foldChange)]),
  ]);
}
