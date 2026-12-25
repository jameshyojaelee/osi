/** Every reported number says whether it was measured, is only a limit, or was refused. */
export type BoundOp = '>=' | '<=';
export type Quantity =
  | { status: 'measured'; value: number; unit: string }
  | { status: 'bound'; value: number; boundOp: BoundOp; unit: string }
  | { status: 'refused'; value: null; unit: string; missing: string[] };

export function refused(unit: string, ...missing: string[]): Quantity {
  const reasons = missing.filter((m) => typeof m === 'string' && m.trim().length > 0);
  return { status: 'refused', value: null, unit, missing: reasons.length > 0 ? reasons : ['an unspecified requirement'] };
}

/** A value that is not finite is refused, never replaced. */
export function measured(value: number | null | undefined, unit: string, ifAbsent = 'a finite value'): Quantity {
  return typeof value === 'number' && Number.isFinite(value) ? { status: 'measured', value, unit } : refused(unit, ifAbsent);
}

export function bound(op: BoundOp, value: number, unit: string): Quantity {
  return Number.isFinite(value) ? { status: 'bound', value, boundOp: op, unit } : refused(unit, 'a finite limit');
}

/** Multiply by a positive factor, such as a dilution. Overflow to Infinity is refused rather than propagated. */
export function scale(q: Quantity, factor: number, unit = q.unit): Quantity {
  if (!(Number.isFinite(factor) && factor > 0)) return refused(unit, 'a positive factor');
  if (q.status === 'refused') return refused(unit, ...q.missing);
  return q.status === 'bound' ? bound(q.boundOp, q.value * factor, unit) : measured(q.value * factor, unit);
}

const flip = (op: BoundOp | null): BoundOp | null => (op === '>=' ? '<=' : op === '<=' ? '>=' : null);

/**
 * What is known about numerator / denominator when either one may only be a limit. Limits that pull in opposite
 * directions leave nothing to say, which is `unknown`.
 */
export function ratioLimit(numerator: BoundOp | null, denominator: BoundOp | null): BoundOp | null | 'unknown' {
  const below = flip(denominator);
  if (numerator && below && numerator !== below) return 'unknown';
  return numerator ?? below;
}

/** Mean of repeats. Limits in one direction give a limit; mixed directions or ANY refusal give no value. */
export function meanOf(items: readonly Quantity[], unit: string): Quantity {
  if (items.length === 0) return refused(unit, 'at least one value');
  const refusedItems = items.filter((q): q is Extract<Quantity, { status: 'refused' }> => q.status === 'refused');
  if (refusedItems.length > 0) {
    const reasons = [...new Set(refusedItems.flatMap((q) => (q.missing.length > 0 ? q.missing : ['a valid repeat'])))];
    return refused(unit, ...reasons);
  }
  const ops = new Set(items.flatMap((q) => (q.status === 'bound' ? [q.boundOp] : [])));
  if (ops.size > 1) return refused(unit, 'repeats that are limited on the same side');
  if (items.some((q) => q.value === null || !Number.isFinite(q.value))) return refused(unit, 'a finite value');
  const mean = items.reduce((sum, q) => sum + (q.value ?? 0), 0) / items.length;
  const [op] = ops;
  return op ? bound(op, mean, unit) : measured(mean, unit);
}

/** Sample coefficient of variation in percent, or null when it has no meaning or any input is non-finite. */
export function cvPercent(values: readonly number[]): number | null {
  if (values.length < 2 || values.some((v) => !Number.isFinite(v))) return null;
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  if (!(Number.isFinite(mean) && mean > 0)) return null;
  const variance = values.reduce((a, v) => a + (v - mean) ** 2, 0) / (values.length - 1);
  if (!Number.isFinite(variance) || variance < 0) return null;
  const cv = (Math.sqrt(variance) / mean) * 100;
  return Number.isFinite(cv) ? cv : null;
}

export function formatQuantity(q: Quantity, digits = 4): string {
  if (q.status === 'refused') return 'not reported';
  const value = Number(q.value.toPrecision(digits));
  const size = Math.abs(value);
  const text = value !== 0 && (size >= 1e6 || size < 1e-3) ? value.toExponential(digits - 1) : String(value);
  return `${q.status === 'bound' ? `${q.boundOp === '>=' ? '\u2265' : '\u2264'} ` : ''}${text} ${q.unit}`.trim();
}

export interface Measurement {
  metric: string;
  value: number | null;
  unit: string;
  status: Quantity['status'];
  boundOp?: BoundOp;
  denominator?: number;
  missing?: string[];
}

/** One entry of `measurements` in envelope.v1. */
export function toMeasurement(metric: string, q: Quantity, denominator?: number): Measurement {
  return {
    metric,
    value: q.value,
    unit: q.unit,
    status: q.status,
    ...(q.status === 'bound' ? { boundOp: q.boundOp } : {}),
    ...(q.status === 'refused' ? { missing: q.missing } : {}),
    ...(denominator === undefined ? {} : { denominator }),
  };
}

export type CheckStatus = 'pass' | 'flagged' | 'missing_evidence' | 'not_evaluated' | 'refused';
export interface QcCheck {
  id: string;
  status: CheckStatus;
  detail: string;
  subject?: string;
}

/** Only `pass` is a pass. Empty check lists fail closed to `flagged`; a refusal outranks a flag. */
export function overallQc(checks: readonly QcCheck[]): 'pass' | 'flagged' | 'refused' {
  if (checks.length === 0) return 'flagged';
  if (checks.some((c) => c.status === 'refused')) return 'refused';
  return checks.every((c) => c.status === 'pass') ? 'pass' : 'flagged';
}
