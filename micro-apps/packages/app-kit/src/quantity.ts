/** Every reported number says whether it was measured, is only a limit, or was refused. */
export type BoundOp = '>=' | '<=';
export type Quantity =
  | { status: 'measured'; value: number; unit: string }
  | { status: 'bound'; value: number; boundOp: BoundOp; unit: string }
  | { status: 'refused'; value: null; unit: string; missing: string[] };

export function refused(unit: string, ...missing: string[]): Quantity {
  return { status: 'refused', value: null, unit, missing };
}

/** A value that is not finite is refused, never replaced. */
export function measured(value: number | null | undefined, unit: string, ifAbsent = 'a finite value'): Quantity {
  return typeof value === 'number' && Number.isFinite(value) ? { status: 'measured', value, unit } : refused(unit, ifAbsent);
}

export function bound(op: BoundOp, value: number, unit: string): Quantity {
  return Number.isFinite(value) ? { status: 'bound', value, boundOp: op, unit } : refused(unit, 'a finite limit');
}

/** Multiply by a positive factor, such as a dilution. The direction of a limit does not change. */
export function scale(q: Quantity, factor: number, unit = q.unit): Quantity {
  if (!(Number.isFinite(factor) && factor > 0)) return refused(unit, 'a positive factor');
  return q.status === 'refused' ? { ...q, unit } : { ...q, value: q.value * factor, unit };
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

/** Mean of repeats. Limits in one direction give a limit; mixed directions or any refusal give no value. */
export function meanOf(items: readonly Quantity[], unit: string): Quantity {
  if (items.length === 0) return refused(unit, 'at least one value');
  const missing = items.flatMap((q) => (q.status === 'refused' ? q.missing : []));
  if (missing.length > 0) return refused(unit, ...new Set(missing));
  const ops = new Set(items.flatMap((q) => (q.status === 'bound' ? [q.boundOp] : [])));
  if (ops.size > 1) return refused(unit, 'repeats that are limited on the same side');
  const mean = items.reduce((sum, q) => sum + (q.value ?? 0), 0) / items.length;
  const [op] = ops;
  return op ? bound(op, mean, unit) : measured(mean, unit);
}

/** Sample coefficient of variation in percent, or null when it has no meaning. */
export function cvPercent(values: readonly number[]): number | null {
  if (values.length < 2) return null;
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  if (!(mean > 0)) return null;
  return (Math.sqrt(values.reduce((a, v) => a + (v - mean) ** 2, 0) / (values.length - 1)) / mean) * 100;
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

/** Only `pass` is a pass. A refusal outranks a flag. */
export function overallQc(checks: readonly QcCheck[]): 'pass' | 'flagged' | 'refused' {
  if (checks.some((c) => c.status === 'refused')) return 'refused';
  return checks.every((c) => c.status === 'pass') ? 'pass' : 'flagged';
}
