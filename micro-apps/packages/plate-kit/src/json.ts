import type { PlateDocument } from './schema.ts';
import { assertPlate, PlateError } from './validate.ts';

const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertValidUnicodeString(text: string): void {
  if (LONE_SURROGATE_RE.test(text)) {
    throw new TypeError('canonicalJson does not permit lone UTF-16 surrogates');
  }
}

function canonicalize(value: unknown, seen: Set<object>): string {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('JSON has no NaN or infinity');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    assertValidUnicodeString(value);
    return JSON.stringify(value);
  }
  if (value === null || typeof value !== 'object') {
    const text = JSON.stringify(value);
    if (text === undefined) throw new TypeError(`JSON has no ${typeof value}`);
    return text;
  }
  if (seen.has(value)) throw new TypeError('Cannot canonicalize circular JSON structure');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalize(item, seen)).join(',')}]`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== null && proto !== Object.prototype) {
      throw new TypeError('canonicalJson accepts only plain objects, arrays, and JSON primitives');
    }
    const entries = Object.entries(value).filter(([, v]) => v !== undefined);
    for (const [k] of entries) assertValidUnicodeString(k);
    entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v, seen)}`).join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

/** RFC 8785 (JCS) for JSON values: sorted keys, no spaces. The same plate or envelope always has the same hash. */
export function canonicalJson(value: unknown): string {
  return canonicalize(value, new Set());
}

export function plateToJson(plate: PlateDocument): string {
  return canonicalJson(assertPlate(plate));
}

export function plateFromJson(text: string): PlateDocument {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new PlateError([{ at: 'plate', message: 'is not valid JSON' }]);
  }
  return assertPlate(value);
}
