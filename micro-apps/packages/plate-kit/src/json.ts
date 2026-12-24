import type { PlateDocument } from './schema.ts';
import { assertPlate, PlateError } from './validate.ts';

/** RFC 8785 for JSON values: sorted keys, no spaces. The same plate always has the same hash. */
export function canonicalJson(value: unknown): string {
  if (typeof value === 'number' && !Number.isFinite(value)) throw new TypeError('JSON has no NaN or infinity');
  if (value === null || typeof value !== 'object') {
    const text = JSON.stringify(value);
    if (text === undefined) throw new TypeError(`JSON has no ${typeof value}`);
    return text;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  entries.sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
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
