import {
  createPlate,
  PLATE_FORMATS,
  parseWell,
  wellName,
  type PlateDocument,
  type PlateFormat,
  type PlateWell,
  type WellRole,
} from './schema.ts';
import { assertPlate, PlateError } from './validate.ts';

const COLUMNS = [
  'well', 'role', 'unitId', 'condition', 'dilutionFactor', 'replicateGroup', 'concentration', 'concentrationUnit',
] as const;

/** RFC 4180 rows. Quoted fields may hold commas, quotes and line breaks. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  const source = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i]!;
    if (quoted) {
      if (c !== '"') field += c;
      else if (source[i + 1] === '"') {
        field += '"';
        i += 1;
      } else quoted = false;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && source[i + 1] === '\n') i += 1;
      rows.push([...row, field]);
      row = [];
      field = '';
    } else field += c;
  }
  if (quoted) throw new PlateError([{ at: 'csv', message: 'a quoted field is never closed' }]);
  if (field !== '' || row.length > 0) rows.push([...row, field]);
  return rows.filter((r) => r.some((cell) => cell.trim() !== ''));
}

/** Spreadsheets run text that starts with = + - or @ as a formula. A leading ' stops that. */
function csvCell(value: string | number | null): string {
  if (value === null) return '';
  if (typeof value === 'number') return String(value);
  const safe = /^'*[=+\-@]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

export function toCsv(rows: ReadonlyArray<ReadonlyArray<string | number | null>>): string {
  return rows.map((row) => row.map(csvCell).join(',')).join('\n') + '\n';
}

/** Empty is null. A decimal comma or stray text is an error, not NaN. */
function numberCell(text: string, at: string): number | null {
  const t = text.trim();
  if (t === '') return null;
  if (!/^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(t)) {
    throw new PlateError([{ at, message: `"${t}" is not a number (use a decimal point)` }]);
  }
  return Number(t);
}

export function plateToCsv(plate: PlateDocument): string {
  const wells = assertPlate(plate).wells.filter((w) => w.role !== 'empty');
  return toCsv([COLUMNS, ...wells.map((w) => COLUMNS.map((c) => w[c]))]);
}

/** CSV has no place for the plate name or size, so the caller states them. Unlisted wells are empty. */
export function plateFromCsv(
  text: string,
  meta: { plateId: string; label: string; format: PlateFormat },
): PlateDocument {
  const [header = [], ...rows] = parseCsv(text);
  const names = header.map((h) => h.trim());
  const unknown = names.filter((n) => !(COLUMNS as readonly string[]).includes(n));
  const missing = COLUMNS.filter((c) => !names.includes(c));
  if (unknown.length > 0 || missing.length > 0 || new Set(names).size !== names.length) {
    const detail = [unknown.length ? `unknown: ${unknown.join(', ')}` : '', missing.length ? `missing: ${missing.join(', ')}` : ''];
    throw new PlateError([{ at: 'csv header', message: `needs ${COLUMNS.join(',')} once each. ${detail.filter(Boolean).join('; ')}` }]);
  }
  const plate = createPlate(meta.plateId, meta.label, meta.format);
  const index = new Map(plate.wells.map((w, i) => [w.well, i]));
  const seen = new Set<string>();
  rows.forEach((cells, i) => {
    const at = `csv row ${i + 2}`;
    if (cells.length !== names.length) throw new PlateError([{ at, message: `has ${cells.length} cells, not ${names.length}` }]);
    const cell = (name: (typeof COLUMNS)[number]) => cells[names.indexOf(name)]!.trim();
    const label = (name: (typeof COLUMNS)[number]) => cell(name).replace(/^'(?='*[=+\-@])/, '') || null;
    const found = parseWell(cell('well'), meta.format);
    if (!found) throw new PlateError([{ at, message: `"${cell('well')}" is not a well of a ${meta.format}-well plate` }]);
    if (seen.has(found.well)) throw new PlateError([{ at, message: `${found.well} is listed twice` }]);
    seen.add(found.well);
    const well: PlateWell = {
      well: found.well,
      role: cell('role') as WellRole,
      unitId: label('unitId'),
      condition: label('condition'),
      dilutionFactor: numberCell(cell('dilutionFactor'), found.well),
      replicateGroup: label('replicateGroup'),
      concentration: numberCell(cell('concentration'), found.well),
      concentrationUnit: label('concentrationUnit'),
    };
    plate.wells[index.get(found.well)!] = well;
  });
  return assertPlate(plate);
}

/** One reader value. A clipped value is a lower limit, and its number is null when the reader gave none. */
export interface Reading {
  value: number | null;
  clipped: boolean;
}

function readingCell(text: string, at: string): Reading | null {
  const t = text.trim();
  if (t === '') return null;
  if (/^(ovrflw|overflow|over|sat|saturated|\*+)$/i.test(t)) return { value: null, clipped: true };
  if (t.startsWith('>')) return { value: numberCell(t.replace(/^>=?/, ''), at), clipped: true };
  return { value: numberCell(t, at), clipped: false };
}

/** Reads `well,value` lines, or a plate block with column numbers on top and row letters on the left. */
export function readingsFromCsv(text: string, format: PlateFormat): Map<string, Reading> {
  const rows = parseCsv(text);
  const out = new Map<string, Reading>();
  const header = (rows[0] ?? []).map((c) => c.trim().toLowerCase());
  const put = (name: string, raw: string) => {
    if (out.has(name)) throw new PlateError([{ at: name, message: 'has two readings' }]);
    const reading = readingCell(raw, name);
    if (reading) out.set(name, reading);
  };
  if (header.length === 2 && header[0] === 'well') {
    for (const cells of rows.slice(1)) {
      const found = parseWell(cells[0] ?? '', format);
      if (!found) throw new PlateError([{ at: 'readings', message: `"${cells[0]}" is not a well of a ${format}-well plate` }]);
      put(found.well, cells[1] ?? '');
    }
    return out;
  }
  const size = PLATE_FORMATS[format];
  const isBlock =
    rows.length === size.rows + 1 &&
    rows.every((r) => r.length === size.cols + 1) &&
    header.slice(1).every((h, i) => h === String(i + 1)) &&
    rows.slice(1).every((r, i) => r[0]!.trim().toUpperCase() === wellName(i, 0)[0]);
  if (!isBlock) {
    throw new PlateError([
      { at: 'readings', message: `needs the columns well,value or a full ${size.rows} x ${size.cols} block with row letters and column numbers` },
    ]);
  }
  rows.slice(1).forEach((cells, row) => cells.slice(1).forEach((raw, col) => put(wellName(row, col), raw)));
  return out;
}
