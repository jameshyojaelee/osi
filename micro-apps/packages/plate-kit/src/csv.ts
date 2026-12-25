import {
  createPlate,
  explainWellError,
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

const VALID_READING_HEADERS = new Set([
  'value', 'reading', 'readings', 'od', 'signal', 'absorbance', 'abs', 'rfu', 'rlu', 'cps', 'ct', 'cq', 'intensity',
]);

const PLAIN_NUMBER_RE = /^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i;
const FORMULA_PREFIX_RE = /^[\s\uFEFF\x00-\x1f']*([=+\-@|\t\r\n\v\f])/;
const ESCAPED_FORMULA_RE = /^'[\s\uFEFF\x00-\x1f']*([=+\-@|\t\r\n\v\f])/;

export function detectDelimiter(source: string): ',' | '\t' {
  let inQuotes = false;
  let sawTab = false;
  let sawComma = false;
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i]!;
    if (c === '"') {
      if (inQuotes && source[i + 1] === '"') {
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (!inQuotes) {
      if (c === ',') sawComma = true;
      else if (c === '\t') sawTab = true;
      else if (c === '\n' || c === '\r') {
        if (sawComma || sawTab) break;
      }
    }
  }
  return sawTab && !sawComma ? '\t' : ',';
}

/** RFC 4180 CSV / TSV rows. Quoted fields may hold delimiters, quotes and line breaks. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  const source = text.replace(/^\uFEFF/, '');
  const delimiter = detectDelimiter(source);
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i]!;
    if (quoted) {
      if (c !== '"') field += c;
      else if (source[i + 1] === '"') {
        field += '"';
        i += 1;
      } else quoted = false;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === delimiter) {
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

function shouldNeutralizeFormula(value: string): boolean {
  if (/^[\x00-\x1f]/.test(value)) return true;
  if (!FORMULA_PREFIX_RE.test(value)) return false;
  if (/[\r\n\t\v\f\uFEFF]/.test(value.slice(0, 1))) return true;
  if (value.includes('\n') || value.includes('\r')) return true;
  const trimmed = value.trim();
  if (PLAIN_NUMBER_RE.test(trimmed) && Number.isFinite(Number(trimmed))) return false;
  return true;
}

/**
 * Spreadsheets run text that starts with =, +, -, @, TAB, CR (or leading spaces/quotes before them) as a formula.
 * A leading ' stops formula execution while keeping genuine finite numbers unquoted.
 */
function csvCell(value: string | number | null): string {
  if (value === null) return '';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new PlateError([{ at: 'csv', message: `cannot write non-finite number (${String(value)}) to CSV` }]);
    return String(value);
  }
  const safe = shouldNeutralizeFormula(value) ? `'${value}` : value;
  return /[",\r\n\t]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

export function toCsv(rows: ReadonlyArray<ReadonlyArray<string | number | null>>): string {
  return rows.map((row) => row.map(csvCell).join(',')).join('\n') + '\n';
}

/** Empty is null. A decimal comma, stray text, or overflow to Infinity is an error, not NaN/Infinity. */
function numberCell(text: string, at: string): number | null {
  const t = text.trim();
  if (t === '') return null;
  if (!PLAIN_NUMBER_RE.test(t)) {
    throw new PlateError([{ at, message: `"${t}" is not a number (use a decimal point)` }]);
  }
  const n = Number(t);
  if (!Number.isFinite(n)) {
    throw new PlateError([{ at, message: `"${t}" overflows a finite number` }]);
  }
  return n;
}

export function plateToCsv(plate: PlateDocument): string {
  const wells = assertPlate(plate).wells.filter((w) => w.role !== 'empty');
  return toCsv([COLUMNS, ...wells.map((w) => COLUMNS.map((c) => w[c]))]);
}

/** CSV/TSV has no place for the plate name or size, so the caller states them. Unlisted wells are empty. */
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
  const seen = new Map<string, number>();
  rows.forEach((cells, i) => {
    const rowNum = i + 2;
    const at = `csv row ${rowNum}`;
    if (cells.length !== names.length) throw new PlateError([{ at, message: `has ${cells.length} cells, not ${names.length}` }]);
    const rawCell = (name: (typeof COLUMNS)[number]) => cells[names.indexOf(name)]!;
    const cell = (name: (typeof COLUMNS)[number]) => rawCell(name).trim();
    const label = (name: (typeof COLUMNS)[number]) => {
      const raw = rawCell(name);
      const unescaped = ESCAPED_FORMULA_RE.test(raw) ? raw.slice(1) : raw;
      return unescaped.trim() || null;
    };
    const rawWell = cell('well');
    const found = parseWell(rawWell, meta.format);
    if (!found) throw new PlateError([{ at, message: explainWellError(rawWell, meta.format) }]);
    const firstRow = seen.get(found.well);
    if (firstRow !== undefined) {
      throw new PlateError([{ at, message: `${found.well} is listed twice (first at row ${firstRow})` }]);
    }
    seen.set(found.well, rowNum);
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

/** Reads `well,value` (or recognized signal column) lines, or a plate block with column numbers and row letters. */
export function readingsFromCsv(text: string, format: PlateFormat): Map<string, Reading> {
  const rows = parseCsv(text);
  const out = new Map<string, Reading>();
  const seenRow = new Map<string, number>();
  const header = (rows[0] ?? []).map((c) => c.trim().toLowerCase());
  const put = (name: string, raw: string, rowNum: number) => {
    const prev = seenRow.get(name);
    if (prev !== undefined || out.has(name)) {
      throw new PlateError([{ at: name, message: `has two readings (rows ${prev ?? '?'} and ${rowNum})` }]);
    }
    const reading = readingCell(raw, name);
    if (reading) {
      out.set(name, reading);
      seenRow.set(name, rowNum);
    }
  };
  if (header[0] === 'well') {
    if (header.length !== 2) {
      throw new PlateError([{ at: 'readings header', message: `expected 2 columns (well,value), found ${header.length}` }]);
    }
    if (!VALID_READING_HEADERS.has(header[1]!)) {
      throw new PlateError([
        {
          at: 'readings header',
          message: `unrecognized reading column "${rows[0]?.[1]?.trim() ?? ''}"; expected one of value, reading, od, signal, absorbance, rfu, rlu, ct`,
        },
      ]);
    }
    rows.slice(1).forEach((cells, idx) => {
      const rowNum = idx + 2;
      if (cells.length !== 2) {
        throw new PlateError([{ at: `readings row ${rowNum}`, message: `expected 2 columns, found ${cells.length}` }]);
      }
      const found = parseWell(cells[0] ?? '', format);
      if (!found) {
        throw new PlateError([{ at: `readings row ${rowNum}`, message: explainWellError(cells[0] ?? '', format) }]);
      }
      put(found.well, cells[1] ?? '', rowNum);
    });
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
  rows.slice(1).forEach((cells, row) => cells.slice(1).forEach((raw, col) => put(wellName(row, col), raw, row + 2)));
  return out;
}
