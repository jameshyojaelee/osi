/** osi.plate/1: which well holds what. Measured signals are never part of a plate document. */

export const PLATE_SCHEMA_VERSION = 'osi.plate/1';
export const PLATE_MIME = 'application/vnd.osi.plate+json';

export const PLATE_FORMATS = {
  24: { rows: 4, cols: 6 },
  96: { rows: 8, cols: 12 },
  384: { rows: 16, cols: 24 },
} as const;
export type PlateFormat = keyof typeof PLATE_FORMATS;

export const WELL_ROLES = ['sample', 'standard', 'blank', 'control_pos', 'control_neg', 'empty'] as const;
export type WellRole = (typeof WELL_ROLES)[number];

export interface PlateWell {
  /** Row letter and column number without padding, for example `A1`. */
  well: string;
  role: WellRole;
  /** The independent biological unit (animal, donor, culture). It sets n; wells do not. */
  unitId: string | null;
  condition: string | null;
  /** Fold dilution of what is in the well. 1 means undiluted. Never assumed. */
  dilutionFactor: number | null;
  /** Wells that repeat the same preparation share this. */
  replicateGroup: string | null;
  /** Known concentration in the well. Standards need it; an unknown sample must not have one. */
  concentration: number | null;
  concentrationUnit: string | null;
}

export interface PlateDocument {
  schemaVersion: typeof PLATE_SCHEMA_VERSION;
  plateId: string;
  label: string;
  format: PlateFormat;
  /** Every well of the plate exactly once, in row order, so a forgotten well cannot pass as empty. */
  wells: PlateWell[];
}

/** Same rule as `design.v1`, so a plate can always become a study design. */
export const ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

const ROW_LETTERS = 'ABCDEFGHIJKLMNOP';

export function wellName(row: number, col: number): string {
  return `${ROW_LETTERS[row]}${col + 1}`;
}

/** Accepts `a1` and `A01`. Returns null for anything that is not a well of this format. */
export function parseWell(text: string, format: PlateFormat): { row: number; col: number; well: string } | null {
  const match = /^([A-P])0?([1-9][0-9]?)$/.exec(text.trim().toUpperCase());
  if (!match) return null;
  const row = ROW_LETTERS.indexOf(match[1]!);
  const col = Number(match[2]) - 1;
  const size = PLATE_FORMATS[format];
  return row < size.rows && col < size.cols ? { row, col, well: wellName(row, col) } : null;
}

/** Human-friendly diagnostic explaining why a coordinate is invalid or out of range for `format`. */
export function explainWellError(raw: string, format: PlateFormat): string {
  const trimmed = raw.trim();
  const size = PLATE_FORMATS[format];
  const maxWell = wellName(size.rows - 1, size.cols - 1);
  if (trimmed === '') {
    return `empty coordinate is not a well of a ${format}-well plate (expected A1–${maxWell})`;
  }
  const reversed = /^0?([1-9][0-9]?)([A-Za-z])$/.exec(trimmed);
  if (reversed) {
    const suggestion = `${reversed[2]!.toUpperCase()}${Number(reversed[1])}`;
    return `"${trimmed}" is not a well of a ${format}-well plate (column comes before row; did you mean "${suggestion}"?)`;
  }
  const anyWell = /^([A-Za-z])0*([0-9]+)$/.exec(trimmed);
  if (anyWell) {
    const letter = anyWell[1]!.toUpperCase();
    const colNum = Number(anyWell[2]);
    const rowIdx = ROW_LETTERS.indexOf(letter);
    if (rowIdx >= 0 && colNum >= 1 && colNum <= 24) {
      const canonical = `${letter}${colNum}`;
      const minFit = rowIdx < 8 && colNum <= 12 ? '96- or 384-well' : '384-well';
      return `"${trimmed}" is not a well of a ${format}-well plate (${format}-well plates span A1–${maxWell}; ${canonical} requires a ${minFit} plate)`;
    }
  }
  return `"${trimmed}" is not a well of a ${format}-well plate (expected A1–${maxWell})`;
}

export function allWells(format: PlateFormat): string[] {
  const { rows, cols } = PLATE_FORMATS[format];
  return Array.from({ length: rows * cols }, (_, i) => wellName(Math.floor(i / cols), i % cols));
}

export function emptyWell(well: string): PlateWell {
  return {
    well,
    role: 'empty',
    unitId: null,
    condition: null,
    dilutionFactor: null,
    replicateGroup: null,
    concentration: null,
    concentrationUnit: null,
  };
}

export function createPlate(plateId: string, label: string, format: PlateFormat): PlateDocument {
  return { schemaVersion: PLATE_SCHEMA_VERSION, plateId, label, format, wells: allWells(format).map(emptyWell) };
}
