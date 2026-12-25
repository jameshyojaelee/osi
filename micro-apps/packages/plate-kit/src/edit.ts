import {
  emptyWell,
  explainWellError,
  PLATE_FORMATS,
  parseWell,
  wellName,
  type PlateDocument,
  type PlateFormat,
  type PlateWell,
} from './schema.ts';
import { PlateError } from './validate.ts';

/** Every well in the rectangle between two corners. */
export function rectangle(from: string, to: string, format: PlateFormat): string[] {
  const a = parseWell(from, format);
  const b = parseWell(to, format);
  if (!a || !b) return [];
  const out: string[] = [];
  for (let row = Math.min(a.row, b.row); row <= Math.max(a.row, b.row); row += 1) {
    for (let col = Math.min(a.col, b.col); col <= Math.max(a.col, b.col); col += 1) out.push(wellName(row, col));
  }
  return out;
}

/**
 * Parse a user-entered well or range selection (`"A1"`, `"a01, B2"`, `"A1:C4"`, `"A1-B6"`).
 * Rejects empty, malformed, out-of-range, or reversed range coordinates with a crisp `PlateError`.
 */
export function parseWellSelection(spec: string, format: PlateFormat): Set<string> {
  const tokens = spec
    .split(/[,;]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  if (tokens.length === 0) {
    throw new PlateError([{ at: 'selection', message: explainWellError('', format) }]);
  }
  const chosen = new Set<string>();
  for (const token of tokens) {
    const rangeParts = token.split(/\s*[:-]\s*/);
    if (rangeParts.length === 2) {
      const [rawStart, rawEnd] = rangeParts as [string, string];
      const start = parseWell(rawStart, format);
      if (!start) throw new PlateError([{ at: 'selection', message: explainWellError(rawStart, format) }]);
      const end = parseWell(rawEnd, format);
      if (!end) throw new PlateError([{ at: 'selection', message: explainWellError(rawEnd, format) }]);
      if (start.row > end.row || start.col > end.col) {
        throw new PlateError([
          {
            at: 'selection',
            message: `range "${token}" is reversed (${start.well} to ${end.well}); write top-left to bottom-right (${wellName(Math.min(start.row, end.row), Math.min(start.col, end.col))}:${wellName(Math.max(start.row, end.row), Math.max(start.col, end.col))})`,
          },
        ]);
      }
      for (let r = start.row; r <= end.row; r += 1) {
        for (let c = start.col; c <= end.col; c += 1) {
          chosen.add(wellName(r, c));
        }
      }
    } else if (rangeParts.length === 1) {
      const single = parseWell(token, format);
      if (!single) throw new PlateError([{ at: 'selection', message: explainWellError(token, format) }]);
      chosen.add(single.well);
    } else {
      throw new PlateError([{ at: 'selection', message: `"${token}" is not a valid well range (use e.g. A1:B6)` }]);
    }
  }
  return chosen;
}

/** Replace the description of some wells. Normalizes well names (`a01` -> `A1`) and refuses invalid coordinates. */
export function assignWells(plate: PlateDocument, wells: Iterable<string>, content: Omit<PlateWell, 'well'>): PlateDocument {
  const chosen = new Set<string>();
  for (const raw of wells) {
    const parsed = parseWell(String(raw), plate.format);
    if (!parsed) {
      throw new PlateError([{ at: String(raw) || 'well', message: explainWellError(String(raw), plate.format) }]);
    }
    chosen.add(parsed.well);
  }
  return { ...plate, wells: plate.wells.map((w) => (chosen.has(w.well) ? { ...content, well: w.well } : w)) };
}

export function clearWells(plate: PlateDocument, wells: Iterable<string>): PlateDocument {
  const { well: _ignored, ...blankContent } = emptyWell('A1');
  return assignWells(plate, wells, blankContent);
}

export interface StandardSeries {
  /** Wells of each level. Give the same number of levels as concentrations. */
  levels: string[][];
  concentrations: number[];
  unit: string;
}

/** Put a known series on the plate. The concentrations are the ones you prepared, not computed here. */
export function assignStandards(plate: PlateDocument, series: StandardSeries): PlateDocument {
  if (series.levels.length !== series.concentrations.length) {
    throw new RangeError(`${series.levels.length} levels but ${series.concentrations.length} concentrations`);
  }
  const used = new Set<string>();
  return series.levels.reduce((current, wells, i) => {
    const normalized: string[] = [];
    for (const well of wells) {
      const parsed = parseWell(well, plate.format);
      if (!parsed) throw new RangeError(explainWellError(well, plate.format));
      if (used.has(parsed.well)) throw new RangeError(`${parsed.well} is in two levels`);
      used.add(parsed.well);
      normalized.push(parsed.well);
    }
    return assignWells(current, normalized, {
      role: 'standard',
      unitId: null,
      condition: null,
      dilutionFactor: null,
      replicateGroup: `STD${i + 1}`,
      concentration: series.concentrations[i]!,
      concentrationUnit: series.unit,
    });
  }, plate);
}

export function gridSize(format: PlateFormat): { rows: number; cols: number } {
  return PLATE_FORMATS[format];
}
