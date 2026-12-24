import { allWells, emptyWell, PLATE_FORMATS, parseWell, wellName, type PlateDocument, type PlateFormat, type PlateWell } from './schema.ts';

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

/** Replace the description of some wells. The result may be incomplete, so validate before use. */
export function assignWells(plate: PlateDocument, wells: Iterable<string>, content: Omit<PlateWell, 'well'>): PlateDocument {
  const chosen = new Set(wells);
  return { ...plate, wells: plate.wells.map((w) => (chosen.has(w.well) ? { ...content, well: w.well } : w)) };
}

export function clearWells(plate: PlateDocument, wells: Iterable<string>): PlateDocument {
  return assignWells(plate, wells, emptyWell(''));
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
  const known = new Set(allWells(plate.format));
  const used = new Set<string>();
  return series.levels.reduce((current, wells, i) => {
    for (const well of wells) {
      if (!known.has(well)) throw new RangeError(`${well} is not on this plate`);
      if (used.has(well)) throw new RangeError(`${well} is in two levels`);
      used.add(well);
    }
    return assignWells(current, wells, {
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
