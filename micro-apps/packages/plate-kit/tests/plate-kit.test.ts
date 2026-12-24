import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import {
  allWells,
  assertPlate,
  assignStandards,
  assignWells,
  clearWells,
  createPlate,
  gridSize,
  OKABE_ITO,
  parseWell,
  PLATE_MIME,
  PLATE_SCHEMA_VERSION,
  plateFromCsv,
  plateFromJson,
  plateIssues,
  plateToCsv,
  plateToDesign,
  plateToJson,
  PlateError,
  readingsFromCsv,
  rectangle,
  ROLE_STYLE,
  wellName,
  type PlateFormat,
} from '../src/index.ts';

const schemaPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../schema/osi.plate.v1.schema.json');
const plateSchema = JSON.parse(readFileSync(schemaPath, 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
const validateSchema = ajv.compile(plateSchema);

function makeSamplePlate(format: PlateFormat = 96) {
  let plate = createPlate('ELISA_001', 'IL-6 Cytokine Assay', format);
  plate = assignStandards(plate, {
    levels: [['A1', 'A2'], ['B1', 'B2'], ['C1', 'C2']],
    concentrations: [1000, 250, 62.5],
    unit: 'pg/mL',
  });
  plate = assignWells(plate, ['D1', 'D2'], {
    role: 'blank',
    unitId: null,
    condition: 'Assay Buffer',
    dilutionFactor: null,
    replicateGroup: 'BLK',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['A3', 'A4'], {
    role: 'sample',
    unitId: 'Mouse_01',
    condition: 'Treated',
    dilutionFactor: 4,
    replicateGroup: 'S1',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['B3', 'B4'], {
    role: 'control_neg',
    unitId: 'Mouse_02',
    condition: 'Vehicle',
    dilutionFactor: 1,
    replicateGroup: 'NEG1',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['C3', 'C4'], {
    role: 'control_pos',
    unitId: null,
    condition: 'Recombinant Spike',
    dilutionFactor: 2,
    replicateGroup: 'POS1',
    concentration: 500,
    concentrationUnit: 'pg/mL',
  });
  return plate;
}

describe('@openscienceinfra/plate-kit', () => {
  it('supports 24-, 96-, and 384-well plates matching JSON Schema', () => {
    expect(PLATE_SCHEMA_VERSION).toBe('osi.plate/1');
    expect(PLATE_MIME).toBe('application/vnd.osi.plate+json');

    for (const format of [24, 96, 384] as const) {
      const plate = makeSamplePlate(format);
      expect(plate.wells).toHaveLength(format);
      expect(plateIssues(plate)).toEqual([]);
      expect(validateSchema(plate)).toBe(true);
      const { rows, cols } = gridSize(format);
      expect(rows * cols).toBe(format);
      expect(allWells(format)[0]).toBe('A1');
      expect(allWells(format).at(-1)).toBe(wellName(rows - 1, cols - 1));
    }
  });

  it('normalizes well names and computes rectangles', () => {
    expect(parseWell('a01', 96)).toEqual({ row: 0, col: 0, well: 'A1' });
    expect(parseWell('P24', 384)).toEqual({ row: 15, col: 23, well: 'P24' });
    expect(parseWell('P24', 96)).toBeNull();
    expect(parseWell('Z1', 384)).toBeNull();
    expect(rectangle('B3', 'A2', 96)).toEqual(['A2', 'A3', 'B2', 'B3']);
  });

  it('rejects invalid roles, missing required fields, forbidden fields, and mixed replicate groups', () => {
    const base = makeSamplePlate(24);

    // Sample missing unitId and carrying forbidden concentration
    const badSample = assignWells(base, ['D5'], {
      role: 'sample',
      unitId: null,
      condition: 'Treated',
      dilutionFactor: 0.5,
      replicateGroup: 'BAD',
      concentration: 10,
      concentrationUnit: 'pg/mL',
    });
    const issues = plateIssues(badSample);
    expect(issues.some((i) => i.at === 'D5' && i.message.includes('needs unitId'))).toBe(true);
    expect(issues.some((i) => i.at === 'D5' && i.message.includes('cannot have concentration'))).toBe(true);
    expect(issues.some((i) => i.at === 'D5' && i.message.includes('at least 1'))).toBe(true);

    // Replicate group mixing conditions across wells
    const mismatchedGroup = assignWells(base, ['A4'], {
      role: 'sample',
      unitId: 'Mouse_01',
      condition: 'Control',
      dilutionFactor: 4,
      replicateGroup: 'S1',
      concentration: null,
      concentrationUnit: null,
    });
    expect(plateIssues(mismatchedGroup).some((i) => i.at === 'A4' && i.message.includes('differs from A3'))).toBe(true);

    // Standards mixing units
    const mixedUnits = assignWells(base, ['C1', 'C2'], {
      role: 'standard',
      unitId: null,
      condition: null,
      dilutionFactor: null,
      replicateGroup: 'STD3',
      concentration: 62.5,
      concentrationUnit: 'ng/mL',
    });
    expect(plateIssues(mixedUnits).some((i) => i.message.includes('standards mix units'))).toBe(true);

    expect(() => assertPlate(badSample)).toThrow(PlateError);
  });

  it('round-trips canonical JSON and CSV including formula neutralization', () => {
    let plate = makeSamplePlate(24);
    plate = assignWells(plate, ['D3'], {
      role: 'sample',
      unitId: 'Donor_7',
      condition: '=SUM(A1:A2)',
      dilutionFactor: 1,
      replicateGroup: 'FORM',
      concentration: null,
      concentrationUnit: null,
    });

    const json = plateToJson(plate);
    expect(plateFromJson(json)).toEqual(plate);
    expect(plateToJson(plateFromJson(json))).toBe(json);

    const csv = plateToCsv(plate);
    expect(csv).toContain("'=SUM(A1:A2)");
    const restored = plateFromCsv(csv, { plateId: plate.plateId, label: plate.label, format: plate.format });
    expect(restored).toEqual(plate);

    const cleared = clearWells(plate, ['D3']);
    expect(cleared.wells.find((w) => w.well === 'D3')?.role).toBe('empty');
  });

  it('parses both long-form and plate-block readings CSV with clipped/overflow markers', () => {
    const longCsv = 'well,value\nA1,1.234\nA2,OVRFLW\nB1,>4.0\n';
    const r1 = readingsFromCsv(longCsv, 24);
    expect(r1.get('A1')).toEqual({ value: 1.234, clipped: false });
    expect(r1.get('A2')).toEqual({ value: null, clipped: true });
    expect(r1.get('B1')).toEqual({ value: 4.0, clipped: true });

    const blockCsv = [
      ',1,2,3,4,5,6',
      'A,0.1,0.2,0.3,0.4,0.5,0.6',
      'B,1.1,1.2,1.3,1.4,1.5,1.6',
      'C,2.1,2.2,2.3,2.4,2.5,SAT',
      'D,3.1,3.2,3.3,3.4,3.5,>4.2',
    ].join('\n');
    const r2 = readingsFromCsv(blockCsv, 24);
    expect(r2.size).toBe(24);
    expect(r2.get('C6')).toEqual({ value: null, clipped: true });
    expect(r2.get('D6')).toEqual({ value: 4.2, clipped: true });
  });

  it('converts a user-confirmed plate to design.v1 while preserving technical replicates and checking nesting', () => {
    const plate = makeSamplePlate(24);
    expect(() =>
      plateToDesign(plate, { experimentalUnit: 'mouse', unitVsCondition: 'nested', confirmedByUser: false }),
    ).toThrow(PlateError);

    const design = plateToDesign(plate, {
      experimentalUnit: 'mouse',
      unitVsCondition: 'nested',
      confirmedByUser: true,
    });
    expect(design.schemaVersion).toBe('design.v1');
    expect(design.source).toBe('user_confirmed');
    const a3 = design.samples.find((s) => s.sampleId.endsWith('_A3'));
    const a4 = design.samples.find((s) => s.sampleId.endsWith('_A4'));
    expect(a3?.technicalRepOf).toBeNull();
    expect(a4?.technicalRepOf).toBe(a3?.sampleId);

    // Same mouse in two conditions must fail nested check
    const crossedPlate = assignWells(plate, ['D4'], {
      role: 'sample',
      unitId: 'Mouse_01',
      condition: 'Vehicle',
      dilutionFactor: 1,
      replicateGroup: 'S2',
      concentration: null,
      concentrationUnit: null,
    });
    expect(() =>
      plateToDesign(crossedPlate, { experimentalUnit: 'mouse', unitVsCondition: 'nested', confirmedByUser: true }),
    ).toThrow(/crossed, not nested/);
    expect(
      plateToDesign(crossedPlate, { experimentalUnit: 'mouse', unitVsCondition: 'crossed', confirmedByUser: true }).unitVsCondition,
    ).toBe('crossed');
  });

  it('exposes the 6-color Okabe-Ito palette with non-color well marks', () => {
    expect(Object.keys(OKABE_ITO)).toHaveLength(6);
    for (const [role, style] of Object.entries(ROLE_STYLE)) {
      if (role !== 'empty') {
        expect(style.mark.length).toBeGreaterThan(0);
        expect(style.color).toMatch(/^#[0-9A-F]{6}$/i);
      }
    }
  });
});
