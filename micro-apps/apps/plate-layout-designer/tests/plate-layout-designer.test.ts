import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { describe, expect, it } from 'vitest';
import { assignStandards, assignWells, canonicalJson, createPlate, plateToJson } from '@openscienceinfra/plate-kit';
import { sha256Hex } from '@openscienceinfra/app-kit';
import type { WorkerContext } from '@openscienceinfra/app-kit/worker';
import { buildPlateHandoff, exportPlateDesign, summarizePlate } from '../src/adapter.ts';
import { tools } from '../src/worker.ts';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const handoffSchema = JSON.parse(readFileSync(path.join(repoRoot, 'schemas/handoff.v2.schema.json'), 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
addFormats(ajv);
const validateHandoff = ajv.compile(handoffSchema);

function makeValidPlate() {
  let plate = createPlate('LAYOUT_96', 'Cytokine Assay Map', 96);
  plate = assignStandards(plate, {
    levels: [['A1', 'A2'], ['B1', 'B2'], ['C1', 'C2']],
    concentrations: [500, 100, 20],
    unit: 'pg/mL',
  });
  plate = assignWells(plate, ['D1', 'D2'], {
    role: 'blank',
    unitId: null,
    condition: 'Buffer',
    dilutionFactor: null,
    replicateGroup: 'BLK',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['A3', 'A4'], {
    role: 'sample',
    unitId: 'Mouse_01',
    condition: 'Treated',
    dilutionFactor: 2,
    replicateGroup: 'S1',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['B3', 'B4'], {
    role: 'sample',
    unitId: 'Mouse_02',
    condition: 'Vehicle',
    dilutionFactor: 2,
    replicateGroup: 'S2',
    concentration: null,
    concentrationUnit: null,
  });
  return plate;
}

describe('plate-layout-designer', () => {
  it('summarizes a valid plate with exact counts, biological units, and pass QC', () => {
    const plate = makeValidPlate();
    const summary = summarizePlate(plate);
    expect(summary.qc).toBe('pass');
    expect(summary.issues).toEqual([]);
    expect(summary.counts.standard).toBe(6);
    expect(summary.counts.blank).toBe(2);
    expect(summary.counts.sample).toBe(4);
    expect(summary.counts.empty).toBe(84);
    expect(summary.biologicalUnits).toEqual(['Mouse_01', 'Mouse_02']);
    expect(summary.standardLevels).toBe(3);
    expect(summary.standardUnit).toBe('pg/mL');
  });

  it('produces a schema-valid osi-handoff-v2 envelope with matching SHA-256 and okabe-ito style', () => {
    const plate = makeValidPlate();
    const { envelope, bytes, canonicalJson } = buildPlateHandoff(plate, 'elisalab');
    expect(validateHandoff(envelope)).toBe(true);
    expect(envelope.fromApp).toBe('plate-layout-designer');
    expect(envelope.toApp).toBe('elisalab');
    expect(envelope.payloadContract).toBe('osi.plate/1');
    expect(envelope.rawSha256).toBe(sha256Hex(bytes));
    expect(envelope.rawSha256).toBe(sha256Hex(canonicalJson));
    expect(envelope.styleContract?.paletteId).toBe('okabe-ito');
  });

  it('exports user-confirmed design.v1 without inflating biological n', () => {
    const plate = makeValidPlate();
    const design = exportPlateDesign(plate, {
      experimentalUnit: 'mouse',
      unitVsCondition: 'nested',
      confirmedByUser: true,
    });
    expect(design.samples).toHaveLength(4);
    const biologicalReps = design.samples.filter((s) => s.technicalRepOf === null);
    expect(biologicalReps).toHaveLength(2);
  });

  it('runs validate_plate and export_handoff worker tools writing only under Stats/', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-plate-designer-'));
    try {
      const plate = makeValidPlate();
      writeFileSync(path.join(dir, 'plate.json'), plateToJson(plate));
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      const vRes = tools.validate_plate({ platePath: 'plate.json', outDir: 'Stats/plate/run1' }, ctx);
      expect(vRes.qc).toBe('pass');
      expect(vRes.metrics.occupied_wells).toBe(12);
      expect(vRes.metrics.biological_units).toBe(2);

      const hRes = tools.export_handoff({ platePath: 'plate.json', toApp: 'elisalab', outDir: 'Stats/plate/handoff1' }, ctx);
      expect(hRes.qc).toBe('pass');
      const envRaw = readFileSync(path.join(dir, 'Stats/plate/handoff1/envelope.json'), 'utf8');
      const env = JSON.parse(envRaw);
      expect(validateHandoff(env)).toBe(true);
      expect(envRaw).toBe(canonicalJson(env));
      const payloadRaw = readFileSync(path.join(dir, 'Stats/plate/handoff1/payload', env.fileName), 'utf8');
      expect(sha256Hex(payloadRaw)).toBe(env.rawSha256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
