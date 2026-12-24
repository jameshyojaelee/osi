import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { describe, expect, it } from 'vitest';
import { assignWells, createPlate } from '@openscienceinfra/plate-kit';
import {
  AppError,
  bound,
  calibrationFrom,
  createHandoff,
  cvPercent,
  formatQuantity,
  meanOf,
  measured,
  overallQc,
  plateHandoff,
  ratioLimit,
  refused,
  resultsFor,
  runPlan,
  scale,
  STYLE,
  toMeasurement,
  type EnginePlan,
  type EnginePort,
} from '../src/index.ts';
import { countStatus, quantityCells, readJson, writeJson, writeText, type WorkerContext } from '../src/worker.ts';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const handoffSchema = JSON.parse(readFileSync(path.join(repoRoot, 'schemas/handoff.v2.schema.json'), 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
addFormats(ajv);
const validateHandoff = ajv.compile(handoffSchema);

describe('@openscienceinfra/app-kit', () => {
  it('propagates measured, bound, and refused quantities without fabricating values', () => {
    const m = measured(25, 'pg/mL');
    const b = bound('>=', 100, 'pg/mL');
    const r = refused('pg/mL', 'calibration');

    expect(scale(m, 4)).toEqual({ status: 'measured', value: 100, unit: 'pg/mL' });
    expect(scale(b, 2)).toEqual({ status: 'bound', boundOp: '>=', value: 200, unit: 'pg/mL' });
    expect(scale(r, 2)).toEqual(r);
    expect(measured(Number.NaN, 'pg/mL').status).toBe('refused');

    expect(ratioLimit('>=', null)).toBe('>=');
    expect(ratioLimit(null, '>=')).toBe('<=');
    expect(ratioLimit('>=', '>=')).toBe('unknown');
    expect(ratioLimit('>=', '<=')).toBe('>=');

    expect(meanOf([m, b], 'pg/mL')).toEqual({ status: 'bound', boundOp: '>=', value: 62.5, unit: 'pg/mL' });
    expect(meanOf([b, bound('<=', 5, 'pg/mL')], 'pg/mL').status).toBe('refused');
    expect(meanOf([m, r], 'pg/mL').status).toBe('refused');

    expect(cvPercent([10, 10])).toBe(0);
    expect(cvPercent([10])).toBeNull();
    expect(formatQuantity(b)).toBe('≥ 100 pg/mL');
    expect(formatQuantity(r)).toBe('not reported');

    expect(toMeasurement('conc', b)).toEqual({
      metric: 'conc',
      value: 100,
      unit: 'pg/mL',
      status: 'bound',
      boundOp: '>=',
    });

    expect(overallQc([{ id: 'a', status: 'pass', detail: 'ok' }])).toBe('pass');
    expect(overallQc([{ id: 'a', status: 'pass', detail: 'ok' }, { id: 'b', status: 'missing_evidence', detail: '?' }])).toBe('flagged');
    expect(overallQc([{ id: 'a', status: 'flagged', detail: '!' }, { id: 'b', status: 'refused', detail: 'no' }])).toBe('refused');
  });

  it('enforces explicit um_per_px calibration status without default fallback', () => {
    expect(calibrationFrom(0.325)).toEqual({ status: 'measured', umPerPx: 0.325 });
    expect(calibrationFrom(null)).toEqual({ status: 'refused', umPerPx: null });
    expect(calibrationFrom(undefined)).toEqual({ status: 'refused', umPerPx: null });
    expect(() => calibrationFrom(0)).toThrow(AppError);
    expect(() => calibrationFrom(-1)).toThrow(AppError);
  });

  it('creates osi-handoff-v2 envelopes strictly conforming to schemas/handoff.v2.schema.json', () => {
    let plate = createPlate('P1', 'Assay Plate 1', 24);
    plate = assignWells(plate, ['A1'], {
      role: 'blank',
      unitId: null,
      condition: null,
      dilutionFactor: null,
      replicateGroup: null,
      concentration: null,
      concentrationUnit: null,
    });
    const { envelope, bytes } = plateHandoff(plate, 'plate-layout-designer', 'elisalab');
    expect(validateHandoff(envelope)).toBe(true);
    expect(envelope.sizeBytes).toBe(bytes.length);
    expect(envelope.styleContract).toEqual(STYLE);
    expect(envelope.styleContract?.paletteId).toBe('okabe-ito');

    // Rejects path-like strings in label/fileName
    expect(() =>
      createHandoff({
        fromApp: 'elisalab',
        toApp: 'sigcurve',
        payloadContract: 'osi.table/1',
        mimeType: 'text/csv',
        fileName: 'out.csv',
        label: '/etc/passwd leak',
        payload: 'a,b\n1,2\n',
      }),
    ).toThrow(AppError);
  });

  it('executes engine plans with step bindings and validates planSha256', async () => {
    const plan: EnginePlan = {
      schemaVersion: 'osi-engine-plan.v1',
      app: 'elisalab',
      engine: 'sigcurve',
      session: 'one_engine_session',
      files: [{ path: 'Stats/test/in.csv', mediaType: 'text/csv', content: 'x,y\n1,2\n' }],
      steps: [
        { id: 'import', capability: 'sigcurve.import_file', args: { filePath: 'Stats/test/in.csv' } },
        { id: 'fit', capability: 'sigcurve.fit_curve', args: { equationId: 'log_agonist_4pl' }, bind: { sourceId: 'import.tableIds.0' } },
      ],
    };
    const written = new Map<string, string>();
    const port: EnginePort = {
      engine: { app: 'sigcurve', version: '0.3.2', via: 'mock' },
      async writeFile(p, c) {
        written.set(p, c);
      },
      async call(cap, args) {
        if (cap === 'sigcurve.import_file') return { tableIds: ['tbl_1'] };
        return { receivedSource: args.sourceId };
      },
    };

    const res = await runPlan(plan, port);
    expect(written.get('Stats/test/in.csv')).toBe('x,y\n1,2\n');
    expect(res.results.fit).toEqual({ receivedSource: 'tbl_1' });
    expect(resultsFor(plan, res)).toEqual(res);

    // Mismatched planSha256 must be rejected
    expect(() => resultsFor(plan, { ...res, planSha256: '0'.repeat(64) })).toThrow(AppError);
  });

  it('enforces Stats/ write scope and non-overwriting immutability in worker helpers', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-app-kit-'));
    try {
      const ctx: WorkerContext = {
        host: { resolveWorkspacePath: (target) => path.join(dir, target) },
      };
      writeJson(ctx, 'Stats/run1/out.json', { ok: true });
      expect(readJson(ctx, 'Stats/run1/out.json')).toEqual({ ok: true });
      // Same content is idempotent
      writeJson(ctx, 'Stats/run1/out.json', { ok: true });
      // Different content refuses overwrite
      expect(() => writeJson(ctx, 'Stats/run1/out.json', { ok: false })).toThrow(AppError);
      // Outside Stats/ is refused
      expect(() => writeText(ctx, 'Raw/secret.txt', 'nope')).toThrow(AppError);

      expect(quantityCells(bound('>=', 5, 'u'))).toEqual([5, 1]);
      expect(quantityCells(bound('<=', 2, 'u'))).toEqual([2, -1]);
      expect(quantityCells(refused('u', 'x'))).toEqual([null, 0]);
      expect(countStatus([{ status: 'pass' }, { status: 'flagged' }])).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
