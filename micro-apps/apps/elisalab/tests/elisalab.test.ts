import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  assignStandards,
  assignWells,
  createPlate,
  plateToJson,
  readingsFromCsv,
  type PlateDocument,
} from '@openscienceinfra/plate-kit';
import { runPlan } from '@openscienceinfra/app-kit';
import type { WorkerContext } from '@openscienceinfra/app-kit/worker';
import {
  DEFAULT_OPTIONS,
  finishElisa,
  perUnit,
  prepareElisa,
  reportToCsv,
} from '../src/adapter.ts';
import { sigcurvePort } from '../src/sigcurve-port.ts';
import { tools } from '../src/worker.ts';

// Exact 4PL generative ground truth: Y = bottom + (top - bottom) / (1 + 10^((logEC50 - logX) * hill))
const TRUE_BOTTOM = 0.05;
const TRUE_TOP = 2.85;
const TRUE_EC50 = 100;
const TRUE_HILL = 1.2;
const BLANK_OD = 0.08;

function trueOd(concPgMl: number): number {
  const logX = Math.log10(concPgMl);
  const logEc50 = Math.log10(TRUE_EC50);
  const net = TRUE_BOTTOM + (TRUE_TOP - TRUE_BOTTOM) / (1 + 10 ** ((logEc50 - logX) * TRUE_HILL));
  return Number((net + BLANK_OD).toFixed(5));
}

function buildSyntheticElisa(): { plate: PlateDocument; readingsCsv: string } {
  const stdConcs = [10000, 2000, 400, 100, 25, 6.25, 1.5625];
  let plate = createPlate('ELISA_SYNTH', 'Synthetic Known-Answer 4PL', 96);
  plate = assignStandards(plate, {
    levels: [
      ['A1', 'A2'],
      ['B1', 'B2'],
      ['C1', 'C2'],
      ['D1', 'D2'],
      ['E1', 'E2'],
      ['F1', 'F2'],
      ['G1', 'G2'],
    ],
    concentrations: stdConcs,
    unit: 'pg/mL',
  });
  plate = assignWells(plate, ['H1', 'H2'], {
    role: 'blank',
    unitId: null,
    condition: 'Assay Buffer',
    dilutionFactor: null,
    replicateGroup: 'BLK',
    concentration: null,
    concentrationUnit: null,
  });
  // Sample 1: true concentration = 250 pg/mL, diluted 1:4 -> 62.5 pg/mL in well
  plate = assignWells(plate, ['A3', 'A4'], {
    role: 'sample',
    unitId: 'Mouse_01',
    condition: 'Treated',
    dilutionFactor: 4,
    replicateGroup: 'S1_D4',
    concentration: null,
    concentrationUnit: null,
  });
  // Same Mouse_01 at 1:2 dilution -> 125 pg/mL in well (must NOT inflate biological n)
  plate = assignWells(plate, ['B3', 'B4'], {
    role: 'sample',
    unitId: 'Mouse_01',
    condition: 'Treated',
    dilutionFactor: 2,
    replicateGroup: 'S1_D2',
    concentration: null,
    concentrationUnit: null,
  });
  // Overflow sample -> must become lower bound >= 10000 * 10
  plate = assignWells(plate, ['C3', 'C4'], {
    role: 'sample',
    unitId: 'Mouse_02',
    condition: 'HighDose',
    dilutionFactor: 10,
    replicateGroup: 'S2_OVR',
    concentration: null,
    concentrationUnit: null,
  });
  // Below-range sample -> must become upper bound <= 1.5625 * 2
  plate = assignWells(plate, ['D3', 'D4'], {
    role: 'sample',
    unitId: 'Mouse_03',
    condition: 'LowDose',
    dilutionFactor: 2,
    replicateGroup: 'S3_LOW',
    concentration: null,
    concentrationUnit: null,
  });

  const rows: string[] = ['well,value'];
  const stdWells = [
    ['A1', 'A2'],
    ['B1', 'B2'],
    ['C1', 'C2'],
    ['D1', 'D2'],
    ['E1', 'E2'],
    ['F1', 'F2'],
    ['G1', 'G2'],
  ];
  stdConcs.forEach((c, idx) => {
    const od = trueOd(c);
    rows.push(`${stdWells[idx]![0]},${od}`, `${stdWells[idx]![1]},${(od * 1.005).toFixed(5)}`);
  });
  rows.push(`H1,${BLANK_OD}`, `H2,${BLANK_OD}`);
  const s1d4 = trueOd(62.5);
  rows.push(`A3,${s1d4}`, `A4,${s1d4}`);
  const s1d2 = trueOd(125);
  rows.push(`B3,${s1d2}`, `B4,${s1d2}`);
  rows.push('C3,OVRFLW', 'C4,OVRFLW');
  rows.push('D3,0.09', 'D4,0.09');

  return { plate, readingsCsv: `${rows.join('\n')}\n` };
}

describe('elisalab (delegating 4PL/5PL to SigCurve)', () => {
  it('recovers known synthetic 4PL concentrations within 1% and propagates bounds for out-of-range wells', async () => {
    const { plate, readingsCsv } = buildSyntheticElisa();
    const prepared = prepareElisa({
      plate,
      readings: readingsFromCsv(readingsCsv, plate.format),
      options: DEFAULT_OPTIONS,
    });

    expect(prepared.plan.engine).toBe('sigcurve');
    expect(prepared.plan.steps.map((s) => s.capability)).toEqual([
      'sigcurve.import_file',
      'sigcurve.fit_curve',
      'sigcurve.interpolate_unknowns',
    ]);

    const engineResults = await runPlan(prepared.plan, sigcurvePort());
    const report = finishElisa(prepared, engineResults);

    expect(report.curve.rSquared).toBeGreaterThan(0.999);
    expect(report.blank).toEqual({ status: 'measured', mean: BLANK_OD, n: 2 });

    const s1d4 = report.samples.find((s) => s.replicateGroup === 'S1_D4')!;
    const s1d2 = report.samples.find((s) => s.replicateGroup === 'S1_D2')!;
    expect(s1d4.inSample.status).toBe('measured');
    expect(s1d2.inSample.status).toBe('measured');
    expect(Math.abs(s1d4.inSample.value! - 250) / 250).toBeLessThan(0.01);
    expect(Math.abs(s1d2.inSample.value! - 250) / 250).toBeLessThan(0.01);

    // Overflow sample -> >= 10000 * 10
    const ovr = report.samples.find((s) => s.replicateGroup === 'S2_OVR')!;
    expect(ovr.inSample).toEqual({ status: 'bound', boundOp: '>=', value: 100000, unit: 'pg/mL' });

    // Below-range sample -> <= 1.5625 * 2
    const low = report.samples.find((s) => s.replicateGroup === 'S3_LOW')!;
    expect(low.inSample).toEqual({ status: 'bound', boundOp: '<=', value: 3.125, unit: 'pg/mL' });

    // Biological unit aggregation collapses Mouse_01 dilutions into 1 unit
    const units = perUnit(report);
    expect(units).toHaveLength(3);
    const m1 = units.find((u) => u.unitId === 'Mouse_01')!;
    expect(m1.dilutions).toBe(2);
    expect(m1.concentration.status).toBe('measured');
    expect(Math.abs(m1.concentration.value! - 250) / 250).toBeLessThan(0.01);

    // CSV keeps bound direction in separate column
    const csv = reportToCsv(report);
    expect(csv).toContain('S2_OVR,sample,Mouse_02,HighDose,10,C3 C4,bound,at_least,100000,pg/mL');
  });

  it('supports 5PL asymmetric fits via SigCurve and refuses non-convergent fits', async () => {
    const { plate, readingsCsv } = buildSyntheticElisa();
    const prepared5pl = prepareElisa({
      plate,
      readings: readingsFromCsv(readingsCsv, plate.format),
      options: { ...DEFAULT_OPTIONS, model: '5pl' },
    });
    expect(prepared5pl.plan.steps[1]?.args.equationId).toBe('asymmetric_5pl');
    const engineResults = await runPlan(prepared5pl.plan, sigcurvePort());
    const report5pl = finishElisa(prepared5pl, engineResults);
    expect(report5pl.curve.rSquared).toBeGreaterThan(0.999);

    // Force non-convergence -> every sample concentration must be refused
    const brokenResults = structuredClone(engineResults);
    ((brokenResults.results.fit as { result: { fits: Array<{ converged: boolean }> } }).result.fits[0]!).converged = false;
    const refusedReport = finishElisa(prepared5pl, brokenResults);
    expect(refusedReport.qc).toBe('refused');
    expect(refusedReport.samples.every((s) => s.inSample.status === 'refused')).toBe(true);
  });

  it('runs prepare_assay and finish_assay worker tools end-to-end', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-elisalab-'));
    try {
      const { plate, readingsCsv } = buildSyntheticElisa();
      writeFileSync(path.join(dir, 'plate.json'), plateToJson(plate));
      writeFileSync(path.join(dir, 'readings.csv'), readingsCsv);
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      const prep = tools.prepare_assay(
        { platePath: 'plate.json', readingsPath: 'readings.csv', outDir: 'Stats/elisalab/run1' },
        ctx,
      );
      expect(prep.qc).toBe('pass');
      expect(prep.metrics.standards).toBe(7);

      const plan = JSON.parse(readFileSync(path.join(dir, 'Stats/elisalab/run1/plan.json'), 'utf8'));
      const engineRes = await runPlan(plan, sigcurvePort());
      writeFileSync(path.join(dir, 'Stats/elisalab/run1/results.json'), JSON.stringify(engineRes));

      const fin = tools.finish_assay(
        {
          platePath: 'plate.json',
          readingsPath: 'readings.csv',
          resultsPath: 'Stats/elisalab/run1/results.json',
          outDir: 'Stats/elisalab/run1-out',
        },
        ctx,
      );
      expect(fin.metrics.samples).toBe(4);
      expect(fin.metrics.outside_range).toBe(2);
      expect(readFileSync(path.join(dir, 'Stats/elisalab/run1-out/concentrations.csv'), 'utf8')).toContain('S1_D4');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
