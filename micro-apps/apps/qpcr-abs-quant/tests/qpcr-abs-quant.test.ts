import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { assignStandards, assignWells, createPlate, plateToJson } from '@openscienceinfra/plate-kit';
import { AppError, formatQuantity, planSha256 } from '@openscienceinfra/app-kit';
import type { WorkerContext } from '@openscienceinfra/app-kit/worker';
import { COPIES, finishQpcr, prepareQpcr, qpcrToCsv, summaryLines, type QpcrInput } from '../src/adapter.ts';
import { tools } from '../src/worker.ts';

function makeQpcrInput(): QpcrInput {
  let plate = createPlate('QPCR_SYNTH', 'Synthetic QuantStudio Run', 96);
  plate = assignStandards(plate, {
    levels: [['A1', 'A2'], ['B1', 'B2'], ['C1', 'C2'], ['D1', 'D2'], ['E1', 'E2']],
    concentrations: [1e7, 1e6, 1e5, 1e4, 1e3],
    unit: COPIES,
  });
  plate = assignWells(plate, ['F1', 'F2'], {
    role: 'blank',
    unitId: null,
    condition: 'NTC',
    dilutionFactor: null,
    replicateGroup: 'NTC',
    concentration: null,
    concentrationUnit: null,
  });
  // Bulk sample at 1:10 dilution (3 wells: 2 clean, 1 melt-fail)
  plate = assignWells(plate, ['A3', 'A4', 'A5'], {
    role: 'sample',
    unitId: 'Donor_01',
    condition: 'BulkLib',
    dilutionFactor: 10,
    replicateGroup: 'BULK1',
    concentration: null,
    concentrationUnit: null,
  });
  // Above-range and undetermined wells
  plate = assignWells(plate, ['B3'], {
    role: 'sample',
    unitId: 'Donor_02',
    condition: 'High',
    dilutionFactor: 1,
    replicateGroup: 'HIGH1',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['B4'], {
    role: 'sample',
    unitId: 'Donor_03',
    condition: 'Silent',
    dilutionFactor: 1,
    replicateGroup: 'LOW1',
    concentration: null,
    concentrationUnit: null,
  });
  // Single-bead group (must stay unpooled in groups, reported in beads)
  plate = assignWells(plate, ['C3', 'C4'], {
    role: 'sample',
    unitId: 'BeadPool_1',
    condition: 'SingleBead',
    dilutionFactor: 1,
    replicateGroup: 'SB1',
    concentration: null,
    concentrationUnit: null,
  });

  return {
    plate,
    exportPath: 'Raw/quantstudio.xls',
    outDir: 'Stats/qpcr/run1',
    melt: { productTm: 82.5, tolerance: 1.5 },
    singleBead: [{ replicateGroup: 'SB1', plannedBeadsPerWell: 0.3 }],
    bulk: { templateUl: 2, eluateUl: 50, beadsReleased: { BULK1: 500 } },
  };
}

const SYNTHETIC_WELLS_CSV = [
  'well,Ct,Tm,copies,melt_status',
  'A3,20.0,82.4,100000,pass',
  'A4,20.1,82.6,93303,pass',
  'A5,21.5,74.2,35000,fail',
  'B3,11.0,82.5,50000000,pass',
  'B4,,, ,pass',
  'C3,23.3,82.5,10000,pass',
  'C4,,, ,pass',
].join('\n');

function makeEngineResults(plan: ReturnType<typeof prepareQpcr>['plan']) {
  return {
    schemaVersion: 'osi-engine-results.v1',
    planSha256: planSha256(plan),
    engine: { app: 'lab-skills', version: '0.1.0', via: 'synthetic known-answer fixture' },
    results: {
      quantify: {
        summary: {
          standard_curve: {
            slope: -3.3219,
            intercept: 36.6095,
            r2: 0.9996,
            efficiency: 1.0,
            n: 10,
            range_copies: [1000, 10000000],
          },
          metrics: [
            { metric: 'copies_per_bead_median', sample: 'SB1', status: 'measured', value: 10000 },
            { metric: 'beads_per_well_lambda', sample: 'SB1', status: 'bound', boundOp: '>=', value: 0.693 },
            { metric: 'copies_per_bead_mean', sample: 'BULK1', status: 'measured', value: 48325 },
          ],
          qcChecks: [
            { id: 'standard_efficiency', status: 'pass', detail: '100.0%' },
            { id: 'standard_r2', status: 'pass', detail: '0.9996' },
            { id: 'melt', status: 'flagged', sample: 'A5', detail: 'Tm 74.2 C outside 82.5 +/- 1.5 C' },
          ],
        },
      },
    },
  };
}

describe('qpcr-abs-quant (delegating to lab-skills qpcr-quant)', () => {
  it('builds a lab-skills.qpcr_quant plan and enforces melt refusals, standard bounds, and unpooled single-bead stats', () => {
    const input = makeQpcrInput();
    const prepared = prepareQpcr(input);
    expect(prepared.plan.engine).toBe('lab-skills');
    expect(prepared.plan.steps[0]?.capability).toBe('lab-skills.qpcr_quant');

    const report = finishQpcr(prepared, makeEngineResults(prepared.plan), SYNTHETIC_WELLS_CSV);
    expect(report.curve.efficiencyPercent).toBeCloseTo(100, 1);
    expect(report.curve.r2).toBeCloseTo(0.9996, 4);

    // Clean in-range well
    const a3 = report.wells.find((w) => w.well === 'A3')!;
    expect(a3.copies).toEqual({ status: 'measured', value: 100000, unit: 'copies' });

    // Failed melt peak MUST refuse copies
    const a5 = report.wells.find((w) => w.well === 'A5')!;
    expect(a5.copies.status).toBe('refused');

    // Above highest standard -> >= 1e7
    const b3 = report.wells.find((w) => w.well === 'B3')!;
    expect(b3.copies).toEqual({ status: 'bound', boundOp: '>=', value: 1e7, unit: 'copies' });

    // Undetermined -> <= 1e3
    const b4 = report.wells.find((w) => w.well === 'B4')!;
    expect(b4.copies).toEqual({ status: 'bound', boundOp: '<=', value: 1e3, unit: 'copies' });

    // Single-bead group is excluded from technical-replicate pooling, preserved in beads[]
    expect(report.groups.some((g) => g.replicateGroup === 'SB1')).toBe(false);
    const sb = report.beads.find((b) => b.replicateGroup === 'SB1')!;
    expect(sb.copiesPerBead).toEqual({ status: 'measured', value: 10000, unit: 'copies/bead' });
    expect(sb.beadsPerWell).toEqual({ status: 'bound', boundOp: '>=', value: 0.693, unit: 'beads/well' });

    const lines = summaryLines(report, formatQuantity);
    expect(lines[0]).toContain('efficiency 100.0%');
    expect(qpcrToCsv(report)).toContain('A5,BULK1,Donor_01,BulkLib,10,21.5,74.2,fail,refused,,');
  });

  it('rejects standard curves not in copies/well', () => {
    const input = makeQpcrInput();
    input.plate = assignStandards(createPlate('BAD_UNIT', 'Bad Unit', 96), {
      levels: [['A1'], ['B1'], ['C1']],
      concentrations: [100, 10, 1],
      unit: 'ng/uL',
    });
    expect(() => prepareQpcr(input)).toThrow(AppError);
  });

  it('runs prepare_qpcr and finish_qpcr worker tools end-to-end', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-qpcr-'));
    try {
      const input = makeQpcrInput();
      writeFileSync(path.join(dir, 'plate.json'), plateToJson(input.plate));
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      const prep = tools.prepare_qpcr(
        {
          platePath: 'plate.json',
          exportPath: input.exportPath,
          outDir: 'Stats/qpcr/run1',
          melt: input.melt,
          singleBead: input.singleBead,
          bulk: input.bulk,
        },
        ctx,
      );
      expect(prep.qc).toBe('pass');

      const plan = JSON.parse(readFileSync(path.join(dir, 'Stats/qpcr/run1/plan.json'), 'utf8'));
      writeFileSync(path.join(dir, 'Stats/qpcr/run1/results.json'), JSON.stringify(makeEngineResults(plan)));
      writeFileSync(path.join(dir, 'Stats/qpcr/run1/wells.csv'), SYNTHETIC_WELLS_CSV);

      const fin = tools.finish_qpcr(
        {
          platePath: 'plate.json',
          exportPath: input.exportPath,
          resultsPath: 'Stats/qpcr/run1/results.json',
          wellsCsvPath: 'Stats/qpcr/run1/wells.csv',
          outDir: 'Stats/qpcr/run1',
          melt: input.melt,
          singleBead: input.singleBead,
          bulk: input.bulk,
        },
        ctx,
      );
      expect(fin.metrics.wells).toBe(7);
      expect(fin.metrics.efficiency_percent).toBeCloseTo(100, 1);
      expect(readFileSync(path.join(dir, 'Stats/qpcr/run1/qpcr-wells.csv'), 'utf8')).toContain('BULK1');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
