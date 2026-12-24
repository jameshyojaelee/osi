import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { AppError, runPlan } from '@openscienceinfra/app-kit';
import type { WorkerContext } from '@openscienceinfra/app-kit/worker';
import {
  assemblyToCsv,
  computeAssembly,
  computeMolarity,
  finishPrimerThermo,
  planDilutions,
  preparePrimerThermo,
} from '../src/adapter.ts';
import { pstashPort } from '../src/pstash-port.ts';
import { tools } from '../src/worker.ts';

describe('oligo-cloning-calc (delegating to pStash)', () => {
  it('computes polymerase-aware primer pair thermodynamics via pStash and refuses pair metrics for single primers', async () => {
    const fwd = 'ATGCGATCGATCGATCGATCGC';
    const rev = 'GCTAGCTAGCGATCGATCGATG';

    const prepQ5 = preparePrimerThermo({ sequence: fwd, pairSequence: rev, polymerase: 'q5' });
    expect(prepQ5.plan.engine).toBe('pstash');
    expect(prepQ5.plan.steps[0]?.capability).toBe('pstash.oligo_thermodynamics');

    const resQ5 = await runPlan(prepQ5.plan, pstashPort());
    const reportQ5 = finishPrimerThermo(prepQ5, resQ5);
    expect(reportQ5.tm.status).toBe('measured');
    expect(reportQ5.recommendedTa.status).toBe('measured');
    expect(reportQ5.gcPercent.status).toBe('measured');
    // 12 G/C bases out of 22 nt = 54.55%
    expect(reportQ5.gcPercent.value!).toBeCloseTo((12 / 22) * 100, 1);

    const prepTaq = preparePrimerThermo({ sequence: fwd, pairSequence: rev, polymerase: 'taq' });
    const reportTaq = finishPrimerThermo(prepTaq, await runPlan(prepTaq.plan, pstashPort()));
    // Q5 Ta is significantly higher than Taq Ta for identical sequences
    expect(reportQ5.recommendedTa.value!).toBeGreaterThan(reportTaq.recommendedTa.value!);

    // Single primer: pair metrics must be refused, not 0
    const prepSingle = preparePrimerThermo({ sequence: fwd, polymerase: 'q5' });
    const singleReport = finishPrimerThermo(prepSingle, await runPlan(prepSingle.plan, pstashPort()));
    expect(singleReport.recommendedTa.status).toBe('refused');
    expect(singleReport.tmDiff.status).toBe('refused');
    expect(singleReport.heterodimerDg.status).toBe('refused');

    // Too-short sequence rejected
    expect(() => preparePrimerThermo({ sequence: 'ATGC', polymerase: 'q5' })).toThrow(AppError);
  });

  it('matches known-answer dsDNA molarity conversion from pStash bio-core', () => {
    // 1000 bp dsDNA: MW = 1000 * 617.96 + 36.04 = 617996 Da
    // 100 ng/uL -> 100e6 / 617996 = 161.813345... nM
    const report = computeMolarity({ molecule: 'dsDNA', lengthNt: 1000, value: 100, unit: 'ng_per_ul' });
    expect(report.result.molecularWeightDa).toBe(617996);
    expect(report.nM.value!).toBeCloseTo(161.8133, 3);
    expect(report.pmolPerUl.value!).toBeCloseTo(0.161813, 5);
    expect(report.qc).toBe('pass');
  });

  it('matches known-answer oligo resuspension and 1:10 serial dilution plans', () => {
    const report = planDilutions({
      resuspension: { yieldNmol: 25, targetStockUm: 100, workingStockUm: 10, workingTotalUl: 100 },
      serial: { startConcentration: 1000, dilutionFactor: 10, steps: 5, finalVolumePerStepUl: 100 },
    });
    expect(report.resuspension?.bufferToAddUl).toBe(250);
    expect(report.resuspension?.workingStockTransferUl).toBe(10);
    expect(report.resuspension?.workingWaterUl).toBe(90);
    expect(report.serialSteps).toHaveLength(5);
    expect(report.serialSteps[0]?.concentration).toBe(1000);
    expect(report.serialSteps[4]?.concentration).toBe(0.1);
    expect(report.serialSteps[1]?.transferFromPrevUl).toBe(10);
    expect(report.serialSteps[1]?.diluentUl).toBe(90);
    expect(report.qc).toBe('pass');
  });

  it('computes exact Gibson 2:1 assembly stoichiometry and flags sub-0.5 uL pipetting volumes', () => {
    const clean = computeAssembly({
      method: 'gibson',
      vectorName: 'pUC19',
      vectorLengthBp: 3000,
      vectorMassNg: 50,
      vectorConcentrationNgUl: 25,
      inserts: [{ name: 'GFP', lengthBp: 1000, concentrationNgUl: 20, molarRatio: 2 }],
      totalReactionVolumeUl: 20,
      reactionCount: 1,
    });
    // Vector pmol = 50000 / (3000*617.96 + 36.04) = 0.026970 pmol; insert pmol = 2 * vector = 0.053940 pmol
    expect(clean.result.vectorPmol).toBeCloseTo(0.027, 3);
    expect(clean.result.totalDnaPmol).toBeCloseTo(0.0809, 3);
    expect(clean.qc).toBe('pass');
    expect(assemblyToCsv(clean)).toContain('NEBuilder HiFi / Gibson 2× Master Mix');

    // Ultra-concentrated insert triggers < 0.5 uL warning
    const lowVol = computeAssembly({
      method: 'gibson',
      vectorName: 'pUC19',
      vectorLengthBp: 3000,
      vectorMassNg: 50,
      vectorConcentrationNgUl: 25,
      inserts: [{ name: 'TinyInsert', lengthBp: 300, concentrationNgUl: 500, molarRatio: 2 }],
      totalReactionVolumeUl: 20,
    });
    expect(lowVol.qc).toBe('flagged');
    expect(lowVol.checks.some((c) => c.detail.includes('< 0.5 µL'))).toBe(true);
  });

  it('runs all 4 worker tools cleanly under Stats/', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-oligo-'));
    try {
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      const tRes = await tools.analyze_primers(
        { sequence: 'ATGCGATCGATCGATCGATCGC', pairSequence: 'GCTAGCTAGCGATCGATCGATG', polymerase: 'q5', outDir: 'Stats/oligo/t1' },
        ctx,
      );
      expect(tRes.metrics.length_nt).toBe(22);

      const mRes = tools.convert_molarity(
        { molecule: 'dsDNA', lengthNt: 1000, value: 100, unit: 'ng_per_ul', outDir: 'Stats/oligo/m1' },
        ctx,
      );
      expect(mRes.metrics.molecular_weight_da).toBe(617996);

      const aRes = tools.plan_assembly(
        {
          method: 'gibson',
          vectorName: 'pUC19',
          vectorLengthBp: 3000,
          vectorMassNg: 50,
          vectorConcentrationNgUl: 25,
          inserts: [{ name: 'GFP', lengthBp: 1000, concentrationNgUl: 20, molarRatio: 2 }],
          outDir: 'Stats/oligo/a1',
        },
        ctx,
      );
      expect(aRes.qc).toBe('pass');
      expect(readFileSync(path.join(dir, 'Stats/oligo/a1/assembly.csv'), 'utf8')).toContain('pUC19');

      const dRes = tools.plan_dilutions(
        { yieldNmol: 25, targetStockUm: 100, startConcentration: 1000, dilutionFactor: 10, steps: 4, finalVolumePerStepUl: 100, outDir: 'Stats/oligo/d1' },
        ctx,
      );
      expect(dRes.metrics.buffer_to_add_ul).toBe(250);
      expect(dRes.metrics.serial_steps).toBe(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
