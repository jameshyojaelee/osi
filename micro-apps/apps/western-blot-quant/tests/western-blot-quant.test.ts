import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { planSha256 } from '@openscienceinfra/app-kit';
import type { WorkerContext } from '@openscienceinfra/app-kit/worker';
import {
  blotToCsv,
  finishBlot,
  prepareBands,
  prepareNormalization,
  type BlotInput,
} from '../src/adapter.ts';
import { tools } from '../src/worker.ts';

function makeInput(): BlotInput {
  return {
    imagePath: 'Raw/western_pERK.tif',
    laneCount: 6,
    lanes: [
      { laneIndex: 1, use: 'ladder', label: 'Ladder', unitId: null, condition: null },
      { laneIndex: 2, use: 'sample', label: 'Ctrl A', unitId: 'Mouse_01', condition: 'Control' },
      { laneIndex: 3, use: 'sample', label: 'Treat Clean', unitId: 'Mouse_02', condition: 'Treated' },
      { laneIndex: 4, use: 'sample', label: 'Treat Clipped Target', unitId: 'Mouse_03', condition: 'Treated' },
      { laneIndex: 5, use: 'sample', label: 'Treat Clipped Norm', unitId: 'Mouse_04', condition: 'Treated' },
      { laneIndex: 6, use: 'sample', label: 'Treat Both Clipped', unitId: 'Mouse_05', condition: 'Treated' },
    ],
    target: { channelIndex: 0, window: { fromPx: 100, toPx: 150 } },
    normalizer: { channelIndex: 1, window: { fromPx: 200, toPx: 250 }, method: 'housekeeping' },
    referenceLane: 2,
  };
}

function makeBandResults(input: BlotInput, umPerPx: number | null) {
  const plan = prepareBands(input);
  return {
    schemaVersion: 'osi-engine-results.v1',
    planSha256: planSha256(plan),
    engine: { app: 'pixelogy', version: '0.2.0', via: 'synthetic known-answer fixture' },
    results: {
      image: { assetId: 'asset-blot-1', um_per_px: umPerPx },
      target: {
        bands: [
          { laneIndex: 2, yCenterPx: 125, backgroundSubtractedDensity: 1000, saturatedPixels: 0 },
          { laneIndex: 3, yCenterPx: 126, backgroundSubtractedDensity: 2500, saturatedPixels: 0 },
          { laneIndex: 4, yCenterPx: 124, backgroundSubtractedDensity: 4000, saturatedPixels: 18 },
          { laneIndex: 5, yCenterPx: 125, backgroundSubtractedDensity: 2000, saturatedPixels: 0 },
          { laneIndex: 6, yCenterPx: 125, backgroundSubtractedDensity: 4500, saturatedPixels: 25 },
        ],
      },
      normalizer: {
        bands: [
          { laneIndex: 2, yCenterPx: 225, backgroundSubtractedDensity: 2000, saturatedPixels: 0 },
          { laneIndex: 3, yCenterPx: 224, backgroundSubtractedDensity: 2000, saturatedPixels: 0 },
          { laneIndex: 4, yCenterPx: 226, backgroundSubtractedDensity: 2000, saturatedPixels: 0 },
          { laneIndex: 5, yCenterPx: 225, backgroundSubtractedDensity: 2000, saturatedPixels: 9 },
          { laneIndex: 6, yCenterPx: 225, backgroundSubtractedDensity: 2000, saturatedPixels: 12 },
        ],
      },
    },
  };
}

function makeNormResults(plan: NonNullable<ReturnType<typeof prepareNormalization>['plan']>) {
  // Known exact ratios: [0.5, 1.25, 2.0, 1.0, 2.25] vs ref 0.5 -> fold changes [1.0, 2.5, 4.0, 2.0, 4.5]
  return {
    schemaVersion: 'osi-engine-results.v1',
    planSha256: planSha256(plan),
    engine: { app: 'pixelogy', version: '0.2.0', via: 'synthetic known-answer fixture' },
    results: {
      normalize: {
        normalizerCvPct: 0.0,
        normalizedLanes: [
          { label: 'lane_2', ratio: 0.5, foldChangeVsReference: 1.0 },
          { label: 'lane_3', ratio: 1.25, foldChangeVsReference: 2.5 },
          { label: 'lane_4', ratio: 2.0, foldChangeVsReference: 4.0 },
          { label: 'lane_5', ratio: 1.0, foldChangeVsReference: 2.0 },
          { label: 'lane_6', ratio: 2.25, foldChangeVsReference: 4.5 },
        ],
      },
    },
  };
}

describe('western-blot-quant (delegating to Pixelogy)', () => {
  it('propagates exact ratios, clipped-pixel bounds, and refused double-clipped ratios', () => {
    const input = makeInput();
    const bandPlan = prepareBands(input);
    expect(bandPlan.engine).toBe('pixelogy');
    expect(bandPlan.steps.map((s) => s.capability)).toEqual([
      'pixelogy.inspect_image',
      'pixelogy.quantify_bands',
      'pixelogy.quantify_bands',
    ]);

    const prepared = prepareNormalization(input, makeBandResults(input, 0.125));
    expect(prepared.calibration).toEqual({ status: 'measured', umPerPx: 0.125 });
    expect(prepared.plan?.steps[0]?.capability).toBe('pixelogy.normalize_blot');

    const report = finishBlot(input, prepared, makeNormResults(prepared.plan!));
    expect(report.calibration).toEqual({ status: 'measured', umPerPx: 0.125 });

    // Lane 3: clean -> exact measured 2.5-fold
    const lane3 = report.rows.find((r) => r.lane.laneIndex === 3)!;
    expect(lane3.ratio).toEqual({ status: 'measured', value: 1.25, unit: 'ratio' });
    expect(lane3.foldChange).toEqual({ status: 'measured', value: 2.5, unit: 'fold' });

    // Lane 4: clipped target / clean normalizer -> >= lower bound
    const lane4 = report.rows.find((r) => r.lane.laneIndex === 4)!;
    expect(lane4.target).toEqual({ status: 'bound', boundOp: '>=', value: 4000, unit: 'density' });
    expect(lane4.ratio).toEqual({ status: 'bound', boundOp: '>=', value: 2.0, unit: 'ratio' });
    expect(lane4.foldChange).toEqual({ status: 'bound', boundOp: '>=', value: 4.0, unit: 'fold' });

    // Lane 5: clean target / clipped normalizer -> <= upper bound
    const lane5 = report.rows.find((r) => r.lane.laneIndex === 5)!;
    expect(lane5.ratio).toEqual({ status: 'bound', boundOp: '<=', value: 1.0, unit: 'ratio' });
    expect(lane5.foldChange).toEqual({ status: 'bound', boundOp: '<=', value: 2.0, unit: 'fold' });

    // Lane 6: both target and normalizer clipped -> refused (indeterminate bound direction)
    const lane6 = report.rows.find((r) => r.lane.laneIndex === 6)!;
    expect(lane6.ratio.status).toBe('refused');
    expect(lane6.foldChange.status).toBe('refused');

    // Clipped normalizer refuses normalizer CV
    expect(report.normalizerCvPercent.status).toBe('refused');

    // Biological units preserved (double-clipped refused Lane 6 Mouse_05 excluded)
    expect(report.units).toEqual([
      { condition: 'Control', n: 1, lanes: 1 },
      { condition: 'Treated', n: 3, lanes: 3 },
    ]);

    const csv = blotToCsv(report);
    expect(csv).toContain('4,Treat Clipped Target,Mouse_03,Treated,bound,at_least,4000');
    expect(csv).toContain('6,Treat Both Clipped,Mouse_05,Treated,bound,at_least,4500,bound,at_least,2000,refused,,');
  });

  it('refuses missing um_per_px calibration instead of fabricating 1.0', () => {
    const input = makeInput();
    const prepared = prepareNormalization(input, makeBandResults(input, null));
    expect(prepared.calibration).toEqual({ status: 'refused', umPerPx: null });
  });

  it('runs prepare_bands, prepare_normalization, and finish_blot worker tools', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-wb-'));
    try {
      const input = makeInput();
      writeFileSync(path.join(dir, 'config.json'), JSON.stringify(input));
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      const bRes = tools.prepare_bands({ configPath: 'config.json', outDir: 'Stats/wb/run1' }, ctx);
      expect(bRes.qc).toBe('pass');

      writeFileSync(path.join(dir, 'Stats/wb/run1/band-results.json'), JSON.stringify(makeBandResults(input, 0.2)));
      const nPrep = tools.prepare_normalization(
        { configPath: 'config.json', bandResultsPath: 'Stats/wb/run1/band-results.json', outDir: 'Stats/wb/run1' },
        ctx,
      );
      expect(nPrep.metrics.has_plan).toBe(1);

      const normPlan = JSON.parse(readFileSync(path.join(dir, 'Stats/wb/run1/normalize-plan.json'), 'utf8'));
      writeFileSync(path.join(dir, 'Stats/wb/run1/norm-results.json'), JSON.stringify(makeNormResults(normPlan)));

      const fin = tools.finish_blot(
        {
          configPath: 'config.json',
          bandResultsPath: 'Stats/wb/run1/band-results.json',
          normalizeResultsPath: 'Stats/wb/run1/norm-results.json',
          outDir: 'Stats/wb/run1-out',
        },
        ctx,
      );
      expect(fin.metrics.lanes).toBe(5);
      expect(fin.metrics.clipped_lanes).toBe(3);
      expect(fin.metrics.biological_units).toBe(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
