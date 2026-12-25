import {
  countStatus,
  quantityCells,
  readJson,
  withManifestSchemas,
  writeJson,
  writePlan,
  writeText,
  type WorkerContext,
  type WorkerResult,
} from '@openscienceinfra/app-kit/worker';
import manifest from '../osi-app.json';
import {
  blotToCsv,
  finishBlot,
  prepareBands,
  prepareNormalization,
  type BlotInput,
} from './adapter.ts';

interface PrepareBandsArgs {
  configPath: string;
  outDir: string;
}

interface PrepareNormArgs {
  configPath: string;
  bandResultsPath: string;
  outDir: string;
}

interface FinishBlotArgs {
  configPath: string;
  bandResultsPath: string;
  normalizeResultsPath: string;
  outDir: string;
}

export const tools = withManifestSchemas(manifest, {
  prepare_bands(args: PrepareBandsArgs, ctx: WorkerContext): WorkerResult {
    const input = readJson(ctx, args.configPath) as BlotInput;
    const plan = prepareBands(input);
    writePlan(ctx, args.outDir, plan, 'bands-plan.json');
    return {
      metrics: {
        lane_count: input.laneCount,
        sample_lanes: input.lanes.filter((l) => l.use === 'sample').length,
      },
      rows: [],
      qc: 'pass',
    };
  },

  prepare_normalization(args: PrepareNormArgs, ctx: WorkerContext): WorkerResult {
    const input = readJson(ctx, args.configPath) as BlotInput;
    const prepared = prepareNormalization(input, readJson(ctx, args.bandResultsPath));
    if (prepared.plan) {
      writePlan(ctx, args.outDir, prepared.plan, 'normalize-plan.json');
    }
    return {
      metrics: {
        sample_lanes: prepared.lanes.length,
        usable_lanes: prepared.sent.length,
        has_plan: prepared.plan ? 1 : 0,
      },
      rows: [],
      qc: prepared.plan ? 'pass' : 'refused',
    };
  },

  finish_blot(args: FinishBlotArgs, ctx: WorkerContext): WorkerResult {
    const input = readJson(ctx, args.configPath) as BlotInput;
    const prepared = prepareNormalization(input, readJson(ctx, args.bandResultsPath));
    const report = finishBlot(input, prepared, readJson(ctx, args.normalizeResultsPath));
    writeJson(ctx, `${args.outDir}/report.json`, report);
    writeText(ctx, `${args.outDir}/blot-quant.csv`, blotToCsv(report));
    const usableUnitIds = new Set(
      report.rows
        .filter((r) => r.ratio.status !== 'refused' && r.lane.unitId)
        .map((r) => r.lane.unitId!),
    );
    return {
      metrics: {
        lanes: report.rows.length,
        clipped_lanes: report.rows.filter((r) => r.target.status === 'bound' || r.normalizer.status === 'bound').length,
        biological_units: usableUnitIds.size,
        checks_not_passed: countStatus(report.checks),
      },
      rows: report.rows.map((r) => [
        r.lane.laneIndex,
        ...quantityCells(r.ratio),
        ...quantityCells(r.foldChange),
      ]),
      qc: report.qc,
    };
  },
});
