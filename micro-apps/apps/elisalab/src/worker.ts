import { plateFromJson, readingsFromCsv } from '@openscienceinfra/plate-kit';
import {
  countStatus,
  quantityCells,
  readJson,
  readText,
  withManifestSchemas,
  writeJson,
  writePlan,
  writeText,
  type WorkerContext,
  type WorkerResult,
} from '@openscienceinfra/app-kit/worker';
import manifest from '../osi-app.json';
import { DEFAULT_OPTIONS, finishElisa, prepareElisa, reportToCsv, type ElisaOptions, type PreparedElisa } from './adapter.ts';

interface Args extends Partial<Pick<ElisaOptions, 'model' | 'weighting' | 'maxCvPercent'>> {
  platePath: string;
  readingsPath: string;
  outDir: string;
}

function prepare(args: Args, ctx: WorkerContext): PreparedElisa {
  const plate = plateFromJson(readText(ctx, args.platePath));
  return prepareElisa({
    plate,
    readings: readingsFromCsv(readText(ctx, args.readingsPath), plate.format),
    options: {
      ...DEFAULT_OPTIONS,
      ...(args.model ? { model: args.model } : {}),
      ...(args.weighting ? { weighting: args.weighting } : {}),
      ...(args.maxCvPercent === undefined ? {} : { maxCvPercent: args.maxCvPercent }),
    },
  });
}

export const tools = withManifestSchemas(manifest, {
  prepare_assay(args: Args, ctx: WorkerContext): WorkerResult {
    const prepared = prepare(args, ctx);
    writePlan(ctx, args.outDir, prepared.plan);
    return {
      metrics: { standards: prepared.standards.length, unknowns: prepared.unknowns.length, blanks: prepared.blank.n },
      rows: [],
      qc: 'pass',
    };
  },

  finish_assay(args: Args & { resultsPath: string }, ctx: WorkerContext): WorkerResult {
    const report = finishElisa(prepare(args, ctx), readJson(ctx, args.resultsPath));
    writeJson(ctx, `${args.outDir}/report.json`, report);
    writeText(ctx, `${args.outDir}/concentrations.csv`, reportToCsv(report));
    return {
      metrics: { samples: report.samples.length, outside_range: report.samples.filter((s) => s.inSample.status !== 'measured').length, checks_not_passed: countStatus(report.checks) },
      rows: report.samples.map((s) => [...quantityCells(s.inSample), s.dilutionFactor, s.cvPercent]),
      qc: report.qc,
    };
  },
});
