import { plateFromJson } from '@openscienceinfra/plate-kit';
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
import {
  finishQpcr,
  prepareQpcr,
  qpcrToCsv,
  type QpcrInput,
} from './adapter.ts';

interface QpcrWorkerArgs {
  platePath: string;
  exportPath: string;
  outDir: string;
  melt?: { productTm: number; tolerance: number } | null;
  singleBead?: Array<{ replicateGroup: string; plannedBeadsPerWell: number }>;
  bulk?: { templateUl: number; eluateUl: number; beadsReleased: Record<string, number> } | null;
}

function buildInput(args: QpcrWorkerArgs, ctx: WorkerContext): QpcrInput {
  const plate = plateFromJson(readText(ctx, args.platePath));
  return {
    plate,
    exportPath: args.exportPath,
    outDir: args.outDir,
    melt: args.melt ?? null,
    singleBead: args.singleBead ?? [],
    bulk: args.bulk ?? null,
  };
}

export const tools = withManifestSchemas(manifest, {
  prepare_qpcr(args: QpcrWorkerArgs, ctx: WorkerContext): WorkerResult {
    const prepared = prepareQpcr(buildInput(args, ctx));
    writePlan(ctx, args.outDir, prepared.plan);
    return {
      metrics: {
        plate_format: prepared.input.plate.format,
        single_bead_groups: prepared.input.singleBead.length,
        has_bulk: prepared.input.bulk ? 1 : 0,
      },
      rows: [],
      qc: 'pass',
    };
  },

  finish_qpcr(args: QpcrWorkerArgs & { resultsPath: string; wellsCsvPath: string }, ctx: WorkerContext): WorkerResult {
    const prepared = prepareQpcr(buildInput(args, ctx));
    const report = finishQpcr(prepared, readJson(ctx, args.resultsPath), readText(ctx, args.wellsCsvPath));
    writeJson(ctx, `${args.outDir}/report.json`, report);
    writeText(ctx, `${args.outDir}/qpcr-wells.csv`, qpcrToCsv(report));
    return {
      metrics: {
        wells: report.wells.length,
        groups: report.groups.length,
        efficiency_percent: report.curve.efficiencyPercent,
        r2: report.curve.r2,
        checks_not_passed: countStatus(report.checks),
      },
      rows: report.wells.map((w) => [w.ct, w.tm, ...quantityCells(w.copies)]),
      qc: report.qc,
    };
  },
});
