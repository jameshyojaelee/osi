import { plateFromCsv, plateFromJson, plateToCsv, plateToJson, type PlateFormat } from '@openscienceinfra/plate-kit';
import { canonicalEnvelopeJson } from '@openscienceinfra/app-kit';
import {
  countStatus,
  readText,
  withManifestSchemas,
  writeJson,
  writeText,
  type WorkerContext,
  type WorkerResult,
} from '@openscienceinfra/app-kit/worker';
import manifest from '../osi-app.json';
import { buildPlateHandoff, summarizePlate } from './adapter.ts';

interface ValidateArgs {
  platePath: string;
  outDir: string;
  format?: PlateFormat;
  plateId?: string;
  label?: string;
}

interface HandoffArgs {
  platePath: string;
  toApp: string;
  outDir: string;
}

function loadPlate(args: ValidateArgs, ctx: WorkerContext) {
  const text = readText(ctx, args.platePath);
  if (args.platePath.toLowerCase().endsWith('.csv')) {
    return plateFromCsv(text, {
      plateId: args.plateId ?? 'PLATE_1',
      label: args.label ?? 'Imported plate layout',
      format: args.format ?? 96,
    });
  }
  return plateFromJson(text);
}

export const tools = withManifestSchemas(manifest, {
  validate_plate(args: ValidateArgs, ctx: WorkerContext): WorkerResult {
    const plate = loadPlate(args, ctx);
    const summary = summarizePlate(plate);
    writeText(ctx, `${args.outDir}/${plate.plateId}.osi-plate.json`, plateToJson(plate));
    writeText(ctx, `${args.outDir}/${plate.plateId}.csv`, plateToCsv(plate));
    writeJson(ctx, `${args.outDir}/summary.json`, summary);
    return {
      metrics: {
        format: plate.format,
        occupied_wells: summary.occupiedWells,
        biological_units: summary.biologicalUnits.length,
        standard_levels: summary.standardLevels,
        checks_not_passed: countStatus(summary.checks),
      },
      rows: [
        [
          summary.counts.sample,
          summary.counts.standard,
          summary.counts.blank,
          summary.counts.control_pos,
          summary.counts.control_neg,
          summary.counts.empty,
        ],
      ],
      qc: summary.qc,
    };
  },

  export_handoff(args: HandoffArgs, ctx: WorkerContext): WorkerResult {
    const plate = plateFromJson(readText(ctx, args.platePath));
    const summary = summarizePlate(plate);
    const { envelope, canonicalJson } = buildPlateHandoff(plate, args.toApp);
    writeText(ctx, `${args.outDir}/payload/${envelope.fileName}`, canonicalJson);
    writeText(ctx, `${args.outDir}/envelope.json`, canonicalEnvelopeJson(envelope));
    return {
      metrics: {
        format: plate.format,
        occupied_wells: summary.occupiedWells,
        size_bytes: envelope.sizeBytes,
        checks_not_passed: countStatus(summary.checks),
      },
      rows: [[plate.format, summary.occupiedWells, summary.biologicalUnits.length, envelope.sizeBytes]],
      qc: summary.qc,
    };
  },
});
