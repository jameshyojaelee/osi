import { runPlan } from '@openscienceinfra/app-kit';
import {
  countStatus,
  quantityCells,
  withManifestSchemas,
  writeJson,
  writeText,
  type WorkerContext,
  type WorkerResult,
} from '@openscienceinfra/app-kit/worker';
import manifest from '../osi-app.json';
import {
  assemblyToCsv,
  computeAssembly,
  computeMolarity,
  finishPrimerThermo,
  planDilutions,
  preparePrimerThermo,
  type PolymeraseChoice,
} from './adapter.ts';
import { pstashPort } from './pstash-port.ts';

interface ThermoArgs {
  sequence: string;
  pairSequence?: string;
  polymerase?: PolymeraseChoice;
  primerConcentrationNm?: number;
  monovalentMm?: number;
  mg2Mm?: number;
  dntpMm?: number;
  outDir: string;
}

interface MolarityArgs {
  molecule: 'dsDNA' | 'ssDNA' | 'RNA';
  lengthNt: number;
  value: number;
  unit: 'ng_per_ul' | 'nM';
  outDir: string;
}

interface AssemblyArgs {
  method: 'gibson' | 'golden_gate' | 'ligation';
  vectorName: string;
  vectorLengthBp: number;
  vectorMassNg: number;
  vectorConcentrationNgUl: number;
  inserts: Array<{ name: string; lengthBp: number; concentrationNgUl: number; molarRatio: number }>;
  totalReactionVolumeUl?: number;
  reactionCount?: number;
  includeTenPercentOverage?: boolean;
  outDir: string;
}

interface DilutionArgs {
  yieldNmol?: number;
  targetStockUm?: number;
  workingStockUm?: number;
  workingTotalUl?: number;
  startConcentration?: number;
  dilutionFactor?: number;
  steps?: number;
  finalVolumePerStepUl?: number;
  outDir: string;
}

export const tools = withManifestSchemas(manifest, {
  async analyze_primers(args: ThermoArgs, ctx: WorkerContext): Promise<WorkerResult> {
    const prepared = preparePrimerThermo({
      sequence: args.sequence,
      pairSequence: args.pairSequence,
      polymerase: args.polymerase ?? 'q5',
      primerConcentrationNm: args.primerConcentrationNm,
      monovalentMm: args.monovalentMm,
      mg2Mm: args.mg2Mm,
      dntpMm: args.dntpMm,
    });
    const engineResults = await runPlan(prepared.plan, pstashPort());
    const report = finishPrimerThermo(prepared, engineResults);
    writeJson(ctx, `${args.outDir}/primer-thermo.json`, report);
    const metrics: Record<string, number> = {
      length_nt: report.lengthNt,
      checks_not_passed: countStatus(report.checks),
    };
    if (report.tm.status !== 'refused' && report.tm.value !== null) {
      metrics.tm_c = report.tm.value;
    }
    if (report.gcPercent.status !== 'refused' && report.gcPercent.value !== null) {
      metrics.gc_percent = report.gcPercent.value;
    }
    return {
      metrics,
      rows: [
        [
          ...quantityCells(report.tm),
          ...quantityCells(report.gcPercent),
          ...quantityCells(report.recommendedTa),
          ...quantityCells(report.hairpinDg),
        ],
      ],
      qc: report.qc,
    };
  },

  convert_molarity(args: MolarityArgs, ctx: WorkerContext): WorkerResult {
    const report = computeMolarity({
      molecule: args.molecule,
      lengthNt: args.lengthNt,
      value: args.value,
      unit: args.unit,
    });
    writeJson(ctx, `${args.outDir}/molarity.json`, report);
    return {
      metrics: {
        length_nt: report.result.lengthNt,
        molecular_weight_da: report.result.molecularWeightDa,
        ng_per_ul: report.result.ngPerUl,
        nm: report.result.nM,
      },
      rows: [[report.result.ngPerUl, report.result.nM, report.result.pmolPerUl, report.result.copiesPerUl]],
      qc: report.qc,
    };
  },

  plan_assembly(args: AssemblyArgs, ctx: WorkerContext): WorkerResult {
    const report = computeAssembly(args);
    writeJson(ctx, `${args.outDir}/assembly.json`, report);
    writeText(ctx, `${args.outDir}/assembly.csv`, assemblyToCsv(report));
    const metrics: Record<string, number> = {
      vector_pmol: report.result.vectorPmol,
      total_dna_pmol: report.result.totalDnaPmol,
      warnings: report.result.warnings.length,
    };
    if (report.waterPerRxnUl.status === 'measured' && report.waterPerRxnUl.value !== null) {
      metrics.water_per_rxn_ul = report.waterPerRxnUl.value;
    }
    return {
      metrics,
      rows: report.result.lines.map((l) => [l.requiredMassNg ?? null, l.pmol ?? null, l.volumePerRxnUl, l.totalMasterMixUl]),
      qc: report.qc,
    };
  },

  plan_dilutions(args: DilutionArgs, ctx: WorkerContext): WorkerResult {
    const report = planDilutions({
      ...(args.yieldNmol !== undefined
        ? {
            resuspension: {
              yieldNmol: args.yieldNmol,
              targetStockUm: args.targetStockUm ?? 100,
              workingStockUm: args.workingStockUm ?? 10,
              workingTotalUl: args.workingTotalUl ?? 100,
            },
          }
        : {}),
      ...(args.startConcentration !== undefined
        ? {
            serial: {
              startConcentration: args.startConcentration,
              dilutionFactor: args.dilutionFactor ?? 10,
              steps: args.steps ?? 6,
              finalVolumePerStepUl: args.finalVolumePerStepUl ?? 100,
            },
          }
        : {}),
    });
    writeJson(ctx, `${args.outDir}/dilutions.json`, report);
    const metrics: Record<string, number> = {
      serial_steps: report.serialSteps.length,
      checks_not_passed: countStatus(report.checks),
    };
    if (report.resuspension?.bufferToAddUl !== undefined && report.resuspension?.bufferToAddUl !== null) {
      metrics.buffer_to_add_ul = report.resuspension.bufferToAddUl;
    }
    return {
      metrics,
      rows: report.serialSteps.map((s) => [s.step, s.concentration, s.transferFromPrevUl, s.diluentUl, s.finalVolumeUl]),
      qc: report.qc,
    };
  },
});
