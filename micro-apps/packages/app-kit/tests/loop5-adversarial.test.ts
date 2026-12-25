import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  assignStandards,
  assignWells,
  canonicalJson,
  createPlate,
  detectDelimiter,
  explainWellError,
  parseCsv,
  parseWellSelection,
  PlateError,
  plateFromCsv,
  plateToCsv,
  plateToDesign,
  plateToJson,
  readingsFromCsv,
  toCsv,
} from '@openscienceinfra/plate-kit';
import {
  AppError,
  canonicalEnvelopeJson,
  createHandoff,
  cvPercent,
  meanOf,
  measured,
  overallQc,
  planSha256,
  refused,
  resultsFor,
  runPlan,
  scale,
  sha256Hex,
  type Calibration,
  type EnginePlan,
} from '../src/index.ts';
import { readText, writePlan, writeText, type WorkerContext } from '../src/worker.ts';
import { tools as plateTools } from '../../../apps/plate-layout-designer/src/worker.ts';
import { COPIES, finishQpcr, prepareQpcr, type QpcrInput } from '../../../apps/qpcr-abs-quant/src/adapter.ts';
import { DEFAULT_OPTIONS, finishElisa, prepareElisa } from '../../../apps/elisalab/src/adapter.ts';
import { sigcurvePort } from '../../../apps/elisalab/src/sigcurve-port.ts';
import { finishBlot, prepareBands, prepareNormalization, type BlotInput } from '../../../apps/western-blot-quant/src/adapter.ts';
import { tools as blotTools } from '../../../apps/western-blot-quant/src/worker.ts';
import {
  computeAssembly,
  finishPrimerThermo,
  planDilutions,
  preparePrimerThermo,
} from '../../../apps/oligo-cloning-calc/src/adapter.ts';

const microAppsRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const repoRoot = path.resolve(microAppsRoot, '..');
const jsHostPath = path.join(repoRoot, 'shims/js-host.mjs');

describe('Loop 5 adversarial hardening & UX regression suite', () => {
  it('P0-1 & P1-5: qpcr-abs-quant accepts engine bound field, refuses NaN copies with valid Ct, requires 3 distinct concentrations, and blocks path traversal', () => {
    let plate = createPlate('QPCR_ADV', 'Adversarial qPCR', 96);
    plate = assignStandards(plate, {
      levels: [['A1'], ['B1'], ['C1']],
      concentrations: [1e6, 1e4, 1e2],
      unit: COPIES,
    });
    plate = assignWells(plate, ['A3', 'A4'], {
      role: 'sample',
      unitId: 'Donor_1',
      condition: 'Test',
      dilutionFactor: 1,
      replicateGroup: 'S1',
      concentration: null,
      concentrationUnit: null,
    });
    plate = assignWells(plate, ['B3'], {
      role: 'sample',
      unitId: 'Bead_1',
      condition: 'SingleBead',
      dilutionFactor: 1,
      replicateGroup: 'SB1',
      concentration: null,
      concentrationUnit: null,
    });

    const baseInput: QpcrInput = {
      plate,
      exportPath: 'Raw/run.xls',
      outDir: 'Stats/qpcr/adv',
      melt: { productTm: 82.0, tolerance: 1.5 },
      singleBead: [{ replicateGroup: 'SB1', plannedBeadsPerWell: 0.3 }],
      bulk: null,
    };

    // Path traversal / outside-Stats outDir & exportPath rejected
    expect(() => prepareQpcr({ ...baseInput, outDir: '../escape' })).toThrow(AppError);
    expect(() => prepareQpcr({ ...baseInput, outDir: 'Raw/not-stats' })).toThrow(AppError);
    expect(() => prepareQpcr({ ...baseInput, exportPath: '../secret.xls' })).toThrow(AppError);
    expect(() => prepareQpcr({ ...baseInput, exportPath: '/etc/passwd' })).toThrow(AppError);

    // 3 standard groups with duplicate concentrations (<3 distinct levels) rejected
    let dupStdPlate = createPlate('QPCR_DUP_STD', 'Dup Std', 96);
    dupStdPlate = assignStandards(dupStdPlate, {
      levels: [['A1'], ['B1'], ['C1']],
      concentrations: [1000, 1000, 100],
      unit: COPIES,
    });
    dupStdPlate = assignWells(dupStdPlate, ['A3'], {
      role: 'sample',
      unitId: 'Donor_1',
      condition: 'Test',
      dilutionFactor: 1,
      replicateGroup: 'S1',
      concentration: null,
      concentrationUnit: null,
    });
    expect(() => prepareQpcr({ ...baseInput, plate: dupStdPlate, singleBead: [] })).toThrow(/3 distinct concentrations/);

    const prepared = prepareQpcr(baseInput);
    const engineResults = {
      schemaVersion: 'osi-engine-results.v1',
      planSha256: planSha256(prepared.plan),
      engine: { app: 'lab-skills', version: '0.1.0', via: 'test' },
      results: {
        quantify: {
          summary: {
            standard_curve: {
              slope: -3.32,
              intercept: 36.5,
              r2: 0.999,
              efficiency: 1.0,
              n: 3,
              range_copies: [100, 1000000],
            },
            // Real lab-skills summary.json uses `bound: '>='` (not `boundOp`)
            metrics: [
              { metric: 'copies_per_bead_median', sample: 'SB1', status: 'bound', bound: '>=', value: 5000 },
              { metric: 'beads_per_well_lambda', sample: 'SB1', status: 'bound', bound: '>=', value: 1.2 },
            ],
            qcChecks: [{ id: 'standard_efficiency', status: 'pass', detail: '100%' }],
          },
        },
      },
    };

    // A3 has Ct=20.0 with corrupt/NaN copies -> MUST be refused, NOT bound('<=', 100)!
    // A4 has Ct empty -> undetermined -> bound('<=', 100)
    // Lowercase/zero-padded well `b03` normalizes cleanly to `B3`
    const wellsCsv = [
      'well,Ct,Tm,copies,melt_status',
      'A3,20.0,82.1,NaN,pass',
      'A4,,, ,pass',
      'b03,22.0,82.0,4500,pass',
    ].join('\n');

    const report = finishQpcr(prepared, engineResults, wellsCsv);
    expect(report.wells.find((w) => w.well === 'A3')?.copies.status).toBe('refused');
    expect(report.wells.find((w) => w.well === 'A4')?.copies).toEqual({
      status: 'bound',
      boundOp: '<=',
      value: 100,
      unit: 'copies',
    });
    const sb = report.beads.find((b) => b.replicateGroup === 'SB1')!;
    expect(sb.copiesPerBead).toEqual({ status: 'bound', boundOp: '>=', value: 5000, unit: 'copies/bead' });
    expect(sb.beadsPerWell).toEqual({ status: 'bound', boundOp: '>=', value: 1.2, unit: 'beads/well' });

    // Positive standard-curve slope rejected
    const badSlope = structuredClone(engineResults);
    badSlope.results.quantify.summary.standard_curve.slope = 3.32;
    expect(() => finishQpcr(prepared, badSlope, wellsCsv)).toThrow(/slope must be negative/);
  });

  it('P0-2 & P1-6: export_handoff writes payload/<fileName> + RFC 8785 JCS envelope.json and createHandoff enforces closed schema', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-loop5-handoff-'));
    try {
      let plate = createPlate('HANDOFF_P1', 'Canonical Handoff', 24);
      plate = assignWells(plate, ['A1'], {
        role: 'blank',
        unitId: null,
        condition: 'Buffer',
        dilutionFactor: null,
        replicateGroup: 'BLK',
        concentration: null,
        concentrationUnit: null,
      });
      writeFileSync(path.join(dir, 'plate.json'), plateToJson(plate));
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };

      plateTools.validate_plate({ platePath: 'plate.json', outDir: 'Stats/p/val' }, ctx);
      const valBytes = readFileSync(path.join(dir, 'Stats/p/val/HANDOFF_P1.osi-plate.json'), 'utf8');
      expect(valBytes.endsWith('\n')).toBe(false);
      expect(valBytes).toBe(plateToJson(plate));

      plateTools.export_handoff({ platePath: 'plate.json', toApp: 'elisalab', outDir: 'Stats/p/hoff' }, ctx);
      const envBytes = readFileSync(path.join(dir, 'Stats/p/hoff/envelope.json'), 'utf8');
      const env = JSON.parse(envBytes);
      expect(envBytes).toBe(canonicalEnvelopeJson(env));
      expect(envBytes).toBe(canonicalJson(env));
      expect(envBytes.endsWith('\n')).toBe(false);
      const payloadFile = path.join(dir, 'Stats/p/hoff/payload', env.fileName);
      expect(existsSync(payloadFile)).toBe(true);
      expect(sha256Hex(readFileSync(payloadFile))).toBe(env.rawSha256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // Closed schema rejections in createHandoff
    const validReq = {
      fromApp: 'elisalab',
      toApp: 'sigcurve',
      payloadContract: 'osi.table/1' as const,
      mimeType: 'text/csv',
      fileName: 'table.csv',
      label: 'Clean Assay Summary',
      payload: 'a,b\n1,2\n',
    };
    expect(() => createHandoff({ ...validReq, fromApp: 'Bad App!' })).toThrow(AppError);
    expect(() => createHandoff({ ...validReq, fileName: 'envelope.json' })).toThrow(AppError);
    expect(() => createHandoff({ ...validReq, fileName: '.hidden.csv' })).toThrow(AppError);
    expect(() => createHandoff({ ...validReq, mimeType: 'not a mime' })).toThrow(AppError);
    expect(() => createHandoff({ ...validReq, label: 'source=/Users/alice/secret.csv' })).toThrow(AppError);
    expect(() => createHandoff({ ...validReq, sourceSha256: 'xyz' })).toThrow(AppError);
    expect(() =>
      createHandoff({ ...validReq, calibration: { status: 'refused', umPerPx: 0.5 } as unknown as Calibration }),
    ).toThrow(AppError);
    // Optional handoff.v2 calibration fields validated and preserved when valid
    expect(() =>
      createHandoff({
        ...validReq,
        calibration: { status: 'measured', umPerPx: 0.25, renderedWidthPx: -5 },
      }),
    ).toThrow(AppError);
    expect(() =>
      createHandoff({
        ...validReq,
        calibration: { status: 'measured', umPerPx: 0.25, renderedHeightPx: 1.5 },
      }),
    ).toThrow(AppError);
    expect(() =>
      createHandoff({
        ...validReq,
        calibration: { status: 'measured', umPerPx: 0.25, umPerExportedPx: 0 },
      }),
    ).toThrow(AppError);
    const withCalExtras = createHandoff({
      ...validReq,
      calibration: {
        status: 'measured',
        umPerPx: 0.25,
        renderedWidthPx: 1024,
        renderedHeightPx: 768,
        umPerExportedPx: 0.5,
      },
    });
    expect(withCalExtras.envelope.calibration).toEqual({
      status: 'measured',
      umPerPx: 0.25,
      renderedWidthPx: 1024,
      renderedHeightPx: 768,
      umPerExportedPx: 0.5,
    });
  });

  it('P0-3: refused/meanOf/scale/cvPercent/overallQc never fabricate finite numbers or empty pass', () => {
    const emptyRefused = refused('pg/mL');
    expect(emptyRefused.status).toBe('refused');
    if (emptyRefused.status === 'refused') {
      expect(emptyRefused.missing.length).toBeGreaterThan(0);
    }
    expect(meanOf([measured(10, 'pg/mL'), emptyRefused], 'pg/mL').status).toBe('refused');
    expect(scale(measured(1e308, 'pg/mL'), 10).status).toBe('refused');
    expect(cvPercent([Number.POSITIVE_INFINITY, 1])).toBeNull();
    expect(cvPercent([Number.NaN, 1])).toBeNull();
    expect(overallQc([])).toBe('flagged');
  });

  it('P0-4 & CSV/TSV + well diagnostics: neutralizes tab/CR/leading-space formulas, imports TSV, and explains well errors', () => {
    const csvText = toCsv([
      ['label', 'delta'],
      ['\t=1+1', -3.5],
      ['\r=1+1', 0],
      [' =SUM(A1:A2)', 4.2],
      ["'=CMD()", 1],
    ]);
    const parsedRows = parseCsv(csvText);
    expect(parsedRows[1]).toEqual(["'\t=1+1", '-3.5']);
    expect(parsedRows[2]).toEqual(["'\r=1+1", '0']);
    expect(parsedRows[3]).toEqual(["' =SUM(A1:A2)", '4.2']);
    expect(parsedRows[4]).toEqual(["''=CMD()", '1']);

    // Linear-time O(n) ReDoS guard on long leading spaces/quotes without formula character
    const t0 = performance.now();
    const longPaddedCsv = toCsv([
      ['col'],
      [`${' '.repeat(1000)}a`],
      [`'${' '.repeat(1000)}a`],
    ]);
    expect(parseCsv(longPaddedCsv)[1]?.[0]).toBe(`${' '.repeat(1000)}a`);
    expect(performance.now() - t0).toBeLessThan(100);

    // Round-trip plate CSV and TSV
    let plate = createPlate('CSV_SAFE', 'CSV Formula Safe', 24);
    plate = assignWells(plate, ['A1'], {
      role: 'sample',
      unitId: 'Mouse_1',
      condition: "'=HYPERLINK(\"http://evil\")",
      dilutionFactor: 1,
      replicateGroup: 'G1',
      concentration: null,
      concentrationUnit: null,
    });
    const exported = plateToCsv(plate);
    expect(plateFromCsv(exported, { plateId: 'CSV_SAFE', label: 'CSV Formula Safe', format: 24 })).toEqual(plate);

    const tsvPlate = exported.replace(/,/g, '\t');
    expect(detectDelimiter(tsvPlate)).toBe('\t');
    expect(plateFromCsv(tsvPlate, { plateId: 'CSV_SAFE', label: 'CSV Formula Safe', format: 24 })).toEqual(plate);

    // TSV readings import + header rejection + overflow rejection
    const tsvReadings = 'well\tod\nA1\t0.456\nA2\tOVRFLW\n';
    expect(readingsFromCsv(tsvReadings, 24).get('A1')).toEqual({ value: 0.456, clipped: false });
    expect(() => readingsFromCsv('well,plate_id\nA1,123\n', 24)).toThrow(PlateError);
    expect(() => readingsFromCsv('well,value,extra\nA1,0.5,1\n', 24)).toThrow(PlateError);
    expect(() =>
      plateFromCsv('well,role,unitId,condition,dilutionFactor,replicateGroup,concentration,concentrationUnit\nA1,standard,,,,STD1,1e400,pg/mL\n', {
        plateId: 'OVR',
        label: 'Overflow',
        format: 24,
      }),
    ).toThrow(PlateError);

    // Crisp well coordinate diagnostics & selection parser
    expect(explainWellError('1A', 96)).toContain('did you mean "A1"');
    expect(explainWellError('P24', 96)).toContain('requires a 384-well plate');
    expect([...parseWellSelection('a01:b2, D4', 24)]).toEqual(['A1', 'A2', 'B1', 'B2', 'D4']);
    expect(() => parseWellSelection('B2:A1', 24)).toThrow(/reversed/);
    expect(() => assignWells(plate, ['Z99'], { role: 'blank', unitId: null, condition: null, dilutionFactor: null, replicateGroup: null, concentration: null, concentrationUnit: null })).toThrow(PlateError);
  });

  it('P0-5: plateToDesign links multi-dilution wells of one biological unit via technicalRepOf without inflating biological n', () => {
    let plate = createPlate('DIL_DESIGN', 'Multi-dilution ELISA', 96);
    plate = assignWells(plate, ['A1', 'A2'], {
      role: 'sample',
      unitId: 'Mouse_01',
      condition: 'Treated',
      dilutionFactor: 4,
      replicateGroup: 'S1_D4',
      concentration: null,
      concentrationUnit: null,
    });
    plate = assignWells(plate, ['B1', 'B2'], {
      role: 'sample',
      unitId: 'Mouse_01',
      condition: 'Treated',
      dilutionFactor: 2,
      replicateGroup: 'S1_D2',
      concentration: null,
      concentrationUnit: null,
    });

    const design = plateToDesign(plate, {
      experimentalUnit: 'mouse',
      unitVsCondition: 'nested',
      confirmedByUser: true,
    });
    expect(design.samples).toHaveLength(4);
    const primaryUnits = design.samples.filter((s) => s.technicalRepOf === null);
    expect(primaryUnits).toHaveLength(1);
    expect(design.samples.filter((s) => s.technicalRepOf === primaryUnits[0]!.sampleId)).toHaveLength(3);

    expect(() =>
      plateToDesign(plate, { experimentalUnit: 'bad unit/path', unitVsCondition: 'nested', confirmedByUser: true }),
    ).toThrow(PlateError);
  });

  it('P0-6: worker helpers and engine-session refuse symlinks, and shims/js-host.mjs enforces manifest schemas', async () => {
    const engineSessionMod = (await import(
      pathToFileURL(path.join(microAppsRoot, 'scripts/lib/engine-session.mjs')).href
    )) as { resolveSafeSessionFile: (workspaceRoot: string, relPath: string) => string };
    const { resolveSafeSessionFile } = engineSessionMod;
    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-loop5-host-'));
    try {
      const outside = path.join(dir, 'outside.txt');
      writeFileSync(outside, 'secret');
      const ws = path.join(dir, 'vault');
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(ws, t) } };

      writeText(ctx, 'Stats/ok/file.txt', 'clean');
      const mode = statSync(path.join(ws, 'Stats/ok/file.txt')).mode & 0o777;
      expect(mode).toBe(0o600);

      // Symlink refusal on read and write (including EEXIST idempotence branch and dangling file/dir symlinks)
      symlinkSync(outside, path.join(ws, 'Stats/ok/link.txt'));
      expect(() => readText(ctx, 'Stats/ok/link.txt')).toThrow(AppError);
      expect(() => writeText(ctx, 'Stats/ok/link.txt', 'secret')).toThrow(AppError);

      const pwnedFile = path.join(dir, 'outside-pwned.json');
      const pwnedDir = path.join(dir, 'outside-new-dir');
      symlinkSync(pwnedFile, path.join(ws, 'Stats/ok/dangling.json'));
      symlinkSync(pwnedDir, path.join(ws, 'Stats/evil_dir'));
      expect(() => writeText(ctx, 'Stats/ok/dangling.json', '{}')).toThrow(AppError);
      expect(() => writeText(ctx, 'Stats/evil_dir/sub/out.json', '{}')).toThrow(AppError);
      expect(existsSync(pwnedFile)).toBe(false);
      expect(existsSync(pwnedDir)).toBe(false);

      // writePlan rejects plan.files escaping Stats/
      const badPlan: EnginePlan = {
        schemaVersion: 'osi-engine-plan.v1',
        app: 'test',
        engine: 'lab-skills',
        session: 'one_engine_session',
        files: [{ path: 'Raw/evil.yaml', mediaType: 'text/plain', content: 'x' }],
        steps: [],
      };
      expect(() => writePlan(ctx, 'Stats/ok', badPlan)).toThrow(AppError);

      // engine-session resolveSafeSessionFile blocks traversal, live symlinks, and dangling file/dir symlinks
      expect(() => resolveSafeSessionFile(ws, '../outside.txt')).toThrow();
      expect(() => resolveSafeSessionFile(ws, 'Stats/ok/link.txt')).toThrow(/symlink/i);
      expect(() => resolveSafeSessionFile(ws, 'Stats/ok/dangling.json')).toThrow(/symlink/i);
      expect(() => resolveSafeSessionFile(ws, 'Stats/evil_dir/child.json')).toThrow(/symlink/i);

      // shims/js-host.mjs over real JSON-RPC 2.0 stdio against all 5 built worker bundles
      const workerSlugs = [
        'plate-layout-designer',
        'qpcr-abs-quant',
        'elisalab',
        'western-blot-quant',
        'oligo-cloning-calc',
      ];
      const adapterArgs: string[] = [];
      for (const slug of workerSlugs) {
        const wPath = path.join(microAppsRoot, `dist/workers/${slug}.mjs`);
        expect(existsSync(wPath)).toBe(true);
        adapterArgs.push('--adapter', wPath);
      }
      const rpcInput = [
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'list_tools' }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'run_tool',
          params: {
            tool: 'validate_plate',
            args: { platePath: 'plate.json', outDir: 'Stats/x', injectedExtra: true },
          },
        }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'run_tool',
          params: {
            tool: 'prepare_qpcr',
            args: {
              platePath: 'plate.json',
              exportPath: 'Raw/run.xls',
              outDir: 'Stats/qpcr/x',
              melt: { productTm: 82.5, tolerance: 1.5, injectedNested: 1 },
            },
          },
        }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'run_tool',
          params: {
            tool: 'validate_plate',
            args: { platePath: 'plate.json', outDir: 'Stats/x', toString: 'evil' },
          },
        }),
        JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'shutdown' }),
      ].join('\n') + '\n';

      const rpcRun = spawnSync(
        process.execPath,
        [jsHostPath, ...adapterArgs, '--workspace-root', ws],
        { input: rpcInput, encoding: 'utf8' },
      );
      expect(rpcRun.status).toBe(0);
      const rpcResponses = rpcRun.stdout
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));

      const listResp = rpcResponses.find((r) => r.id === 1);
      expect(listResp?.result?.tools).toHaveLength(13);
      expect(
        (listResp.result.tools as Array<{ name: string; inputSchema: unknown }>).every(
          (t) => t.inputSchema !== null && typeof t.inputSchema === 'object',
        ),
      ).toBe(true);

      const topUnknownResp = rpcResponses.find((r) => r.id === 2);
      expect(topUnknownResp?.error?.data?.code).toBe('UNKNOWN_ARGUMENT');

      const nestedUnknownResp = rpcResponses.find((r) => r.id === 3);
      expect(nestedUnknownResp?.error?.data?.code).toBe('UNKNOWN_ARGUMENT');

      const protoUnknownResp = rpcResponses.find((r) => r.id === 4);
      expect(protoUnknownResp?.error?.data?.code).toBe('UNKNOWN_ARGUMENT');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('P1-1..P1-4: oligo-cloning-calc, western-blot-quant, elisalab, and resultsFor adversarial edge cases', async () => {
    // P1-1: incomplete pStash thermo output marks missing fields as missing_evidence (flagged), never fabricated pass
    const prepThermo = preparePrimerThermo({
      sequence: 'ATGCGATCGATCGATCGATCGC',
      pairSequence: 'GCTAGCTAGCGATCGATCGATG',
      polymerase: 'q5',
    });
    const partialThermo = finishPrimerThermo(prepThermo, {
      schemaVersion: 'osi-engine-results.v1',
      planSha256: planSha256(prepThermo.plan),
      engine: { app: 'pstash', version: '0.1.0', via: 'partial-mock' },
      results: { thermo: { tm: 62.0, gcPercent: 50.0 } },
    });
    expect(partialThermo.qc).toBe('flagged');
    expect(partialThermo.checks.filter((c) => c.status === 'missing_evidence').map((c) => c.id)).toEqual(
      expect.arrayContaining(['gc_clamp', 'homopolymer', 'hairpin', 'homodimer', 'tm_match', 'heterodimer', 'pair_ta']),
    );

    // P1-1b: planDilutions rejects steps < 2 or workingStockUm > targetStockUm
    expect(() =>
      planDilutions({ serial: { startConcentration: 100, dilutionFactor: 10, steps: 1, finalVolumePerStepUl: 50 } }),
    ).toThrow(AppError);
    expect(() =>
      planDilutions({ resuspension: { yieldNmol: 10, targetStockUm: 50, workingStockUm: 100, workingTotalUl: 100 } }),
    ).toThrow(AppError);

    // P1-1c: computeAssembly refuses waterPerRxnUl when DNA + master mix exceed totalReactionVolumeUl
    const overloaded = computeAssembly({
      method: 'gibson',
      vectorName: 'pUC19',
      vectorLengthBp: 3000,
      vectorMassNg: 200,
      vectorConcentrationNgUl: 10, // 20 uL vector alone + 10 uL 2x mix > 20 uL rxn!
      inserts: [{ name: 'Ins', lengthBp: 1000, concentrationNgUl: 10, molarRatio: 2 }],
      totalReactionVolumeUl: 20,
    });
    expect(overloaded.waterPerRxnUl.status).toBe('refused');
    expect(overloaded.qc).toBe('refused');

    // P1-2: western-blot-quant rejects negative channelIndex / non-finite window & deduplicates crossed unitId
    const baseBlot: BlotInput = {
      imagePath: 'Raw/blot.tif',
      laneCount: 2,
      lanes: [
        { laneIndex: 1, use: 'sample', label: 'M1 Ctrl', unitId: 'Mouse_01', condition: 'Control' },
        { laneIndex: 2, use: 'sample', label: 'M1 Treat', unitId: 'Mouse_01', condition: 'Treated' },
      ],
      target: { channelIndex: 0, window: { fromPx: 10, toPx: 50 } },
      normalizer: { channelIndex: 1, window: { fromPx: 60, toPx: 100 }, method: 'housekeeping' },
      referenceLane: 1,
    };
    expect(() => prepareBands({ ...baseBlot, target: { channelIndex: -1, window: { fromPx: 10, toPx: 50 } } })).toThrow(AppError);
    expect(() =>
      prepareBands({ ...baseBlot, target: { channelIndex: 0, window: { fromPx: 10, toPx: Number.POSITIVE_INFINITY } } }),
    ).toThrow(AppError);

    const dir = mkdtempSync(path.join(os.tmpdir(), 'osi-loop5-wb-'));
    try {
      const bPlan = prepareBands(baseBlot);
      const bandRes = {
        schemaVersion: 'osi-engine-results.v1',
        planSha256: planSha256(bPlan),
        engine: { app: 'pixelogy', version: '0.2.0', via: 'test' },
        results: {
          image: { assetId: 'img-1', um_per_px: 0.25 },
          target: {
            bands: [
              { laneIndex: 1, yCenterPx: 30, backgroundSubtractedDensity: 1000, saturatedPixels: 0 },
              { laneIndex: 2, yCenterPx: 30, backgroundSubtractedDensity: 2000, saturatedPixels: 0 },
            ],
          },
          normalizer: {
            bands: [
              { laneIndex: 1, yCenterPx: 80, backgroundSubtractedDensity: 1000, saturatedPixels: 0 },
              { laneIndex: 2, yCenterPx: 80, backgroundSubtractedDensity: 1000, saturatedPixels: 0 },
            ],
          },
        },
      };
      const normPrep = prepareNormalization(baseBlot, bandRes);
      const normRes = {
        schemaVersion: 'osi-engine-results.v1',
        planSha256: planSha256(normPrep.plan!),
        engine: { app: 'pixelogy', version: '0.2.0', via: 'test' },
        results: {
          normalize: {
            normalizerCvPct: 0,
            normalizedLanes: [
              { label: 'lane_1', ratio: 1.0, foldChangeVsReference: 1.0 },
              { label: 'lane_2', ratio: 2.0, foldChangeVsReference: 2.0 },
            ],
          },
        },
      };
      const blotReport = finishBlot(baseBlot, normPrep, normRes);
      expect(blotReport.units).toEqual([
        { condition: 'Control', n: 1, lanes: 1 },
        { condition: 'Treated', n: 1, lanes: 1 },
      ]);
      writeFileSync(path.join(dir, 'cfg.json'), JSON.stringify(baseBlot));
      writeFileSync(path.join(dir, 'bands.json'), JSON.stringify(bandRes));
      writeFileSync(path.join(dir, 'norm.json'), JSON.stringify(normRes));
      const ctx: WorkerContext = { host: { resolveWorkspacePath: (t) => path.join(dir, t) } };
      const fin = blotTools.finish_blot(
        { configPath: 'cfg.json', bandResultsPath: 'bands.json', normalizeResultsPath: 'norm.json', outDir: 'Stats/wb/crossed' },
        ctx,
      );
      // Crossed design with Mouse_01 in both conditions must report 1 unique biological unit, not 2!
      expect(fin.metrics.biological_units).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // P1-3: elisalab computes blanked-OD CV, guards ci95 overflow to null, and refuses flat standard curves
    let ePlate = createPlate('ELISA_ADV', 'Adversarial ELISA', 96);
    ePlate = assignStandards(ePlate, {
      levels: [['A1', 'A2'], ['B1', 'B2'], ['C1', 'C2'], ['D1', 'D2'], ['E1', 'E2']],
      concentrations: [1000, 250, 62.5, 15.625, 3.90625],
      unit: 'pg/mL',
    });
    ePlate = assignWells(ePlate, ['H1', 'H2'], {
      role: 'blank',
      unitId: null,
      condition: 'Blank',
      dilutionFactor: null,
      replicateGroup: 'BLK',
      concentration: null,
      concentrationUnit: null,
    });
    ePlate = assignWells(ePlate, ['A3', 'A4'], {
      role: 'sample',
      unitId: 'Mouse_01',
      condition: 'NearBlank',
      dilutionFactor: 1,
      replicateGroup: 'NB1',
      concentration: null,
      concentrationUnit: null,
    });
    const odRows = [
      'well,value',
      'A1,2.50', 'A2,2.52',
      'B1,1.90', 'B2,1.91',
      'C1,1.20', 'C2,1.21',
      'D1,0.72', 'D2,0.73',
      'E1,0.56', 'E2,0.565',
      'H1,0.500', 'H2,0.500',
      // Raw ODs [0.501, 0.509] have 1.12% raw CV, but blanked signals [0.001, 0.009] have 113.1% CV!
      'A3,0.501', 'A4,0.509',
    ].join('\n');
    const prepElisa = prepareElisa({
      plate: ePlate,
      readings: readingsFromCsv(odRows, 96),
      options: DEFAULT_OPTIONS,
    });
    const nbGroup = prepElisa.unknowns.find((u) => u.replicateGroup === 'NB1')!;
    expect(nbGroup.cv!).toBeGreaterThan(100);

    const eRes = await runPlan(prepElisa.plan, sigcurvePort());
    // Force extreme CI upper bound on sample read -> ci95 must degrade to null, never [..., Infinity]
    const extremeCiRes = structuredClone(eRes);
    const interp = (extremeCiRes.results.read as { interpolated: Array<{ ciLower: number | null; ciUpper: number | null; extrapolated: boolean; interpolated: number | null }> }).interpolated;
    const lastPt = interp.at(-1)!;
    lastPt.interpolated = 1.5;
    lastPt.extrapolated = false;
    lastPt.ciLower = 1.0;
    lastPt.ciUpper = 500;
    const ciReport = finishElisa(prepElisa, extremeCiRes);
    expect(ciReport.samples[0]?.ci95).toBeNull();

    // Flat standard curve (all standards equal OD) must be refused even if engine claims converged: true
    const flatRows = [
      'well,value',
      'A1,1.0', 'A2,1.0',
      'B1,1.0', 'B2,1.0',
      'C1,1.0', 'C2,1.0',
      'D1,1.0', 'D2,1.0',
      'E1,1.0', 'E2,1.0',
      'H1,0.5', 'H2,0.5',
      'A3,0.8', 'A4,0.8',
    ].join('\n');
    const flatPrep = prepareElisa({
      plate: ePlate,
      readings: readingsFromCsv(flatRows, 96),
      options: DEFAULT_OPTIONS,
    });
    const flatEngineRes = {
      schemaVersion: 'osi-engine-results.v1',
      planSha256: planSha256(flatPrep.plan),
      engine: { app: 'sigcurve', version: '0.3.2', via: 'mock' },
      results: {
        import: { tableIds: ['t1'] },
        fit: {
          result: {
            equationFormula: '4PL',
            fits: [{ converged: true, ambiguous: false, nPoints: 10, rSquared: 0, parameters: [] }],
          },
        },
        read: {
          interpolated: Array.from({ length: 6 }, (_, i) => ({
            input: i < 5 ? 0.5 : 0.3,
            interpolated: 1.0,
            ciLower: null,
            ciUpper: null,
            extrapolated: false,
          })),
        },
      },
    };
    const flatReport = finishElisa(flatPrep, flatEngineRes);
    expect(flatReport.qc).toBe('refused');
    expect(flatReport.samples[0]?.inSample.status).toBe('refused');

    // P1-4: resultsFor rejects results: null or results: [] with AppError instead of TypeError
    expect(() =>
      resultsFor(prepThermo.plan, {
        schemaVersion: 'osi-engine-results.v1',
        planSha256: planSha256(prepThermo.plan),
        engine: { app: 'pstash', version: '0.1.0', via: 'bad' },
        results: null,
      }),
    ).toThrow(AppError);
    expect(() =>
      resultsFor(prepThermo.plan, {
        schemaVersion: 'osi-engine-results.v1',
        planSha256: planSha256(prepThermo.plan),
        engine: { app: 'pstash', version: '0.1.0', via: 'bad' },
        results: [],
      }),
    ).toThrow(AppError);
  });
});
