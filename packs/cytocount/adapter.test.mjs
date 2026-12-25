import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  CytoCountAdapterError,
  cytocount_analyze_slide,
  cytocount_batch_folder,
  cytocount_calibrate_control_and_spillover,
  cytocount_growth_analytics,
  cytocount_plan_workflow,
  escapeCsvCell,
  formatBatchCsv,
  invokeTool,
  normalizeCalibration,
  poolReplicateCounts,
} from './adapter.mjs';

function makeMinimalPng(width = 64, height = 64) {
  const header = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, width, 0x00, 0x00, 0x00, height,
    0x08, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ]);
  return header;
}

test('normalizeCalibration converts 1.1481 px_per_um -> 0.8710042679... um_per_px', () => {
  const cal = normalizeCalibration({ px_per_um: 1.1481 });
  assert.equal(cal.status, 'measured');
  assert.equal(cal.source, 'adapter_converted');
  assert.equal(cal.originalUnit, 'px_per_um');
  assert.ok(Math.abs(cal.um_per_px - 1 / 1.1481) < 1e-12);
  assert.ok(Math.abs(cal.umPerPx - 0.8710042679209128) < 1e-12);
});

test('normalizeCalibration refuses missing, conflicting, or boolean/string coerced calibration (never fabricates 1.0)', () => {
  const missing = normalizeCalibration({});
  assert.equal(missing.status, 'refused');
  assert.equal(missing.um_per_px, null);
  assert.equal(missing.source, 'missing');

  assert.throws(
    () => normalizeCalibration({ um_per_px: 1.0, px_per_um: 1.1481 }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'CALIBRATION_REFUSED',
  );
  for (const bad of [true, false, '1.0', '', [1], NaN, Infinity, 0, -0.5]) {
    assert.throws(
      () => normalizeCalibration({ um_per_px: bad }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'CALIBRATION_REFUSED',
    );
    assert.throws(
      () => normalizeCalibration({ px_per_um: bad }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'CALIBRATION_REFUSED',
    );
  }
});

test('cytocount_analyze_slide converts px_per_um, enforces viability_available, and blocks standalone traversal/symlinks', async () => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-cytocount-slide-'));
  const tmp = path.join(parent, 'ws');
  fs.mkdirSync(tmp);
  try {
    const imgPath = path.join(tmp, 'slide1.png');
    fs.writeFileSync(imgPath, makeMinimalPng());
    const outsideImg = path.join(parent, 'outside.png');
    fs.writeFileSync(outsideImg, makeMinimalPng());
    fs.symlinkSync(outsideImg, path.join(tmp, 'link.png'));

    const withViab = await cytocount_analyze_slide(
      { image_path: 'slide1.png', px_per_um: 1.1481, viability_available: true },
      { workspaceRoot: tmp },
    );
    assert.equal(withViab.mode, 'stub');
    assert.equal(withViab.qc, 'pass');
    assert.equal(withViab.calibration.status, 'measured');
    assert.ok(Math.abs(withViab.calibration.um_per_px - 1 / 1.1481) < 1e-12);
    assert.equal(withViab.viability_available, true);
    assert.ok(typeof withViab.viable_cells === 'number');
    assert.ok(typeof withViab.viability_percent === 'number');
    assert.ok(typeof withViab.viable_cells_per_ml === 'number');

    const noViab = await cytocount_analyze_slide(
      { image_path: 'slide1.png', px_per_um: 1.1481, viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(noViab.viability_available, false);
    assert.equal(noViab.viability_status, 'unavailable_no_viability_stain');
    assert.equal(noViab.viable_cells, null);
    assert.equal(noViab.viability_percent, null);
    assert.equal(noViab.viable_cells_per_ml, null);

    const noCal = await cytocount_analyze_slide(
      { image_path: 'slide1.png', viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(noCal.calibration.status, 'refused');
    assert.equal(noCal.calibration.um_per_px, null);
    assert.equal(noCal.mean_diameter_um, null);
    assert.equal(noCal.qc, 'flagged');

    await assert.rejects(
      () => cytocount_analyze_slide({ image_path: '../outside.png', viability_available: false }, { workspaceRoot: tmp }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'PATH_TRAVERSAL',
    );
    await assert.rejects(
      () => cytocount_analyze_slide({ image_path: 'link.png', viability_available: false }, { workspaceRoot: tmp }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'PATH_TRAVERSAL',
    );
    await assert.rejects(
      () => cytocount_analyze_slide({ image_path: 'slide1.png', viability_available: false, dilution_factor: 0.5 }, { workspaceRoot: tmp }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
    );
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

test('cytocount_batch_folder processes every slide with unit conversion and pooled concentration', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-cytocount-batch-'));
  try {
    fs.writeFileSync(path.join(tmp, 'a.png'), makeMinimalPng(32, 32));
    fs.writeFileSync(path.join(tmp, 'b.png'), makeMinimalPng(48, 48));

    const res = await cytocount_batch_folder(
      { folder_path: '.', px_per_um: 1.1481, viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(res.count_requested, 2);
    assert.equal(res.count_processed, 2);
    assert.equal(res.items.length, 2);
    assert.ok(Math.abs(res.calibration.um_per_px - 1 / 1.1481) < 1e-12);
    assert.equal(res.items[0].viable_cells, null);
    assert.ok(typeof res.total_cells_per_ml === 'number' && res.total_cells_per_ml > 0);
    assert.equal(res.viable_cells_per_ml, null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('poolReplicateCounts weights heterogeneous dilutions by effective undiluted volume (exact Poisson MLE)', () => {
  // Chamber 1: 0.1 uL (1e-4 mL) at 1x dilution -> 1e-4 mL undiluted stock inspected, 100 cells (90 viable)
  // Chamber 2: 0.1 uL (1e-4 mL) at 10x dilution -> 1e-5 mL undiluted stock inspected, 10 cells (9 viable)
  // Total cells = 110 across 1.1e-4 mL undiluted stock -> exact MLE = 1,000,000 cells/mL (900,000 viable/mL)
  // (Note: naive unweighted count sum without dilution adjustment would give 550,000/mL!)
  const pooled = poolReplicateCounts([
    {
      total_cells: 100,
      viable_cells: 90,
      viability_available: true,
      inspected_volume_ml: 1e-4,
      dilution_factor: 1,
    },
    {
      total_cells: 10,
      viable_cells: 9,
      viability_available: true,
      inspected_volume_ml: 1e-4,
      dilution_factor: 10,
    },
  ]);
  assert.equal(pooled.replicate_count, 2);
  assert.equal(pooled.total_cells, 110);
  assert.equal(pooled.viable_cells, 99);
  assert.equal(pooled.dead_cells, 11);
  assert.equal(pooled.viability_percent, 90);
  assert.equal(pooled.total_cells_per_ml, 1_000_000);
  assert.equal(pooled.viable_cells_per_ml, 900_000);

  // If any replicate lacks calibration or stain, pooled concentration/viability fail closed to null
  const uncalibrated = poolReplicateCounts([
    { total_cells: 80, viable_cells: 72, viability_available: true, um_per_px: 1.0, width_px: 1000, height_px: 1000 },
    { total_cells: 75, viable_cells: null, viability_available: false },
  ]);
  assert.equal(uncalibrated.total_cells, 155);
  assert.equal(uncalibrated.viability_available, false);
  assert.equal(uncalibrated.viable_cells, null);
  assert.equal(uncalibrated.total_cells_per_ml, null);
  assert.equal(uncalibrated.viable_cells_per_ml, null);
});

test('escapeCsvCell and formatBatchCsv neutralize leading-whitespace formula payloads in O(n) time and reject NaN', () => {
  assert.equal(escapeCsvCell('=CMD()'), '"\'=CMD()"');
  assert.equal(escapeCsvCell('   +SUM(A1:A2)'), '"\'   +SUM(A1:A2)"');
  assert.equal(escapeCsvCell('\t-2+3'), '"\'\t-2+3"');
  assert.equal(escapeCsvCell("'@HYPERLINK()"), '"\'\'@HYPERLINK()"');
  assert.equal(escapeCsvCell('slide_01'), 'slide_01');
  assert.throws(
    () => escapeCsvCell(Number.NaN),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
  );

  // Adversarial long whitespace prefix completes instantly with zero regex backtracking
  const longPad = `${' '.repeat(50_000)}=EVIL()`;
  const escaped = escapeCsvCell(longPad);
  assert.ok(escaped.startsWith('"\' '));

  const csv = formatBatchCsv([
    { label: '  =IMPORTXML()', file_sha256: 'abc123', total_cells: 140, viable_cells: 130, viability_percent: 92.86 },
  ]);
  assert.match(csv, /"'  =IMPORTXML\(\)",abc123,140,130,92\.86/);
});

test('cytocount_calibrate_control_and_spillover returns deterministic spillover & rejects invalid array items', async () => {
  const res = await cytocount_calibrate_control_and_spillover({
    control_sha256s: ['a'.repeat(64), 'b'.repeat(64)],
    px_per_um: 1.1481,
  });
  assert.equal(res.controls_evaluated, 2);
  assert.equal(res.calibration.status, 'measured');
  assert.ok(Math.abs(res.calibration.um_per_px - 1 / 1.1481) < 1e-12);
  assert.equal(res.spillover_matrix.length, 2);

  await assert.rejects(
    () => cytocount_calibrate_control_and_spillover({ control_sha256s: [''] }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
  );
});

test('cytocount_plan_workflow enforces viability_available, bounds, and stock volume feasibility', async () => {
  const okPlan = await cytocount_plan_workflow({
    viability_available: true,
    stock_concentration_cells_per_ml: 2e6,
    stock_volume_ul: 500,
    target_cells: 2e5,
    viability_percent: 80,
  });
  assert.equal(okPlan.feasible, true);
  assert.equal(okPlan.status, 'ok');
  assert.equal(okPlan.qc, 'pass');
  assert.equal(okPlan.required_volume_ul, 125);

  const insufficient = await cytocount_plan_workflow({
    viability_available: true,
    stock_concentration_cells_per_ml: 1e6,
    stock_volume_ul: 50,
    target_cells: 2e5,
  });
  assert.equal(insufficient.feasible, false);
  assert.equal(insufficient.status, 'refused');
  assert.equal(insufficient.qc, 'failed');
  assert.equal(insufficient.required_volume_ul, 200);
  assert.equal(insufficient.deficit_ul, 150);

  const noViabPlan = await cytocount_plan_workflow({
    viability_available: false,
    stock_concentration_cells_per_ml: 2e6,
    stock_volume_ul: 500,
    target_cells: 2e5,
  });
  assert.equal(noViabPlan.feasible, false);
  assert.equal(noViabPlan.status, 'refused');
  assert.equal(noViabPlan.qc, 'failed');

  await assert.rejects(
    () =>
      cytocount_plan_workflow({
        viability_available: true,
        stock_concentration_cells_per_ml: 2e6,
        stock_volume_ul: 500,
        target_cells: 2e5,
        viability_percent: 105,
      }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
  );
});

test('cytocount_growth_analytics validates interior array items, monotonicity, and Object.prototype keys', async () => {
  const res = await cytocount_growth_analytics({
    timepoints_hr: [0, 12, 24],
    counts: [1e5, 1.41421356e5, 2e5],
  });
  assert.ok(Math.abs(res.doubling_time_hr - 24) < 1e-4);
  assert.equal(res.fold_expansion, 2);

  for (const protoKey of ['bogus', 'toString', 'constructor']) {
    await assert.rejects(
      () => invokeTool('cytocount_growth_analytics', { timepoints_hr: [0, 24], counts: [1e5, 2e5], [protoKey]: 1 }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'UNKNOWN_ARGUMENT',
    );
  }
  await assert.rejects(
    () => cytocount_growth_analytics({ timepoints_hr: [0, 24, 12], counts: [1e5, 1.5e5, 2e5] }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
  );
  await assert.rejects(
    () => cytocount_growth_analytics({ timepoints_hr: [0, 12, 24], counts: [1e5, -5, 2e5] }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'INVALID_ARGUMENT',
  );
});

test('OSI_CYTOCOUNT_ENGINE_PATH optional runtime delegation works cleanly with external engines', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-cytocount-ext-'));
  const prev = process.env.OSI_CYTOCOUNT_ENGINE_PATH;
  try {
    const mockEngine = path.join(tmp, 'mock-engine.mjs');
    fs.writeFileSync(
      mockEngine,
      'export async function invokeTool(tool, args) { return { mode: "external_mock", tool, um_per_px: 1 / args.px_per_um }; }\n',
    );
    process.env.OSI_CYTOCOUNT_ENGINE_PATH = mockEngine;
    const out = await invokeTool('cytocount_calibrate_control_and_spillover', {
      control_sha256s: ['c'.repeat(64)],
      px_per_um: 1.1481,
    });
    assert.equal(out.mode, 'external_mock');
    assert.ok(Math.abs(out.um_per_px - 1 / 1.1481) < 1e-12);

    // Symlinked OSI_CYTOCOUNT_ENGINE_PATH is refused with PATH_TRAVERSAL
    const symEngine = path.join(tmp, 'sym-engine.mjs');
    fs.symlinkSync(mockEngine, symEngine);
    process.env.OSI_CYTOCOUNT_ENGINE_PATH = symEngine;
    await assert.rejects(
      () =>
        invokeTool('cytocount_calibrate_control_and_spillover', {
          control_sha256s: ['c'.repeat(64)],
          px_per_um: 1.1481,
        }),
      (err) => err instanceof CytoCountAdapterError && err.errorCode === 'PATH_TRAVERSAL',
    );
  } finally {
    if (prev === undefined) delete process.env.OSI_CYTOCOUNT_ENGINE_PATH;
    else process.env.OSI_CYTOCOUNT_ENGINE_PATH = prev;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Loop 10 regressions: real SHA-256 image digest, /tmp absolute-path handling, omitted viability_percent flagging, and full-series OLS growth R^2', async () => {
  const crypto = await import('node:crypto');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-cytocount-l10-'));
  try {
    const imgBuf = makeMinimalPng(64, 64);
    const expectedSha = crypto.createHash('sha256').update(imgBuf).digest('hex');
    const absImgPath = path.join(tmp, 'slide_real_sha.png');
    fs.writeFileSync(absImgPath, imgBuf);

    // 1. Both uncanonicalized /tmp/... absolute path and realpath work inside workspaceRoot,
    //    and image.sha256 is true cryptographic SHA-256 (never 8x repeated FNV-1a!).
    const slideRes = await cytocount_analyze_slide(
      { image_path: absImgPath, px_per_um: 1.1481, viability_available: true },
      { workspaceRoot: tmp },
    );
    assert.equal(slideRes.image.sha256, expectedSha);
    assert.notEqual(slideRes.image.sha256.slice(0, 8).repeat(8), slideRes.image.sha256);

    const realAbsImgPath = path.join(fs.realpathSync(tmp), 'slide_real_sha.png');
    const slideResCanon = await cytocount_analyze_slide(
      { image_path: realAbsImgPath, px_per_um: 1.1481, viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(slideResCanon.image.sha256, expectedSha);

    // Batch folder also uses real SHA-256 and supports chamber_depth_mm & dilution_factor
    const batchDefault = await cytocount_batch_folder(
      { folder_path: tmp, um_per_px: 0.87, viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(batchDefault.items[0].file_sha256, expectedSha);
    const batchDiluted = await cytocount_batch_folder(
      {
        folder_path: tmp,
        um_per_px: 0.87,
        viability_available: false,
        chamber_depth_mm: 0.2,
        dilution_factor: 4,
      },
      { workspaceRoot: tmp },
    );
    // 4x dilution over 2x chamber depth => 2x stock concentration
    assert.ok(
      Math.abs(batchDiluted.total_cells_per_ml / batchDefault.total_cells_per_ml - 2.0) < 1e-3,
    );

    // 2. Omitted viability_percent never claims 100% effective_viable_cells_per_ml (sets null + explicit warning)
    const omittedViab = await cytocount_plan_workflow({
      viability_available: true,
      stock_concentration_cells_per_ml: 1e6,
      stock_volume_ul: 1000,
      target_cells: 250000,
    });
    assert.equal(omittedViab.required_volume_ul, 250);
    assert.equal(omittedViab.effective_viable_cells_per_ml, null);
    assert.equal(omittedViab.viability_percent, null);
    assert.equal(omittedViab.viability_basis, 'unadjusted_stock_concentration');
    assert.ok(Array.isArray(omittedViab.warnings) && omittedViab.warnings.length === 1);

    // 3. Full-series OLS log-linear regression uses ALL interior points and flags non-exponential series
    const expSeries = await cytocount_growth_analytics({
      timepoints_hr: [0, 12, 24, 36, 48],
      counts: [1e5, 1.41421356e5, 2e5, 2.82842712e5, 4e5],
    });
    assert.equal(expSeries.n_timepoints, 5);
    assert.ok(expSeries.r_squared > 0.9999);
    assert.equal(expSeries.qc, 'pass');
    assert.ok(Math.abs(expSeries.doubling_time_hr - 24) < 1e-3);

    const wildInterior = await cytocount_growth_analytics({
      timepoints_hr: [0, 12, 24, 36, 48],
      counts: [100, 1e9, 1, 1e9, 200],
    });
    const twoPoint = await cytocount_growth_analytics({
      timepoints_hr: [0, 48],
      counts: [100, 200],
    });
    assert.equal(wildInterior.qc, 'flagged');
    assert.ok(wildInterior.r_squared < 0.1, `expected low R^2, got ${wildInterior.r_squared}`);
    assert.notEqual(wildInterior.growth_rate_per_hr, twoPoint.growth_rate_per_hr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
