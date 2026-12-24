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
  invokeTool,
  normalizeCalibration,
} from './adapter.mjs';

function makeMinimalPng(width = 64, height = 64) {
  // Minimal synthetic valid-header PNG bytes for deterministic digesting
  const header = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, width, 0x00, 0x00, 0x00, height,
    0x08, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ]);
  return header;
}

test('normalizeCalibration converts 1.1481 px_per_um -> 0.8710025259... um_per_px', () => {
  const cal = normalizeCalibration({ px_per_um: 1.1481 });
  assert.equal(cal.status, 'measured');
  assert.equal(cal.source, 'adapter_converted');
  assert.equal(cal.originalUnit, 'px_per_um');
  assert.ok(Math.abs(cal.um_per_px - 1 / 1.1481) < 1e-12);
  assert.ok(Math.abs(cal.umPerPx - 0.8710042679209128) < 1e-12);
});

test('normalizeCalibration refuses missing or conflicting dual calibration (never fabricates 1.0)', () => {
  const missing = normalizeCalibration({});
  assert.equal(missing.status, 'refused');
  assert.equal(missing.um_per_px, null);
  assert.equal(missing.source, 'missing');

  assert.throws(
    () => normalizeCalibration({ um_per_px: 1.0, px_per_um: 1.1481 }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'CALIBRATION_REFUSED',
  );
});

test('cytocount_analyze_slide converts px_per_um and enforces viability_available', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-cytocount-slide-'));
  try {
    const imgPath = path.join(tmp, 'slide1.png');
    fs.writeFileSync(imgPath, makeMinimalPng());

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

    const noViab = await cytocount_analyze_slide(
      { image_path: 'slide1.png', px_per_um: 1.1481, viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(noViab.viability_available, false);
    assert.equal(noViab.viability_status, 'unavailable_no_viability_stain');
    assert.equal(noViab.viable_cells, null);
    assert.equal(noViab.viability_percent, null);

    const noCal = await cytocount_analyze_slide(
      { image_path: 'slide1.png', viability_available: false },
      { workspaceRoot: tmp },
    );
    assert.equal(noCal.calibration.status, 'refused');
    assert.equal(noCal.calibration.um_per_px, null);
    assert.equal(noCal.mean_diameter_um, null);
    assert.equal(noCal.qc, 'flagged');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cytocount_batch_folder processes every slide with unit conversion', async () => {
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
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cytocount_calibrate_control_and_spillover returns deterministic spillover & calibration', async () => {
  const res = await cytocount_calibrate_control_and_spillover({
    control_sha256s: ['a'.repeat(64), 'b'.repeat(64)],
    px_per_um: 1.1481,
  });
  assert.equal(res.controls_evaluated, 2);
  assert.equal(res.calibration.status, 'measured');
  assert.ok(Math.abs(res.calibration.um_per_px - 1 / 1.1481) < 1e-12);
  assert.equal(res.spillover_matrix.length, 2);
});

test('cytocount_plan_workflow enforces viability_available and stock volume feasibility', async () => {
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
});

test('cytocount_growth_analytics computes doubling time and rejects unknown keys', async () => {
  const res = await cytocount_growth_analytics({
    timepoints_hr: [0, 24],
    counts: [1e5, 2e5],
  });
  assert.ok(Math.abs(res.doubling_time_hr - 24) < 1e-4);
  assert.equal(res.fold_expansion, 2);

  await assert.rejects(
    () => invokeTool('cytocount_growth_analytics', { timepoints_hr: [0, 24], counts: [1e5, 2e5], bogus: 1 }),
    (err) => err instanceof CytoCountAdapterError && err.errorCode === 'UNKNOWN_ARGUMENT',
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
  } finally {
    if (prev === undefined) delete process.env.OSI_CYTOCOUNT_ENGINE_PATH;
    else process.env.OSI_CYTOCOUNT_ENGINE_PATH = prev;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
