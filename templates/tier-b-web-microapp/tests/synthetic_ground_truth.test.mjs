import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { MicroAppAdapterError, analyze, callTool, listTools } from '../adapter.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const FIXTURE_PATH = path.join(APP_ROOT, 'fixtures', 'synthetic_input.json');

test('adapter exposes closed-schema analyze tool', () => {
  const listed = listTools();
  assert.ok(Array.isArray(listed) && listed.length >= 1);
  const analyzeTool = listed.find((t) => t.name === 'analyze');
  assert.ok(analyzeTool, 'analyze tool must be listed');
  assert.equal(analyzeTool.inputSchema.additionalProperties, false);
});

test('synthetic ground truth recovers analytical mean, SD, CV and okabe-ito/summary_only contracts', async () => {
  const fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
  const result = await callTool(
    'analyze',
    {
      inputPath: 'fixtures/synthetic_input.json',
      plate_map: { A1: 'Control', A2: 'Sample', H12: 'Standard' },
      um_per_px: 0.65,
      dryRun: true,
    },
    { workspaceRoot: APP_ROOT },
  );

  assert.equal(result.status, 'ok');
  assert.equal(result.palette, fixture.expected.palette);
  assert.equal(result.privacyFloor, fixture.expected.privacyFloor);
  assert.deepEqual(result.calibration, { status: 'measured', um_per_px: 0.65 });
  assert.equal(result.metrics.n_points, fixture.expected.n_points);
  assert.ok(Math.abs(result.metrics.mean_y - fixture.expected.mean_y) < 1e-6);
  assert.ok(Math.abs(result.metrics.sd_y - fixture.expected.sd_y) < 1e-6);
  assert.ok(Math.abs(result.metrics.cv_percent - fixture.expected.cv_percent) < 1e-6);
});

test('missing um_per_px calibration returns refused and never defaults to 1.0', async () => {
  const result = await callTool(
    'analyze',
    { inputPath: 'fixtures/synthetic_input.json', dryRun: true },
    { workspaceRoot: APP_ROOT },
  );

  assert.equal(result.calibration.status, 'refused');
  assert.equal(result.calibration.um_per_px, null);
});

test('adversarial guards: blocks workspace traversal, symlinks, bool/null coercion, n=1 SD fabrication, bad plate_map, and unconfirmed designRef', async () => {
  const parentTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-tier-b-test-'));
  const ws = path.join(parentTmp, 'ws');
  fs.mkdirSync(ws);
  try {
    const outsidePath = path.join(parentTmp, 'outside.json');
    fs.writeFileSync(outsidePath, JSON.stringify({ series: [{ x: 1, y: 42 }, { x: 2, y: 42 }] }));
    fs.writeFileSync(path.join(ws, 'single.json'), JSON.stringify({ series: [{ x: 1, y: 10 }] }));
    fs.writeFileSync(path.join(ws, 'null_y.json'), JSON.stringify({ series: [{ x: 1, y: null }, { x: 2, y: '' }, { x: 3, y: false }] }));
    fs.writeFileSync(path.join(ws, 'extra_col.csv'), 'x,y\n1.0,10.0,999\n');
    fs.writeFileSync(path.join(ws, 'blank_cell.csv'), 'x,y\n1.0,\n');
    fs.writeFileSync(path.join(ws, 'corrupt_row0.csv'), 'bad_x,10.0\n2.0,20.0\n');
    fs.writeFileSync(
      path.join(ws, 'unconfirmed_design.json'),
      JSON.stringify({ schemaVersion: 'design.v1', source: 'auto_inferred' }),
    );
    fs.writeFileSync(
      path.join(ws, 'confirmed_design.json'),
      JSON.stringify({
        schemaVersion: 'design.v1',
        source: 'user_confirmed',
        experimentalUnit: 'mouse',
        unitVsCondition: 'nested',
        samples: [
          { sampleId: 's1', unitId: 'u1', condition: 'ctrl', role: 'control_baseline' },
          { sampleId: 's2', unitId: 'u2', condition: 'ctrl', role: 'control_baseline' },
        ],
      }),
    );
    fs.writeFileSync(
      path.join(ws, 'empty_design.json'),
      JSON.stringify({ schemaVersion: 'design.v1', source: 'user_confirmed' }),
    );
    fs.symlinkSync(outsidePath, path.join(ws, 'escape_link.json'));

    // 1. Standalone workspace traversal & symlink blocked
    await assert.rejects(
      () => callTool('analyze', { inputPath: '../outside.json', dryRun: true }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'PATH_TRAVERSAL',
    );
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'escape_link.json', dryRun: true }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'PATH_TRAVERSAL',
    );

    // 2. Boolean um_per_px rejected (never coerced to 1.0)
    await assert.rejects(
      () => analyze({ inputPath: 'single.json', um_per_px: true, dryRun: true }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'CALIBRATION_REFUSED',
    );

    // 3. null / "" / false JSON and corrupt/extra-col CSV rejected
    for (const badFile of ['null_y.json', 'extra_col.csv', 'blank_cell.csv', 'corrupt_row0.csv']) {
      await assert.rejects(
        () => callTool('analyze', { inputPath: badFile, dryRun: true }, { workspaceRoot: ws }),
        (err) => err instanceof MicroAppAdapterError && err.errorCode === 'INVALID_ARGUMENT',
      );
    }

    // 4. n = 1 sample SD and CV are null (0 df), never fabricated as 0
    const singleRes = await callTool(
      'analyze',
      { inputPath: 'single.json', designRef: 'confirmed_design.json', dryRun: true },
      { workspaceRoot: ws },
    );
    assert.deepEqual(singleRes.metrics, {
      n_points: 1,
      mean_y: 10,
      sd_y: null,
      cv_percent: null,
    });

    // 5. Unknown args, invalid plate_map, and unconfirmed designRef rejected
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'single.json', __unknownArg: 1 }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'UNKNOWN_ARGUMENT',
    );
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'single.json', plate_map: { BAD_WELL: 'Control' } }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'UNKNOWN_ARGUMENT',
    );
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'single.json', plate_map: { A1: 'EVIL_ROLE' } }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'INVALID_ARGUMENT',
    );
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'single.json', designRef: 'unconfirmed_design.json' }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'UNCONFIRMED_DESIGN',
    );
    await assert.rejects(
      () => callTool('analyze', { inputPath: 'single.json', designRef: 'empty_design.json' }, { workspaceRoot: ws }),
      (err) => err instanceof MicroAppAdapterError && err.errorCode === 'INVALID_ARGUMENT',
    );
  } finally {
    fs.rmSync(parentTmp, { recursive: true, force: true });
  }
});
