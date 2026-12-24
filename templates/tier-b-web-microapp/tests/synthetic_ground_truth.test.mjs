import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { callTool, listTools } from '../adapter.mjs';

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
    { inputPath: 'fixtures/synthetic_input.json', um_per_px: 0.65, dryRun: true },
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
