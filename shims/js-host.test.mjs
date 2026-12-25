import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const JS_HOST_PATH = path.join(__dirname, 'js-host.mjs');

function makeTempDir(prefix = 'osi-shims-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function buildMinimalPng({ width, height, pxPerMeter = null }) {
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData.writeUInt8(8, 8); // bitDepth
  ihdrData.writeUInt8(6, 9); // RGBA

  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4);
    return Buffer.concat([len, typeBuf, data, crc]);
  };

  const parts = [
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makeChunk('IHDR', ihdrData),
  ];

  if (pxPerMeter !== null) {
    const phys = Buffer.alloc(9);
    phys.writeUInt32BE(pxPerMeter, 0);
    phys.writeUInt32BE(pxPerMeter, 4);
    phys.writeUInt8(1, 8); // meters
    parts.push(makeChunk('pHYs', phys));
  }

  parts.push(makeChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}

function buildMinimalJpeg({ width, height, dpi = null }) {
  const parts = [Buffer.from([0xff, 0xd8])];

  if (dpi !== null) {
    const app0 = Buffer.alloc(18);
    app0[0] = 0xff;
    app0[1] = 0xe0;
    app0.writeUInt16BE(16, 2);
    app0.write('JFIF\0', 4, 'ascii');
    app0[9] = 1;
    app0[10] = 1;
    app0[11] = 1; // dpi
    app0.writeUInt16BE(dpi, 12);
    app0.writeUInt16BE(dpi, 14);
    parts.push(app0);
  }

  const sof0 = Buffer.alloc(11);
  sof0[0] = 0xff;
  sof0[1] = 0xc0;
  sof0.writeUInt16BE(9, 2);
  sof0[4] = 8; // precision
  sof0.writeUInt16BE(height, 5);
  sof0.writeUInt16BE(width, 7);
  sof0[9] = 3; // channels
  sof0[10] = 1;
  parts.push(sof0, Buffer.from([0xff, 0xd9]));
  return Buffer.concat(parts);
}

function buildMinimalHeic({ width, height }) {
  const box = (type, payload) => {
    const hdr = Buffer.alloc(8);
    hdr.writeUInt32BE(8 + payload.length, 0);
    hdr.write(type, 4, 'ascii');
    return Buffer.concat([hdr, payload]);
  };
  const ftyp = box('ftyp', Buffer.from('heic\0\0\0\0heic', 'ascii'));
  const ispePayload = Buffer.alloc(12);
  ispePayload.writeUInt32BE(0, 0); // version + flags
  ispePayload.writeUInt32BE(width, 4);
  ispePayload.writeUInt32BE(height, 8);
  const ipco = box('ipco', box('ispe', ispePayload));
  const iprp = box('iprp', ipco);
  const meta = box('meta', Buffer.concat([Buffer.alloc(4), iprp]));
  return Buffer.concat([ftyp, meta]);
}

function spawnHost(args = [], env = {}) {
  const child = spawn(process.execPath, [JS_HOST_PATH, ...args], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
  });

  const stdoutLines = [];
  const stderrChunks = [];
  let stdoutRemainder = '';
  const waiters = [];

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    stdoutRemainder += chunk;
    const parts = stdoutRemainder.split('\n');
    stdoutRemainder = parts.pop();
    for (const line of parts) {
      if (!line.length) continue;
      stdoutLines.push(line);
      while (waiters.length > 0) {
        const w = waiters.shift();
        w();
      }
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderrChunks.push(chunk);
  });

  const waitForLineCount = (count, timeoutMs = 4000) =>
    new Promise((resolve, reject) => {
      if (stdoutLines.length >= count) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out waiting for ${count} stdout lines (got ${stdoutLines.length}); stderr=${stderrChunks.join('')}`
          )
        );
      }, timeoutMs);
      const check = () => {
        if (stdoutLines.length >= count) {
          clearTimeout(timer);
          resolve();
        } else {
          waiters.push(check);
        }
      };
      waiters.push(check);
    });

  let nextId = 1;
  const sendRpc = async (method, params = {}, customId) => {
    const id = customId !== undefined ? customId : nextId++;
    const targetCount = stdoutLines.length + 1;
    const msg = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
    child.stdin.write(msg);
    await waitForLineCount(targetCount);
    const raw = stdoutLines[targetCount - 1];
    return JSON.parse(raw);
  };

  const sendRawLine = async (rawLine) => {
    const targetCount = stdoutLines.length + 1;
    child.stdin.write(rawLine + '\n');
    await waitForLineCount(targetCount);
    return JSON.parse(stdoutLines[targetCount - 1]);
  };

  const waitExit = (timeoutMs = 4000) =>
    new Promise((resolve, reject) => {
      if (child.exitCode !== null || child.signalCode !== null) {
        resolve({ code: child.exitCode, signal: child.signalCode });
        return;
      }
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`Host process did not exit within ${timeoutMs}ms`));
      }, timeoutMs);
      child.once('exit', (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal });
      });
    });

  return {
    child,
    stdoutLines,
    getStderr: () => stderrChunks.join(''),
    getRemainder: () => stdoutRemainder,
    sendRpc,
    sendRawLine,
    waitExit,
    cleanup: () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
      }
    },
  };
}

test('JSON-RPC framing, stdout purity under noisy adapter logging, and clean shutdown', async (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const adapterPath = path.join(tmp, 'noisy-adapter.mjs');
  fs.writeFileSync(
    adapterPath,
    `
console.log("TOP_LEVEL_CONSOLE_LOG");
process.stdout.write("TOP_LEVEL_RAW_STDOUT\\n");

export const tools = {
  noisy_echo: {
    description: "Logs noisily to console and stdout before returning",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["message"],
      properties: {
        message: { type: "string", minLength: 1 },
        repeat: { type: "integer", minimum: 1 }
      }
    },
    handler: async (args) => {
      console.log("HANDLER_LOG", args.message);
      console.info("HANDLER_INFO");
      console.warn("HANDLER_WARN");
      console.error("HANDLER_ERROR");
      process.stdout.write("RAW_STDOUT_NOISE_LINE_1\\nRAW_STDOUT_NOISE_LINE_2\\n");
      return { echoed: args.message.repeat(args.repeat ?? 1) };
    }
  },
  bad_float: {
    description: "Returns NaN to verify non-finite float rejection",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
    handler: async () => ({ value: Number.NaN })
  }
};
`,
    'utf8'
  );

  const host = spawnHost(['--adapter', adapterPath, '--workspace-root', tmp]);
  t.after(() => host.cleanup());

  const pingRes = await host.sendRpc('ping');
  assert.equal(pingRes.jsonrpc, '2.0');
  assert.equal(pingRes.result.ok, true);
  assert.equal(pingRes.result.runtime, 'node');
  assert.equal(pingRes.result.toolCount, 2);

  const listRes = await host.sendRpc('list_tools');
  assert.deepEqual(
    listRes.result.tools.map((x) => x.name),
    ['noisy_echo', 'bad_float']
  );

  const runRes = await host.sendRpc('run_tool', {
    tool: 'noisy_echo',
    args: { message: 'ok', repeat: 2 },
  });
  assert.deepEqual(runRes.result, { echoed: 'okok' });

  const nanRes = await host.sendRpc('run_tool', { tool: 'bad_float', args: {} });
  assert.equal(nanRes.error.code, -32002);
  assert.equal(nanRes.error.data.code, 'INVALID_ARGUMENT');

  // Parse error & invalid request framing checks
  const parseErr = await host.sendRawLine('{not-valid-json');
  assert.equal(parseErr.jsonrpc, '2.0');
  assert.equal(parseErr.id, null);
  assert.equal(parseErr.error.code, -32700);

  const invalidReq = await host.sendRawLine('{"jsonrpc":"1.0","id":99,"method":"ping"}');
  assert.equal(invalidReq.error.code, -32600);

  // Send shutdown WITHOUT closing stdin first to verify host exits cleanly on shutdown RPC
  const shutRes = await host.sendRpc('shutdown');
  assert.equal(shutRes.result.ok, true);
  assert.equal(shutRes.result.shuttingDown, true);

  const exit = await host.waitExit();
  assert.equal(exit.code, 0);
  assert.equal(host.getRemainder(), '');

  // Verify every single stdout line is valid JSON-RPC 2.0 and stderr captured all noise
  assert.equal(host.stdoutLines.length, 7);
  for (const line of host.stdoutLines) {
    const parsed = JSON.parse(line);
    assert.equal(parsed.jsonrpc, '2.0');
  }
  const stderr = host.getStderr();
  assert.match(stderr, /TOP_LEVEL_CONSOLE_LOG/);
  assert.match(stderr, /TOP_LEVEL_RAW_STDOUT/);
  assert.match(stderr, /HANDLER_LOG/);
  assert.match(stderr, /HANDLER_WARN/);
  assert.match(stderr, /RAW_STDOUT_NOISE_LINE_1/);
});

test('unknown tool, closed-schema argument errors, didYouMean, and timeout enforcement', async (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const adapterPath = path.join(tmp, 'tools.mjs');
  fs.writeFileSync(
    adapterPath,
    `
export const tools = {
  analyze_sample: {
    description: "Sample tool with closed schema and slow mode",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sample_id"],
      properties: {
        sample_id: { type: "string", minLength: 1 },
        threshold: { type: "number", minimum: 0 },
        sleep_ms: { type: "integer", minimum: 0 }
      }
    },
    handler: async (args, ctx) => {
      if (args.sleep_ms) {
        await new Promise((resolve, reject) => {
          const timer = setTimeout(resolve, args.sleep_ms);
          ctx.signal.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(new Error('aborted'));
          }, { once: true });
        });
      }
      return { sample_id: args.sample_id, threshold: args.threshold ?? 0.5 };
    }
  }
};
`,
    'utf8'
  );

  const host = spawnHost(['--adapter', adapterPath, '--workspace-root', tmp]);
  t.after(() => host.cleanup());

  const unknownTool = await host.sendRpc('run_tool', {
    tool: 'analyze_sampl',
    args: { sample_id: 'S1' },
  });
  assert.equal(unknownTool.error.code, -32601);
  assert.equal(unknownTool.error.data.code, 'NOT_FOUND');
  assert.equal(unknownTool.error.data.executed, false);
  assert.deepEqual(unknownTool.error.data.didYouMean, ['analyze_sample']);

  const unknownArg = await host.sendRpc('run_tool', {
    tool: 'analyze_sample',
    args: { sample_id: 'S1', threshhold: 0.2 },
  });
  assert.equal(unknownArg.error.code, -32602);
  assert.equal(unknownArg.error.data.code, 'UNKNOWN_ARGUMENT');
  assert.equal(unknownArg.error.data.executed, false);
  assert.deepEqual(unknownArg.error.data.didYouMean, ['threshold']);

  // Object.prototype keys must also be rejected under additionalProperties: false
  for (const protoKey of ['toString', 'constructor', 'valueOf', 'hasOwnProperty']) {
    const protoArg = await host.sendRpc('run_tool', {
      tool: 'analyze_sample',
      args: { sample_id: 'S1', [protoKey]: 'evil' },
    });
    assert.equal(protoArg.error.code, -32602);
    assert.equal(protoArg.error.data.code, 'UNKNOWN_ARGUMENT');
    assert.equal(protoArg.error.data.executed, false);
  }

  const missingReq = await host.sendRpc('run_tool', {
    tool: 'analyze_sample',
    args: { threshold: 0.2 },
  });
  assert.equal(missingReq.error.code, -32602);
  assert.equal(missingReq.error.data.code, 'MISSING_REQUIRED_ARGUMENT');
  assert.equal(missingReq.error.data.executed, false);

  const badType = await host.sendRpc('run_tool', {
    tool: 'analyze_sample',
    args: { sample_id: 123 },
  });
  assert.equal(badType.error.code, -32602);
  assert.equal(badType.error.data.code, 'INVALID_ARGUMENT');

  const timedOut = await host.sendRpc('run_tool', {
    tool: 'analyze_sample',
    args: { sample_id: 'S1', sleep_ms: 2000 },
    timeoutMs: 80,
  });
  assert.equal(timedOut.error.code, -32001);
  assert.equal(timedOut.error.data.code, 'JOB_TIMEOUT');
  assert.equal(timedOut.error.data.executed, true);

  host.child.stdin.end();
  const exit = await host.waitExit();
  assert.equal(exit.code, 0);
});

test('host image-metadata hook (PNG/JPEG/HEIC), workspace containment, and CytoCount bridge', async (t) => {
  const tmp = makeTempDir();
  const outsideDir = makeTempDir('osi-outside-');
  t.after(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  });

  const pngBytes = buildMinimalPng({ width: 320, height: 240, pxPerMeter: 1000 });
  const jpgBytes = buildMinimalJpeg({ width: 1024, height: 768, dpi: 254 });
  const heicBytes = buildMinimalHeic({ width: 640, height: 480 });

  const pngPath = path.join(tmp, 'slide.png');
  const jpgPath = path.join(tmp, 'field.jpg');
  const heicPath = path.join(tmp, 'iphone.heic');
  const outsidePng = path.join(outsideDir, 'secret.png');
  const symlinkEscape = path.join(tmp, 'escape.png');

  fs.writeFileSync(pngPath, pngBytes);
  fs.writeFileSync(jpgPath, jpgBytes);
  fs.writeFileSync(heicPath, heicBytes);
  fs.writeFileSync(outsidePng, pngBytes);
  fs.symlinkSync(outsidePng, symlinkEscape);

  const host = spawnHost(['--cytocount', '--workspace-root', tmp]);
  t.after(() => host.cleanup());

  const pngMeta = await host.sendRpc('inspect_image_metadata', { path: 'slide.png' });
  assert.equal(pngMeta.result.format, 'png');
  assert.equal(pngMeta.result.width, 320);
  assert.equal(pngMeta.result.height, 240);
  assert.equal(pngMeta.result.umPerPx, 1000);
  assert.equal(
    pngMeta.result.sha256,
    crypto.createHash('sha256').update(pngBytes).digest('hex')
  );

  const jpgMeta = await host.sendRpc('inspect_image_metadata', { path: 'field.jpg' });
  assert.equal(jpgMeta.result.format, 'jpeg');
  assert.equal(jpgMeta.result.width, 1024);
  assert.equal(jpgMeta.result.height, 768);
  assert.equal(jpgMeta.result.umPerPx, 100);

  const heicMeta = await host.sendRpc('inspect_image_metadata', { path: 'iphone.heic' });
  assert.equal(heicMeta.result.format, 'heic');
  assert.equal(heicMeta.result.width, 640);
  assert.equal(heicMeta.result.height, 480);
  assert.equal(heicMeta.result.umPerPx, null);

  // Path traversal and symlink escape checks
  const traversalErr = await host.sendRpc('inspect_image_metadata', {
    path: '../outside/secret.png',
  });
  assert.equal(traversalErr.error.code, -32003);
  assert.equal(traversalErr.error.data.code, 'PATH_TRAVERSAL');

  const symlinkErr = await host.sendRpc('inspect_image_metadata', {
    path: 'escape.png',
  });
  assert.equal(symlinkErr.error.code, -32003);
  assert.equal(symlinkErr.error.data.code, 'PATH_TRAVERSAL');

  // Dangling file & directory symlinks pointing outside workspace must also fail closed
  const danglingFileLink = path.join(tmp, 'dangling-outside.png');
  const danglingDirLink = path.join(tmp, 'dangling-dir');
  fs.symlinkSync(path.join(outsideDir, 'nonexistent.png'), danglingFileLink);
  fs.symlinkSync(path.join(outsideDir, 'nonexistent-subdir'), danglingDirLink);

  const danglingFileErr = await host.sendRpc('inspect_image_metadata', {
    path: 'dangling-outside.png',
  });
  assert.equal(danglingFileErr.error.code, -32003);
  assert.equal(danglingFileErr.error.data.code, 'PATH_TRAVERSAL');

  const danglingDirErr = await host.sendRpc('inspect_image_metadata', {
    path: 'dangling-dir/child.png',
  });
  assert.equal(danglingDirErr.error.code, -32003);
  assert.equal(danglingDirErr.error.data.code, 'PATH_TRAVERSAL');

  // CytoCount px_per_um -> um_per_px conversion & refusal without calibration
  const cytoSlide = await host.sendRpc('run_tool', {
    tool: 'cytocount_analyze_slide',
    args: {
      image_path: 'iphone.heic',
      viability_available: true,
      px_per_um: 1.1481,
    },
  });
  assert.equal(cytoSlide.result.calibration.status, 'measured');
  assert.equal(cytoSlide.result.calibration.source, 'adapter_converted');
  assert.ok(Math.abs(cytoSlide.result.calibration.umPerPx - 1 / 1.1481) < 1e-9);

  const cytoNoCal = await host.sendRpc('run_tool', {
    tool: 'cytocount_analyze_slide',
    args: {
      image_path: 'iphone.heic',
      viability_available: false,
    },
  });
  assert.equal(cytoNoCal.result.calibration.status, 'refused');
  assert.equal(cytoNoCal.result.calibration.umPerPx, null);
  assert.equal(cytoNoCal.result.viable_cells, null);

  const cytoConflict = await host.sendRpc('run_tool', {
    tool: 'cytocount_analyze_slide',
    args: {
      image_path: 'iphone.heic',
      viability_available: true,
      px_per_um: 2.0,
      um_per_px: 2.0,
    },
  });
  assert.equal(cytoConflict.error.data.code, 'CALIBRATION_REFUSED');

  const cytoBatch = await host.sendRpc('run_tool', {
    tool: 'cytocount_batch_folder',
    args: {
      folder_path: '.',
      viability_available: true,
      px_per_um: 1.1481,
    },
  });
  // Only the 3 real workspace images are processed; external/dangling symlinks are skipped or never escaped
  assert.equal(cytoBatch.result.count_processed, 3);

  const cytoPlanOk = await host.sendRpc('run_tool', {
    tool: 'cytocount_plan_workflow',
    args: {
      viability_available: true,
      stock_concentration_cells_per_ml: 1_000_000,
      stock_volume_ul: 500,
      target_cells: 250_000,
    },
  });
  assert.equal(cytoPlanOk.result.feasible, true);
  assert.equal(cytoPlanOk.result.required_volume_ul, 250);

  const cytoPlanRefused = await host.sendRpc('run_tool', {
    tool: 'cytocount_plan_workflow',
    args: {
      viability_available: true,
      stock_concentration_cells_per_ml: 1_000_000,
      stock_volume_ul: 100,
      target_cells: 250_000,
    },
  });
  assert.equal(cytoPlanRefused.result.feasible, false);
  assert.equal(cytoPlanRefused.result.status, 'refused');

  const cytoGrowth = await host.sendRpc('run_tool', {
    tool: 'cytocount_growth_analytics',
    args: {
      timepoints_hr: [0, 24],
      counts: [100_000, 200_000],
    },
  });
  assert.ok(Math.abs(cytoGrowth.result.doubling_time_hr - 24) < 1e-4);

  const cytoCalib = await host.sendRpc('run_tool', {
    tool: 'cytocount_calibrate_control_and_spillover',
    args: {
      control_sha256s: [pngMeta.result.sha256],
      px_per_um: 1.1481,
    },
  });
  assert.equal(cytoCalib.result.controls_evaluated, 1);
  assert.equal(cytoCalib.result.calibration.source, 'adapter_converted');

  // SIGTERM clean exit check
  host.child.kill('SIGTERM');
  const exit = await host.waitExit();
  assert.equal(exit.code, 0);
});

test('SIGINT exits cleanly with code 0', async (t) => {
  const host = spawnHost([]);
  t.after(() => host.cleanup());
  const pingRes = await host.sendRpc('ping');
  assert.equal(pingRes.result.ok, true);
  host.child.kill('SIGINT');
  const exit = await host.waitExit();
  assert.equal(exit.code, 0);
});
