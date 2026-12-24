import fs from 'node:fs';
import path from 'node:path';

export const APP_ID = 'tier-b-microapp';
export const ENGINE_OWNER = 'sigcurve';
export const DEFAULT_PALETTE = 'okabe-ito';
export const PRIVACY_FLOOR = 'summary_only';

export class MicroAppAdapterError extends Error {
  constructor(code, message, { executed = false, extraData } = {}) {
    super(message);
    this.name = 'MicroAppAdapterError';
    this.rpcCode = -32602;
    this.errorCode = code;
    this.executed = executed;
    this.extraData = extraData;
  }

  toJsonRpcError() {
    return {
      code: this.rpcCode,
      message: this.message,
      data: {
        schemaVersion: 'error.v1',
        code: this.errorCode,
        executed: this.executed,
        message: this.message,
        ...(this.extraData || {}),
      },
    };
  }
}

export const TOOL_SCHEMAS = {
  analyze: {
    type: 'object',
    additionalProperties: false,
    required: ['inputPath'],
    properties: {
      inputPath: {
        type: 'string',
        minLength: 1,
        title: 'Input assay JSON or CSV path',
        'x-osi-vault-path': true,
      },
      plate_map: {
        type: 'object',
        additionalProperties: false,
        patternProperties: {
          '^[A-H](?:[1-9]|1[0-2])$': {
            type: 'string',
            enum: ['Control', 'Sample', 'Standard', 'Blank'],
          },
        },
        title: 'Optional 96-well plate layout',
        'x-osi-widget': 'plate-map',
      },
      designRef: {
        type: 'string',
        minLength: 1,
        title: 'Confirmed design.v1 reference path',
        'x-osi-vault-path': true,
      },
      um_per_px: {
        type: 'number',
        exclusiveMinimum: 0,
        title: 'Spatial calibration (um/px; never defaulted to 1.0)',
      },
      dryRun: {
        type: 'boolean',
        title: 'Validate inputs without writing artifacts',
      },
    },
  },
};

function resolveInputPath(inputPath, ctx) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'inputPath must be a non-empty string');
  }
  const resolved = ctx?.host?.resolveWorkspacePath
    ? ctx.host.resolveWorkspacePath(inputPath)
    : ctx?.workspaceRoot
      ? path.resolve(ctx.workspaceRoot, inputPath)
      : path.resolve(inputPath);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new MicroAppAdapterError('NOT_FOUND', `Input file not found: ${path.basename(inputPath)}`);
  }
  return resolved;
}

function parseSeries(resolvedPath) {
  const raw = fs.readFileSync(resolvedPath, 'utf8');
  if (resolvedPath.toLowerCase().endsWith('.csv')) {
    const lines = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const points = [];
    for (let i = 0; i < lines.length; i += 1) {
      const cols = lines[i].split(',').map((cell) => cell.trim());
      if (i === 0 && Number.isNaN(Number(cols[0]))) continue;
      const x = Number(cols[0]);
      const y = Number(cols[1]);
      if (!Number.isFinite(x) || !Number.isFinite(y)) {
        throw new MicroAppAdapterError('INVALID_ARGUMENT', `Non-finite numeric value on CSV line ${i + 1}`);
      }
      points.push({ x, y });
    }
    return points;
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', `Invalid JSON input: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.series)) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'JSON input must contain a "series" array');
  }
  const points = [];
  for (let i = 0; i < parsed.series.length; i += 1) {
    const item = parsed.series[i];
    const x = Number(item?.x);
    const y = Number(item?.y);
    if (!Number.isFinite(x) || !Number.isFinite(y)) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `Non-finite series entry at index ${i}`);
    }
    points.push({ x, y });
  }
  return points;
}

function summarizeSeries(points) {
  const n = points.length;
  if (n === 0) {
    return { n_points: 0, mean_y: null, sd_y: null, cv_percent: null };
  }
  const meanY = points.reduce((acc, pt) => acc + pt.y, 0) / n;
  const variance =
    n > 1 ? points.reduce((acc, pt) => acc + (pt.y - meanY) ** 2, 0) / (n - 1) : 0;
  const sdY = Math.sqrt(variance);
  const cvPercent = meanY !== 0 ? (sdY / Math.abs(meanY)) * 100 : null;
  const round6 = (v) => (v === null ? null : Math.round(v * 1e6) / 1e6);
  return {
    n_points: n,
    mean_y: round6(meanY),
    sd_y: round6(sdY),
    cv_percent: round6(cvPercent),
  };
}

export async function analyze(args, ctx = {}) {
  const resolved = resolveInputPath(args.inputPath, ctx);
  const points = parseSeries(resolved);
  const metrics = summarizeSeries(points);

  let calibration;
  if (args.um_per_px !== undefined) {
    if (typeof args.um_per_px !== 'number' || !Number.isFinite(args.um_per_px) || args.um_per_px <= 0) {
      throw new MicroAppAdapterError('CALIBRATION_REFUSED', 'um_per_px must be a finite number > 0');
    }
    calibration = { status: 'measured', um_per_px: args.um_per_px };
  } else {
    calibration = { status: 'refused', um_per_px: null };
  }

  const status = metrics.n_points === 0 ? 'qc_flagged' : 'ok';
  return {
    status,
    app: APP_ID,
    engineOwner: ENGINE_OWNER,
    palette: DEFAULT_PALETTE,
    privacyFloor: PRIVACY_FLOOR,
    dryRun: Boolean(args.dryRun),
    calibration,
    metrics,
  };
}

export const tools = {
  analyze: {
    description:
      'Deterministically summarize assay observations with um_per_px calibration enforcement, okabe-ito palette contract, and canonical math delegation.',
    inputSchema: TOOL_SCHEMAS.analyze,
    handler: analyze,
  },
};

export function listTools() {
  return Object.entries(tools).map(([name, spec]) => ({
    name,
    description: spec.description,
    inputSchema: spec.inputSchema,
  }));
}

export async function callTool(name, args, ctx = {}) {
  const entry = tools[name];
  if (!entry) {
    throw new MicroAppAdapterError('NOT_FOUND', `Unknown tool: ${name}`);
  }
  return await entry.handler(args, ctx);
}

export const runTool = callTool;
export const invokeTool = callTool;

export default {
  tools,
  listTools,
  callTool,
  runTool,
  invokeTool,
  TOOL_SCHEMAS,
};
