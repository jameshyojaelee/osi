import fs from 'node:fs';
import path from 'node:path';

export const APP_ID = 'tier-b-microapp';
export const ENGINE_OWNER = 'sigcurve';
export const DEFAULT_PALETTE = 'okabe-ito';
export const PRIVACY_FLOOR = 'summary_only';

const MAX_INPUT_BYTES = 16 * 1024 * 1024;
const STRICT_NUM_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export class MicroAppAdapterError extends Error {
  constructor(code, message, { executed = false, extraData } = {}) {
    super(message);
    this.name = 'MicroAppAdapterError';
    this.rpcCode = code === 'PATH_TRAVERSAL' ? -32003 : code === 'NOT_FOUND' ? -32601 : -32602;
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

function checkJsonType(val, expected) {
  switch (expected) {
    case 'string':
      return typeof val === 'string';
    case 'number':
      return typeof val === 'number' && Number.isFinite(val);
    case 'integer':
      return typeof val === 'number' && Number.isInteger(val);
    case 'boolean':
      return typeof val === 'boolean';
    case 'array':
      return Array.isArray(val);
    case 'object':
      return isPlainObject(val);
    case 'null':
      return val === null;
    default:
      return true;
  }
}

function validateValueAgainstSchema(val, schema, label, isTopLevel = false) {
  if (!isPlainObject(schema)) return;

  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => checkJsonType(val, t))) {
      throw new MicroAppAdapterError(
        'INVALID_ARGUMENT',
        isTopLevel
          ? 'Tool arguments must be a JSON object'
          : `Argument "${label}" expected type ${types.join('|')}`,
      );
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(val)) {
    throw new MicroAppAdapterError(
      'INVALID_ARGUMENT',
      `Argument "${label}" must be one of: ${schema.enum.join(', ')}`,
    );
  }

  if (typeof val === 'number') {
    if (typeof schema.minimum === 'number' && val < schema.minimum) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be >= ${schema.minimum}`);
    }
    if (typeof schema.exclusiveMinimum === 'number' && val <= schema.exclusiveMinimum) {
      throw new MicroAppAdapterError(
        'INVALID_ARGUMENT',
        `Argument "${label}" must be > ${schema.exclusiveMinimum}`,
      );
    }
    if (typeof schema.maximum === 'number' && val > schema.maximum) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be <= ${schema.maximum}`);
    }
  }

  if (typeof val === 'string') {
    if (typeof schema.minLength === 'number' && val.length < schema.minLength) {
      throw new MicroAppAdapterError(
        'INVALID_ARGUMENT',
        `Argument "${label}" must have length >= ${schema.minLength}`,
      );
    }
    if (typeof schema.pattern === 'string' && !new RegExp(schema.pattern).test(val)) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `Argument "${label}" failed pattern ${schema.pattern}`);
    }
  }

  if (Array.isArray(val)) {
    if (typeof schema.minItems === 'number' && val.length < schema.minItems) {
      throw new MicroAppAdapterError(
        'INVALID_ARGUMENT',
        `Argument "${label}" requires at least ${schema.minItems} item(s)`,
      );
    }
    if (isPlainObject(schema.items)) {
      for (let i = 0; i < val.length; i += 1) {
        validateValueAgainstSchema(val[i], schema.items, `${label}[${i}]`, false);
      }
    }
  }

  if (isPlainObject(val)) {
    const props = isPlainObject(schema.properties) ? schema.properties : {};
    const patternEntries = isPlainObject(schema.patternProperties)
      ? Object.entries(schema.patternProperties).map(([rx, sub]) => [new RegExp(rx), sub])
      : [];

    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.hasOwn(val, reqKey) || val[reqKey] === undefined) {
          throw new MicroAppAdapterError(
            'MISSING_REQUIRED_ARGUMENT',
            `Missing required argument: ${isTopLevel ? reqKey : `${label}.${reqKey}`}`,
          );
        }
      }
    }

    if (schema.additionalProperties === false) {
      for (const key of Object.keys(val)) {
        const matchesNamed = Object.hasOwn(props, key);
        const matchesPattern = patternEntries.some(([rx]) => rx.test(key));
        if (!matchesNamed && !matchesPattern) {
          throw new MicroAppAdapterError(
            'UNKNOWN_ARGUMENT',
            `Unknown argument: ${isTopLevel ? key : `${label}.${key}`}`,
          );
        }
      }
    }

    for (const [key, childVal] of Object.entries(val)) {
      if (childVal === undefined) continue;
      const childLabel = isTopLevel ? key : `${label}.${key}`;
      if (Object.hasOwn(props, key)) {
        validateValueAgainstSchema(childVal, props[key], childLabel, false);
      }
      for (const [rx, patSchema] of patternEntries) {
        if (rx.test(key)) {
          validateValueAgainstSchema(childVal, patSchema, childLabel, false);
        }
      }
    }
  }
}

function resolveWorkspaceFile(rawPath, fieldName, ctx) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', `${fieldName} must be a non-empty string`);
  }
  if (/[\x00-\x1f]/.test(rawPath)) {
    throw new MicroAppAdapterError('PATH_TRAVERSAL', `${fieldName} contains invalid control characters`);
  }

  let resolved;
  if (typeof ctx?.host?.resolveWorkspacePath === 'function') {
    resolved = ctx.host.resolveWorkspacePath(rawPath);
  } else if (ctx?.workspaceRoot) {
    const rawRoot = path.resolve(ctx.workspaceRoot);
    const canonicalRoot = fs.realpathSync(rawRoot);
    let candidate;
    if (path.isAbsolute(rawPath)) {
      const absTarget = path.resolve(rawPath);
      const relCanon = path.relative(canonicalRoot, absTarget);
      if (relCanon !== '' && !relCanon.startsWith('..') && !path.isAbsolute(relCanon)) {
        candidate = absTarget;
      } else {
        const relRaw = path.relative(rawRoot, absTarget);
        if (relRaw !== '' && !relRaw.startsWith('..') && !path.isAbsolute(relRaw)) {
          candidate = path.resolve(canonicalRoot, relRaw);
        } else {
          throw new MicroAppAdapterError('PATH_TRAVERSAL', `${fieldName} escapes configured workspaceRoot`);
        }
      }
    } else {
      candidate = path.resolve(canonicalRoot, rawPath);
    }
    const rel = path.relative(canonicalRoot, candidate);
    if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new MicroAppAdapterError('PATH_TRAVERSAL', `${fieldName} escapes configured workspaceRoot`);
    }
    const parts = rel.split(path.sep);
    let cur = canonicalRoot;
    for (const part of parts) {
      cur = path.join(cur, part);
      let st;
      try {
        st = fs.lstatSync(cur);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          throw new MicroAppAdapterError('NOT_FOUND', `File not found: ${path.basename(rawPath)}`);
        }
        throw err;
      }
      if (st.isSymbolicLink()) {
        throw new MicroAppAdapterError('PATH_TRAVERSAL', `Symlinks are not permitted in ${fieldName}`);
      }
    }
    resolved = cur;
  } else {
    resolved = path.resolve(rawPath);
  }

  let finalStat;
  try {
    finalStat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new MicroAppAdapterError('NOT_FOUND', `File not found: ${path.basename(rawPath)}`);
    }
    throw err;
  }
  if (finalStat.isSymbolicLink()) {
    throw new MicroAppAdapterError('PATH_TRAVERSAL', `Symlinks are not permitted in ${fieldName}`);
  }
  if (!finalStat.isFile()) {
    throw new MicroAppAdapterError('NOT_FOUND', `Input file not found: ${path.basename(rawPath)}`);
  }
  if (finalStat.size > MAX_INPUT_BYTES) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', `${fieldName} exceeds 16 MiB size limit`);
  }
  return resolved;
}

function readBoundedTextFile(rawPath, fieldName, ctx) {
  const resolved = resolveWorkspaceFile(rawPath, fieldName, ctx);
  const openFlags =
    (fs.constants?.O_RDONLY ?? 0) |
    (fs.constants?.O_NOFOLLOW ?? 0) |
    (fs.constants?.O_NONBLOCK ?? 0);
  const fd = fs.openSync(resolved, openFlags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `${fieldName} must be a regular file`);
    }
    if (st.size > MAX_INPUT_BYTES) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `${fieldName} exceeds 16 MiB size limit`);
    }
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const readBytes = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (readBytes === 0) break;
      offset += readBytes;
    }
    return { resolved, text: buf.subarray(0, offset).toString('utf8') };
  } finally {
    fs.closeSync(fd);
  }
}

function parseStrictNumber(rawCell) {
  if (typeof rawCell !== 'string') return null;
  const trimmed = rawCell.trim();
  if (!trimmed || !STRICT_NUM_RE.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isFinite(num) ? num : null;
}

function parseCsvRow(line) {
  const cols = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"' && cur === '') {
      inQuotes = true;
    } else if (ch === ',') {
      cols.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (inQuotes) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'Unterminated quoted CSV field');
  }
  cols.push(cur);
  return cols;
}

function parseSeries(resolvedPath, rawText) {
  if (resolvedPath.toLowerCase().endsWith('.csv')) {
    const rawLines = rawText.split(/\r?\n/);
    const nonEmptyRows = [];
    for (let i = 0; i < rawLines.length; i += 1) {
      if (rawLines[i].trim().length > 0) {
        nonEmptyRows.push({ lineNo: i + 1, line: rawLines[i] });
      }
    }
    const points = [];
    for (let rowIdx = 0; rowIdx < nonEmptyRows.length; rowIdx += 1) {
      const { lineNo, line } = nonEmptyRows[rowIdx];
      const cols = parseCsvRow(line);
      if (cols.length !== 2) {
        throw new MicroAppAdapterError(
          'INVALID_ARGUMENT',
          `CSV line ${lineNo} must contain exactly 2 columns, found ${cols.length}`,
        );
      }
      const c0 = cols[0].trim();
      const c1 = cols[1].trim();
      const x = parseStrictNumber(c0);
      const y = parseStrictNumber(c1);
      if (rowIdx === 0 && c0.length > 0 && c1.length > 0 && x === null && y === null) {
        continue;
      }
      if (x === null || y === null) {
        throw new MicroAppAdapterError('INVALID_ARGUMENT', `Invalid numeric value on CSV line ${lineNo}`);
      }
      points.push({ x, y });
    }
    return points;
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', `Invalid JSON input: ${err.message}`);
  }
  if (!isPlainObject(parsed) || !Array.isArray(parsed.series)) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'JSON input must contain a "series" array');
  }
  const points = [];
  for (let i = 0; i < parsed.series.length; i += 1) {
    const item = parsed.series[i];
    if (
      !isPlainObject(item) ||
      typeof item.x !== 'number' ||
      typeof item.y !== 'number' ||
      !Number.isFinite(item.x) ||
      !Number.isFinite(item.y)
    ) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', `Non-finite or non-numeric series entry at index ${i}`);
    }
    points.push({ x: item.x, y: item.y });
  }
  return points;
}

function validateConfirmedDesignRef(designRefPath, ctx) {
  const { text } = readBoundedTextFile(designRefPath, 'designRef', ctx);
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', `Invalid JSON in designRef: ${err.message}`);
  }
  if (!isPlainObject(doc) || doc.schemaVersion !== 'design.v1' || doc.source !== 'user_confirmed') {
    throw new MicroAppAdapterError(
      'UNCONFIRMED_DESIGN',
      'designRef must reference a design.v1 document with source === "user_confirmed"',
    );
  }
  if (typeof doc.experimentalUnit !== 'string' || !doc.experimentalUnit.trim()) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'design.v1 requires non-empty experimentalUnit');
  }
  if (doc.unitVsCondition !== 'nested' && doc.unitVsCondition !== 'crossed') {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'design.v1 unitVsCondition must be nested or crossed');
  }
  if (!Array.isArray(doc.samples) || doc.samples.length === 0) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'design.v1 requires a non-empty samples array');
  }
  const seenUnits = new Map();
  for (const s of doc.samples) {
    if (
      !isPlainObject(s) ||
      typeof s.sampleId !== 'string' || !s.sampleId.trim() ||
      typeof s.unitId !== 'string' || !s.unitId.trim() ||
      typeof s.condition !== 'string' || !s.condition.trim()
    ) {
      throw new MicroAppAdapterError('INVALID_ARGUMENT', 'design.v1 samples require sampleId, unitId, and condition');
    }
    if (s.role !== 'excluded' && !s.exclusionReason && doc.unitVsCondition === 'nested') {
      const prev = seenUnits.get(s.unitId);
      if (prev !== undefined && prev !== s.condition) {
        throw new MicroAppAdapterError('DESIGN_CROSSED_CONFLICT', 'Nested unit appears in multiple conditions');
      }
      seenUnits.set(s.unitId, s.condition);
    }
  }
}

function summarizeSeries(points) {
  const round6 = (v) => {
    if (v === null || !Number.isFinite(v)) return null;
    const scaled = v * 1e6;
    return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : v;
  };
  const n = points.length;
  if (n === 0) {
    return { n_points: 0, mean_y: null, sd_y: null, cv_percent: null };
  }
  if (n === 1) {
    return { n_points: 1, mean_y: round6(points[0].y), sd_y: null, cv_percent: null };
  }
  // Overflow-safe scaled mean & sample SD (handles extreme magnitudes like 1e200 without Infinity).
  const maxAbs = points.reduce((m, pt) => Math.max(m, Math.abs(pt.y)), 0);
  if (maxAbs === 0) {
    return { n_points: n, mean_y: 0, sd_y: 0, cv_percent: null };
  }
  const scaledMean = points.reduce((acc, pt) => acc + pt.y / maxAbs, 0) / n;
  const meanY = scaledMean * maxAbs;
  const scaledSumSq = points.reduce((acc, pt) => {
    const d = pt.y / maxAbs - scaledMean;
    return acc + d * d;
  }, 0);
  const sdY = Math.sqrt(scaledSumSq / (n - 1)) * maxAbs;
  const cvPercent = meanY !== 0 ? (sdY / Math.abs(meanY)) * 100 : null;
  return {
    n_points: n,
    mean_y: round6(meanY),
    sd_y: round6(sdY),
    cv_percent: round6(cvPercent),
  };
}

export async function analyze(args, ctx = {}) {
  if (!isPlainObject(args)) {
    throw new MicroAppAdapterError('INVALID_ARGUMENT', 'Tool arguments must be a JSON object');
  }
  if (Object.hasOwn(args, 'um_per_px') && args.um_per_px !== undefined) {
    if (typeof args.um_per_px !== 'number' || !Number.isFinite(args.um_per_px) || args.um_per_px <= 0) {
      throw new MicroAppAdapterError('CALIBRATION_REFUSED', 'um_per_px must be a finite number > 0');
    }
  }
  validateValueAgainstSchema(args, TOOL_SCHEMAS.analyze, '<root>', true);

  if (args.designRef !== undefined) {
    validateConfirmedDesignRef(args.designRef, ctx);
  }

  const { resolved, text } = readBoundedTextFile(args.inputPath, 'inputPath', ctx);
  const points = parseSeries(resolved, text);
  const metrics = summarizeSeries(points);

  const calibration =
    args.um_per_px !== undefined
      ? { status: 'measured', um_per_px: args.um_per_px }
      : { status: 'refused', um_per_px: null };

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
  if (!Object.hasOwn(tools, name)) {
    throw new MicroAppAdapterError('NOT_FOUND', `Unknown tool: ${name}`);
  }
  const entry = tools[name];
  validateValueAgainstSchema(args, entry.inputSchema, '<root>', true);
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
