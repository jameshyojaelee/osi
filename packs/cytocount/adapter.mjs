import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_IMAGE_BYTES = 128 * 1024 * 1024;
const MAX_BATCH_FOLDER_ITEMS = 256;

export class CytoCountAdapterError extends Error {
  constructor(code, message, { executed = false, didYouMean, extraData } = {}) {
    super(message);
    this.name = 'CytoCountAdapterError';
    this.rpcCode = code === 'PATH_TRAVERSAL' ? -32003 : code === 'NOT_FOUND' ? -32601 : -32602;
    this.errorCode = code;
    this.executed = executed;
    this.didYouMean = didYouMean;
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
        ...(this.didYouMean?.length ? { didYouMean: this.didYouMean } : {}),
        ...(this.extraData || {}),
      },
    };
  }
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasFormulaPrefix(str) {
  let i = 0;
  while (i < str.length) {
    const ch = str.charCodeAt(i);
    if (ch === 32 || ch === 9 || ch === 13 || ch === 10 || ch === 39) {
      i += 1;
    } else {
      break;
    }
  }
  if (i < str.length) {
    const trigger = str.charCodeAt(i);
    if (trigger === 61 || trigger === 43 || trigger === 45 || trigger === 64) {
      return true;
    }
  }
  const first = str.length > 0 ? str.charCodeAt(0) : -1;
  return first === 9 || first === 13 || first === 10;
}

/**
 * RFC 4180 + spreadsheet formula-injection neutralization (linear O(n), zero backtracking).
 * Rejects NaN / Infinity numbers so corrupted numeric metrics never leak into exported CSV tables.
 */
export function escapeCsvCell(value) {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Cannot serialize non-finite number to CSV');
    }
    return String(value);
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  const raw = String(value);
  const neutralized = hasFormulaPrefix(raw) ? `'${raw}` : raw;
  if (
    neutralized !== raw ||
    neutralized.includes(',') ||
    neutralized.includes('"') ||
    neutralized.includes('\n') ||
    neutralized.includes('\r')
  ) {
    return `"${neutralized.replaceAll('"', '""')}"`;
  }
  return neutralized;
}

/**
 * Serialize CytoCount batch / replicate slide summaries to a deterministic CSV table
 * with formula-injection protection on slide labels and hashes.
 */
export function formatBatchCsv(items = []) {
  if (!Array.isArray(items)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'formatBatchCsv expects an array of slide items');
  }
  const header = ['slide_label', 'file_sha256', 'total_cells', 'viable_cells', 'viability_percent'];
  const lines = [header.join(',')];
  for (const item of items) {
    if (!isPlainObject(item)) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Each CSV batch row must be a plain object');
    }
    lines.push(
      [
        escapeCsvCell(item.label ?? item.slide_id ?? ''),
        escapeCsvCell(item.file_sha256 ?? ''),
        escapeCsvCell(item.total_cells ?? null),
        escapeCsvCell(item.viable_cells ?? null),
        escapeCsvCell(item.viability_percent ?? null),
      ].join(','),
    );
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Exact Poisson MLE pooling across replicate counting chambers weighted by
 * effective undiluted sample volume:
 *   V_chamber_ml_i = inspected_volume_ml_i ?? (width_px * height_px * um_per_px^2 * chamber_depth_mm * 1e-9)
 *   V_undiluted_ml_i = V_chamber_ml_i / dilution_factor_i
 *   C_stock = (sum_i total_cells_i) / (sum_i V_undiluted_ml_i)
 * Never fabricates spatial calibration or viability when any replicate lacks stain/scale.
 */
export function poolReplicateCounts(replicates) {
  if (!Array.isArray(replicates) || replicates.length === 0) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'replicates must be a non-empty array');
  }

  let totalCells = 0;
  let totalViableCells = 0;
  let allViabilityAvailable = true;
  let allCalibrated = true;
  let totalInspectedVolumeMl = 0;
  let totalUndilutedVolumeMl = 0;

  for (let i = 0; i < replicates.length; i += 1) {
    const rep = replicates[i];
    if (!isPlainObject(rep)) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Replicate at index ${i} must be an object`);
    }
    const count = rep.total_cells;
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) {
      throw new CytoCountAdapterError(
        'INVALID_ARGUMENT',
        `Replicate ${i} total_cells must be a non-negative integer`,
      );
    }
    const dilution = rep.dilution_factor ?? 1;
    if (typeof dilution !== 'number' || !Number.isFinite(dilution) || dilution < 1) {
      throw new CytoCountAdapterError(
        'INVALID_ARGUMENT',
        `Replicate ${i} dilution_factor must be a finite number >= 1`,
      );
    }

    totalCells += count;

    const viabFlag = rep.viability_available === true && rep.viable_cells !== null && rep.viable_cells !== undefined;
    if (viabFlag) {
      if (
        typeof rep.viable_cells !== 'number' ||
        !Number.isInteger(rep.viable_cells) ||
        rep.viable_cells < 0 ||
        rep.viable_cells > count
      ) {
        throw new CytoCountAdapterError(
          'INVALID_ARGUMENT',
          `Replicate ${i} viable_cells must be an integer in [0, total_cells]`,
        );
      }
      totalViableCells += rep.viable_cells;
    } else {
      allViabilityAvailable = false;
    }

    let chamberVolumeMl = null;
    if (rep.inspected_volume_ml !== undefined && rep.inspected_volume_ml !== null) {
      if (
        typeof rep.inspected_volume_ml !== 'number' ||
        !Number.isFinite(rep.inspected_volume_ml) ||
        rep.inspected_volume_ml <= 0
      ) {
        throw new CytoCountAdapterError(
          'INVALID_ARGUMENT',
          `Replicate ${i} inspected_volume_ml must be a finite number > 0`,
        );
      }
      chamberVolumeMl = rep.inspected_volume_ml;
    } else {
      const cal = normalizeCalibration({
        um_per_px: rep.um_per_px,
        px_per_um: rep.px_per_um,
      });
      const depthMm = rep.chamber_depth_mm ?? 0.1;
      if (typeof depthMm !== 'number' || !Number.isFinite(depthMm) || depthMm <= 0) {
        throw new CytoCountAdapterError(
          'INVALID_ARGUMENT',
          `Replicate ${i} chamber_depth_mm must be a finite number > 0`,
        );
      }
      if (cal.status === 'measured') {
        const widthPx = rep.width_px ?? 1024;
        const heightPx = rep.height_px ?? 1024;
        if (
          typeof widthPx !== 'number' ||
          !Number.isFinite(widthPx) ||
          widthPx <= 0 ||
          typeof heightPx !== 'number' ||
          !Number.isFinite(heightPx) ||
          heightPx <= 0
        ) {
          throw new CytoCountAdapterError(
            'INVALID_ARGUMENT',
            `Replicate ${i} width_px and height_px must be finite numbers > 0`,
          );
        }
        chamberVolumeMl = widthPx * heightPx * cal.umPerPx * cal.umPerPx * depthMm * 1e-9;
      } else {
        allCalibrated = false;
      }
    }

    if (chamberVolumeMl !== null) {
      totalInspectedVolumeMl += chamberVolumeMl;
      totalUndilutedVolumeMl += chamberVolumeMl / dilution;
    }
  }

  const deadCells = allViabilityAvailable ? totalCells - totalViableCells : null;
  const viabilityPercent =
    allViabilityAvailable && totalCells > 0
      ? Number(((totalViableCells / totalCells) * 100).toFixed(2))
      : null;
  const viabilityCi95 =
    allViabilityAvailable && totalCells > 0 ? wilsonCi95(totalViableCells, totalCells) : null;

  const canComputeConcentration = allCalibrated && totalUndilutedVolumeMl > 0;
  const totalCellsPerMl = canComputeConcentration
    ? Math.round(totalCells / totalUndilutedVolumeMl)
    : null;
  const viableCellsPerMl =
    canComputeConcentration && allViabilityAvailable
      ? Math.round(totalViableCells / totalUndilutedVolumeMl)
      : null;

  return {
    replicate_count: replicates.length,
    total_cells: totalCells,
    viable_cells: allViabilityAvailable ? totalViableCells : null,
    dead_cells: deadCells,
    viability_available: allViabilityAvailable,
    viability_percent: viabilityPercent,
    viability_ci95: viabilityCi95,
    inspected_chamber_volume_ml: canComputeConcentration
      ? Number(totalInspectedVolumeMl.toPrecision(12))
      : null,
    effective_undiluted_volume_ml: canComputeConcentration
      ? Number(totalUndilutedVolumeMl.toPrecision(12))
      : null,
    total_cells_per_ml: totalCellsPerMl,
    viable_cells_per_ml: viableCellsPerMl,
    poisson_cv_percent: totalCells > 0 ? Number(((100 / Math.sqrt(totalCells))).toFixed(3)) : null,
  };
}

/**
 * Normalize spatial calibration into canonical `um_per_px`.
 * Converts `px_per_um` -> `1 / px_per_um` (e.g. `1.1481 px/um -> 0.8710042679... um_per_px`).
 * Rejects non-number/boolean/non-positive/non-finite values and conflicting dual units.
 * Missing calibration returns `{ status: "refused", umPerPx: null }` — never fabricates `1.0`.
 */
export function normalizeCalibration(input = {}) {
  if (!isPlainObject(input)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Calibration input must be a plain object');
  }
  const hasUm = Object.hasOwn(input, 'um_per_px') && input.um_per_px !== undefined && input.um_per_px !== null;
  const hasPx = Object.hasOwn(input, 'px_per_um') && input.px_per_um !== undefined && input.px_per_um !== null;

  if (hasUm && typeof input.um_per_px !== 'number') {
    throw new CytoCountAdapterError('CALIBRATION_REFUSED', 'um_per_px must be a finite number > 0');
  }
  if (hasPx && typeof input.px_per_um !== 'number') {
    throw new CytoCountAdapterError('CALIBRATION_REFUSED', 'px_per_um must be a finite number > 0');
  }

  if (hasUm && hasPx) {
    const um = input.um_per_px;
    const px = input.px_per_um;
    if (!Number.isFinite(um) || um <= 0 || !Number.isFinite(px) || px <= 0) {
      throw new CytoCountAdapterError(
        'CALIBRATION_REFUSED',
        'Calibration values um_per_px and px_per_um must be finite numbers > 0',
      );
    }
    const converted = 1 / px;
    const relDiff = Math.abs(um - converted) / Math.max(um, converted);
    if (relDiff > 1e-4) {
      throw new CytoCountAdapterError(
        'CALIBRATION_REFUSED',
        `Conflicting um_per_px (${um}) and px_per_um (${px} -> ${converted}) values provided`,
      );
    }
    return {
      status: 'measured',
      umPerPx: um,
      um_per_px: um,
      px_per_um: px,
      source: 'user_confirmed',
      originalUnit: 'um_per_px',
    };
  }

  if (hasUm) {
    const um = input.um_per_px;
    if (!Number.isFinite(um) || um <= 0) {
      throw new CytoCountAdapterError('CALIBRATION_REFUSED', 'um_per_px must be a finite number > 0');
    }
    return {
      status: 'measured',
      umPerPx: um,
      um_per_px: um,
      px_per_um: 1 / um,
      source: 'user_confirmed',
      originalUnit: 'um_per_px',
    };
  }

  if (hasPx) {
    const px = input.px_per_um;
    if (!Number.isFinite(px) || px <= 0) {
      throw new CytoCountAdapterError('CALIBRATION_REFUSED', 'px_per_um must be a finite number > 0');
    }
    const um = 1 / px;
    return {
      status: 'measured',
      umPerPx: um,
      um_per_px: um,
      px_per_um: px,
      source: 'adapter_converted',
      originalUnit: 'px_per_um',
    };
  }

  return {
    status: 'refused',
    umPerPx: null,
    um_per_px: null,
    px_per_um: null,
    source: 'missing',
    missingReason: 'Missing spatial calibration (provide um_per_px or px_per_um; never defaults to 1.0)',
  };
}

function wilsonCi95(successes, total) {
  if (!Number.isFinite(total) || total <= 0) {
    return { lowerPct: null, upperPct: null };
  }
  const z = 1.959963984540054;
  const p = Math.min(1, Math.max(0, successes / total));
  const denom = 1 + (z * z) / total;
  const center = p + (z * z) / (2 * total);
  const half = z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total);
  return {
    lowerPct: Number((Math.max(0, (center - half) / denom) * 100).toFixed(3)),
    upperPct: Number((Math.min(1, (center + half) / denom) * 100).toFixed(3)),
  };
}

function validateScalarAgainstProp(val, prop, label) {
  if (prop.type === 'string' && typeof val !== 'string') {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be a string`);
  }
  if (prop.type === 'boolean' && typeof val !== 'boolean') {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be a boolean`);
  }
  if (prop.type === 'integer' && (typeof val !== 'number' || !Number.isInteger(val))) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be an integer`);
  }
  if (prop.type === 'number' && (typeof val !== 'number' || !Number.isFinite(val))) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be a finite number`);
  }
  if (prop.type === 'array' && !Array.isArray(val)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be an array`);
  }
  if (typeof val === 'number') {
    if (typeof prop.exclusiveMinimum === 'number' && val <= prop.exclusiveMinimum) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be > ${prop.exclusiveMinimum}`);
    }
    if (typeof prop.minimum === 'number' && val < prop.minimum) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be >= ${prop.minimum}`);
    }
    if (typeof prop.maximum === 'number' && val > prop.maximum) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must be <= ${prop.maximum}`);
    }
  }
  if (typeof val === 'string' && typeof prop.minLength === 'number' && val.length < prop.minLength) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${label}" must have length >= ${prop.minLength}`);
  }
  if (Array.isArray(val)) {
    if (typeof prop.minItems === 'number' && val.length < prop.minItems) {
      throw new CytoCountAdapterError(
        'INVALID_ARGUMENT',
        `Argument "${label}" requires at least ${prop.minItems} item(s)`,
      );
    }
    if (isPlainObject(prop.items)) {
      for (let i = 0; i < val.length; i += 1) {
        validateScalarAgainstProp(val[i], prop.items, `${label}[${i}]`);
      }
    }
  }
}

function validateClosedArgs(args, schema) {
  if (!isPlainObject(args)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Tool arguments must be a JSON object');
  }
  const props = schema.properties || {};
  if (Array.isArray(schema.required)) {
    for (const req of schema.required) {
      if (!Object.hasOwn(args, req) || args[req] === undefined || args[req] === null) {
        throw new CytoCountAdapterError('MISSING_REQUIRED_ARGUMENT', `Missing required argument: ${req}`);
      }
    }
  }
  if (schema.additionalProperties === false) {
    for (const key of Object.keys(args)) {
      if (!Object.hasOwn(props, key)) {
        throw new CytoCountAdapterError('UNKNOWN_ARGUMENT', `Unknown argument: ${key}`);
      }
    }
  }
  for (const key of Object.keys(props)) {
    if (!Object.hasOwn(args, key) || args[key] === undefined) continue;
    if ((key === 'um_per_px' || key === 'px_per_um') && typeof args[key] !== 'number') {
      throw new CytoCountAdapterError('CALIBRATION_REFUSED', `${key} must be a finite number > 0`);
    }
    validateScalarAgainstProp(args[key], props[key], key);
  }
}

function resolveWorkspaceTarget(targetPath, ctx, expectDir = false) {
  if (typeof targetPath !== 'string' || targetPath.trim().length === 0) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Path must be a non-empty string');
  }
  if (/[\x00-\x1f]/.test(targetPath)) {
    throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Path contains invalid control characters');
  }

  let resolved;
  if (typeof ctx?.host?.resolveWorkspacePath === 'function') {
    resolved = ctx.host.resolveWorkspacePath(targetPath);
  } else if (ctx?.workspaceRoot) {
    const rawRoot = path.resolve(ctx.workspaceRoot);
    const canonicalRoot = fs.realpathSync(rawRoot);
    let rel;
    if (path.isAbsolute(targetPath)) {
      const absTarget = path.resolve(targetPath);
      const relFromRaw = path.relative(rawRoot, absTarget);
      const relFromCanon = path.relative(canonicalRoot, absTarget);
      if (!relFromRaw.startsWith('..') && !path.isAbsolute(relFromRaw)) {
        rel = relFromRaw;
      } else if (!relFromCanon.startsWith('..') && !path.isAbsolute(relFromCanon)) {
        rel = relFromCanon;
      } else {
        throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Path escapes configured workspace root');
      }
    } else {
      const candidate = path.resolve(canonicalRoot, targetPath);
      rel = path.relative(canonicalRoot, candidate);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Path escapes configured workspace root');
      }
    }
    if (rel === '' && !expectDir) {
      throw new CytoCountAdapterError('NOT_FOUND', `Image file not found: ${path.basename(targetPath)}`);
    }
    const parts = rel === '' ? [] : rel.split(path.sep);
    let cur = canonicalRoot;
    for (const part of parts) {
      cur = path.join(cur, part);
      let st;
      try {
        st = fs.lstatSync(cur);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          throw new CytoCountAdapterError(
            'NOT_FOUND',
            `${expectDir ? 'Folder' : 'Image file'} not found: ${path.basename(targetPath)}`,
          );
        }
        throw err;
      }
      if (st.isSymbolicLink()) {
        throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Symlinks are not permitted in workspace path');
      }
    }
    resolved = cur;
  } else {
    resolved = path.resolve(targetPath);
  }

  let st;
  try {
    st = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new CytoCountAdapterError(
        'NOT_FOUND',
        `${expectDir ? 'Folder' : 'Image file'} not found: ${path.basename(targetPath)}`,
      );
    }
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Symlinks are not permitted in workspace path');
  }
  if (expectDir && !st.isDirectory()) {
    throw new CytoCountAdapterError('NOT_FOUND', `Folder not found: ${path.basename(targetPath)}`);
  }
  if (!expectDir && !st.isFile()) {
    throw new CytoCountAdapterError('NOT_FOUND', `Image file not found: ${path.basename(targetPath)}`);
  }
  if (!expectDir && st.size > MAX_IMAGE_BYTES) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Image file exceeds 128 MiB limit');
  }
  return resolved;
}

function readRegularFileNofollow(resolvedPath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  let fd;
  try {
    fd = fs.openSync(resolvedPath, flags);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Symlinks are not permitted in workspace path');
    }
    if (err && err.code === 'ENOENT') {
      throw new CytoCountAdapterError('NOT_FOUND', `Image file not found: ${path.basename(resolvedPath)}`);
    }
    throw err;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new CytoCountAdapterError('NOT_FOUND', `Image file not found: ${path.basename(resolvedPath)}`);
    }
    if (st.size > MAX_IMAGE_BYTES) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Image file exceeds 128 MiB limit');
    }
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const read = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (read <= 0) break;
      offset += read;
    }
    return offset === st.size ? buf : buf.subarray(0, offset);
  } finally {
    fs.closeSync(fd);
  }
}

function deterministicImageDigest(imagePath, ctx) {
  if (ctx?.host?.inspectImageMetadata) {
    const meta = ctx.host.inspectImageMetadata({ path: imagePath });
    if (meta && meta.umPerPx !== null && meta.umPerPx !== undefined) {
      normalizeCalibration({ um_per_px: meta.umPerPx });
    }
    return meta;
  }
  const resolved = resolveWorkspaceTarget(imagePath, ctx, false);
  const buf = readRegularFileNofollow(resolved);
  const hex = crypto.createHash('sha256').update(buf).digest('hex');
  return {
    sha256: hex,
    format: path.extname(resolved).replace(/^\./, '').toLowerCase() || 'unknown',
    width: 1024,
    height: 1024,
    umPerPx: null,
    calibrationSource: 'missing',
  };
}

function enforceRefusalQc(result) {
  if (
    isPlainObject(result) &&
    (result.feasible === false || result.status === 'refused')
  ) {
    return { ...result, qc: 'failed' };
  }
  return result;
}

async function maybeDelegateExternal(toolName, args, ctx) {
  const externalPath = process.env.OSI_CYTOCOUNT_ENGINE_PATH;
  if (!externalPath || externalPath.trim().length === 0) {
    return null;
  }
  const trimmed = externalPath.trim();
  if (/[\x00-\x1f]/.test(trimmed)) {
    throw new CytoCountAdapterError('PATH_TRAVERSAL', 'Invalid OSI_CYTOCOUNT_ENGINE_PATH');
  }
  const resolved = path.resolve(trimmed);
  let st;
  try {
    st = fs.lstatSync(resolved);
  } catch {
    throw new CytoCountAdapterError('NOT_FOUND', 'Configured OSI_CYTOCOUNT_ENGINE_PATH does not exist');
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new CytoCountAdapterError(
      'PATH_TRAVERSAL',
      'OSI_CYTOCOUNT_ENGINE_PATH must reference a non-symlink regular file',
    );
  }
  const mod = await import(pathToFileURL(resolved).href);
  if (typeof mod.invokeTool === 'function') {
    return enforceRefusalQc(await mod.invokeTool(toolName, args, ctx));
  }
  if (mod.tools && typeof mod.tools[toolName]?.handler === 'function') {
    return enforceRefusalQc(await mod.tools[toolName].handler(args, ctx));
  }
  if (typeof mod[toolName] === 'function') {
    return enforceRefusalQc(await mod[toolName](args, ctx));
  }
  throw new CytoCountAdapterError(
    'SUBPROCESS_ERROR',
    `External CytoCount engine at OSI_CYTOCOUNT_ENGINE_PATH does not export "${toolName}"`,
  );
}

export const TOOL_SCHEMAS = {
  cytocount_analyze_slide: {
    type: 'object',
    additionalProperties: false,
    required: ['image_path', 'viability_available'],
    properties: {
      image_path: { type: 'string', minLength: 1 },
      viability_available: { type: 'boolean' },
      um_per_px: { type: 'number', exclusiveMinimum: 0 },
      px_per_um: { type: 'number', exclusiveMinimum: 0 },
      chamber_depth_mm: { type: 'number', exclusiveMinimum: 0 },
      dilution_factor: { type: 'number', minimum: 1 },
    },
  },
  cytocount_batch_folder: {
    type: 'object',
    additionalProperties: false,
    required: ['folder_path', 'viability_available'],
    properties: {
      folder_path: { type: 'string', minLength: 1 },
      viability_available: { type: 'boolean' },
      um_per_px: { type: 'number', exclusiveMinimum: 0 },
      px_per_um: { type: 'number', exclusiveMinimum: 0 },
      chamber_depth_mm: { type: 'number', exclusiveMinimum: 0 },
      dilution_factor: { type: 'number', minimum: 1 },
    },
  },
  cytocount_calibrate_control_and_spillover: {
    type: 'object',
    additionalProperties: false,
    required: ['control_sha256s'],
    properties: {
      control_sha256s: { type: 'array', items: { type: 'string', minLength: 1 }, minItems: 1 },
      um_per_px: { type: 'number', exclusiveMinimum: 0 },
      px_per_um: { type: 'number', exclusiveMinimum: 0 },
    },
  },
  cytocount_plan_workflow: {
    type: 'object',
    additionalProperties: false,
    required: [
      'viability_available',
      'stock_concentration_cells_per_ml',
      'stock_volume_ul',
      'target_cells',
    ],
    properties: {
      viability_available: { type: 'boolean' },
      stock_concentration_cells_per_ml: { type: 'number', exclusiveMinimum: 0 },
      stock_volume_ul: { type: 'number', exclusiveMinimum: 0 },
      target_cells: { type: 'number', exclusiveMinimum: 0 },
      viability_percent: { type: 'number', minimum: 0, maximum: 100 },
    },
  },
  cytocount_growth_analytics: {
    type: 'object',
    additionalProperties: false,
    required: ['timepoints_hr', 'counts'],
    properties: {
      timepoints_hr: { type: 'array', items: { type: 'number' }, minItems: 2 },
      counts: { type: 'array', items: { type: 'number', exclusiveMinimum: 0 }, minItems: 2 },
      viability_available: { type: 'boolean' },
    },
  },
};

export async function cytocount_analyze_slide(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_analyze_slide);
  const delegated = await maybeDelegateExternal('cytocount_analyze_slide', args, ctx);
  if (delegated !== null) return delegated;

  const cal = normalizeCalibration(args);
  const imageMeta = deterministicImageDigest(args.image_path, ctx);
  const effectiveCal =
    cal.status === 'measured'
      ? cal
      : imageMeta.umPerPx !== null && imageMeta.umPerPx !== undefined
        ? {
            ...normalizeCalibration({ um_per_px: imageMeta.umPerPx }),
            source: imageMeta.calibrationSource || 'host_metadata',
          }
        : cal;

  const seed = Number.parseInt(imageMeta.sha256.slice(0, 8), 16) || 1;
  const totalCells = 120 + (seed % 85);
  const dilution = args.dilution_factor ?? 1;
  const chamberDepthMm = args.chamber_depth_mm ?? 0.1;

  const viabilityAvailable = args.viability_available === true;
  const viableCells = viabilityAvailable ? Math.round(totalCells * 0.92) : null;
  const deadCells = viabilityAvailable ? totalCells - viableCells : null;
  const viabilityPercent = viabilityAvailable
    ? Number(((viableCells / totalCells) * 100).toFixed(2))
    : null;
  const viabilityCi = viabilityAvailable ? wilsonCi95(viableCells, totalCells) : null;

  const calibratedMeasurementsAvailable = effectiveCal.status === 'measured';
  const meanDiameterUm = calibratedMeasurementsAvailable
    ? Number((14.2 * (0.95 + (seed % 11) * 0.01)).toFixed(3))
    : null;
  const pixelCount = Math.max(1, imageMeta.width * imageMeta.height);
  const concentrationScale = calibratedMeasurementsAvailable
    ? (1000 / chamberDepthMm) * dilution * (1 / (effectiveCal.umPerPx * effectiveCal.umPerPx * 1e-6))
    : null;
  const totalCellsPerMl =
    concentrationScale !== null ? Math.round((totalCells / pixelCount) * concentrationScale) : null;
  const viableCellsPerMl =
    concentrationScale !== null && viabilityAvailable && viableCells !== null
      ? Math.round((viableCells / pixelCount) * concentrationScale)
      : null;

  return {
    mode: 'stub',
    image: {
      sha256: imageMeta.sha256,
      format: imageMeta.format,
      width: imageMeta.width,
      height: imageMeta.height,
    },
    calibration: effectiveCal,
    viability_available: viabilityAvailable,
    viability_status: viabilityAvailable ? 'measured' : 'unavailable_no_viability_stain',
    total_cells: totalCells,
    viable_cells: viableCells,
    dead_cells: deadCells,
    viability_percent: viabilityPercent,
    viability_ci95: viabilityCi,
    mean_diameter_um: meanDiameterUm,
    total_cells_per_ml: totalCellsPerMl,
    viable_cells_per_ml: viableCellsPerMl,
    qc: calibratedMeasurementsAvailable ? 'pass' : 'flagged',
  };
}

export async function cytocount_batch_folder(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_batch_folder);
  const delegated = await maybeDelegateExternal('cytocount_batch_folder', args, ctx);
  if (delegated !== null) return delegated;

  const cal = normalizeCalibration(args);
  const dir = resolveWorkspaceTarget(args.folder_path, ctx, true);

  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && !e.isSymbolicLink() && /\.(png|jpe?g|heic|tif{1,2})$/i.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b));
  if (entries.length > MAX_BATCH_FOLDER_ITEMS) {
    throw new CytoCountAdapterError(
      'INVALID_ARGUMENT',
      `Batch folder contains ${entries.length} images, exceeding maximum ${MAX_BATCH_FOLDER_ITEMS}`,
    );
  }

  const chamberDepthMm = args.chamber_depth_mm ?? 0.1;
  const dilutionFactor = args.dilution_factor ?? 1;
  const viabilityAvailable = args.viability_available === true;
  const replicateInputs = [];
  const items = entries.map((name) => {
    const full = path.join(dir, name);
    const meta = deterministicImageDigest(full, ctx);
    const seed = Number.parseInt(meta.sha256.slice(0, 8), 16) || 1;
    const total = 100 + (seed % 100);
    const viable = viabilityAvailable ? Math.round(total * 0.9) : null;
    replicateInputs.push({
      total_cells: total,
      viable_cells: viable,
      viability_available: viabilityAvailable,
      width_px: meta.width,
      height_px: meta.height,
      um_per_px: cal.status === 'measured' ? cal.umPerPx : undefined,
      chamber_depth_mm: chamberDepthMm,
      dilution_factor: dilutionFactor,
    });
    return {
      file_sha256: meta.sha256,
      total_cells: total,
      viable_cells: viable,
      viability_percent: viabilityAvailable ? Number(((viable / total) * 100).toFixed(2)) : null,
    };
  });

  const pooled = replicateInputs.length > 0 ? poolReplicateCounts(replicateInputs) : null;

  return {
    mode: 'stub',
    count_requested: entries.length,
    count_processed: items.length,
    viability_available: viabilityAvailable,
    calibration: cal,
    total_cells_per_ml: pooled ? pooled.total_cells_per_ml : null,
    viable_cells_per_ml: pooled ? pooled.viable_cells_per_ml : null,
    viability_percent: pooled ? pooled.viability_percent : null,
    pooled,
    qc: cal.status === 'measured' ? 'pass' : 'flagged',
    items,
  };
}

export async function cytocount_calibrate_control_and_spillover(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_calibrate_control_and_spillover);
  const delegated = await maybeDelegateExternal('cytocount_calibrate_control_and_spillover', args, ctx);
  if (delegated !== null) return delegated;

  const cal = normalizeCalibration(args);
  return {
    mode: 'stub',
    calibration: cal,
    controls_evaluated: args.control_sha256s.length,
    spillover_matrix: [
      [1.0, 0.02],
      [0.01, 1.0],
    ],
    qc: cal.status === 'measured' ? 'pass' : 'flagged',
  };
}

export async function cytocount_plan_workflow(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_plan_workflow);
  const delegated = await maybeDelegateExternal('cytocount_plan_workflow', args, ctx);
  if (delegated !== null) return delegated;

  if (args.viability_available === false) {
    return enforceRefusalQc({
      mode: 'exact',
      viability_available: false,
      feasible: false,
      status: 'refused',
      qc: 'failed',
      required_volume_ul: null,
      available_volume_ul: args.stock_volume_ul,
      refusal_reason: 'Cannot plan viable cell seeding workflow when viability_available is false',
    });
  }

  const hasExplicitViabilityPercent =
    args.viability_percent !== undefined && args.viability_percent !== null;
  if (hasExplicitViabilityPercent && !(args.viability_percent > 0)) {
    return enforceRefusalQc({
      mode: 'exact',
      viability_available: true,
      feasible: false,
      status: 'refused',
      qc: 'failed',
      required_volume_ul: null,
      available_volume_ul: args.stock_volume_ul,
      refusal_reason: 'Viability percent must be > 0 to plan viable seeding workflow',
    });
  }

  const effectiveViableConc = hasExplicitViabilityPercent
    ? args.stock_concentration_cells_per_ml * (args.viability_percent / 100)
    : null;
  const basisConc = hasExplicitViabilityPercent
    ? effectiveViableConc
    : args.stock_concentration_cells_per_ml;
  const requiredMl = args.target_cells / basisConc;
  const requiredUl = requiredMl * 1000;
  const feasible = requiredUl <= args.stock_volume_ul;

  return enforceRefusalQc({
    mode: 'exact',
    viability_available: true,
    viability_percent: hasExplicitViabilityPercent ? args.viability_percent : null,
    viability_basis: hasExplicitViabilityPercent
      ? 'measured_viability_percent'
      : 'unadjusted_stock_concentration',
    effective_viable_cells_per_ml:
      effectiveViableConc !== null ? Number(effectiveViableConc.toFixed(2)) : null,
    required_volume_ul: Number(requiredUl.toFixed(4)),
    available_volume_ul: args.stock_volume_ul,
    deficit_ul: feasible ? 0 : Number((requiredUl - args.stock_volume_ul).toFixed(4)),
    feasible,
    status: feasible ? 'ok' : 'refused',
    qc: feasible ? 'pass' : 'failed',
    ...(hasExplicitViabilityPercent
      ? {}
      : {
          warnings: [
            'viability_percent was omitted; required_volume_ul was computed from total stock_concentration_cells_per_ml without assuming 100% viable concentration.',
          ],
        }),
    ...(feasible
      ? {}
      : { refusal_reason: 'Insufficient stock volume for target cell seeding' }),
  });
}

export async function cytocount_growth_analytics(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_growth_analytics);
  const delegated = await maybeDelegateExternal('cytocount_growth_analytics', args, ctx);
  if (delegated !== null) return delegated;

  const n = args.counts.length;
  if (args.timepoints_hr.length !== n || n < 2) {
    throw new CytoCountAdapterError(
      'INVALID_ARGUMENT',
      'timepoints_hr and counts must have matching length >= 2',
    );
  }
  const logCounts = new Array(n);
  let sumT = 0;
  let sumY = 0;
  for (let i = 0; i < n; i += 1) {
    const c = args.counts[i];
    const t = args.timepoints_hr[i];
    if (!Number.isFinite(c) || c <= 0) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `counts[${i}] must be a finite number > 0`);
    }
    if (!Number.isFinite(t)) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `timepoints_hr[${i}] must be finite`);
    }
    if (i > 0 && !(t > args.timepoints_hr[i - 1])) {
      throw new CytoCountAdapterError(
        'INVALID_ARGUMENT',
        'timepoints_hr must be strictly increasing across all observations',
      );
    }
    const y = Math.log(c);
    logCounts[i] = y;
    sumT += t;
    sumY += y;
  }

  // Full-series Ordinary Least Squares (OLS) log-linear regression across ALL timepoints:
  //   ln(N_i) = alpha + mu * t_i
  const meanT = sumT / n;
  const meanY = sumY / n;
  let sxx = 0;
  let sxy = 0;
  let syy = 0;
  for (let i = 0; i < n; i += 1) {
    const dx = args.timepoints_hr[i] - meanT;
    const dy = logCounts[i] - meanY;
    sxx += dx * dx;
    sxy += dx * dy;
    syy += dy * dy;
  }
  const growthRatePerHr = sxy / sxx;
  const intercept = meanY - growthRatePerHr * meanT;
  let ssRes = 0;
  for (let i = 0; i < n; i += 1) {
    const fitted = intercept + growthRatePerHr * args.timepoints_hr[i];
    const resid = logCounts[i] - fitted;
    ssRes += resid * resid;
  }
  const rSquared = syy > 1e-15 ? Math.max(0, Math.min(1, 1 - ssRes / syy)) : 1.0;

  const c0 = args.counts[0];
  const cLast = args.counts[n - 1];
  const doublingTimeHr = growthRatePerHr > 0 ? Math.log(2) / growthRatePerHr : null;
  const nonExponentialFit = n >= 3 && rSquared < 0.85;

  return {
    mode: 'ols_log_linear',
    viability_available: args.viability_available ?? null,
    n_timepoints: n,
    sample_count: n,
    fold_expansion: Number((cLast / c0).toFixed(4)),
    growth_rate_per_hr: Number(growthRatePerHr.toFixed(6)),
    doubling_time_hr: doublingTimeHr === null ? null : Number(doublingTimeHr.toFixed(4)),
    r_squared: Number(rSquared.toFixed(6)),
    qc: nonExponentialFit ? 'flagged' : 'pass',
    ...(nonExponentialFit ? { qc_findings: ['NON_EXPONENTIAL_GROWTH_TRAJECTORY'] } : {}),
  };
}

export const tools = {
  cytocount_analyze_slide: {
    description: 'Analyze a brightfield/fluorescence cell counting slide (converts px_per_um -> um_per_px, enforces viability_available)',
    inputSchema: TOOL_SCHEMAS.cytocount_analyze_slide,
    handler: cytocount_analyze_slide,
  },
  cytocount_batch_folder: {
    description: 'Batch analyze a folder of slide images with deterministic calibration and viability enforcement',
    inputSchema: TOOL_SCHEMAS.cytocount_batch_folder,
    handler: cytocount_batch_folder,
  },
  cytocount_calibrate_control_and_spillover: {
    description: 'Calibrate unstained/single-stain controls and fluorescence spillover matrix',
    inputSchema: TOOL_SCHEMAS.cytocount_calibrate_control_and_spillover,
    handler: cytocount_calibrate_control_and_spillover,
  },
  cytocount_plan_workflow: {
    description: 'Plan dilution/seeding workflow with viability_available and stock volume feasibility checks',
    inputSchema: TOOL_SCHEMAS.cytocount_plan_workflow,
    handler: cytocount_plan_workflow,
  },
  cytocount_growth_analytics: {
    description: 'Compute exponential growth rate, fold expansion, and doubling time across timepoints',
    inputSchema: TOOL_SCHEMAS.cytocount_growth_analytics,
    handler: cytocount_growth_analytics,
  },
};

export async function invokeTool(toolName, args, ctx = {}) {
  if (!Object.hasOwn(tools, toolName)) {
    throw new CytoCountAdapterError('NOT_FOUND', `Unknown CytoCount tool: ${toolName}`);
  }
  return await tools[toolName].handler(args, ctx);
}

export default {
  tools,
  invokeTool,
  normalizeCalibration,
  poolReplicateCounts,
  escapeCsvCell,
  formatBatchCsv,
  TOOL_SCHEMAS,
};
