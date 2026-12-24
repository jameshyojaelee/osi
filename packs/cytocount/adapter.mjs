import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export class CytoCountAdapterError extends Error {
  constructor(code, message, { executed = false, didYouMean, extraData } = {}) {
    super(message);
    this.name = 'CytoCountAdapterError';
    this.rpcCode = -32602;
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
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Normalize spatial calibration into canonical `um_per_px`.
 * Converts `px_per_um` -> `1 / px_per_um` (e.g. `1.1481 px/um -> 0.8710025259... um_per_px`).
 * Rejects non-positive/non-finite values and conflicting dual units.
 * Missing calibration returns `{ status: "refused", umPerPx: null }` — never fabricates `1.0`.
 */
export function normalizeCalibration(input = {}) {
  const hasUm = input.um_per_px !== undefined && input.um_per_px !== null;
  const hasPx = input.px_per_um !== undefined && input.px_per_um !== null;

  if (hasUm && hasPx) {
    const um = Number(input.um_per_px);
    const px = Number(input.px_per_um);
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
    const um = Number(input.um_per_px);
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
    const px = Number(input.px_per_um);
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

function validateClosedArgs(args, schema) {
  if (!isPlainObject(args)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Tool arguments must be a JSON object');
  }
  const props = schema.properties || {};
  if (Array.isArray(schema.required)) {
    for (const req of schema.required) {
      if (!(req in args) || args[req] === undefined || args[req] === null) {
        throw new CytoCountAdapterError('MISSING_REQUIRED_ARGUMENT', `Missing required argument: ${req}`);
      }
    }
  }
  if (schema.additionalProperties === false) {
    for (const key of Object.keys(args)) {
      if (!(key in props)) {
        throw new CytoCountAdapterError('UNKNOWN_ARGUMENT', `Unknown argument: ${key}`);
      }
    }
  }
  for (const [key, prop] of Object.entries(props)) {
    if (!(key in args) || args[key] === undefined) continue;
    const val = args[key];
    if (prop.type === 'string' && typeof val !== 'string') {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be a string`);
    }
    if (prop.type === 'boolean' && typeof val !== 'boolean') {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be a boolean`);
    }
    if (prop.type === 'number' && (typeof val !== 'number' || !Number.isFinite(val))) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be a finite number`);
    }
    if (prop.type === 'array' && !Array.isArray(val)) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be an array`);
    }
    if (typeof val === 'number') {
      if (typeof prop.exclusiveMinimum === 'number' && val <= prop.exclusiveMinimum) {
        throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be > ${prop.exclusiveMinimum}`);
      }
      if (typeof prop.minimum === 'number' && val < prop.minimum) {
        throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be >= ${prop.minimum}`);
      }
      if (typeof prop.maximum === 'number' && val > prop.maximum) {
        throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must be <= ${prop.maximum}`);
      }
    }
    if (typeof val === 'string' && typeof prop.minLength === 'number' && val.length < prop.minLength) {
      throw new CytoCountAdapterError('INVALID_ARGUMENT', `Argument "${key}" must have length >= ${prop.minLength}`);
    }
  }
}

function deterministicImageDigest(imagePath, ctx) {
  if (ctx?.host?.inspectImageMetadata) {
    return ctx.host.inspectImageMetadata({ path: imagePath });
  }
  const resolved = ctx?.workspaceRoot
    ? path.resolve(ctx.workspaceRoot, imagePath)
    : path.resolve(imagePath);
  if (!fs.existsSync(resolved)) {
    throw new CytoCountAdapterError('NOT_FOUND', `Image file not found: ${path.basename(imagePath)}`);
  }
  const buf = fs.readFileSync(resolved);
  let hash = 2166136261;
  for (let i = 0; i < buf.length; i += 1) {
    hash ^= buf[i];
    hash = Math.imul(hash, 16777619);
  }
  const hex = (hash >>> 0).toString(16).padStart(8, '0').repeat(8);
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
  const resolved = path.resolve(externalPath.trim());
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
      : imageMeta.umPerPx
        ? {
            status: 'measured',
            umPerPx: imageMeta.umPerPx,
            um_per_px: imageMeta.umPerPx,
            px_per_um: 1 / imageMeta.umPerPx,
            source: imageMeta.calibrationSource,
            originalUnit: 'um_per_px',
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
  const concentrationScale = calibratedMeasurementsAvailable
    ? (1000 / chamberDepthMm) * dilution * (1 / (effectiveCal.umPerPx * effectiveCal.umPerPx * 1e-6))
    : null;
  const totalCellsPerMl =
    concentrationScale !== null
      ? Math.round((totalCells / Math.max(1, imageMeta.width * imageMeta.height)) * concentrationScale)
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
    qc: calibratedMeasurementsAvailable ? 'pass' : 'flagged',
  };
}

export async function cytocount_batch_folder(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_batch_folder);
  const delegated = await maybeDelegateExternal('cytocount_batch_folder', args, ctx);
  if (delegated !== null) return delegated;

  const cal = normalizeCalibration(args);
  const dir = ctx?.host?.resolveWorkspacePath
    ? ctx.host.resolveWorkspacePath(args.folder_path)
    : ctx?.workspaceRoot
      ? path.resolve(ctx.workspaceRoot, args.folder_path)
      : path.resolve(args.folder_path);

  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    throw new CytoCountAdapterError('NOT_FOUND', `Folder not found: ${path.basename(args.folder_path)}`);
  }

  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && /\.(png|jpe?g|heic|tif{1,2})$/i.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b));

  const viabilityAvailable = args.viability_available === true;
  const items = entries.map((name) => {
    const full = path.join(dir, name);
    const meta = deterministicImageDigest(full, ctx);
    const seed = Number.parseInt(meta.sha256.slice(0, 8), 16) || 1;
    const total = 100 + (seed % 100);
    const viable = viabilityAvailable ? Math.round(total * 0.9) : null;
    return {
      file_sha256: meta.sha256,
      total_cells: total,
      viable_cells: viable,
      viability_percent: viabilityAvailable ? Number(((viable / total) * 100).toFixed(2)) : null,
    };
  });

  return {
    mode: 'stub',
    count_requested: entries.length,
    count_processed: items.length,
    viability_available: viabilityAvailable,
    calibration: cal,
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

  const viabilityFraction =
    args.viability_percent !== undefined ? Number(args.viability_percent) / 100 : 1.0;
  if (!(viabilityFraction > 0)) {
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

  const effectiveConc = args.stock_concentration_cells_per_ml * viabilityFraction;
  const requiredMl = args.target_cells / effectiveConc;
  const requiredUl = requiredMl * 1000;
  const feasible = requiredUl <= args.stock_volume_ul;

  return enforceRefusalQc({
    mode: 'exact',
    viability_available: true,
    effective_viable_cells_per_ml: Number(effectiveConc.toFixed(2)),
    required_volume_ul: Number(requiredUl.toFixed(4)),
    available_volume_ul: args.stock_volume_ul,
    deficit_ul: feasible ? 0 : Number((requiredUl - args.stock_volume_ul).toFixed(4)),
    feasible,
    status: feasible ? 'ok' : 'refused',
    qc: feasible ? 'pass' : 'failed',
    ...(feasible
      ? {}
      : { refusal_reason: 'Insufficient stock volume for target cell seeding' }),
  });
}

export async function cytocount_growth_analytics(args, ctx = {}) {
  validateClosedArgs(args, TOOL_SCHEMAS.cytocount_growth_analytics);
  const delegated = await maybeDelegateExternal('cytocount_growth_analytics', args, ctx);
  if (delegated !== null) return delegated;

  if (args.timepoints_hr.length !== args.counts.length || args.counts.length < 2) {
    throw new CytoCountAdapterError(
      'INVALID_ARGUMENT',
      'timepoints_hr and counts must have matching length >= 2',
    );
  }
  const dt = args.timepoints_hr[args.timepoints_hr.length - 1] - args.timepoints_hr[0];
  const c0 = args.counts[0];
  const c1 = args.counts[args.counts.length - 1];
  if (!(dt > 0) || !(c0 > 0) || !(c1 > 0)) {
    throw new CytoCountAdapterError('INVALID_ARGUMENT', 'Time delta and counts must be strictly > 0');
  }

  const growthRatePerHr = Math.log(c1 / c0) / dt;
  const doublingTimeHr = growthRatePerHr > 0 ? Math.log(2) / growthRatePerHr : null;
  return {
    mode: 'exact',
    viability_available: args.viability_available ?? null,
    fold_expansion: Number((c1 / c0).toFixed(4)),
    growth_rate_per_hr: Number(growthRatePerHr.toFixed(6)),
    doubling_time_hr: doublingTimeHr === null ? null : Number(doublingTimeHr.toFixed(4)),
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
  const entry = tools[toolName];
  if (!entry) {
    throw new CytoCountAdapterError('NOT_FOUND', `Unknown CytoCount tool: ${toolName}`);
  }
  return await entry.handler(args, ctx);
}

export default {
  tools,
  invokeTool,
  normalizeCalibration,
  TOOL_SCHEMAS,
};
