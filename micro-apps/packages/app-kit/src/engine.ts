import { canonicalJson } from '@openscienceinfra/plate-kit';
import { AppError, invalid } from './errors.ts';
import { sha256Hex } from './hash.ts';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** One call to a capability that a studio pack really ships, for example `sigcurve.fit_curve`. */
export interface EngineStep {
  id: string;
  capability: string;
  args: Record<string, unknown>;
  /** Arguments taken from an earlier result: argument name to `<step id>.<path>`. */
  bind?: Record<string, string>;
}

/**
 * Everything an engine needs to do the calculation for a micro-app. The steps share one engine session, because
 * SigCurve and Pixelogy keep imported data in memory between calls.
 */
export interface EnginePlan {
  schemaVersion: 'osi-engine-plan.v1';
  app: string;
  engine: string;
  session: 'one_engine_session';
  files: Array<{ path: string; mediaType: string; content: string }>;
  steps: EngineStep[];
}

export interface EngineResults {
  schemaVersion: 'osi-engine-results.v1';
  planSha256: string;
  engine: { app: string; version: string | null; via: string };
  results: Record<string, unknown>;
}

export interface EnginePort {
  /** Shown next to the results, so a reader knows what did the calculation. */
  readonly engine: EngineResults['engine'];
  writeFile(path: string, content: string): Promise<void>;
  call(capability: string, args: Record<string, unknown>): Promise<unknown>;
}

export function planSha256(plan: EnginePlan): string {
  return sha256Hex(canonicalJson(plan));
}

export function readPath(value: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>((at, key) => {
    if (FORBIDDEN_KEYS.has(key)) invalid(`Forbidden property key "${key}" in result path`);
    if (typeof at !== 'object' || at === null || !Object.hasOwn(at, key)) {
      throw new AppError('COUNT_MISMATCH', `The engine result has no ${path}`);
    }
    return (at as Record<string, unknown>)[key];
  }, value);
}

/** Run a plan in order. The first failure stops it, so no later step works on missing data. */
export async function runPlan(plan: EnginePlan, port: EnginePort): Promise<EngineResults> {
  if (port.engine.app !== plan.engine) invalid(`This plan needs ${plan.engine}, not ${port.engine.app}`);
  for (const file of plan.files) await port.writeFile(file.path, file.content);
  const results: Record<string, unknown> = {};
  for (const step of plan.steps) {
    if (FORBIDDEN_KEYS.has(step.id)) invalid(`Forbidden step id "${step.id}"`);
    const args: Record<string, unknown> = { ...step.args };
    for (const [name, from] of Object.entries(step.bind ?? {})) {
      if (FORBIDDEN_KEYS.has(name)) invalid(`Forbidden bind argument key "${name}"`);
      Object.defineProperty(args, name, {
        value: readPath(results, from),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    Object.defineProperty(results, step.id, {
      value: await port.call(step.capability, args),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return { schemaVersion: 'osi-engine-results.v1', planSha256: planSha256(plan), engine: port.engine, results };
}

/** Results are only used with the plan they were made for. */
export function resultsFor(plan: EnginePlan, input: unknown): EngineResults {
  const r = input as Partial<EngineResults> | null;
  if (
    typeof r !== 'object' ||
    r === null ||
    Array.isArray(r) ||
    r.schemaVersion !== 'osi-engine-results.v1' ||
    typeof r.results !== 'object' ||
    r.results === null ||
    Array.isArray(r.results)
  ) {
    invalid('This is not an osi-engine-results.v1 file');
  }
  if (r.planSha256 !== planSha256(plan)) {
    throw new AppError('COUNT_MISMATCH', 'These results belong to a different plan. Run the current plan again');
  }
  if (r.engine?.app !== plan.engine) invalid(`These results come from ${r.engine?.app}, not ${plan.engine}`);
  for (const step of plan.steps) {
    if (!Object.hasOwn(r.results, step.id)) throw new AppError('COUNT_MISMATCH', `The result of step ${step.id} is missing`);
  }
  return r as EngineResults;
}

/** The engine's own answer, or an error when it has another shape than the shipped version returns. */
export function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AppError('COUNT_MISMATCH', `${what} is missing from the engine result`);
  }
  return value as Record<string, unknown>;
}

export function list(value: unknown, what: string, length?: number): unknown[] {
  if (!Array.isArray(value)) throw new AppError('COUNT_MISMATCH', `${what} is missing from the engine result`);
  if (length !== undefined && value.length !== length) {
    throw new AppError('COUNT_MISMATCH', `${what}: expected ${length} entries, got ${value.length}`);
  }
  return value;
}

export function finiteOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}
