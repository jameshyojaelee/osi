import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { EnginePlan } from './engine.ts';
import { invalid } from './errors.ts';
import type { CheckStatus, Quantity } from './quantity.ts';

/** What `shims/js-host.mjs` hands to a tool. */
export interface WorkerContext {
  host: { resolveWorkspacePath(target: string): string };
}

export interface WorkerResult {
  metrics: Record<string, number>;
  /** Numbers only. Names stay in the report file, which keeps the answer inside `summary_only`. */
  rows: Array<Array<number | null>>;
  qc: 'pass' | 'flagged' | 'refused';
}

export function readText(ctx: WorkerContext, target: string): string {
  return readFileSync(ctx.host.resolveWorkspacePath(target), 'utf8');
}

export function readJson(ctx: WorkerContext, target: string): unknown {
  try {
    return JSON.parse(readText(ctx, target));
  } catch (error) {
    if (error instanceof SyntaxError) invalid('The input file is not valid JSON');
    throw error;
  }
}

/** Write below `Stats/`, the folder these apps may write to. An existing file is never replaced by other content. */
export function writeText(ctx: WorkerContext, target: string, content: string): void {
  const clean = path.posix.normalize(target);
  if (!clean.startsWith('Stats/')) invalid('Output goes below Stats/');
  const file = ctx.host.resolveWorkspacePath(clean);
  mkdirSync(path.dirname(file), { recursive: true });
  try {
    writeFileSync(file, content, { flag: 'wx' });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    if (readFileSync(file, 'utf8') !== content) invalid('That output already exists with other content. Choose a new outDir');
  }
}

export function writeJson(ctx: WorkerContext, target: string, value: unknown): void {
  writeText(ctx, target, `${JSON.stringify(value, null, 2)}\n`);
}

/** Write `plan.json` and the files it names. */
export function writePlan(ctx: WorkerContext, outDir: string, plan: EnginePlan, name = 'plan.json'): void {
  for (const file of plan.files) writeText(ctx, file.path, file.content);
  writeJson(ctx, `${outDir}/${name}`, plan);
}

/** `[value, limit]`: a limit has 1 for at least and -1 for at most. A refused value is null. */
export function quantityCells(q: Quantity): [number | null, number] {
  return [q.value, q.status === 'bound' ? (q.boundOp === '>=' ? 1 : -1) : 0];
}

export function countStatus(checks: ReadonlyArray<{ status: CheckStatus }>): number {
  return checks.filter((c) => c.status !== 'pass').length;
}
