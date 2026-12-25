import { closeSync, constants, lstatSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs';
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

export interface ManifestLike {
  capabilities?: ReadonlyArray<{
    tool: string;
    description?: string;
    inputSchema?: unknown;
  }>;
}

/**
 * Attach each capability's closed JSON Schema (`inputSchema`) and `description` from `osi-app.json`
 * directly onto the exported worker handler functions so `shims/js-host.mjs` enforces runtime schema validation
 * while preserving direct TypeScript function callability (`tools.my_tool(args, ctx)`).
 */
export function withManifestSchemas<T extends Record<string, (...args: never[]) => unknown>>(
  manifest: ManifestLike,
  handlers: T,
): T {
  const byTool = new Map((manifest.capabilities ?? []).map((c) => [c.tool, c]));
  for (const [toolName, fn] of Object.entries(handlers)) {
    const cap = byTool.get(toolName);
    if (!cap || !cap.inputSchema) {
      throw new Error(`Missing capability inputSchema in osi-app.json for worker tool "${toolName}"`);
    }
    Object.assign(fn, {
      description: cap.description ?? '',
      inputSchema: cap.inputSchema,
    });
  }
  return handlers;
}

function validateRelativeTarget(target: string, requireStatsPrefix: boolean): string {
  if (typeof target !== 'string' || target.trim().length === 0) {
    invalid('Path must be a non-empty relative path');
  }
  if (target.includes('\\') || /[\u0000-\u001f\u007f]/.test(target)) {
    invalid('Path may not contain backslashes or control characters');
  }
  if (target.startsWith('/') || /^[A-Za-z]:/.test(target)) {
    invalid('Path must be relative to the workspace');
  }
  const rawSegments = target.split('/');
  if (rawSegments.some((s) => s === '..')) {
    invalid('Path may not contain .. traversal segments');
  }
  const clean = path.posix.normalize(target);
  if (clean === '.' || clean.startsWith('../') || clean.startsWith('/')) {
    invalid('Path escapes allowed directory');
  }
  if (requireStatsPrefix && (!clean.startsWith('Stats/') || clean === 'Stats/' || clean === 'Stats')) {
    invalid('Output goes below Stats/');
  }
  return clean;
}

function assertNoSymlinkAncestors(ctx: WorkerContext, cleanRel: string): string {
  const rootDir = path.resolve(ctx.host.resolveWorkspacePath('.'));
  let cur = rootDir;
  const parts = cleanRel.split('/');
  for (let i = 0; i < parts.length; i += 1) {
    cur = path.join(cur, parts[i]!);
    try {
      const st = lstatSync(cur);
      if (st.isSymbolicLink()) {
        invalid(`Refusing symlink in workspace path "${cleanRel}"`);
      }
      if (i < parts.length - 1 && !st.isDirectory()) {
        invalid(`Ancestor "${parts.slice(0, i + 1).join('/')}" is not a directory`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        continue;
      }
      throw err;
    }
  }
  return ctx.host.resolveWorkspacePath(cleanRel);
}

function readRegularFileNoFollow(filePath: string): string {
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    invalid('Refusing to read a symlink or non-regular file');
  }
  const noFollow = constants.O_NOFOLLOW ?? 0;
  const fd = openSync(filePath, constants.O_RDONLY | noFollow);
  try {
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

export function readText(ctx: WorkerContext, target: string): string {
  const clean = validateRelativeTarget(target, false);
  const resolved = assertNoSymlinkAncestors(ctx, clean);
  return readRegularFileNoFollow(resolved);
}

export function readJson(ctx: WorkerContext, target: string): unknown {
  try {
    return JSON.parse(readText(ctx, target));
  } catch (error) {
    if (error instanceof SyntaxError) invalid('The input file is not valid JSON');
    throw error;
  }
}

/** Write below `Stats/`, the folder these apps may write to. Symlinks (live or dangling) are never followed and existing content is immutable. */
export function writeText(ctx: WorkerContext, target: string, content: string): void {
  const clean = validateRelativeTarget(target, true);
  const preResolved = assertNoSymlinkAncestors(ctx, clean);
  const parent = path.dirname(preResolved);
  mkdirSync(parent, { recursive: true });
  const file = assertNoSymlinkAncestors(ctx, clean);
  try {
    const existing = lstatSync(file);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      invalid('Refusing to overwrite a symlink or non-regular file');
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }

  const noFollow = constants.O_NOFOLLOW ?? 0;
  try {
    const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | noFollow, 0o600);
    try {
      writeFileSync(fd, content, 'utf8');
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    if (readRegularFileNoFollow(file) !== content) {
      invalid('That output already exists with other content. Choose a new outDir');
    }
  }
}

export function writeJson(ctx: WorkerContext, target: string, value: unknown): void {
  writeText(ctx, target, `${JSON.stringify(value, null, 2)}\n`);
}

/** Write `plan.json` and the files it names, verifying every path stays strictly under `Stats/`. */
export function writePlan(ctx: WorkerContext, outDir: string, plan: EnginePlan, name = 'plan.json'): void {
  const planTarget = validateRelativeTarget(`${outDir}/${name}`, true);
  for (const file of plan.files) {
    validateRelativeTarget(file.path, true);
  }
  for (const file of plan.files) {
    writeText(ctx, file.path, file.content);
  }
  writeJson(ctx, planTarget, plan);
}

/** `[value, limit]`: a limit has 1 for at least and -1 for at most. A refused value is null. */
export function quantityCells(q: Quantity): [number | null, number] {
  return [q.value, q.status === 'bound' ? (q.boundOp === '>=' ? 1 : -1) : 0];
}

export function countStatus(checks: ReadonlyArray<{ status: CheckStatus }>): number {
  return checks.filter((c) => c.status !== 'pass').length;
}
