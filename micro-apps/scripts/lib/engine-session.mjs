/**
 * One live session with a shipped engine, started exactly as its pack manifest says. Used to record engine answers
 * for the tests and to check the apps against the real engines.
 */
import { spawn } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

export function readPack(app) {
  return JSON.parse(readFileSync(path.join(REPO, 'packs', app, 'osi-app.json'), 'utf8'));
}

function launch(app, pack, workspace) {
  const args = pack.entrypoint.args.map((a) =>
    a.replace('{workspace_root}', workspace).replace('{pixelogy_privacy}', 'summary_only').replace(/^shims\//, `${REPO}/shims/`));
  if (pack.runtime !== 'uv-python') return { command: pack.entrypoint.command, args, script: args[0] };
  // The skills need their own Python packages, which uv installs next to them.
  const root = args[args.indexOf('--lab-skills-root') + 1];
  return { command: path.join(root, '.venv/bin/python'), args, script: path.join(root, '.venv/bin/python') };
}

export function engineIsBuilt(app) {
  const pack = readPack(app);
  return existsSync(launch(app, pack, '').script);
}

export function resolveSafeSessionFile(workspace, name) {
  if (typeof name !== 'string' || name.trim().length === 0) {
    throw new Error('Session file name must be a non-empty relative path');
  }
  if (name.includes('\\') || /[\x00-\x1f\x7f]/.test(name) || path.isAbsolute(name)) {
    throw new Error(`Invalid session file path "${name}"`);
  }
  if (name.split('/').includes('..')) {
    throw new Error(`Session file path escapes workspace: "${name}"`);
  }
  const realRoot = realpathSync(path.resolve(workspace));
  const candidate = path.resolve(realRoot, name);
  const rel = path.relative(realRoot, candidate);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Session file path escapes workspace: "${name}"`);
  }
  let cur = realRoot;
  for (const part of rel.split(path.sep)) {
    cur = path.join(cur, part);
    if (existsSync(cur) && lstatSync(cur).isSymbolicLink()) {
      throw new Error(`Refusing symlink in session workspace path: "${name}"`);
    }
  }
  return candidate;
}

export async function openEngine(app, workspace) {
  const pack = readPack(app);
  const { command, args } = launch(app, pack, workspace);
  const mcp = pack.runtime === 'mcp-stdio';
  const child = spawn(command, args, {
    cwd: workspace,
    env: { ...process.env, ...pack.entrypoint.env, PYTHONDONTWRITEBYTECODE: '1' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const waiting = new Map();
  let buffer = '';
  let log = '';
  let id = 0;
  child.stderr.on('data', (d) => (log = (log + d).slice(-4000)));
  child.stdout.on('data', (d) => {
    buffer += d;
    for (let end = buffer.indexOf('\n'); end >= 0; end = buffer.indexOf('\n')) {
      const line = buffer.slice(0, end).trim();
      buffer = buffer.slice(end + 1);
      if (!line.startsWith('{')) continue;
      const message = JSON.parse(line);
      waiting.get(message.id)?.resolve(message);
      waiting.delete(message.id);
    }
  });
  const fail = (why) => {
    for (const { reject } of waiting.values()) reject(new Error(`${app} ${why}\n${log}`));
    waiting.clear();
  };
  child.on('error', (e) => fail(`did not start: ${e.message}`));
  child.on('exit', (code) => fail(`stopped with code ${code}`));
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      id += 1;
      waiting.set(id, { resolve, reject });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  let version = pack.version;
  if (mcp) {
    const hello = await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'osi-micro-apps', version: '0.1.0' } });
    version = hello.result.serverInfo?.version ?? version;
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
  }

  return {
    engine: { app, version, via: mcp ? 'shipped MCP server' : 'shipped worker' },
    async writeFile(name, content) {
      const file = resolveSafeSessionFile(workspace, name);
      mkdirSync(path.dirname(file), { recursive: true });
      if (lstatSync(path.dirname(file)).isSymbolicLink()) {
        throw new Error(`Refusing symlink directory in session workspace: "${name}"`);
      }
      writeFileSync(file, content, { mode: 0o600 });
    },
    async call(capability, callArgs) {
      const cap = pack.capabilities.find((c) => c.id === capability);
      if (!cap) throw new Error(`${app} does not ship ${capability}`);
      const reply = mcp
        ? await rpc('tools/call', { name: cap.tool, arguments: callArgs })
        : await rpc('run_tool', { tool: cap.tool, args: callArgs });
      if (reply.error || reply.result?.isError) {
        throw new Error(`${capability}: ${reply.error?.message ?? reply.result.content?.[0]?.text}`);
      }
      return mcp ? (reply.result.structuredContent ?? JSON.parse(reply.result.content[0].text)) : reply.result;
    },
    close() {
      child.removeAllListeners('exit');
      child.kill();
    },
  };
}
