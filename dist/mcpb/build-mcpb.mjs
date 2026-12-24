#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const EXPECTED_PACKAGE_NAME = '@openscienceinfra/mcpb';
export const EXPECTED_CLI_COMMAND = 'openscienceinfra';
export const EXPECTED_DEFAULT_VAULT = '~/OSI-Vault';
export const EXPECTED_DEFAULT_PRIVACY = 'summary_only';
export const VALID_PRIVACY_TIERS = ['summary_only', 'strict_offline', 'open_local_default'];
export const VALID_MANIFEST_VERSIONS = ['0.3', '0.4'];
export const VALID_SERVER_TYPES = ['binary', 'node', 'python', 'uv'];
export const REQUIRED_META_MCP_TOOLS = [
  'osi_inspect',
  'osi_find',
  'osi_run',
  'osi_act',
  'osi_job',
  'osi_vault',
  'osi_open_gui',
  'osi_install',
];
export const FORBIDDEN_PATTERNS = [
  '/Users/',
  '/home/',
  'C:\\\\Users\\\\',
];

// Deterministic DOS timestamp: 2026-01-01 00:00:00 UTC (date: 0x5c21, time: 0x0000)
const DETERMINISTIC_DOS_TIME = 0x0000;
const DETERMINISTIC_DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function computeSha256(bufferOrString) {
  return crypto.createHash('sha256').update(bufferOrString).digest('hex');
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function validatePackageJson(pkg) {
  const errors = [];
  if (!isPlainObject(pkg)) {
    return { valid: false, errors: ['package.json must be a JSON object'] };
  }
  if (pkg.name !== EXPECTED_PACKAGE_NAME) {
    errors.push(`package.json name must be "${EXPECTED_PACKAGE_NAME}", got ${JSON.stringify(pkg.name)}`);
  }
  if (pkg.type !== 'module') {
    errors.push(`package.json type must be "module", got ${JSON.stringify(pkg.type)}`);
  }
  if (typeof pkg.version !== 'string' || !/^\d+\.\d+\.\d+([+-].+)?$/.test(pkg.version)) {
    errors.push(`package.json version must be valid SemVer, got ${JSON.stringify(pkg.version)}`);
  }
  return { valid: errors.length === 0, errors };
}

export function validateManifest(manifest) {
  const errors = [];
  const warnings = [];

  if (!isPlainObject(manifest)) {
    return { valid: false, errors: ['manifest.json must be a JSON object'], warnings };
  }

  const serialized = JSON.stringify(manifest);
  for (const forbidden of FORBIDDEN_PATTERNS) {
    if (serialized.includes(forbidden)) {
      errors.push(`manifest.json contains forbidden excluded repository reference: ${forbidden}`);
    }
  }

  if (!VALID_MANIFEST_VERSIONS.includes(manifest.manifest_version)) {
    errors.push(
      `manifest_version must be one of ${VALID_MANIFEST_VERSIONS.join(', ')}, got ${JSON.stringify(manifest.manifest_version)}`
    );
  }

  if (manifest.name !== EXPECTED_CLI_COMMAND) {
    errors.push(`manifest.name must be "${EXPECTED_CLI_COMMAND}", got ${JSON.stringify(manifest.name)}`);
  }

  if (typeof manifest.display_name !== 'string' || manifest.display_name.trim().length === 0) {
    errors.push('manifest.display_name must be a non-empty string');
  }

  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+([+-].+)?$/.test(manifest.version)) {
    errors.push(`manifest.version must be valid SemVer, got ${JSON.stringify(manifest.version)}`);
  }

  if (typeof manifest.description !== 'string' || manifest.description.trim().length === 0) {
    errors.push('manifest.description must be a non-empty string');
  }

  if (!isPlainObject(manifest.author) || typeof manifest.author.name !== 'string' || !manifest.author.name.trim()) {
    errors.push('manifest.author.name must be a non-empty string');
  }

  if (typeof manifest.license !== 'string' || manifest.license.trim().length === 0) {
    errors.push('manifest.license must be a non-empty string');
  }

  // Server & mcp_config validation
  if (!isPlainObject(manifest.server)) {
    errors.push('manifest.server must be an object');
  } else {
    const { server } = manifest;
    if (!VALID_SERVER_TYPES.includes(server.type)) {
      errors.push(`server.type must be one of ${VALID_SERVER_TYPES.join(', ')}`);
    }
    if (typeof server.entry_point !== 'string' || server.entry_point.trim().length === 0) {
      errors.push('server.entry_point must be a non-empty string');
    }
    if (!isPlainObject(server.mcp_config)) {
      errors.push('server.mcp_config must be an object');
    } else {
      const { mcp_config: mcpConfig } = server;
      if (mcpConfig.command !== EXPECTED_CLI_COMMAND) {
        errors.push(
          `server.mcp_config.command must be "${EXPECTED_CLI_COMMAND}", got ${JSON.stringify(mcpConfig.command)}`
        );
      }
      if (!Array.isArray(mcpConfig.args)) {
        errors.push('server.mcp_config.args must be an array');
      } else {
        const mcpIdx = mcpConfig.args.indexOf('mcp');
        const stdioIdx = mcpConfig.args.indexOf('--stdio');
        if (mcpIdx === -1 || stdioIdx === -1 || stdioIdx < mcpIdx) {
          errors.push('server.mcp_config.args must invoke "mcp --stdio"');
        }
        if (!mcpConfig.args.includes('${user_config.vault_root}')) {
          errors.push('server.mcp_config.args must pass ${user_config.vault_root} via --vault');
        }
        if (!mcpConfig.args.includes('${user_config.privacy_tier}')) {
          errors.push('server.mcp_config.args must pass ${user_config.privacy_tier} via --privacy');
        }
      }
      if (!isPlainObject(mcpConfig.env)) {
        errors.push('server.mcp_config.env must be an object');
      } else {
        if (mcpConfig.env.OSI_VAULT_ROOT !== '${user_config.vault_root}') {
          errors.push('server.mcp_config.env.OSI_VAULT_ROOT must bind to "${user_config.vault_root}"');
        }
        if (mcpConfig.env.OSI_PRIVACY_TIER !== '${user_config.privacy_tier}') {
          errors.push('server.mcp_config.env.OSI_PRIVACY_TIER must bind to "${user_config.privacy_tier}"');
        }
      }
    }
  }

  // user_config validation (~/OSI-Vault and summary_only invariants)
  if (!isPlainObject(manifest.user_config)) {
    errors.push('manifest.user_config must be an object');
  } else {
    const { vault_root: vaultRoot, privacy_tier: privacyTier } = manifest.user_config;

    if (!isPlainObject(vaultRoot)) {
      errors.push('user_config.vault_root must be defined');
    } else {
      if (vaultRoot.type !== 'directory') {
        errors.push(`user_config.vault_root.type must be "directory", got ${JSON.stringify(vaultRoot.type)}`);
      }
      if (typeof vaultRoot.default !== 'string') {
        errors.push('user_config.vault_root.default must be a string');
      } else {
        if (vaultRoot.default.includes('~/Documents') || vaultRoot.default.includes('/Documents')) {
          errors.push('user_config.vault_root.default MUST NOT use ~/Documents on desktop');
        }
        if (vaultRoot.default !== EXPECTED_DEFAULT_VAULT) {
          errors.push(
            `user_config.vault_root.default must be "${EXPECTED_DEFAULT_VAULT}", got ${JSON.stringify(vaultRoot.default)}`
          );
        }
      }
    }

    if (!isPlainObject(privacyTier)) {
      errors.push('user_config.privacy_tier must be defined');
    } else {
      if (privacyTier.type !== 'string') {
        errors.push(`user_config.privacy_tier.type must be "string", got ${JSON.stringify(privacyTier.type)}`);
      }
      if (privacyTier.default !== EXPECTED_DEFAULT_PRIVACY) {
        errors.push(
          `user_config.privacy_tier.default must be "${EXPECTED_DEFAULT_PRIVACY}", got ${JSON.stringify(privacyTier.default)}`
        );
      }
      if (!VALID_PRIVACY_TIERS.includes(privacyTier.default)) {
        errors.push(`user_config.privacy_tier.default must be one of ${VALID_PRIVACY_TIERS.join(', ')}`);
      }
    }
  }

  // 8 Meta-MCP tools validation
  if (!Array.isArray(manifest.tools)) {
    errors.push('manifest.tools must be an array');
  } else {
    const seen = new Set();
    for (const tool of manifest.tools) {
      if (!isPlainObject(tool) || typeof tool.name !== 'string' || !tool.name.trim()) {
        errors.push('each entry in manifest.tools must have a non-empty string name');
        continue;
      }
      if (seen.has(tool.name)) {
        errors.push(`duplicate tool name in manifest.tools: ${tool.name}`);
      }
      seen.add(tool.name);
      if (typeof tool.description !== 'string' || !tool.description.trim()) {
        errors.push(`tool ${tool.name} must have a non-empty description`);
      }
    }
    for (const requiredTool of REQUIRED_META_MCP_TOOLS) {
      if (!seen.has(requiredTool)) {
        errors.push(`manifest.tools is missing required Meta-MCP tool: ${requiredTool}`);
      }
    }
  }

  if (manifest.compatibility !== undefined) {
    if (!isPlainObject(manifest.compatibility)) {
      errors.push('manifest.compatibility must be an object when provided');
    } else if (
      manifest.compatibility.platforms !== undefined &&
      (!Array.isArray(manifest.compatibility.platforms) || manifest.compatibility.platforms.length === 0)
    ) {
      errors.push('manifest.compatibility.platforms must be a non-empty array when provided');
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

export function assertValidManifest(manifest) {
  const result = validateManifest(manifest);
  if (!result.valid) {
    throw new Error(`Invalid .mcpb manifest:\n- ${result.errors.join('\n- ')}`);
  }
  return result;
}

function normalizeArchivePath(relPath) {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized || normalized.includes('..') || normalized.includes('\0')) {
    throw new Error(`Invalid archive entry path: ${relPath}`);
  }
  return normalized;
}

/**
 * Create a byte-for-byte deterministic PKZIP archive from `{ path, data, mode? }[]`.
 * Uses fixed DOS timestamps, sorted entry names, and IEEE 802.3 CRC-32 with zlib raw deflate.
 */
export function createDeterministicZip(rawEntries) {
  const sorted = [...rawEntries]
    .map((entry) => ({
      name: normalizeArchivePath(entry.path),
      data: Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data),
      mode: entry.mode ?? 0o644,
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const seenNames = new Set();
  for (const item of sorted) {
    if (seenNames.has(item.name)) {
      throw new Error(`Duplicate archive entry path: ${item.name}`);
    }
    seenNames.add(item.name);
  }

  const localParts = [];
  const centralParts = [];
  const entryMetadata = [];
  let offset = 0;

  for (const item of sorted) {
    const nameBuf = Buffer.from(item.name, 'utf8');
    const uncompressed = item.data;
    const deflated = zlib.deflateRawSync(uncompressed, { level: 9 });
    const useDeflate = deflated.length < uncompressed.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : uncompressed;
    const crc = crc32(uncompressed);

    // Local file header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed to extract (2.0)
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 10);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra field length

    localParts.push(lfh, nameBuf, payload);

    // Central directory header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((3 << 8) | 20, 4); // UNIX creator + version 2.0
    cdh.writeUInt16LE(20, 6); // version needed to extract
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 12);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra length
    cdh.writeUInt16LE(0, 32); // comment length
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE(((0o100000 | item.mode) << 16) >>> 0, 38); // external POSIX mode
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);

    entryMetadata.push({
      path: item.name,
      sizeBytes: uncompressed.length,
      compressedBytes: payload.length,
      method: method === 8 ? 'deflate' : 'store',
      crc32: crc.toString(16).padStart(8, '0'),
      sha256: computeSha256(uncompressed),
    });

    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralDirBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDirBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return {
    zipBuffer: Buffer.concat([...localParts, centralDirBuffer, eocd]),
    entries: entryMetadata,
  };
}

/**
 * Parse and verify CRC-32 of every entry in a ZIP buffer.
 */
export function parseZipEntries(zipBuffer) {
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error('Buffer is too small to be a valid ZIP archive');
  }

  // Locate End of Central Directory (no comment in deterministic bundles, fallback scan up to 64 KiB)
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuffer.length - 22 - 65535);
  for (let i = zipBuffer.length - 22; i >= minOffset; i -= 1) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Missing ZIP End of Central Directory record');
  }

  const entryCount = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error('Corrupt ZIP Central Directory bounds');
  }

  const entries = [];
  let cursor = cdOffset;
  for (let idx = 0; idx < entryCount; idx += 1) {
    if (zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory header signature at ${cursor}`);
    }
    const method = zipBuffer.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuffer.readUInt32LE(cursor + 16);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const localOffset = zipBuffer.readUInt32LE(cursor + 42);
    const name = zipBuffer.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');

    if (zipBuffer.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid Local File Header signature for ${name}`);
    }
    const lfhNameLen = zipBuffer.readUInt16LE(localOffset + 26);
    const lfhExtraLen = zipBuffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lfhNameLen + lfhExtraLen;
    const compressedData = zipBuffer.subarray(dataStart, dataStart + compressedSize);

    let data;
    if (method === 0) {
      data = Buffer.from(compressedData);
    } else if (method === 8) {
      data = zlib.inflateRawSync(compressedData);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for ${name}`);
    }

    if (data.length !== uncompressedSize) {
      throw new Error(`Size mismatch for ${name}: expected ${uncompressedSize}, got ${data.length}`);
    }
    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for ${name}`);
    }

    entries.push({
      path: name,
      data,
      sizeBytes: data.length,
      method: method === 8 ? 'deflate' : 'store',
      crc32: actualCrc.toString(16).padStart(8, '0'),
      sha256: computeSha256(data),
    });

    cursor += 46 + nameLen + extraLen + commentLen;
  }

  return entries;
}

export function loadSourceFiles(sourceDir = __dirname) {
  const manifestPath = path.join(sourceDir, 'manifest.json');
  const packagePath = path.join(sourceDir, 'package.json');
  const readmePath = path.join(sourceDir, 'README.md');
  const repoLicensePath = path.resolve(sourceDir, '..', '..', 'LICENSE');
  const localLicensePath = path.join(sourceDir, 'LICENSE');

  const manifestRaw = fs.readFileSync(manifestPath);
  const packageRaw = fs.readFileSync(packagePath);
  const readmeRaw = fs.readFileSync(readmePath);

  const manifest = JSON.parse(manifestRaw.toString('utf8'));
  const pkg = JSON.parse(packageRaw.toString('utf8'));

  const pkgCheck = validatePackageJson(pkg);
  if (!pkgCheck.valid) {
    throw new Error(`Invalid package.json:\n- ${pkgCheck.errors.join('\n- ')}`);
  }
  assertValidManifest(manifest);

  const files = [
    { path: 'manifest.json', data: manifestRaw, mode: 0o644 },
    { path: 'package.json', data: packageRaw, mode: 0o644 },
    { path: 'README.md', data: readmeRaw, mode: 0o644 },
  ];

  if (fs.existsSync(localLicensePath)) {
    files.push({ path: 'LICENSE', data: fs.readFileSync(localLicensePath), mode: 0o644 });
  } else if (fs.existsSync(repoLicensePath)) {
    files.push({ path: 'LICENSE', data: fs.readFileSync(repoLicensePath), mode: 0o644 });
  }

  return { manifest, pkg, files };
}

export function buildMcpbBundle(options = {}) {
  const sourceDir = options.sourceDir ?? __dirname;
  const outDir = options.outDir ?? path.join(sourceDir, 'out');
  const { manifest, pkg, files } = loadSourceFiles(sourceDir);

  if (options.includeBinary) {
    const binPath = path.resolve(options.includeBinary);
    const binName = path.basename(binPath);
    files.push({
      path: `bin/${binName}`,
      data: fs.readFileSync(binPath),
      mode: 0o755,
    });
  }

  const bundleBaseName = `${manifest.name}-${manifest.version}.mcpb`;
  const { zipBuffer, entries } = createDeterministicZip(files);
  const bundleSha256 = computeSha256(zipBuffer);
  const manifestEntry = entries.find((e) => e.path === 'manifest.json');

  const checksumsManifest = {
    schemaVersion: 'osi-mcpb-checksums.v1',
    package: pkg.name,
    manifestVersion: manifest.manifest_version,
    name: manifest.name,
    version: manifest.version,
    bundleFile: bundleBaseName,
    bundleSizeBytes: zipBuffer.length,
    bundleSha256,
    manifestSha256: manifestEntry.sha256,
    entries,
  };

  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, bundleBaseName);
  const sha256FilePath = path.join(outDir, `${bundleBaseName}.sha256`);
  const checksumsPath = path.join(outDir, 'checksums.json');

  fs.writeFileSync(bundlePath, zipBuffer);
  fs.writeFileSync(sha256FilePath, `${bundleSha256}  ${bundleBaseName}\n`, 'utf8');
  fs.writeFileSync(checksumsPath, `${JSON.stringify(checksumsManifest, null, 2)}\n`, 'utf8');

  return {
    bundlePath,
    sha256FilePath,
    checksumsPath,
    bundleSha256,
    bundleSizeBytes: zipBuffer.length,
    checksumsManifest,
  };
}

export function verifyMcpbBundle(outDir, bundleFileName = null) {
  const checksumsPath = path.join(outDir, 'checksums.json');
  const checksums = JSON.parse(fs.readFileSync(checksumsPath, 'utf8'));
  const targetBundleName = bundleFileName ?? checksums.bundleFile;
  const bundlePath = path.join(outDir, targetBundleName);
  const sha256FilePath = path.join(outDir, `${targetBundleName}.sha256`);

  const zipBuffer = fs.readFileSync(bundlePath);
  const actualBundleSha256 = computeSha256(zipBuffer);
  if (actualBundleSha256 !== checksums.bundleSha256) {
    throw new Error(
      `Bundle SHA-256 mismatch: expected ${checksums.bundleSha256}, got ${actualBundleSha256}`
    );
  }

  const shaLine = fs.readFileSync(sha256FilePath, 'utf8').trim();
  const expectedShaLine = `${checksums.bundleSha256}  ${targetBundleName}`;
  if (shaLine !== expectedShaLine) {
    throw new Error(`.sha256 file mismatch: expected "${expectedShaLine}", got "${shaLine}"`);
  }

  const entries = parseZipEntries(zipBuffer);
  if (entries.length !== checksums.entries.length) {
    throw new Error(
      `Entry count mismatch: expected ${checksums.entries.length}, got ${entries.length}`
    );
  }

  for (let i = 0; i < entries.length; i += 1) {
    const actual = entries[i];
    const expected = checksums.entries[i];
    if (actual.path !== expected.path || actual.sha256 !== expected.sha256 || actual.sizeBytes !== expected.sizeBytes) {
      throw new Error(`Entry verification failed for ${actual.path}`);
    }
  }

  const manifestEntry = entries.find((e) => e.path === 'manifest.json');
  if (!manifestEntry) {
    throw new Error('Bundle does not contain manifest.json');
  }
  const parsedManifest = JSON.parse(manifestEntry.data.toString('utf8'));
  assertValidManifest(parsedManifest);

  return {
    verified: true,
    bundlePath,
    bundleSha256: actualBundleSha256,
    entryCount: entries.length,
  };
}

function parseCliArgs(argv) {
  const args = {
    validateOnly: false,
    outDir: null,
    includeBinary: null,
    verify: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--validate-only') {
      args.validateOnly = true;
    } else if (token === '--verify') {
      args.verify = true;
    } else if (token === '--out') {
      args.outDir = argv[i + 1];
      i += 1;
    } else if (token === '--include-binary') {
      args.includeBinary = argv[i + 1];
      i += 1;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown CLI argument: ${token}`);
    }
  }
  return args;
}

export function main(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);
  if (opts.help) {
    process.stdout.write(
      'Usage: node build-mcpb.mjs [--validate-only] [--verify] [--out <dir>] [--include-binary <path>]\n'
    );
    return 0;
  }

  const { manifest, pkg } = loadSourceFiles(__dirname);

  if (opts.validateOnly) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          mode: 'validate-only',
          package: pkg.name,
          manifestVersion: manifest.manifest_version,
          name: manifest.name,
          version: manifest.version,
          command: manifest.server.mcp_config.command,
          args: manifest.server.mcp_config.args,
          defaultVault: manifest.user_config.vault_root.default,
          defaultPrivacy: manifest.user_config.privacy_tier.default,
          toolCount: manifest.tools.length,
        },
        null,
        2
      )}\n`
    );
    return 0;
  }

  if (opts.verify) {
    const targetDir = opts.outDir ?? path.join(__dirname, 'out');
    const result = verifyMcpbBundle(targetDir);
    process.stdout.write(`${JSON.stringify({ ok: true, mode: 'verify', ...result }, null, 2)}\n`);
    return 0;
  }

  const built = buildMcpbBundle({
    sourceDir: __dirname,
    outDir: opts.outDir ?? path.join(__dirname, 'out'),
    includeBinary: opts.includeBinary,
  });
  const verified = verifyMcpbBundle(path.dirname(built.bundlePath));

  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        mode: 'build',
        bundlePath: built.bundlePath,
        sha256FilePath: built.sha256FilePath,
        checksumsPath: built.checksumsPath,
        bundleSha256: built.bundleSha256,
        bundleSizeBytes: built.bundleSizeBytes,
        entryCount: verified.entryCount,
      },
      null,
      2
    )}\n`
  );
  return 0;
}

const isEntrypoint =
  process.argv[1] &&
  pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  try {
    process.exitCode = main();
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  }
}
