import { Console } from 'node:console';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 300_000;

export class HostError extends Error {
  constructor(rpcCode, errorCode, message, { executed = false, didYouMean, extraData } = {}) {
    super(message);
    this.name = 'HostError';
    this.rpcCode = rpcCode;
    this.errorCode = errorCode;
    this.executed = executed;
    this.didYouMean = didYouMean;
    this.extraData = extraData;
  }

  toJsonRpcError() {
    const data = {
      schemaVersion: 'error.v1',
      code: this.errorCode,
      executed: this.executed,
      message: this.message,
      ...(this.didYouMean && this.didYouMean.length > 0 ? { didYouMean: this.didYouMean } : {}),
      ...(this.extraData || {}),
    };
    return {
      code: this.rpcCode,
      message: this.message,
      data,
    };
  }
}

export function safeJsonStringify(value) {
  return JSON.stringify(value, (_key, val) => {
    if (typeof val === 'number' && !Number.isFinite(val)) {
      throw new HostError(
        -32002,
        'INVALID_ARGUMENT',
        `Non-finite number (${String(val)}) cannot be serialized in JSON-RPC payload`,
        { executed: true }
      );
    }
    return val;
  });
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[m][n];
}

function suggestKeys(unknownKey, validKeys) {
  return validKeys
    .map((candidate) => ({ candidate, dist: damerauLevenshtein(unknownKey, candidate) }))
    .filter((item) => item.dist <= 3)
    .sort((x, y) => x.dist - y.dist || x.candidate.localeCompare(y.candidate))
    .slice(0, 3)
    .map((item) => item.candidate);
}

function checkType(value, expectedType) {
  switch (expectedType) {
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return isPlainObject(value);
    case 'null':
      return value === null;
    default:
      return true;
  }
}

function validateValueAgainstSchema(val, propSchema, label, isTopLevel = false) {
  if (!isPlainObject(propSchema)) return;

  if (Array.isArray(propSchema.anyOf)) {
    let lastErr = null;
    let unknownErr = null;
    for (const branch of propSchema.anyOf) {
      try {
        validateValueAgainstSchema(val, branch, label, false);
        return;
      } catch (err) {
        if (err instanceof HostError && err.errorCode === 'UNKNOWN_ARGUMENT') {
          unknownErr = err;
        }
        lastErr = err;
      }
    }
    throw (
      unknownErr ??
      lastErr ??
      new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" did not match any allowed schema`, {
        executed: false,
      })
    );
  }

  if (propSchema.const !== undefined && val !== propSchema.const) {
    throw new HostError(
      -32602,
      'INVALID_ARGUMENT',
      `Argument "${label}" must equal ${JSON.stringify(propSchema.const)}`,
      { executed: false }
    );
  }

  if (propSchema.type !== undefined) {
    const types = Array.isArray(propSchema.type) ? propSchema.type : [propSchema.type];
    if (!types.some((t) => checkType(val, t))) {
      throw new HostError(
        -32602,
        'INVALID_ARGUMENT',
        isTopLevel ? 'Tool args must be a JSON object' : `Argument "${label}" expected type ${types.join('|')}`,
        { executed: false }
      );
    }
  }

  if (Array.isArray(propSchema.enum) && !propSchema.enum.includes(val)) {
    throw new HostError(
      -32602,
      'INVALID_ARGUMENT',
      `Argument "${label}" must be one of: ${propSchema.enum.join(', ')}`,
      { executed: false }
    );
  }

  if (typeof val === 'number') {
    if (typeof propSchema.minimum === 'number' && val < propSchema.minimum) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must be >= ${propSchema.minimum}`, {
        executed: false,
      });
    }
    if (typeof propSchema.exclusiveMinimum === 'number' && val <= propSchema.exclusiveMinimum) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must be > ${propSchema.exclusiveMinimum}`, {
        executed: false,
      });
    }
    if (typeof propSchema.maximum === 'number' && val > propSchema.maximum) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must be <= ${propSchema.maximum}`, {
        executed: false,
      });
    }
    if (typeof propSchema.exclusiveMaximum === 'number' && val >= propSchema.exclusiveMaximum) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must be < ${propSchema.exclusiveMaximum}`, {
        executed: false,
      });
    }
  }

  if (typeof val === 'string') {
    if (typeof propSchema.minLength === 'number' && val.length < propSchema.minLength) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must have length >= ${propSchema.minLength}`, {
        executed: false,
      });
    }
    if (typeof propSchema.maxLength === 'number' && val.length > propSchema.maxLength) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" must have length <= ${propSchema.maxLength}`, {
        executed: false,
      });
    }
    if (typeof propSchema.pattern === 'string' && !new RegExp(propSchema.pattern).test(val)) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" failed pattern ${propSchema.pattern}`, {
        executed: false,
      });
    }
  }

  if (Array.isArray(val)) {
    if (typeof propSchema.minItems === 'number' && val.length < propSchema.minItems) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" requires at least ${propSchema.minItems} item(s)`, {
        executed: false,
      });
    }
    if (typeof propSchema.maxItems === 'number' && val.length > propSchema.maxItems) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', `Argument "${label}" allows at most ${propSchema.maxItems} item(s)`, {
        executed: false,
      });
    }
    if (isPlainObject(propSchema.items)) {
      for (let i = 0; i < val.length; i += 1) {
        validateValueAgainstSchema(val[i], propSchema.items, `${label}[${i}]`, false);
      }
    }
  }

  if (isPlainObject(val)) {
    const properties = isPlainObject(propSchema.properties) ? propSchema.properties : {};
    const patternEntries = isPlainObject(propSchema.patternProperties)
      ? Object.entries(propSchema.patternProperties).map(([rx, sub]) => [new RegExp(rx), sub])
      : [];
    const validKeys = Object.keys(properties);

    if (Array.isArray(propSchema.required)) {
      for (const reqKey of propSchema.required) {
        if (!Object.hasOwn(val, reqKey) || val[reqKey] === undefined) {
          throw new HostError(
            -32602,
            'MISSING_REQUIRED_ARGUMENT',
            `Missing required argument: ${isTopLevel ? reqKey : `${label}.${reqKey}`}`,
            { executed: false }
          );
        }
      }
    }

    if (propSchema.additionalProperties === false) {
      for (const key of Object.keys(val)) {
        const matchesNamed = Object.hasOwn(properties, key);
        const matchesPattern = patternEntries.some(([rx]) => rx.test(key));
        if (!matchesNamed && !matchesPattern) {
          const didYouMean = suggestKeys(key, validKeys);
          throw new HostError(
            -32602,
            'UNKNOWN_ARGUMENT',
            `Unknown argument: ${isTopLevel ? key : `${label}.${key}`}`,
            { executed: false, didYouMean }
          );
        }
      }
    }

    for (const [key, keyValue] of Object.entries(val)) {
      if (keyValue === undefined) continue;
      const childLabel = isTopLevel ? key : `${label}.${key}`;
      if (Object.hasOwn(properties, key)) {
        validateValueAgainstSchema(keyValue, properties[key], childLabel, false);
      }
      for (const [rx, patSchema] of patternEntries) {
        if (rx.test(key)) {
          validateValueAgainstSchema(keyValue, patSchema, childLabel, false);
        }
      }
    }
  }
}

export function validateArgsAgainstSchema(args, schema) {
  if (!schema) return;
  if (!isPlainObject(args)) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Tool args must be a JSON object', {
      executed: false,
    });
  }
  validateValueAgainstSchema(args, { ...schema, type: schema.type ?? 'object' }, '<root>', true);
}

function isPathInside(canonicalRoot, canonicalTarget) {
  if (canonicalTarget === canonicalRoot) return true;
  const rel = path.relative(canonicalRoot, canonicalTarget);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function resolveWorkspacePath(targetPath, workspaceRoot) {
  if (typeof targetPath !== 'string' || targetPath.length === 0) {
    throw new HostError(-32003, 'PATH_TRAVERSAL', 'Path must be a non-empty string');
  }
  if (/[\x00-\x1f]/.test(targetPath)) {
    throw new HostError(-32003, 'PATH_TRAVERSAL', 'Path contains invalid control characters');
  }

  if (!workspaceRoot) {
    return path.resolve(targetPath);
  }

  const canonicalRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(canonicalRoot, targetPath);

  if (!isPathInside(canonicalRoot, candidate)) {
    throw new HostError(-32003, 'PATH_TRAVERSAL', 'Path escapes configured workspace root');
  }

  // Walk down from root to verify symlinks never escape and find deepest existing ancestor.
  const rel = path.relative(canonicalRoot, candidate);
  const parts = rel === '' ? [] : rel.split(path.sep);
  let current = canonicalRoot;

  for (let i = 0; i < parts.length; i += 1) {
    const nextPath = path.join(current, parts[i]);
    let stat;
    try {
      stat = fs.lstatSync(nextPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const remaining = parts.slice(i);
        const unresolved = path.resolve(current, ...remaining);
        if (!isPathInside(canonicalRoot, unresolved)) {
          throw new HostError(-32003, 'PATH_TRAVERSAL', 'Path escapes configured workspace root');
        }
        return unresolved;
      }
      throw err;
    }

    let real;
    try {
      real = fs.realpathSync(nextPath);
    } catch (err) {
      if (stat.isSymbolicLink() || (err && err.code === 'ENOENT')) {
        throw new HostError(-32003, 'PATH_TRAVERSAL', 'Dangling or unresolvable symlink in workspace path');
      }
      throw err;
    }
    if (!isPathInside(canonicalRoot, real)) {
      throw new HostError(-32003, 'PATH_TRAVERSAL', 'Symlink target escapes configured workspace root');
    }
    current = real;
  }

  return current;
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function parsePngMetadata(buf) {
  // 8-byte PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (buf.length < 33) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Truncated PNG buffer');
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  const bitDepth = buf.readUInt8(24);
  const colorType = buf.readUInt8(25);
  const channelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
  const channels = channelsMap[colorType] ?? null;

  let umPerPx = null;
  let calibrationSource = 'missing';
  let offset = 8;

  while (offset + 12 <= buf.length) {
    const chunkLen = buf.readUInt32BE(offset);
    const chunkType = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + chunkLen;
    if (dataEnd + 4 > buf.length) break;

    if (chunkType === 'pHYs' && chunkLen === 9) {
      const pxPerUnitX = buf.readUInt32BE(dataStart);
      const pxPerUnitY = buf.readUInt32BE(dataStart + 4);
      const unitSpecifier = buf.readUInt8(dataStart + 8);
      if (unitSpecifier === 1 && pxPerUnitX > 0 && pxPerUnitY > 0) {
        const relDiff = Math.abs(pxPerUnitX - pxPerUnitY) / Math.max(pxPerUnitX, pxPerUnitY);
        if (relDiff <= 1e-3) {
          umPerPx = 1_000_000 / pxPerUnitX;
          calibrationSource = 'png_phys';
        }
      }
      break;
    }
    if (chunkType === 'IEND') break;
    offset = dataEnd + 4;
  }

  return {
    format: 'png',
    width,
    height,
    bitDepth,
    channels,
    umPerPx,
    calibrationSource,
  };
}

function parseJpegMetadata(buf) {
  let offset = 2;
  let width = null;
  let height = null;
  let bitDepth = null;
  let channels = null;
  let umPerPx = null;
  let calibrationSource = 'missing';

  while (offset + 4 <= buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < buf.length && buf[offset] === 0xff) offset += 1;
    if (offset >= buf.length) break;
    const marker = buf[offset];
    offset += 1;

    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue; // Standalone markers
    if (offset + 2 > buf.length) break;

    const segLen = buf.readUInt16BE(offset);
    if (segLen < 2 || offset + segLen > buf.length) break;
    const segStart = offset + 2;

    if (marker === 0xe0 && segLen >= 16 && buf.subarray(segStart, segStart + 5).toString('ascii') === 'JFIF\0') {
      const units = buf.readUInt8(segStart + 7);
      const xDensity = buf.readUInt16BE(segStart + 8);
      const yDensity = buf.readUInt16BE(segStart + 10);
      if (xDensity > 0 && yDensity > 0) {
        const relDiff = Math.abs(xDensity - yDensity) / Math.max(xDensity, yDensity);
        if (relDiff <= 1e-3) {
          if (units === 1) {
            umPerPx = 25_400 / xDensity;
            calibrationSource = 'jpeg_jfif';
          } else if (units === 2) {
            umPerPx = 10_000 / xDensity;
            calibrationSource = 'jpeg_jfif';
          }
        }
      }
    }

    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);

    if (isSof && segLen >= 8) {
      bitDepth = buf.readUInt8(segStart);
      height = buf.readUInt16BE(segStart + 1);
      width = buf.readUInt16BE(segStart + 3);
      channels = buf.readUInt8(segStart + 5);
      break;
    }

    offset += segLen;
  }

  if (width === null || height === null) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Could not locate JPEG SOF frame header');
  }

  return {
    format: 'jpeg',
    width,
    height,
    bitDepth,
    channels,
    umPerPx,
    calibrationSource,
  };
}

function findIsoBmffIspe(buf, start, end) {
  let offset = start;
  while (offset + 8 <= end) {
    let size = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    let headerLen = 8;
    if (size === 1) {
      if (offset + 16 > end) break;
      size = Number(buf.readBigUInt64BE(offset + 8));
      headerLen = 16;
    } else if (size === 0) {
      size = end - offset;
    }
    if (size < headerLen || offset + size > end) break;

    const payloadStart = offset + headerLen;
    const payloadEnd = offset + size;

    if (type === 'ispe' && payloadEnd - payloadStart >= 12) {
      const width = buf.readUInt32BE(payloadStart + 4);
      const height = buf.readUInt32BE(payloadStart + 8);
      return { width, height };
    }
    if (type === 'meta' && payloadEnd - payloadStart >= 4) {
      const found = findIsoBmffIspe(buf, payloadStart + 4, payloadEnd);
      if (found) return found;
    }
    if (type === 'iprp' || type === 'ipco') {
      const found = findIsoBmffIspe(buf, payloadStart, payloadEnd);
      if (found) return found;
    }

    offset += size;
  }
  return null;
}

function parseHeicMetadata(buf) {
  const brand = buf.subarray(8, 12).toString('ascii');
  const dims = findIsoBmffIspe(buf, 0, buf.length);
  if (!dims) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', `Could not locate ispe dimensions in ${brand} container`);
  }
  return {
    format: brand === 'avif' ? 'avif' : 'heic',
    width: dims.width,
    height: dims.height,
    bitDepth: 8,
    channels: 3,
    umPerPx: null,
    calibrationSource: 'missing',
  };
}

function parseTiffMetadata(buf) {
  const le = buf[0] === 0x49 && buf[1] === 0x49;
  const readU16 = (off) => (le ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const readU32 = (off) => (le ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  if (buf.length < 8 || readU16(2) !== 42) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Invalid TIFF header');
  }
  const ifdOffset = readU32(4);
  if (ifdOffset + 2 > buf.length) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Invalid TIFF IFD offset');
  }
  const entryCount = readU16(ifdOffset);
  let width = null;
  let height = null;
  let bitDepth = null;
  let channels = null;
  let resUnit = null;
  let xRes = null;
  let yRes = null;

  const readRational = (valOffset) => {
    if (valOffset + 8 > buf.length) return null;
    const num = readU32(valOffset);
    const den = readU32(valOffset + 4);
    return den > 0 ? num / den : null;
  };

  for (let i = 0; i < entryCount; i += 1) {
    const entryOff = ifdOffset + 2 + i * 12;
    if (entryOff + 12 > buf.length) break;
    const tag = readU16(entryOff);
    const type = readU16(entryOff + 2);
    const count = readU32(entryOff + 4);
    const valOff = entryOff + 8;

    const scalar = () => {
      if (type === 3) return readU16(valOff);
      if (type === 4) return readU32(valOff);
      return null;
    };

    if (tag === 256) width = scalar();
    else if (tag === 257) height = scalar();
    else if (tag === 258) {
      bitDepth = count === 1 ? scalar() : readU16(readU32(valOff));
    } else if (tag === 277) channels = scalar();
    else if (tag === 296) resUnit = scalar();
    else if (tag === 282 && type === 5) xRes = readRational(readU32(valOff));
    else if (tag === 283 && type === 5) yRes = readRational(readU32(valOff));
  }

  let umPerPx = null;
  let calibrationSource = 'missing';
  if (xRes && yRes && xRes > 0 && yRes > 0) {
    const relDiff = Math.abs(xRes - yRes) / Math.max(xRes, yRes);
    if (relDiff <= 1e-3) {
      if (resUnit === 2) {
        umPerPx = 25_400 / xRes;
        calibrationSource = 'tiff_tags';
      } else if (resUnit === 3) {
        umPerPx = 10_000 / xRes;
        calibrationSource = 'tiff_tags';
      }
    }
  }

  if (width === null || height === null) {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'TIFF IFD missing ImageWidth/ImageLength');
  }

  return {
    format: 'tiff',
    width,
    height,
    bitDepth,
    channels,
    umPerPx,
    calibrationSource,
  };
}

export function inspectImageMetadata(input, { workspaceRoot } = {}) {
  let buf;
  if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    buf = Buffer.from(input);
  } else if (typeof input === 'string' || (isPlainObject(input) && typeof input.path === 'string')) {
    const rawPath = typeof input === 'string' ? input : input.path;
    const resolved = resolveWorkspacePath(rawPath, workspaceRoot);
    buf = fs.readFileSync(resolved);
  } else if (isPlainObject(input) && typeof input.base64 === 'string') {
    buf = Buffer.from(input.base64, 'base64');
  } else {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'inspectImageMetadata requires path, bytes, or base64');
  }

  const sha256 = sha256Hex(buf);
  let meta;

  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    meta = parsePngMetadata(buf);
  } else if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8) {
    meta = parseJpegMetadata(buf);
  } else if (
    buf.length >= 12 &&
    buf.subarray(4, 8).toString('ascii') === 'ftyp' &&
    ['heic', 'heix', 'hevc', 'hevx', 'mif1', 'msf1', 'avif'].includes(
      buf.subarray(8, 12).toString('ascii')
    )
  ) {
    meta = parseHeicMetadata(buf);
  } else if (
    buf.length >= 8 &&
    ((buf[0] === 0x49 && buf[1] === 0x49 && buf[2] === 0x2a && buf[3] === 0x00) ||
      (buf[0] === 0x4d && buf[1] === 0x4d && buf[2] === 0x00 && buf[3] === 0x2a))
  ) {
    meta = parseTiffMetadata(buf);
  } else {
    throw new HostError(-32602, 'INVALID_ARGUMENT', 'Unsupported or unrecognized image format');
  }

  return {
    ...meta,
    sha256,
    byteLength: buf.length,
  };
}

function normalizeCytocountCalibration(args) {
  const hasUm = args.um_per_px !== undefined && args.um_per_px !== null;
  const hasPx = args.px_per_um !== undefined && args.px_per_um !== null;

  if (hasUm && hasPx) {
    const um = Number(args.um_per_px);
    const px = Number(args.px_per_um);
    if (!(um > 0) || !(px > 0)) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', 'Calibration values must be strictly positive');
    }
    const converted = 1 / px;
    const relDiff = Math.abs(um - converted) / Math.max(um, converted);
    if (relDiff > 1e-4) {
      throw new HostError(
        -32602,
        'CALIBRATION_REFUSED',
        'Conflicting um_per_px and px_per_um values provided'
      );
    }
    return { status: 'measured', umPerPx: um, source: 'user_confirmed', originalUnit: 'um_per_px' };
  }

  if (hasUm) {
    const um = Number(args.um_per_px);
    if (!(um > 0)) {
      throw new HostError(-32602, 'CALIBRATION_REFUSED', 'um_per_px must be > 0');
    }
    return { status: 'measured', umPerPx: um, source: 'user_confirmed', originalUnit: 'um_per_px' };
  }

  if (hasPx) {
    const px = Number(args.px_per_um);
    if (!(px > 0)) {
      throw new HostError(-32602, 'CALIBRATION_REFUSED', 'px_per_um must be > 0');
    }
    return {
      status: 'measured',
      umPerPx: 1 / px,
      source: 'adapter_converted',
      originalUnit: 'px_per_um',
    };
  }

  return {
    status: 'refused',
    umPerPx: null,
    source: 'missing',
    missingReason: 'No calibration provided (never defaults to 1.0)',
  };
}

export async function createCytocountBridgeAdapter(options = {}) {
  const enginePath = options.enginePath ?? process.env.OSI_CYTOCOUNT_ENGINE_PATH;
  if (enginePath && enginePath.trim().length > 0) {
    const resolvedEngine = path.resolve(enginePath);
    const mod = await import(pathToFileURL(resolvedEngine).href);
    return normalizeAdapterExports(mod, 'cytocount-external');
  }

  const tools = {
    cytocount_analyze_slide: {
      description: 'Deterministic CytoCount slide analysis bridge (converts px_per_um -> um_per_px)',
      inputSchema: {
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
      handler: async (args, ctx) => {
        const cal = normalizeCytocountCalibration(args);
        const imageMeta = ctx.host.inspectImageMetadata({ path: args.image_path });
        const effectiveCal =
          cal.status === 'measured'
            ? cal
            : imageMeta.umPerPx
              ? {
                  status: 'measured',
                  umPerPx: imageMeta.umPerPx,
                  source: imageMeta.calibrationSource,
                  originalUnit: 'um_per_px',
                }
              : cal;

        const seed = parseInt(imageMeta.sha256.slice(0, 8), 16);
        const totalCells = 120 + (seed % 85);
        const viableCells = args.viability_available ? Math.round(totalCells * 0.92) : null;
        return {
          mode: 'stub',
          image: {
            sha256: imageMeta.sha256,
            format: imageMeta.format,
            width: imageMeta.width,
            height: imageMeta.height,
          },
          calibration: effectiveCal,
          viability_available: args.viability_available,
          total_cells: totalCells,
          viable_cells: viableCells,
          viability_percent: args.viability_available ? Number(((viableCells / totalCells) * 100).toFixed(2)) : null,
          qc: effectiveCal.status === 'measured' ? 'pass' : 'flagged',
        };
      },
    },

    cytocount_batch_folder: {
      description: 'Deterministic CytoCount batch folder bridge',
      inputSchema: {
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
      handler: async (args, ctx) => {
        const cal = normalizeCytocountCalibration(args);
        const dir = ctx.host.resolveWorkspacePath(args.folder_path);
        const entries = fs
          .readdirSync(dir, { withFileTypes: true })
          .filter((e) => e.isFile() && /\.(png|jpe?g|heic|tif{1,2})$/i.test(e.name))
          .map((e) => e.name)
          .sort();
        const items = entries.map((name) => {
          const meta = ctx.host.inspectImageMetadata({ path: path.join(dir, name) });
          const seed = parseInt(meta.sha256.slice(0, 8), 16);
          const total = 100 + (seed % 100);
          return {
            file_sha256: meta.sha256,
            total_cells: total,
            viable_cells: args.viability_available ? Math.round(total * 0.9) : null,
          };
        });
        return {
          mode: 'stub',
          count_requested: entries.length,
          count_processed: items.length,
          calibration: cal,
          items,
        };
      },
    },

    cytocount_calibrate_control_and_spillover: {
      description: 'Deterministic CytoCount control/spillover calibration bridge',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['control_sha256s'],
        properties: {
          control_sha256s: { type: 'array', items: { type: 'string' } },
          um_per_px: { type: 'number', exclusiveMinimum: 0 },
          px_per_um: { type: 'number', exclusiveMinimum: 0 },
        },
      },
      handler: async (args) => {
        const cal = normalizeCytocountCalibration(args);
        return {
          mode: 'stub',
          calibration: cal,
          controls_evaluated: args.control_sha256s.length,
          spillover_matrix: [
            [1.0, 0.02],
            [0.01, 1.0],
          ],
        };
      },
    },

    cytocount_plan_workflow: {
      description: 'Deterministic CytoCount dilution/seeding workflow planner with stock volume feasibility check',
      inputSchema: {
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
        },
      },
      handler: async (args) => {
        const requiredMl = args.target_cells / args.stock_concentration_cells_per_ml;
        const requiredUl = requiredMl * 1000;
        const feasible = requiredUl <= args.stock_volume_ul;
        return {
          mode: 'stub',
          viability_available: args.viability_available,
          required_volume_ul: Number(requiredUl.toFixed(4)),
          available_volume_ul: args.stock_volume_ul,
          feasible,
          status: feasible ? 'ok' : 'refused',
          ...(feasible ? {} : { refusal_reason: 'Insufficient stock volume for target cell seeding' }),
        };
      },
    },

    cytocount_growth_analytics: {
      description: 'Deterministic CytoCount growth rate & doubling time analytics bridge',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['timepoints_hr', 'counts'],
        properties: {
          timepoints_hr: { type: 'array', items: { type: 'number' } },
          counts: { type: 'array', items: { type: 'number' } },
        },
      },
      handler: async (args) => {
        if (args.timepoints_hr.length !== args.counts.length || args.counts.length < 2) {
          throw new HostError(
            -32602,
            'INVALID_ARGUMENT',
            'timepoints_hr and counts must have matching length >= 2'
          );
        }
        const dt = args.timepoints_hr[args.timepoints_hr.length - 1] - args.timepoints_hr[0];
        const c0 = args.counts[0];
        const c1 = args.counts[args.counts.length - 1];
        if (!(dt > 0) || !(c0 > 0) || !(c1 > 0)) {
          throw new HostError(-32602, 'INVALID_ARGUMENT', 'Time delta and counts must be > 0');
        }
        const growthRatePerHr = Math.log(c1 / c0) / dt;
        const doublingTimeHr = growthRatePerHr > 0 ? Math.log(2) / growthRatePerHr : null;
        return {
          mode: 'stub',
          growth_rate_per_hr: Number(growthRatePerHr.toFixed(6)),
          doubling_time_hr: doublingTimeHr === null ? null : Number(doublingTimeHr.toFixed(4)),
        };
      },
    },
  };

  return normalizeAdapterExports({ tools }, 'cytocount-stub');
}

function normalizeAdapterExports(mod, adapterName) {
  const exported = mod?.default && typeof mod.default === 'object' ? { ...mod.default, ...mod } : mod;
  const toolMap = new Map();

  if (exported?.tools) {
    if (Array.isArray(exported.tools)) {
      for (const entry of exported.tools) {
        if (entry?.name && typeof entry.handler === 'function') {
          toolMap.set(entry.name, {
            name: entry.name,
            adapter: adapterName,
            description: entry.description ?? '',
            inputSchema: entry.inputSchema ?? null,
            timeoutMs: entry.timeoutMs ?? null,
            handler: entry.handler,
          });
        }
      }
    } else if (isPlainObject(exported.tools)) {
      for (const [name, entry] of Object.entries(exported.tools)) {
        if (typeof entry === 'function') {
          toolMap.set(name, {
            name,
            adapter: adapterName,
            description: typeof entry.description === 'string' ? entry.description : '',
            inputSchema: isPlainObject(entry.inputSchema) ? entry.inputSchema : null,
            timeoutMs: typeof entry.timeoutMs === 'number' ? entry.timeoutMs : null,
            handler: entry,
          });
        } else if (isPlainObject(entry) && typeof entry.handler === 'function') {
          toolMap.set(name, {
            name,
            adapter: adapterName,
            description: entry.description ?? '',
            inputSchema: entry.inputSchema ?? null,
            timeoutMs: entry.timeoutMs ?? null,
            handler: entry.handler,
          });
        }
      }
    }
  }

  if (typeof exported?.listTools === 'function' && typeof exported?.runTool === 'function') {
    const listed = exported.listTools();
    if (Array.isArray(listed)) {
      for (const entry of listed) {
        if (entry?.name && !toolMap.has(entry.name)) {
          toolMap.set(entry.name, {
            name: entry.name,
            adapter: adapterName,
            description: entry.description ?? '',
            inputSchema: entry.inputSchema ?? null,
            timeoutMs: entry.timeoutMs ?? null,
            handler: (args, ctx) => exported.runTool(entry.name, args, ctx),
          });
        }
      }
    }
  }

  if (toolMap.size === 0 && typeof exported === 'object') {
    for (const [key, val] of Object.entries(exported)) {
      if (key === 'default' || typeof val !== 'function') continue;
      toolMap.set(key, {
        name: key,
        adapter: adapterName,
        description: typeof val.description === 'string' ? val.description : '',
        inputSchema: isPlainObject(val.inputSchema) ? val.inputSchema : null,
        timeoutMs: typeof val.timeoutMs === 'number' ? val.timeoutMs : null,
        handler: val,
      });
    }
  }

  return {
    name: adapterName,
    tools: toolMap,
    customRunTool: typeof exported?.runTool === 'function' ? exported.runTool : null,
  };
}

export function installStdoutIsolation() {
  const realStdoutWrite = process.stdout.write.bind(process.stdout);
  const stderrConsole = new Console({ stdout: process.stderr, stderr: process.stderr });

  const originalStdoutWrite = process.stdout.write;
  const originalConsole = {
    log: console.log,
    info: console.info,
    warn: console.warn,
    error: console.error,
    debug: console.debug,
    dir: console.dir,
    table: console.table,
    trace: console.trace,
  };

  process.stdout.write = (chunk, encoding, cb) => process.stderr.write(chunk, encoding, cb);
  console.log = stderrConsole.log.bind(stderrConsole);
  console.info = stderrConsole.info.bind(stderrConsole);
  console.warn = stderrConsole.warn.bind(stderrConsole);
  console.error = stderrConsole.error.bind(stderrConsole);
  console.debug = stderrConsole.debug.bind(stderrConsole);
  console.dir = stderrConsole.dir.bind(stderrConsole);
  console.table = stderrConsole.table.bind(stderrConsole);
  console.trace = stderrConsole.trace.bind(stderrConsole);

  return {
    writeJsonRpcLine(obj) {
      const line = safeJsonStringify(obj) + '\n';
      return new Promise((resolve, reject) => {
        realStdoutWrite(line, 'utf8', (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    },
    restore() {
      process.stdout.write = originalStdoutWrite;
      Object.assign(console, originalConsole);
    },
  };
}

export class JsWorkerHost {
  constructor(options = {}) {
    this.workspaceRoot = options.workspaceRoot ? path.resolve(options.workspaceRoot) : null;
    this.defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxTimeoutMs = options.maxTimeoutMs ?? MAX_TIMEOUT_MS;
    this.maxHeapMb = options.maxHeapMb ?? null;
    this.adapters = [];
    this.tools = new Map();
    this.activeAborts = new Set();
    this.shuttingDown = false;
  }

  async loadAdapter(spec) {
    let loaded;
    if (spec === 'builtin:cytocount') {
      loaded = await createCytocountBridgeAdapter();
    } else {
      const resolved = path.resolve(spec);
      const mod = await import(pathToFileURL(resolved).href);
      loaded = normalizeAdapterExports(mod, path.basename(resolved));
    }

    this.adapters.push(loaded);
    for (const [name, tool] of loaded.tools.entries()) {
      this.tools.set(name, tool);
    }
    return loaded;
  }

  listTools() {
    return Array.from(this.tools.values()).map((t) => ({
      name: t.name,
      adapter: t.adapter,
      description: t.description,
      inputSchema: t.inputSchema,
    }));
  }

  async runTool(params) {
    if (!isPlainObject(params) || typeof params.tool !== 'string' || params.tool.length === 0) {
      throw new HostError(-32602, 'MISSING_REQUIRED_ARGUMENT', 'run_tool requires non-empty string "tool"', {
        executed: false,
      });
    }

    const toolName = params.tool;
    const tool = this.tools.get(toolName);
    if (!tool) {
      const didYouMean = suggestKeys(toolName, Array.from(this.tools.keys()));
      throw new HostError(-32601, 'NOT_FOUND', `Unknown tool: ${toolName}`, {
        executed: false,
        didYouMean,
      });
    }

    const args = params.args === undefined ? {} : params.args;
    validateArgsAgainstSchema(args, tool.inputSchema);

    let effectiveRoot = this.workspaceRoot;
    if (typeof params.workspaceRoot === 'string' && params.workspaceRoot.length > 0) {
      if (this.workspaceRoot) {
        effectiveRoot = resolveWorkspacePath(params.workspaceRoot, this.workspaceRoot);
      } else {
        effectiveRoot = path.resolve(params.workspaceRoot);
      }
    }

    const requestedTimeout = params.timeoutMs ?? tool.timeoutMs ?? this.defaultTimeoutMs;
    if (
      typeof requestedTimeout !== 'number' ||
      !Number.isFinite(requestedTimeout) ||
      requestedTimeout <= 0
    ) {
      throw new HostError(-32602, 'INVALID_ARGUMENT', 'timeoutMs must be a positive number', {
        executed: false,
      });
    }
    const timeoutMs = Math.min(requestedTimeout, this.maxTimeoutMs);

    if (this.maxHeapMb && this.maxHeapMb > 0) {
      const heapMb = process.memoryUsage().heapUsed / (1024 * 1024);
      if (heapMb > this.maxHeapMb) {
        throw new HostError(
          -32004,
          'SUBPROCESS_ERROR',
          `Heap usage ${heapMb.toFixed(1)} MB exceeds limit ${this.maxHeapMb} MB`,
          { executed: false }
        );
      }
    }

    const abortController = new AbortController();
    this.activeAborts.add(abortController);

    const ctx = {
      tool: toolName,
      workspaceRoot: effectiveRoot,
      signal: abortController.signal,
      host: {
        inspectImageMetadata: (input) => inspectImageMetadata(input, { workspaceRoot: effectiveRoot }),
        resolveWorkspacePath: (targetPath) => resolveWorkspacePath(targetPath, effectiveRoot),
        sha256: (data) => sha256Hex(Buffer.isBuffer(data) ? data : Buffer.from(data)),
      },
    };

    let timer;
    try {
      const executionPromise = Promise.resolve().then(() => tool.handler(args, ctx));
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
          abortController.abort(new Error(`Tool "${toolName}" exceeded ${timeoutMs}ms timeout`));
          reject(
            new HostError(
              -32001,
              'JOB_TIMEOUT',
              `Tool "${toolName}" timed out after ${timeoutMs}ms`,
              { executed: true }
            )
          );
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      });

      const result = await Promise.race([executionPromise, timeoutPromise]);
      // Ensure non-finite numbers are caught inside runTool before RPC response serialization
      safeJsonStringify(result ?? null);
      return result ?? null;
    } finally {
      if (timer) clearTimeout(timer);
      this.activeAborts.delete(abortController);
    }
  }

  abortAll() {
    this.shuttingDown = true;
    for (const ac of this.activeAborts) {
      ac.abort(new Error('Host shutting down'));
    }
  }

  async handleRpcRequest(req) {
    if (!isPlainObject(req) || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      throw new HostError(-32600, 'INVALID_ARGUMENT', 'Invalid JSON-RPC 2.0 request');
    }

    const params = req.params === undefined ? {} : req.params;

    switch (req.method) {
      case 'ping':
        return {
          ok: true,
          runtime: 'node',
          nodeVersion: process.version,
          pid: process.pid,
          workspaceRoot: this.workspaceRoot,
          adapters: this.adapters.map((a) => a.name),
          toolCount: this.tools.size,
        };

      case 'list_tools':
        return {
          tools: this.listTools(),
        };

      case 'run_tool':
        return await this.runTool(params);

      case 'inspect_image_metadata':
        return inspectImageMetadata(params, { workspaceRoot: this.workspaceRoot });

      case 'shutdown':
        this.abortAll();
        return { ok: true, shuttingDown: true };

      default:
        throw new HostError(-32601, 'NOT_FOUND', `Unknown JSON-RPC method: ${req.method}`);
    }
  }
}

function parseCliArgs(argv) {
  const opts = {
    adapters: [],
    workspaceRoot: process.env.OSI_WORKSPACE_ROOT || null,
    timeoutMs: process.env.OSI_TOOL_TIMEOUT_MS ? Number(process.env.OSI_TOOL_TIMEOUT_MS) : DEFAULT_TIMEOUT_MS,
    maxHeapMb: process.env.OSI_MAX_HEAP_MB ? Number(process.env.OSI_MAX_HEAP_MB) : null,
  };

  if (process.env.OSI_ADAPTER_PATH) {
    for (const p of process.env.OSI_ADAPTER_PATH.split(path.delimiter).filter(Boolean)) {
      opts.adapters.push(p);
    }
  }
  if (process.env.OSI_BUILTIN_ADAPTERS) {
    for (const b of process.env.OSI_BUILTIN_ADAPTERS.split(',').map((s) => s.trim()).filter(Boolean)) {
      opts.adapters.push(b.startsWith('builtin:') ? b : `builtin:${b}`);
    }
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--adapter' && i + 1 < argv.length) {
      opts.adapters.push(argv[++i]);
    } else if (arg === '--cytocount') {
      opts.adapters.push('builtin:cytocount');
    } else if (arg === '--workspace-root' && i + 1 < argv.length) {
      opts.workspaceRoot = argv[++i];
    } else if (arg === '--timeout-ms' && i + 1 < argv.length) {
      opts.timeoutMs = Number(argv[++i]);
    } else if (arg === '--max-heap-mb' && i + 1 < argv.length) {
      opts.maxHeapMb = Number(argv[++i]);
    }
  }
  return opts;
}

export async function runStdioHost(argv = process.argv.slice(2)) {
  const iso = installStdoutIsolation();
  const opts = parseCliArgs(argv);
  const host = new JsWorkerHost(opts);

  for (const spec of opts.adapters) {
    await host.loadAdapter(spec);
  }

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  let shutdownRequested = false;
  let exitCode = 0;
  let pending = Promise.resolve();

  const initiateExit = (code = 0, fromSignal = false) => {
    if (shutdownRequested) return;
    shutdownRequested = true;
    exitCode = code;
    host.abortAll();
    rl.close();
    if (typeof process.stdin.pause === 'function') process.stdin.pause();
    if (typeof process.stdin.unref === 'function') process.stdin.unref();
    if (fromSignal) {
      setTimeout(() => process.exit(exitCode), 250).unref();
    }
  };

  const onSignal = () => initiateExit(0, true);
  process.on('SIGTERM', onSignal);
  process.on('SIGINT', onSignal);

  rl.on('line', (rawLine) => {
    const line = rawLine.trim();
    if (line.length === 0) return;

    pending = pending.then(async () => {
      let req;
      try {
        req = JSON.parse(line);
      } catch (err) {
        await iso.writeJsonRpcLine({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: `Parse error: ${err.message}`,
            data: { schemaVersion: 'error.v1', code: 'INVALID_ARGUMENT', executed: false },
          },
        });
        return;
      }

      const hasId = isPlainObject(req) && Object.prototype.hasOwnProperty.call(req, 'id');
      const reqId = hasId ? req.id : null;

      try {
        const result = await host.handleRpcRequest(req);
        if (hasId) {
          await iso.writeJsonRpcLine({
            jsonrpc: '2.0',
            id: reqId,
            result,
          });
        }
        if (isPlainObject(req) && req.method === 'shutdown') {
          initiateExit(0);
        }
      } catch (err) {
        const rpcError =
          err instanceof HostError
            ? err.toJsonRpcError()
            : {
                code: -32000,
                message: err instanceof Error ? err.message : String(err),
                data: {
                  schemaVersion: 'error.v1',
                  code: 'SUBPROCESS_ERROR',
                  executed: true,
                  message: err instanceof Error ? err.message : String(err),
                },
              };
        if (hasId || !isPlainObject(req) || req.jsonrpc !== '2.0') {
          await iso.writeJsonRpcLine({
            jsonrpc: '2.0',
            id: reqId,
            error: rpcError,
          });
        }
      }
    });
  });

  await new Promise((resolve) => {
    rl.once('close', () => {
      pending.finally(() => resolve());
    });
  });

  process.removeListener('SIGTERM', onSignal);
  process.removeListener('SIGINT', onSignal);
  iso.restore();
  process.exitCode = exitCode;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url));
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
})();

if (isMain) {
  runStdioHost().catch((err) => {
    process.stderr.write(`js-host fatal: ${err?.stack || err}\n`);
    process.exit(1);
  });
}
