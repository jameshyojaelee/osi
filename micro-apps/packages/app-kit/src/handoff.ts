import { canonicalJson, OKABE_ITO, PLATE_MIME, plateToJson, type PlateDocument } from '@openscienceinfra/plate-kit';
import { invalid } from './errors.ts';
import { sha256Hex, uuidV4, uuidV7 } from './hash.ts';

export interface CalibrationExtras {
  renderedWidthPx?: number;
  renderedHeightPx?: number;
  umPerExportedPx?: number;
}

export type Calibration =
  | ({ status: 'measured'; umPerPx: number } & CalibrationExtras)
  | ({ status: 'bound'; umPerPx: number } & CalibrationExtras)
  | ({ status: 'refused'; umPerPx: null } & CalibrationExtras);

/** A missing scale is refused. It never becomes 1. */
export function calibrationFrom(umPerPx: number | null | undefined): Calibration {
  if (umPerPx === null || umPerPx === undefined) return { status: 'refused', umPerPx: null };
  if (!(Number.isFinite(umPerPx) && umPerPx > 0)) invalid('um_per_px must be a number above 0');
  return { status: 'measured', umPerPx };
}

export const STYLE = { paletteId: 'okabe-ito', fontFloorPt: 7 } as const;
export const PALETTE = Object.values(OKABE_ITO);

const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const MIME_RE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}(; *[A-Za-z0-9_.-]+=[ -~]+)*$/;
const FILENAME_RE = /^[^.\\/:\x00-\x1f\x7f][^\\/:\x00-\x1f\x7f]*$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const EMBEDDED_PATH_RE = /(?:^|[\s(=["',;])(?:\/|~\/|[A-Za-z]:\/|file:)/i;
const FORBIDDEN_FILENAMES = new Set(['envelope.json', 'handoff.json']);
const PAYLOAD_CONTRACTS = new Set([
  'osi.panel.svg/1',
  'osi.panel.svg-raster/1',
  'osi.panel.png/1',
  'osi.table/1',
  'osi.plate/1',
  'osi.roi/1',
  'osi.design/1',
]);
const ALLOWED_CALIBRATION_KEYS = new Set([
  'status',
  'umPerPx',
  'renderedWidthPx',
  'renderedHeightPx',
  'umPerExportedPx',
]);

export interface HandoffEnvelope {
  schemaVersion: 'osi-handoff-v2';
  handoffId: string;
  fromApp: string;
  toApp: string;
  payloadContract: 'osi.plate/1' | 'osi.table/1';
  mimeType: string;
  label: string;
  artifactId: string;
  fileName: string;
  sizeBytes: number;
  rawSha256: string;
  provenance: { sourceSha256: string; rawInputSha256s: string[] };
  createdAtIso: string;
  calibration?: Calibration;
  styleContract?: typeof STYLE;
}

export interface HandoffRequest {
  fromApp: string;
  toApp: string;
  payloadContract: HandoffEnvelope['payloadContract'];
  mimeType: string;
  fileName: string;
  label: string;
  payload: string;
  /** Hash of what this payload was made from. Defaults to the payload itself, for an original. */
  sourceSha256?: string;
  rawInputSha256s?: string[];
  calibration?: Calibration;
}

/** `osi-core` refuses text that contains backslashes, control characters, or embedded host paths/URIs. */
function checkText(name: string, text: string): void {
  if (text.includes('\\') || EMBEDDED_PATH_RE.test(text)) {
    invalid(`${name} may not contain a host path, file: URI, backslash, or slash-prefixed token`);
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) invalid(`${name} may not contain control characters`);
}

function validateCalibration(cal: Calibration): Calibration {
  if (typeof cal !== 'object' || cal === null || Array.isArray(cal)) {
    invalid('calibration must be an object');
  }
  for (const key of Object.keys(cal)) {
    if (!ALLOWED_CALIBRATION_KEYS.has(key)) invalid(`calibration has unknown field "${key}"`);
  }
  const extras: CalibrationExtras = {};
  if (cal.renderedWidthPx !== undefined) {
    if (typeof cal.renderedWidthPx !== 'number' || !Number.isInteger(cal.renderedWidthPx) || cal.renderedWidthPx < 1) {
      invalid('calibration.renderedWidthPx must be an integer >= 1');
    }
    extras.renderedWidthPx = cal.renderedWidthPx;
  }
  if (cal.renderedHeightPx !== undefined) {
    if (typeof cal.renderedHeightPx !== 'number' || !Number.isInteger(cal.renderedHeightPx) || cal.renderedHeightPx < 1) {
      invalid('calibration.renderedHeightPx must be an integer >= 1');
    }
    extras.renderedHeightPx = cal.renderedHeightPx;
  }
  if (cal.umPerExportedPx !== undefined) {
    if (typeof cal.umPerExportedPx !== 'number' || !Number.isFinite(cal.umPerExportedPx) || cal.umPerExportedPx <= 0) {
      invalid('calibration.umPerExportedPx must be a finite number above 0');
    }
    extras.umPerExportedPx = cal.umPerExportedPx;
  }
  if (cal.status === 'refused') {
    if (cal.umPerPx !== null) invalid('calibration.umPerPx must be null when status is refused');
    return { status: 'refused', umPerPx: null, ...extras };
  }
  if (cal.status === 'measured' || cal.status === 'bound') {
    if (typeof cal.umPerPx !== 'number' || !Number.isFinite(cal.umPerPx) || cal.umPerPx <= 0) {
      invalid(`calibration.umPerPx must be a finite number above 0 when status is ${cal.status}`);
    }
    return { status: cal.status, umPerPx: cal.umPerPx, ...extras };
  }
  invalid('calibration.status must be measured, bound, or refused');
}

/** RFC 8785 JCS serialization of `envelope.json` (no spaces, sorted keys, no trailing newline) required by `osi-core`. */
export function canonicalEnvelopeJson(envelope: HandoffEnvelope): string {
  return canonicalJson(envelope);
}

/** The envelope and the exact bytes it describes, validated against `schemas/handoff.v2.schema.json`. */
export function createHandoff(request: HandoffRequest): { envelope: HandoffEnvelope; bytes: Uint8Array } {
  if (typeof request.fromApp !== 'string' || !APP_SLUG_RE.test(request.fromApp)) {
    invalid('fromApp must match ^[a-z0-9][a-z0-9-]{0,63}$');
  }
  if (typeof request.toApp !== 'string' || !APP_SLUG_RE.test(request.toApp)) {
    invalid('toApp must match ^[a-z0-9][a-z0-9-]{0,63}$');
  }
  if (!PAYLOAD_CONTRACTS.has(request.payloadContract)) {
    invalid(`Unsupported payloadContract "${String(request.payloadContract)}"`);
  }
  if (typeof request.mimeType !== 'string' || request.mimeType.length > 255 || !MIME_RE.test(request.mimeType)) {
    invalid(`Invalid mimeType "${String(request.mimeType)}"`);
  }
  if (
    typeof request.fileName !== 'string' ||
    request.fileName.length === 0 ||
    request.fileName.length > 255 ||
    request.fileName !== request.fileName.trim() ||
    request.fileName.endsWith('.') ||
    FORBIDDEN_FILENAMES.has(request.fileName.toLowerCase()) ||
    request.fileName.includes('..') ||
    !FILENAME_RE.test(request.fileName)
  ) {
    invalid('fileName must be a clean relative file name (1..255 chars, not dot-prefixed, no trailing dot/space, not envelope.json/handoff.json, no slashes or colons)');
  }
  checkText('fileName', request.fileName);

  const lowerFile = request.fileName.toLowerCase();
  const baseMime = request.mimeType.split(';', 1)[0]!.trim().toLowerCase();
  const contract: string = request.payloadContract;
  const isSvgContract = contract === 'osi.panel.svg/1' || contract === 'osi.panel.svg-raster/1';
  const isPngContract = contract === 'osi.panel.png/1';
  if (isSvgContract) {
    if (baseMime !== 'image/svg+xml' || !lowerFile.endsWith('.svg')) {
      invalid(`${contract} requires mimeType image/svg+xml and a .svg fileName`);
    }
  } else if (baseMime === 'image/svg+xml' || lowerFile.endsWith('.svg')) {
    invalid('SVG payloads must use osi.panel.svg/1 or osi.panel.svg-raster/1');
  }
  if (isPngContract) {
    if (baseMime !== 'image/png' || !lowerFile.endsWith('.png')) {
      invalid('osi.panel.png/1 requires mimeType image/png and a .png fileName');
    }
  } else if (baseMime === 'image/png' || lowerFile.endsWith('.png')) {
    invalid('PNG payloads must use osi.panel.png/1');
  }

  const label = request.label.normalize('NFC');
  checkText('label', label);
  if (label.length > 512) invalid('label may have 512 characters at most');

  const bytes = new TextEncoder().encode(request.payload);
  const rawSha256 = sha256Hex(bytes);
  const sourceSha256 = request.sourceSha256 ?? rawSha256;
  if (typeof sourceSha256 !== 'string' || !SHA256_RE.test(sourceSha256)) {
    invalid('sourceSha256 must be a 64-character lowercase hex SHA-256');
  }
  const rawInputSha256s = request.rawInputSha256s ?? [];
  if (!Array.isArray(rawInputSha256s) || rawInputSha256s.some((h) => typeof h !== 'string' || !SHA256_RE.test(h))) {
    invalid('rawInputSha256s must be an array of 64-character lowercase hex SHA-256 digests');
  }
  const validatedCal = request.calibration !== undefined ? validateCalibration(request.calibration) : undefined;

  const now = new Date();
  return {
    bytes,
    envelope: {
      schemaVersion: 'osi-handoff-v2',
      handoffId: uuidV4(),
      fromApp: request.fromApp,
      toApp: request.toApp,
      payloadContract: request.payloadContract,
      mimeType: request.mimeType,
      label,
      artifactId: uuidV7(now.getTime()),
      fileName: request.fileName,
      sizeBytes: bytes.length,
      rawSha256,
      provenance: { sourceSha256, rawInputSha256s: [...rawInputSha256s] },
      createdAtIso: now.toISOString(),
      ...(validatedCal ? { calibration: validatedCal } : {}),
      styleContract: STYLE,
    },
  };
}

export function plateHandoff(plate: PlateDocument, fromApp: string, toApp: string) {
  return createHandoff({
    fromApp,
    toApp,
    payloadContract: 'osi.plate/1',
    mimeType: PLATE_MIME,
    fileName: `${plate.plateId}.osi-plate.json`,
    label: plate.label,
    payload: plateToJson(plate),
  });
}
