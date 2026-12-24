import { OKABE_ITO, PLATE_MIME, plateToJson, type PlateDocument } from '@openscienceinfra/plate-kit';
import { invalid } from './errors.ts';
import { sha256Hex, uuidV4, uuidV7 } from './hash.ts';

export type Calibration =
  | { status: 'measured'; umPerPx: number }
  | { status: 'bound'; umPerPx: number }
  | { status: 'refused'; umPerPx: null };

/** A missing scale is refused. It never becomes 1. */
export function calibrationFrom(umPerPx: number | null | undefined): Calibration {
  if (umPerPx === null || umPerPx === undefined) return { status: 'refused', umPerPx: null };
  if (!(Number.isFinite(umPerPx) && umPerPx > 0)) invalid('um_per_px must be a number above 0');
  return { status: 'measured', umPerPx };
}

export const STYLE = { paletteId: 'okabe-ito', fontFloorPt: 7 } as const;
export const PALETTE = Object.values(OKABE_ITO);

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

/** `osi-core` refuses text that looks like an absolute path, and that includes a slash on its own. */
function checkText(name: string, text: string): void {
  if (text.includes('\\') || text.split(/\s+/).some((w) => w.startsWith('/') || w.startsWith('~/') || w.slice(1, 3) === ':/' || /^file:/i.test(w))) {
    invalid(`${name} may not contain a path, a backslash or a word that starts with /`);
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) invalid(`${name} may not contain control characters`);
}

/** The envelope and the exact bytes it describes. */
export function createHandoff(request: HandoffRequest): { envelope: HandoffEnvelope; bytes: Uint8Array } {
  const bytes = new TextEncoder().encode(request.payload);
  const rawSha256 = sha256Hex(bytes);
  const label = request.label.normalize('NFC');
  checkText('label', label);
  checkText('fileName', request.fileName);
  if (label.length > 512) invalid('label may have 512 characters at most');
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
      provenance: { sourceSha256: request.sourceSha256 ?? rawSha256, rawInputSha256s: request.rawInputSha256s ?? [] },
      createdAtIso: now.toISOString(),
      ...(request.calibration ? { calibration: request.calibration } : {}),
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
