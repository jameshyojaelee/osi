import { STYLE, type HandoffRequest } from './handoff.ts';
import { sha256Hex } from './hash.ts';

type Invoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

/** Null in an ordinary browser, where a page can only offer downloads. */
export function hostInvoke(): Invoke | null {
  const internals = (globalThis as { __TAURI_INTERNALS__?: { invoke?: Invoke } }).__TAURI_INTERNALS__;
  return typeof internals?.invoke === 'function' ? internals.invoke : null;
}

function base64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

/** The host makes the envelope and takes the sender from the window, so the page cannot pose as another app. */
export async function publishToVault(invoke: Invoke, request: HandoffRequest): Promise<string> {
  const bytes = new TextEncoder().encode(request.payload);
  const response = (await invoke('plugin:osi|write_handoff', {
    input: {
      toApp: request.toApp,
      payloadContract: request.payloadContract,
      mimeType: request.mimeType,
      label: request.label.normalize('NFC'),
      fileName: request.fileName,
      bytesBase64: base64(bytes),
      sourceSha256: request.sourceSha256 ?? sha256Hex(bytes),
      rawInputSha256s: request.rawInputSha256s ?? [],
      styleContract: STYLE,
      ...(request.calibration ? { calibration: request.calibration } : {}),
    },
  })) as { relativeDirectory?: string };
  return response.relativeDirectory ?? 'Handoff';
}
