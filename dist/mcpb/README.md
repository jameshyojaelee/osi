# `@openscienceinfra/mcpb`

Claude Desktop Extension (`.mcpb`) manifest and reproducible bundle builder for **OpenScienceInfra** (`openscienceinfra`).

## Included Files

- `manifest.json` — Claude Desktop `.mcpb` (`manifest_version: "0.3"`) manifest invoking `openscienceinfra mcp --stdio` with:
  - Default Project Vault: `~/OSI-Vault` (never `~/Documents` on desktop, preventing cloud auto-sync of unpublished research data).
  - Default Privacy Shield tier: `summary_only` (zero pixels by default; hash-bound human approval required before releasing stripped `<=512px` QC thumbnails).
  - Optional `pinned_apps` configuration (`OSI_PINNED_APPS`) and full declaration of all 8 Meta-MCP tools (`osi_inspect`, `osi_find`, `osi_run`, `osi_act`, `osi_job`, `osi_vault`, `osi_open_gui`, `osi_install`).
- `package.json` — `@openscienceinfra/mcpb` ESM package metadata (`"type": "module"`, Node `>=20`, zero external runtime dependencies).
- `build-mcpb.mjs` — Validates `manifest.json` and `package.json`, builds a byte-for-byte deterministic `.mcpb` ZIP archive, and emits `<bundle>.sha256` + `checksums.json`.
- `build-mcpb.test.mjs` — `node:test` verification suite for manifest invariants, reproducibility, SHA-256 tamper detection, and PKZIP interoperability.

## Usage

Validate `manifest.json` without writing artifacts:

```bash
node dist/mcpb/build-mcpb.mjs --validate-only
```

Build a reproducible `.mcpb` bundle + SHA-256 manifest into an output directory:

```bash
node dist/mcpb/build-mcpb.mjs --out /tmp/osi-mcpb-out
```

Verify an existing build directory:

```bash
node dist/mcpb/build-mcpb.mjs --verify --out /tmp/osi-mcpb-out
```

Run the test suite:

```bash
node --test dist/mcpb/build-mcpb.test.mjs
```

## Installing in Claude Desktop

1. Ensure `openscienceinfra` is built and available on `PATH` (or package it with `--include-binary /path/to/openscienceinfra`).
2. Open Claude Desktop → **Settings → Extensions → Advanced settings → Install Extension...** (or drag and drop `openscienceinfra-0.1.0.mcpb` onto Claude Desktop).
3. Confirm the vault directory (`~/OSI-Vault`) and privacy tier (`summary_only`) in the extension configuration form.
