---
name: tier-b-microapp
description: Tier B Web/JS micro-app enforcing summary_only privacy, okabe-ito palette, um_per_px calibration checks, and canonical engineOwner delegation to sigcurve.
---

# Tier B Microapp (`tier-b-microapp`)

- **Tier:** B
- **Discipline:** biology
- **Engine Owner:** `sigcurve`
- **Runtime:** `web-wasm` (`shims/js-host.mjs` + `adapter.mjs`)
- **Privacy Floor:** `summary_only` (zero raw pixels by default; `~/OSI-Vault` desktop root)
- **Calibration Unit:** `um_per_px` (refuse when missing; never default to `1.0`)
- **Default Palette:** `okabe-ito`

## Capabilities

- `tier-b-microapp.analyze`: Deterministically validates inputs, enforces `um_per_px` spatial calibration without fabrication, summarizes quantitative series metrics, and prepares canonical handoff payloads for `sigcurve`.

## Non-Negotiable Rules

1. Delegate nonlinear regression, statistical inference, and heavy codecs to `sigcurve`; never duplicate solver math in this micro-app.
2. Require confirmed `design.v1` (`source: "user_confirmed"`) before computing inferential p-values across biological units.
3. Enforce closed JSON schemas (`additionalProperties: false`, `allowlistOnly: true`) and explicit input paths (`x-osi-vault-path: true`).
4. Report missing spatial calibration as `status: "refused"` with `um_per_px: null` — never fabricate `1.0`.
5. Keep categorical visualizations on `okabe-ito` and validate offline with `tests/synthetic_ground_truth.test.mjs` and `openscienceinfra verify --app .`.

## References

- Method specification: [references/method.md](references/method.md)
- Lessons learned & QC guardrails: [references/lessons.md](references/lessons.md)
