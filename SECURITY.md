# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and latest tagged release of OpenScienceInfra (`osi-core`, `osi-platform-core`, `osi-supervisor`, `osi-cli`, `packages/osi-standards`, `shims/`, `mcp-apps/`, and `micro-apps/`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security, privacy/PHI-leak, sandbox-escape, or cryptographic verification vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories for this repository ("Security" -> "Report a vulnerability"). Please include:

- A clear description of the vulnerability and affected component(s)
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security invariant (e.g., Vault confinement, `strict_offline` / `summary_only` privacy wall, SVG/PNG firewall, TUF signature verification, or approval token binding)

We aim to acknowledge reports within 48 hours and provide a remediation timeline once reproduced.
