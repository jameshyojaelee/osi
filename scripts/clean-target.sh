#!/usr/bin/env bash
set -euo pipefail

# Rust build-artifact hygiene helper for OpenScienceInfra.
# Keeps target/ disk usage lean (< 5 GB budget) to prevent local SSD ENOSPC.
#
# Usage:
#   scripts/clean-target.sh            # Prune incremental caches
#   scripts/clean-target.sh --check    # Report size and fail if > --max-mb (default 5120)
#   scripts/clean-target.sh --all      # Full `cargo clean`
#   scripts/clean-target.sh --max-mb N # Override budget threshold in MiB (default: 5120)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_TARGET="${REPO_ROOT}/target"

MODE="prune"
MAX_MB=5120

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) MODE="check"; shift ;;
    --all) MODE="all"; shift ;;
    --prune|--stale) MODE="prune"; shift ;;
    --max-mb)
      if [[ $# -lt 2 ]]; then
        echo "Error: --max-mb requires an integer argument" >&2
        exit 2
      fi
      MAX_MB="$2"
      shift 2
      ;;
    -h|--help) sed -n '3,12p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

dir_kb() {
  if [[ -d "$1" ]]; then du -sk "$1" | awk '{print $1}'; else echo 0; fi
}

report_size() {
  local kb mb
  kb="$(dir_kb "$ROOT_TARGET")"
  mb=$((kb / 1024))
  printf '[%s] target/=%d MiB (budget=%d MiB)\n' "$1" "$mb" "$MAX_MB"
  LAST_MB="$mb"
}

LAST_MB=0
case "$MODE" in
  check)
    report_size "check"
    if (( LAST_MB > MAX_MB )); then
      echo "Rust target/ usage (${LAST_MB} MiB) exceeds budget (${MAX_MB} MiB). Run 'bash scripts/clean-target.sh' or '--all'." >&2
      exit 1
    fi
    ;;
  prune)
    report_size "before"
    if [[ -d "$ROOT_TARGET" ]]; then
      find "$ROOT_TARGET" -maxdepth 3 -type d -name incremental -exec rm -rf {} + 2>/dev/null || true
    fi
    report_size "after"
    ;;
  all)
    report_size "before"
    cargo clean --manifest-path "${REPO_ROOT}/Cargo.toml"
    report_size "after"
    ;;
esac
