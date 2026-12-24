"""OpenScienceInfra py_host.py adapter for Tier C Uv Assay (`tier-c-uv-assay`)."""

from __future__ import annotations

import csv
import json
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

APP_ID = "tier-c-uv-assay"
ENGINE_OWNER = "tier-c-uv-assay"
DEFAULT_PALETTE = "okabe-ito"
PRIVACY_FLOOR = "summary_only"


def _resolve_path(raw_path: str, ctx: Dict[str, Any]) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("inputPath must be a non-empty string")
    resolver = ctx.get("resolve_path")
    if callable(resolver):
        resolved = Path(resolver(raw_path))
    else:
        ws = ctx.get("workspace_root") or ctx.get("workspaceRoot")
        resolved = (Path(ws) / raw_path).resolve() if ws else Path(raw_path).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Input file not found: {Path(raw_path).name}")
    return resolved


def _parse_series(resolved: Path) -> List[Tuple[float, float]]:
    if resolved.suffix.lower() == ".csv":
        points: List[Tuple[float, float]] = []
        with resolved.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.reader(fh)
            for idx, row in enumerate(reader):
                if not row or len(row) < 2:
                    continue
                if idx == 0:
                    try:
                        float(row[0])
                    except ValueError:
                        continue
                x = float(row[0])
                y = float(row[1])
                if not (math.isfinite(x) and math.isfinite(y)):
                    raise ValueError(f"Non-finite numeric value on CSV line {idx + 1}")
                points.append((x, y))
        return points

    payload = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("series"), list):
        raise ValueError('JSON input must contain a "series" list')
    points = []
    for idx, entry in enumerate(payload["series"]):
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid series entry at index {idx}")
        x = float(entry["x"])
        y = float(entry["y"])
        if not (math.isfinite(x) and math.isfinite(y)):
            raise ValueError(f"Non-finite series entry at index {idx}")
        points.append((x, y))
    return points


def _summarize_series(points: List[Tuple[float, float]]) -> Dict[str, Any]:
    n = len(points)
    if n == 0:
        return {"n_points": 0, "mean_y": None, "sd_y": None, "cv_percent": None}
    ys = [pt[1] for pt in points]
    mean_y = sum(ys) / n
    variance = sum((y - mean_y) ** 2 for y in ys) / (n - 1) if n > 1 else 0.0
    sd_y = math.sqrt(variance)
    cv_percent = (sd_y / abs(mean_y)) * 100.0 if mean_y != 0.0 else None
    return {
        "n_points": n,
        "mean_y": round(mean_y, 6),
        "sd_y": round(sd_y, 6),
        "cv_percent": round(cv_percent, 6) if cv_percent is not None else None,
    }


def _gc_fraction(inline_sequence: Optional[str]) -> Optional[float]:
    if inline_sequence is None:
        return None
    lines = [
        ln.strip()
        for ln in str(inline_sequence).splitlines()
        if ln.strip() and not ln.strip().startswith(">")
    ]
    seq = "".join(lines).upper()
    if not seq or any(ch not in "ACGTUN" for ch in seq):
        raise ValueError("inline_sequence must contain only valid DNA/RNA bases (A, C, G, T/U, N)")
    gc = sum(1 for ch in seq if ch in ("G", "C"))
    return round(gc / len(seq), 6)


def _handle_analyze(args: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    resolved = _resolve_path(str(args["inputPath"]), ctx)
    points = _parse_series(resolved)
    metrics = _summarize_series(points)
    metrics["gc_fraction"] = _gc_fraction(args.get("inline_sequence"))

    if "um_per_px" in args and args["um_per_px"] is not None:
        um_per_px = float(args["um_per_px"])
        if not math.isfinite(um_per_px) or um_per_px <= 0.0:
            raise ValueError("um_per_px must be a finite number > 0")
        calibration: Dict[str, Any] = {"status": "measured", "um_per_px": um_per_px}
    else:
        calibration = {"status": "refused", "um_per_px": None}

    status = "qc_flagged" if metrics["n_points"] == 0 else "ok"
    return {
        "status": status,
        "app": APP_ID,
        "engineOwner": ENGINE_OWNER,
        "palette": DEFAULT_PALETTE,
        "privacyFloor": PRIVACY_FLOOR,
        "labstyleStrict": os.environ.get("LABSTYLE_STRICT") == "1",
        "dryRun": bool(args.get("dryRun", False)),
        "calibration": calibration,
        "metrics": metrics,
    }


TOOLS: Dict[str, Dict[str, Any]] = {
    "analyze": {
        "description": (
            "Run deterministic Python assay QC with closed schemas, valid Auto-UI widget hints, "
            "LABSTYLE_STRICT=1, and um_per_px calibration enforcement."
        ),
        "pathKeys": ["inputPath", "designRef"],
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["inputPath"],
            "properties": {
                "inputPath": {
                    "type": "string",
                    "minLength": 1,
                    "title": "Input assay JSON or CSV path",
                    "x-osi-vault-path": True,
                },
                "inline_sequence": {
                    "type": "string",
                    "minLength": 1,
                    "title": "Optional amplicon or target DNA sequence",
                    "x-osi-widget": "sequence-editor",
                    "x-osi-alphabet": "dna",
                },
                "plate_map": {
                    "type": "object",
                    "additionalProperties": False,
                    "patternProperties": {
                        "^[A-H](?:[1-9]|1[0-2])$": {
                            "type": "string",
                            "enum": ["Control", "Sample", "Standard", "Blank"],
                        }
                    },
                    "title": "Optional 96-well plate layout",
                    "x-osi-widget": "plate-map",
                },
                "designRef": {
                    "type": "string",
                    "minLength": 1,
                    "title": "Confirmed design.v1 reference path",
                    "x-osi-vault-path": True,
                },
                "um_per_px": {
                    "type": "number",
                    "exclusiveMinimum": 0,
                    "title": "Spatial calibration (um/px; never defaulted to 1.0)",
                },
                "dryRun": {
                    "type": "boolean",
                    "title": "Validate inputs without writing artifacts",
                },
            },
        },
        "handler": _handle_analyze,
    }
}


def list_tools() -> List[Dict[str, Any]]:
    return [
        {
            "name": name,
            "description": spec["description"],
            "inputSchema": spec["inputSchema"],
            "pathKeys": spec["pathKeys"],
        }
        for name, spec in TOOLS.items()
    ]


def run_tool(name: str, args: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    if name not in TOOLS:
        raise ValueError(f"Unknown tool: {name}")
    return TOOLS[name]["handler"](args, ctx)
