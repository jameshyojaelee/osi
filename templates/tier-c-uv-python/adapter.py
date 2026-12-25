"""OpenScienceInfra py_host.py adapter for Tier C Uv Assay (`tier-c-uv-assay`)."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

APP_ID = "tier-c-uv-assay"
ENGINE_OWNER = "tier-c-uv-assay"
DEFAULT_PALETTE = "okabe-ito"
PRIVACY_FLOOR = "summary_only"

MAX_INPUT_BYTES = 16 * 1024 * 1024
_STRICT_NUM_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_WELL_ID_RE = re.compile(r"^[A-H](?:[1-9]|1[0-2])$")
_ALLOWED_WELL_ROLES = ("Control", "Sample", "Standard", "Blank")


def _check_json_type(val: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(val, str)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    if expected == "null":
        return val is None
    return True


def _validate_value_against_schema(
    val: Any,
    schema: Dict[str, Any],
    label: str,
    is_top_level: bool = False,
) -> None:
    expected_type = schema.get("type")
    if expected_type is not None:
        types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_check_json_type(val, t) for t in types):
            msg = (
                "INVALID_ARGUMENT: Tool arguments must be a JSON object"
                if is_top_level
                else f'INVALID_ARGUMENT: Argument "{label}" expected type {"|".join(str(t) for t in types)}'
            )
            raise ValueError(msg)

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list):
        if not any((isinstance(val, bool) == isinstance(item, bool)) and val == item for item in enum_vals):
            raise ValueError(
                f'INVALID_ARGUMENT: Argument "{label}" must be one of: {", ".join(str(v) for v in enum_vals)}'
            )

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if "minimum" in schema and val < schema["minimum"]:
            raise ValueError(f'INVALID_ARGUMENT: Argument "{label}" must be >= {schema["minimum"]}')
        if "exclusiveMinimum" in schema and val <= schema["exclusiveMinimum"]:
            raise ValueError(f'INVALID_ARGUMENT: Argument "{label}" must be > {schema["exclusiveMinimum"]}')
        if "maximum" in schema and val > schema["maximum"]:
            raise ValueError(f'INVALID_ARGUMENT: Argument "{label}" must be <= {schema["maximum"]}')

    if isinstance(val, str):
        if "minLength" in schema and len(val) < int(schema["minLength"]):
            raise ValueError(f'INVALID_ARGUMENT: Argument "{label}" must have length >= {schema["minLength"]}')
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, val) is None:
            raise ValueError(f'INVALID_ARGUMENT: Argument "{label}" failed pattern {pattern}')

    if isinstance(val, dict):
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        raw_patterns = (
            schema.get("patternProperties") if isinstance(schema.get("patternProperties"), dict) else {}
        )
        pattern_entries = [(re.compile(rx), sub) for rx, sub in raw_patterns.items() if isinstance(sub, dict)]

        for req_key in schema.get("required") or []:
            if req_key not in val or val[req_key] is None:
                req_label = req_key if is_top_level else f"{label}.{req_key}"
                raise ValueError(f"MISSING_REQUIRED_ARGUMENT: Missing required argument: {req_label}")

        if schema.get("additionalProperties") is False:
            for key in val.keys():
                matches_named = key in props
                matches_pattern = any(rx.search(key) is not None for rx, _ in pattern_entries)
                if not matches_named and not matches_pattern:
                    key_label = key if is_top_level else f"{label}.{key}"
                    raise ValueError(f"UNKNOWN_ARGUMENT: Unknown argument: {key_label}")

        for key, child_val in val.items():
            child_label = key if is_top_level else f"{label}.{key}"
            if key in props and isinstance(props[key], dict):
                _validate_value_against_schema(child_val, props[key], child_label, False)
            for rx, pat_schema in pattern_entries:
                if rx.search(key) is not None:
                    _validate_value_against_schema(child_val, pat_schema, child_label, False)


class AdapterError(ValueError):
    def __init__(self, error_code: str, message: str, *, rpc_code: int = -32000, executed: bool = False) -> None:
        super().__init__(f"{error_code}: {message}")
        self.error_code = error_code
        self.rpc_code = rpc_code
        self.executed = executed


class AdapterPathError(PermissionError):
    def __init__(self, message: str) -> None:
        super().__init__(f"PATH_TRAVERSAL: {message}")
        self.error_code = "PATH_TRAVERSAL"
        self.rpc_code = -32003
        self.executed = False


def _resolve_path(raw_path: Any, ctx: Dict[str, Any], field_name: str = "inputPath") -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise AdapterError("INVALID_ARGUMENT", f"{field_name} must be a non-empty string", rpc_code=-32602)
    if any(ord(ch) < 32 for ch in raw_path):
        raise AdapterPathError(f"{field_name} contains invalid control characters")

    resolver = ctx.get("resolve_path") or ctx.get("resolvePath")
    if callable(resolver):
        resolved = Path(resolver(raw_path))
    else:
        ws = ctx.get("workspace_root") or ctx.get("workspaceRoot")
        if ws:
            raw_root = os.path.abspath(str(ws))
            canonical_root = os.path.realpath(raw_root)
            if os.path.isabs(raw_path):
                abs_target = os.path.abspath(raw_path)
                in_canon = False
                in_raw = False
                try:
                    in_canon = os.path.commonpath([canonical_root, abs_target]) == canonical_root
                except ValueError:
                    in_canon = False
                if in_canon:
                    candidate = abs_target
                else:
                    try:
                        in_raw = os.path.commonpath([raw_root, abs_target]) == raw_root
                    except ValueError:
                        in_raw = False
                    if in_raw:
                        rel_from_raw = os.path.relpath(abs_target, raw_root)
                        candidate = (
                            canonical_root
                            if rel_from_raw == "."
                            else os.path.abspath(os.path.join(canonical_root, rel_from_raw))
                        )
                    else:
                        raise AdapterPathError(f"{field_name} escapes workspace_root")
            else:
                candidate = os.path.abspath(os.path.join(canonical_root, raw_path))
            try:
                inside = os.path.commonpath([canonical_root, candidate]) == canonical_root
            except ValueError:
                inside = False
            if not inside or candidate == canonical_root:
                raise AdapterPathError(f"{field_name} escapes workspace_root")

            rel = os.path.relpath(candidate, canonical_root)
            cur = canonical_root
            for part in rel.split(os.sep):
                cur = os.path.join(cur, part)
                try:
                    st = os.lstat(cur)
                except FileNotFoundError as exc:
                    raise FileNotFoundError(f"Input file not found: {Path(raw_path).name}") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise AdapterPathError(f"symlinks are not permitted in {field_name}")
            resolved = Path(cur)
        else:
            resolved = Path(os.path.abspath(raw_path))

    try:
        final_st = os.lstat(resolved)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Input file not found: {Path(raw_path).name}") from exc
    if stat.S_ISLNK(final_st.st_mode):
        raise AdapterPathError(f"symlinks are not permitted in {field_name}")
    if not stat.S_ISREG(final_st.st_mode):
        raise FileNotFoundError(f"Input file not found: {Path(raw_path).name}")
    if final_st.st_size > MAX_INPUT_BYTES:
        raise ValueError(f"INVALID_ARGUMENT: {field_name} exceeds 16 MiB limit")
    return resolved


def _read_bounded_text(resolved: Path, field_name: str = "inputPath") -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(resolved), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"INVALID_ARGUMENT: {field_name} must be a regular file")
        if st.st_size > MAX_INPUT_BYTES:
            raise ValueError(f"INVALID_ARGUMENT: {field_name} exceeds 16 MiB limit")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_INPUT_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_INPUT_BYTES:
                raise ValueError(f"INVALID_ARGUMENT: {field_name} exceeds 16 MiB limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _parse_strict_csv_float(cell: Any) -> Optional[float]:
    if not isinstance(cell, str):
        return None
    trimmed = cell.strip()
    if not trimmed or _STRICT_NUM_RE.match(trimmed) is None:
        return None
    val = float(trimmed)
    return val if math.isfinite(val) else None


def _parse_series(resolved: Path) -> List[Tuple[float, float]]:
    raw_text = _read_bounded_text(resolved, "inputPath")
    if resolved.suffix.lower() in (".csv", ".tsv"):
        delimiter = "\t" if resolved.suffix.lower() == ".tsv" else ","
        points: List[Tuple[float, float]] = []
        reader = csv.reader(io.StringIO(raw_text), delimiter=delimiter)
        seen_non_empty = 0
        for idx, row in enumerate(reader):
            if not row or all(not str(c).strip() for c in row):
                continue
            if len(row) != 2:
                raise ValueError(
                    f"INVALID_ARGUMENT: CSV line {idx + 1} must contain exactly 2 columns, found {len(row)}"
                )
            c0 = row[0].strip()
            c1 = row[1].strip()
            x = _parse_strict_csv_float(c0)
            y = _parse_strict_csv_float(c1)
            if seen_non_empty == 0 and c0 and c1 and x is None and y is None:
                seen_non_empty += 1
                continue
            seen_non_empty += 1
            if x is None or y is None:
                raise ValueError(f"INVALID_ARGUMENT: Invalid numeric value on CSV line {idx + 1}")
            points.append((x, y))
        return points

    payload = json.loads(raw_text)
    if not isinstance(payload, dict) or not isinstance(payload.get("series"), list):
        raise ValueError('INVALID_ARGUMENT: JSON input must contain a "series" list')
    points = []
    for idx, entry in enumerate(payload["series"]):
        if not isinstance(entry, dict) or "x" not in entry or "y" not in entry:
            raise ValueError(f"INVALID_ARGUMENT: Invalid series entry at index {idx}")
        rx = entry["x"]
        ry = entry["y"]
        if (
            isinstance(rx, bool)
            or isinstance(ry, bool)
            or not isinstance(rx, (int, float))
            or not isinstance(ry, (int, float))
        ):
            raise ValueError(f"INVALID_ARGUMENT: Non-numeric series entry at index {idx}")
        x = float(rx)
        y = float(ry)
        if not (math.isfinite(x) and math.isfinite(y)):
            raise ValueError(f"INVALID_ARGUMENT: Non-finite series entry at index {idx}")
        points.append((x, y))
    return points


def _summarize_series(points: List[Tuple[float, float]]) -> Dict[str, Any]:
    n = len(points)
    if n == 0:
        return {"n_points": 0, "mean_y": None, "sd_y": None, "cv_percent": None}
    ys = [pt[1] for pt in points]
    if n == 1:
        return {"n_points": 1, "mean_y": round(ys[0], 6), "sd_y": None, "cv_percent": None}
    # Overflow-safe scaled mean & sample SD (handles 1e200 without OverflowError).
    max_abs = max(abs(y) for y in ys)
    if max_abs == 0.0:
        return {"n_points": n, "mean_y": 0.0, "sd_y": 0.0, "cv_percent": None}
    scaled_mean = sum(y / max_abs for y in ys) / n
    mean_y = scaled_mean * max_abs
    scaled_sum_sq = sum(((y / max_abs) - scaled_mean) ** 2 for y in ys)
    sd_y = math.sqrt(scaled_sum_sq / (n - 1)) * max_abs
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
    if not isinstance(inline_sequence, str):
        raise ValueError("INVALID_ARGUMENT: inline_sequence must be a string")
    lines = [
        ln.strip()
        for ln in inline_sequence.splitlines()
        if ln.strip() and not ln.strip().startswith(">")
    ]
    seq = "".join(lines).upper()
    if not seq or any(ch not in "ACGTN" for ch in seq):
        raise ValueError(
            "INVALID_ARGUMENT: inline_sequence uses x-osi-alphabet='dna' and must contain only DNA bases (A, C, G, T, N)"
        )
    unambiguous = [ch for ch in seq if ch in "ACGT"]
    if not unambiguous:
        raise ValueError(
            "INVALID_ARGUMENT: inline_sequence must contain at least one unambiguous DNA base (A, C, G, T)"
        )
    gc = sum(1 for ch in unambiguous if ch in ("G", "C"))
    return round(gc / len(unambiguous), 6)


def _validate_confirmed_design_ref(design_ref: str, ctx: Dict[str, Any]) -> None:
    resolved = _resolve_path(design_ref, ctx, field_name="designRef")
    raw_text = _read_bounded_text(resolved, "designRef")
    doc = json.loads(raw_text)
    if not isinstance(doc, dict) or doc.get("schemaVersion") != "design.v1" or doc.get("source") != "user_confirmed":
        raise AdapterError(
            "UNCONFIRMED_DESIGN",
            'designRef must reference a design.v1 document with source == "user_confirmed"',
        )
    exp_unit = doc.get("experimentalUnit")
    if not isinstance(exp_unit, str) or not exp_unit.strip():
        raise AdapterError("INVALID_ARGUMENT", "design.v1 requires non-empty experimentalUnit", rpc_code=-32602)
    uvc = doc.get("unitVsCondition")
    if uvc not in ("nested", "crossed"):
        raise AdapterError("INVALID_ARGUMENT", "design.v1 unitVsCondition must be nested or crossed", rpc_code=-32602)
    samples = doc.get("samples")
    if not isinstance(samples, list) or len(samples) == 0:
        raise AdapterError("INVALID_ARGUMENT", "design.v1 requires a non-empty samples list", rpc_code=-32602)
    seen_units: Dict[str, str] = {}
    for s in samples:
        if (
            not isinstance(s, dict)
            or not isinstance(s.get("sampleId"), str)
            or not s["sampleId"].strip()
            or not isinstance(s.get("unitId"), str)
            or not s["unitId"].strip()
            or not isinstance(s.get("condition"), str)
            or not s["condition"].strip()
        ):
            raise AdapterError("INVALID_ARGUMENT", "design.v1 samples require sampleId, unitId, and condition", rpc_code=-32602)
        if s.get("role") != "excluded" and not s.get("exclusionReason") and uvc == "nested":
            prev = seen_units.get(s["unitId"])
            if prev is not None and prev != s["condition"]:
                raise AdapterError("DESIGN_CROSSED_CONFLICT", "Nested unit appears in multiple conditions")
            seen_units[s["unitId"]] = s["condition"]


def _handle_analyze(args: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(args, dict):
        raise AdapterError("INVALID_ARGUMENT", "Tool arguments must be a dict", rpc_code=-32602)

    if "um_per_px" in args:
        raw_cal = args["um_per_px"]
        if (
            raw_cal is None
            or isinstance(raw_cal, bool)
            or not isinstance(raw_cal, (int, float))
            or not math.isfinite(float(raw_cal))
            or float(raw_cal) <= 0.0
        ):
            raise AdapterError("CALIBRATION_REFUSED", "um_per_px must be a finite number > 0")

    _validate_value_against_schema(args, TOOLS["analyze"]["inputSchema"], "<root>", True)

    if "plate_map" in args:
        plate_map = args["plate_map"]
        if not isinstance(plate_map, dict):
            raise ValueError("INVALID_ARGUMENT: plate_map must be an object")
        for well_id, role in plate_map.items():
            if not isinstance(well_id, str) or _WELL_ID_RE.match(well_id) is None:
                raise ValueError(f"UNKNOWN_ARGUMENT: Invalid 96-well coordinate in plate_map: {well_id}")
            if role not in _ALLOWED_WELL_ROLES:
                raise ValueError(f"INVALID_ARGUMENT: Invalid well role for {well_id}: {role}")

    if "designRef" in args:
        _validate_confirmed_design_ref(args["designRef"], ctx)

    resolved = _resolve_path(args["inputPath"], ctx, field_name="inputPath")
    points = _parse_series(resolved)
    metrics = _summarize_series(points)
    metrics["gc_fraction"] = _gc_fraction(args.get("inline_sequence"))

    if "um_per_px" in args:
        calibration: Dict[str, Any] = {"status": "measured", "um_per_px": float(args["um_per_px"])}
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
        raise ValueError(f"NOT_FOUND: Unknown tool: {name}")
    return TOOLS[name]["handler"](args, ctx)
