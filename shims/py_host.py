#!/usr/bin/env python3
"""Python >=3.9 stdlib-only line-delimited JSON-RPC 2.0 stdio worker host.

Strictly isolates stdout for JSON-RPC 2.0 framing by redirecting fd 1 and
sys.stdout to sys.stderr while keeping a duplicated handle to the real stdout
file descriptor exclusively for JSON-RPC responses.

Supports both Python module tools (TOOLS / list_tools+run_tool) and CLI
script execution (e.g. lab-skills scripts) with LABSTYLE_STRICT=1,
workspace-root containment, path stripping, and run.osi.json qc.auto mapping.
"""

import argparse
import contextlib
import hashlib
import importlib
import importlib.util
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

DEFAULT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 300_000
DEFAULT_LAB_SKILLS_ROOT = os.environ.get(
    "OSI_LAB_SKILLS_ROOT",
    os.path.abspath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lab-skills")
    ),
)

PATH_ARG_KEYS = (
    "path",
    "input_path",
    "output_path",
    "outdir",
    "file",
    "dir",
    "config",
    "export",
    "export_dir",
    "image",
    "compare",
    "sheet",
    "image_path",
    "folder_path",
    "sample_sheet",
)

MULTI_ARITY_LIST_KEYS = ("region",)

ABS_PATH_SUBSTR_RE = re.compile(
    r"(?:^|(?<=[\s\"':=]))/(?:Users|home|var|tmp|private|opt|etc)/[^\s\"']+"
)


class HostError(Exception):
    def __init__(
        self,
        rpc_code: int,
        error_code: str,
        message: str,
        executed: bool = False,
        did_you_mean: Optional[List[str]] = None,
        extra_data: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.rpc_code = rpc_code
        self.error_code = error_code
        self.message = message
        self.executed = executed
        self.did_you_mean = did_you_mean or []
        self.extra_data = extra_data or {}

    def to_rpc_error(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "schemaVersion": "error.v1",
            "code": self.error_code,
            "executed": self.executed,
            "message": self.message,
        }
        if self.did_you_mean:
            data["didYouMean"] = self.did_you_mean
        if self.extra_data:
            data.update(self.extra_data)
        return {
            "code": self.rpc_code,
            "message": self.message,
            "data": data,
        }


def safe_json_dumps(obj: Any) -> str:
    try:
        return json.dumps(obj, separators=(",", ":"), allow_nan=False)
    except ValueError as exc:
        raise HostError(
            -32002,
            "INVALID_ARGUMENT",
            f"Non-finite or non-JSON-serializable value in payload: {exc}",
            executed=True,
        ) from exc


def damerau_levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[m][n]


def suggest_keys(unknown_key: str, valid_keys: Sequence[str]) -> List[str]:
    scored = [(damerau_levenshtein(unknown_key, k), k) for k in valid_keys]
    filtered = [(d, k) for d, k in scored if d <= 3]
    filtered.sort(key=lambda item: (item[0], item[1]))
    return [k for _, k in filtered[:3]]


def _is_path_inside(canonical_root: str, canonical_target: str) -> bool:
    try:
        return os.path.commonpath([canonical_root, canonical_target]) == canonical_root
    except ValueError:
        return False


def resolve_workspace_path(target_path: str, workspace_root: Optional[str]) -> str:
    if not isinstance(target_path, str) or len(target_path) == 0:
        raise HostError(-32003, "PATH_TRAVERSAL", "Path must be a non-empty string")
    if any(ord(ch) < 32 for ch in target_path):
        raise HostError(-32003, "PATH_TRAVERSAL", "Path contains invalid control characters")

    if not workspace_root:
        return os.path.abspath(target_path)

    raw_root = os.path.abspath(workspace_root)
    canonical_root = os.path.realpath(raw_root)
    if os.path.isabs(target_path):
        abs_target = os.path.abspath(target_path)
        if _is_path_inside(canonical_root, abs_target):
            candidate = abs_target
        elif _is_path_inside(raw_root, abs_target):
            rel_from_raw = os.path.relpath(abs_target, raw_root)
            candidate = canonical_root if rel_from_raw == "." else os.path.abspath(os.path.join(canonical_root, rel_from_raw))
        else:
            raise HostError(-32003, "PATH_TRAVERSAL", "Path escapes configured workspace root")
    else:
        candidate = os.path.abspath(os.path.join(canonical_root, target_path))

    if not _is_path_inside(canonical_root, candidate):
        raise HostError(-32003, "PATH_TRAVERSAL", "Path escapes configured workspace root")

    rel = os.path.relpath(candidate, canonical_root)
    parts = [] if rel == "." else rel.split(os.sep)
    current = canonical_root

    for idx, part in enumerate(parts):
        next_path = os.path.join(current, part)
        if os.path.lexists(next_path):
            st = os.lstat(next_path)
            if stat.S_ISLNK(st.st_mode) and not os.path.exists(next_path):
                raise HostError(
                    -32003,
                    "PATH_TRAVERSAL",
                    "Dangling symlink in workspace path is not permitted",
                )
            real_next = os.path.realpath(next_path)
            if not _is_path_inside(canonical_root, real_next):
                raise HostError(
                    -32003,
                    "PATH_TRAVERSAL",
                    "Symlink target escapes configured workspace root",
                )
            current = real_next
        else:
            remaining = parts[idx:]
            unresolved = os.path.abspath(os.path.join(current, *remaining))
            if not _is_path_inside(canonical_root, unresolved):
                raise HostError(-32003, "PATH_TRAVERSAL", "Path escapes configured workspace root")
            return unresolved

    return current


def resolve_allowed_script_path(
    script_path: str,
    workspace_root: Optional[str],
    allowed_script_roots: Sequence[str] = (),
) -> str:
    if not isinstance(script_path, str) or len(script_path) == 0:
        raise HostError(-32003, "PATH_TRAVERSAL", "Script path must be a non-empty string")
    if any(ord(ch) < 32 for ch in script_path):
        raise HostError(-32003, "PATH_TRAVERSAL", "Script path contains invalid control characters")
    if not script_path.endswith(".py"):
        raise HostError(-32602, "INVALID_ARGUMENT", "Script path must end with .py")

    roots: List[str] = []
    if workspace_root:
        roots.append(os.path.realpath(os.path.abspath(workspace_root)))
    for r in allowed_script_roots:
        if r and os.path.exists(r):
            roots.append(os.path.realpath(os.path.abspath(r)))

    if not roots:
        resolved = os.path.realpath(os.path.abspath(script_path))
        if not os.path.isfile(resolved):
            raise HostError(-32000, "NOT_FOUND", "Script file not found")
        return resolved

    for root in roots:
        try:
            resolved = resolve_workspace_path(script_path, root)
        except HostError:
            continue
        if os.path.isfile(resolved):
            return resolved
        raise HostError(-32000, "NOT_FOUND", "Script file not found")

    raise HostError(
        -32003,
        "PATH_TRAVERSAL",
        "Script path escapes configured workspace and allowed script roots",
    )


def strip_local_paths(
    obj: Any,
    workspace_root: Optional[str] = None,
    extra_roots: Sequence[str] = (),
) -> Any:
    """Recursively strip raw local filesystem paths from summary outputs before handoff."""
    if isinstance(obj, dict):
        return {
            str(k): strip_local_paths(v, workspace_root=workspace_root, extra_roots=extra_roots)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [strip_local_paths(v, workspace_root=workspace_root, extra_roots=extra_roots) for v in obj]
    if not isinstance(obj, str):
        return obj
    if obj.startswith("vault://"):
        return obj

    ws_variants: List[str] = []
    if workspace_root:
        ws_abs = os.path.abspath(workspace_root)
        ws_real = os.path.realpath(ws_abs)
        ws_variants = sorted({ws_abs, ws_real}, key=len, reverse=True)

    ext_variants: List[str] = []
    for r in extra_roots:
        if r:
            r_abs = os.path.abspath(r)
            r_real = os.path.realpath(r_abs)
            ext_variants.extend([r_abs, r_real])
    ext_variants = sorted(set(ext_variants), key=len, reverse=True)

    def _sanitize_token(token: str) -> str:
        for ws in ws_variants:
            if token == ws:
                return "."
            if token.startswith(ws + os.sep):
                return os.path.relpath(token, ws)
        for ext in ext_variants:
            if token == ext or token.startswith(ext + os.sep):
                return "[REDACTED_PATH]"
        return "[REDACTED_PATH]"

    if os.path.isabs(obj) and (obj.startswith("/") or (len(obj) >= 3 and obj[1:3] == ":\\")):
        return _sanitize_token(obj)

    sanitized = obj
    for ws in ws_variants:
        if ws in sanitized:
            sanitized = sanitized.replace(ws + os.sep, "").replace(ws, ".")
    for ext in ext_variants:
        if ext in sanitized:
            sanitized = sanitized.replace(ext, "[REDACTED_PATH]")
    sanitized = ABS_PATH_SUBSTR_RE.sub(lambda m: _sanitize_token(m.group(0)), sanitized)
    return sanitized


def map_qc_auto_status(qc_auto: Optional[str]) -> str:
    if qc_auto == "flagged":
        return "qc_flagged"
    if qc_auto == "failed":
        return "failed"
    return "ok"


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


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a.keys()) == set(b.keys()) and all(_json_equal(a[k], b[k]) for k in a.keys())
    return a == b


def _schema_allows_null(prop_schema: Any) -> bool:
    if not isinstance(prop_schema, dict):
        return False
    expected = prop_schema.get("type")
    if expected == "null" or (isinstance(expected, list) and "null" in expected):
        return True
    for key in ("anyOf", "oneOf"):
        branches = prop_schema.get(key)
        if isinstance(branches, list) and any(_schema_allows_null(b) for b in branches):
            return True
    return False


def _validate_value_against_schema(
    val: Any,
    prop_schema: Optional[Dict[str, Any]],
    label: str,
    is_top_level: bool = False,
) -> None:
    if not isinstance(prop_schema, dict):
        return

    all_of = prop_schema.get("allOf")
    if isinstance(all_of, list) and len(all_of) > 0:
        for branch in all_of:
            if isinstance(branch, dict):
                _validate_value_against_schema(val, branch, label, is_top_level)

    any_of = prop_schema.get("anyOf")
    if isinstance(any_of, list) and len(any_of) > 0:
        last_err: Optional[HostError] = None
        unknown_err: Optional[HostError] = None
        matched = False
        for branch in any_of:
            if not isinstance(branch, dict):
                continue
            try:
                _validate_value_against_schema(val, branch, label, False)
                matched = True
                break
            except HostError as exc:
                if exc.error_code == "UNKNOWN_ARGUMENT":
                    unknown_err = exc
                last_err = exc
        if not matched:
            raise (
                unknown_err
                or last_err
                or HostError(
                    -32602,
                    "INVALID_ARGUMENT",
                    f'Argument "{label}" did not match any allowed schema',
                )
            )

    one_of = prop_schema.get("oneOf")
    if isinstance(one_of, list) and len(one_of) > 0:
        last_err = None
        unknown_err = None
        matches = 0
        for branch in one_of:
            if not isinstance(branch, dict):
                continue
            try:
                _validate_value_against_schema(val, branch, label, False)
                matches += 1
            except HostError as exc:
                if exc.error_code == "UNKNOWN_ARGUMENT":
                    unknown_err = exc
                last_err = exc
        if matches == 0:
            raise (
                unknown_err
                or last_err
                or HostError(
                    -32602,
                    "INVALID_ARGUMENT",
                    f'Argument "{label}" did not match any oneOf schema',
                )
            )
        if matches > 1:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" matched multiple oneOf schemas',
            )

    if "const" in prop_schema and not _json_equal(val, prop_schema["const"]):
        raise HostError(
            -32602,
            "INVALID_ARGUMENT",
            f'Argument "{label}" must equal {json.dumps(prop_schema["const"])}',
        )

    expected_type = prop_schema.get("type")
    if expected_type is not None:
        types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_check_json_type(val, t) for t in types):
            msg = (
                "Tool args must be a JSON object"
                if is_top_level
                else f'Argument "{label}" expected type {"|".join(str(t) for t in types)}'
            )
            raise HostError(-32602, "INVALID_ARGUMENT", msg)

    enum_vals = prop_schema.get("enum")
    if isinstance(enum_vals, list) and not any(_json_equal(val, item) for item in enum_vals):
        raise HostError(
            -32602,
            "INVALID_ARGUMENT",
            f'Argument "{label}" must be one of: {", ".join(str(v) for v in enum_vals)}',
        )

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if not math.isfinite(val):
            raise HostError(-32602, "INVALID_ARGUMENT", f'Argument "{label}" must be finite')
        if "minimum" in prop_schema and val < prop_schema["minimum"]:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must be >= {prop_schema["minimum"]}',
            )
        if "exclusiveMinimum" in prop_schema and val <= prop_schema["exclusiveMinimum"]:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must be > {prop_schema["exclusiveMinimum"]}',
            )
        if "maximum" in prop_schema and val > prop_schema["maximum"]:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must be <= {prop_schema["maximum"]}',
            )
        if "exclusiveMaximum" in prop_schema and val >= prop_schema["exclusiveMaximum"]:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must be < {prop_schema["exclusiveMaximum"]}',
            )

    if isinstance(val, str):
        if "minLength" in prop_schema and len(val) < int(prop_schema["minLength"]):
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must have length >= {prop_schema["minLength"]}',
            )
        if "maxLength" in prop_schema and len(val) > int(prop_schema["maxLength"]):
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" must have length <= {prop_schema["maxLength"]}',
            )
        pattern = prop_schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, val) is None:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" failed pattern {pattern}',
            )

    if isinstance(val, list):
        if "minItems" in prop_schema and len(val) < int(prop_schema["minItems"]):
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" requires at least {prop_schema["minItems"]} item(s)',
            )
        if "maxItems" in prop_schema and len(val) > int(prop_schema["maxItems"]):
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" allows at most {prop_schema["maxItems"]} item(s)',
            )
        prefix_items = prop_schema.get("prefixItems")
        prefix_len = 0
        if isinstance(prefix_items, list):
            prefix_len = len(prefix_items)
            for idx, item_schema in enumerate(prefix_items):
                if idx < len(val) and isinstance(item_schema, dict):
                    _validate_value_against_schema(val[idx], item_schema, f"{label}[{idx}]", False)
        items_schema = prop_schema.get("items")
        if items_schema is False and len(val) > prefix_len:
            raise HostError(
                -32602,
                "INVALID_ARGUMENT",
                f'Argument "{label}" does not allow items beyond index {prefix_len - 1}',
            )
        if isinstance(items_schema, dict):
            start_idx = prefix_len if isinstance(prefix_items, list) else 0
            for idx in range(start_idx, len(val)):
                _validate_value_against_schema(val[idx], items_schema, f"{label}[{idx}]", False)

    if isinstance(val, dict):
        properties = prop_schema.get("properties")
        if not isinstance(properties, dict):
            properties = {}
        raw_patterns = prop_schema.get("patternProperties")
        pattern_entries: List[Tuple[re.Pattern[str], Dict[str, Any]]] = []
        if isinstance(raw_patterns, dict):
            for rx, sub in raw_patterns.items():
                if isinstance(rx, str) and isinstance(sub, dict):
                    pattern_entries.append((re.compile(rx), sub))
        valid_keys = list(properties.keys())

        required = prop_schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                allows_null = _schema_allows_null(properties.get(req_key))
                if req_key not in val or (val[req_key] is None and not allows_null):
                    req_label = req_key if is_top_level else f"{label}.{req_key}"
                    raise HostError(
                        -32602,
                        "MISSING_REQUIRED_ARGUMENT",
                        f"Missing required argument: {req_label}",
                    )

        additional_props = prop_schema.get("additionalProperties")
        if additional_props is False:
            for key in val.keys():
                matches_named = key in properties
                matches_pattern = any(rx.search(key) is not None for rx, _ in pattern_entries)
                if not matches_named and not matches_pattern:
                    key_label = key if is_top_level else f"{label}.{key}"
                    raise HostError(
                        -32602,
                        "UNKNOWN_ARGUMENT",
                        f"Unknown argument: {key_label}",
                        did_you_mean=suggest_keys(key, valid_keys),
                    )

        for key, key_val in val.items():
            child_label = key if is_top_level else f"{label}.{key}"
            matched_any = False
            if key in properties and isinstance(properties[key], dict):
                matched_any = True
                _validate_value_against_schema(key_val, properties[key], child_label, False)
            for rx, pat_schema in pattern_entries:
                if rx.search(key) is not None:
                    matched_any = True
                    _validate_value_against_schema(key_val, pat_schema, child_label, False)
            if not matched_any and isinstance(additional_props, dict):
                _validate_value_against_schema(key_val, additional_props, child_label, False)


def validate_args_against_schema(args: Any, schema: Optional[Dict[str, Any]]) -> None:
    if schema is None:
        return
    if not isinstance(args, dict):
        raise HostError(-32602, "INVALID_ARGUMENT", "Tool args must be a JSON object")
    root_schema = dict(schema)
    root_schema.setdefault("type", "object")
    _validate_value_against_schema(args, root_schema, "<root>", True)


def build_uv_run_command(
    script_args: Sequence[str],
    requirements_lock: Optional[str] = None,
    uv_bin: Optional[str] = None,
    offline: bool = False,
) -> List[str]:
    """Construct a pinned `uv run` command when uv is available."""
    resolved_uv = uv_bin or shutil.which("uv")
    if not resolved_uv:
        raise HostError(-32000, "NOT_FOUND", "uv executable not found on PATH")
    cmd = [resolved_uv, "run"]
    if offline:
        cmd.append("--offline")
    if requirements_lock:
        cmd.extend(["--with-requirements", requirements_lock, "--require-hashes", "--only-binary", ":all:"])
    cmd.extend(["python3", *script_args])
    return cmd


class ToolSpec:
    def __init__(
        self,
        name: str,
        module_name: str,
        handler: Callable[[Dict[str, Any], Dict[str, Any]], Any],
        description: str = "",
        input_schema: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = None,
        path_keys: Optional[Sequence[str]] = None,
        kind: str = "module",
    ) -> None:
        self.name = name
        self.module_name = module_name
        self.handler = handler
        self.description = description
        self.input_schema = input_schema
        self.timeout_ms = timeout_ms
        self.path_keys = tuple(path_keys) if path_keys else PATH_ARG_KEYS
        self.kind = kind


def _normalize_module_tools(mod: Any, module_label: str) -> List[ToolSpec]:
    specs: List[ToolSpec] = []
    seen = set()

    raw_tools = getattr(mod, "TOOLS", None)
    if isinstance(raw_tools, dict):
        for name, entry in raw_tools.items():
            if callable(entry):
                specs.append(ToolSpec(name=name, module_name=module_label, handler=entry))
                seen.add(name)
            elif isinstance(entry, dict) and callable(entry.get("handler")):
                specs.append(
                    ToolSpec(
                        name=name,
                        module_name=module_label,
                        handler=entry["handler"],
                        description=entry.get("description", ""),
                        input_schema=entry.get("inputSchema"),
                        timeout_ms=entry.get("timeoutMs"),
                        path_keys=entry.get("pathKeys"),
                    )
                )
                seen.add(name)
    elif isinstance(raw_tools, list):
        for entry in raw_tools:
            if isinstance(entry, dict) and entry.get("name") and callable(entry.get("handler")):
                name = str(entry["name"])
                specs.append(
                    ToolSpec(
                        name=name,
                        module_name=module_label,
                        handler=entry["handler"],
                        description=entry.get("description", ""),
                        input_schema=entry.get("inputSchema"),
                        timeout_ms=entry.get("timeoutMs"),
                        path_keys=entry.get("pathKeys"),
                    )
                )
                seen.add(name)

    list_fn = getattr(mod, "list_tools", None)
    run_fn = getattr(mod, "run_tool", None)
    if callable(list_fn) and callable(run_fn):
        listed = list_fn()
        if isinstance(listed, list):
            for entry in listed:
                if isinstance(entry, dict) and entry.get("name"):
                    name = str(entry["name"])
                    if name in seen:
                        continue
                    specs.append(
                        ToolSpec(
                            name=name,
                            module_name=module_label,
                            handler=lambda args, ctx, _n=name: run_fn(_n, args, ctx),
                            description=entry.get("description", ""),
                            input_schema=entry.get("inputSchema"),
                            timeout_ms=entry.get("timeoutMs"),
                            path_keys=entry.get("pathKeys"),
                        )
                    )
                    seen.add(name)

    return specs


class PyWorkerHost:
    def __init__(
        self,
        workspace_root: Optional[str] = None,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        max_timeout_ms: int = MAX_TIMEOUT_MS,
        strict_labstyle: bool = True,
        pack_mode: Optional[str] = None,
        lab_skills_root: Optional[str] = None,
        allowed_script_roots: Sequence[str] = (),
        use_uv: bool = False,
        requirements_lock: Optional[str] = None,
    ) -> None:
        self.workspace_root = os.path.abspath(workspace_root) if workspace_root else None
        self.default_timeout_ms = timeout_ms
        self.max_timeout_ms = max_timeout_ms
        self.strict_labstyle = strict_labstyle
        self.pack_mode = pack_mode
        self.lab_skills_root = os.path.abspath(lab_skills_root) if lab_skills_root else None
        self.allowed_script_roots = [os.path.abspath(r) for r in allowed_script_roots if r]
        self.use_uv = use_uv
        self.requirements_lock = requirements_lock
        self.modules: List[str] = []
        self.tools: Dict[str, ToolSpec] = {}
        self.shutting_down = False

        if self.strict_labstyle:
            os.environ["LABSTYLE_STRICT"] = "1"

        if self.pack_mode == "lab-skills":
            root = self.lab_skills_root or (
                DEFAULT_LAB_SKILLS_ROOT if os.path.isdir(DEFAULT_LAB_SKILLS_ROOT) else None
            )
            if root:
                self.lab_skills_root = root
                if root not in self.allowed_script_roots:
                    self.allowed_script_roots.append(root)
                self._discover_lab_skills(root)
            self._register_run_script_tool()

    def _register_run_script_tool(self) -> None:
        if "run_script" in self.tools:
            return
        self.tools["run_script"] = ToolSpec(
            name="run_script",
            module_name="lab-skills-cli",
            description="Execute an isolated Python CLI script with stdout redirection and run.osi.json QC inspection",
            kind="script",
            handler=lambda args, ctx: self._execute_script_tool(args.get("script"), args, ctx),
        )

    def _discover_lab_skills(self, root: str) -> None:
        skills_dir = os.path.join(root, "skills")
        if not os.path.isdir(skills_dir):
            return
        for skill_name in sorted(os.listdir(skills_dir)):
            scripts_dir = os.path.join(skills_dir, skill_name, "scripts")
            if not os.path.isdir(scripts_dir):
                continue
            for fname in sorted(os.listdir(scripts_dir)):
                if not fname.endswith(".py") or fname.startswith("_"):
                    continue
                script_file = os.path.join(scripts_dir, fname)
                tool_name = os.path.splitext(fname)[0]
                if tool_name in self.tools:
                    continue
                self.register_script(script_file, name=tool_name, module_label=f"lab-skills:{skill_name}")

    def register_script(self, script_path: str, name: Optional[str] = None, module_label: str = "script") -> ToolSpec:
        resolved = os.path.realpath(os.path.abspath(script_path))
        if not os.path.isfile(resolved):
            raise HostError(-32000, "NOT_FOUND", f"Python script not found: {script_path}")
        parent = os.path.dirname(resolved)
        if parent not in self.allowed_script_roots:
            self.allowed_script_roots.append(parent)
        tool_name = name or os.path.splitext(os.path.basename(resolved))[0]
        spec = ToolSpec(
            name=tool_name,
            module_name=module_label,
            description=f"CLI script tool ({os.path.basename(resolved)})",
            kind="script",
            handler=lambda args, ctx, _p=resolved: self._execute_script_tool(_p, args, ctx),
        )
        self.tools[tool_name] = spec
        if module_label not in self.modules:
            self.modules.append(module_label)
        return spec

    def load_module(self, spec: str) -> List[ToolSpec]:
        with contextlib.redirect_stdout(sys.stderr):
            if spec.endswith(".py") or os.path.sep in spec or "/" in spec:
                resolved = os.path.abspath(spec)
                if not os.path.isfile(resolved):
                    raise HostError(-32000, "NOT_FOUND", f"Python module file not found: {spec}")
                mod_name = f"_osi_mod_{hashlib.sha256(resolved.encode('utf-8')).hexdigest()[:12]}"
                loader_spec = importlib.util.spec_from_file_location(mod_name, resolved)
                if loader_spec is None or loader_spec.loader is None:
                    raise HostError(-32000, "SUBPROCESS_ERROR", f"Cannot load Python module: {spec}")
                mod = importlib.util.module_from_spec(loader_spec)
                loader_spec.loader.exec_module(mod)
                label = os.path.basename(resolved)
            else:
                mod = importlib.import_module(spec)
                label = spec

        tools = _normalize_module_tools(mod, label)
        self.modules.append(label)
        for t in tools:
            self.tools[t.name] = t
        return tools

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": t.name,
                "module": t.module_name,
                "kind": t.kind,
                "description": t.description,
                "inputSchema": t.input_schema,
            }
            for t in self.tools.values()
        ]

    def _validate_path_args(self, args: Dict[str, Any], path_keys: Sequence[str], root: Optional[str]) -> None:
        if not root:
            return
        for key in path_keys:
            if key in args and args[key] is not None:
                val = args[key]
                if isinstance(val, str):
                    resolve_workspace_path(val, root)
                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            resolve_workspace_path(item, root)
        for key, val in args.items():
            if key in PATH_ARG_KEYS or key.endswith(("_path", "_dir")):
                if isinstance(val, str):
                    resolve_workspace_path(val, root)
                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            resolve_workspace_path(item, root)
        for list_key in ("files", "paths"):
            if list_key in args and isinstance(args[list_key], list):
                for item in args[list_key]:
                    if isinstance(item, str):
                        resolve_workspace_path(item, root)

    def _build_script_cli_args(
        self,
        args: Dict[str, Any],
        effective_root: Optional[str],
    ) -> Tuple[List[str], Optional[str]]:
        cli_args: List[str] = []
        resolved_outdir: Optional[str] = None
        path_flags = {
            "--outdir",
            "--export",
            "--export-dir",
            "--config",
            "--input",
            "--output",
            "--sample-sheet",
            "--image",
            "--compare",
            "--sheet",
        }

        if "argv" in args and args["argv"] is not None:
            raw_argv = args["argv"]
            if not isinstance(raw_argv, list) or not all(isinstance(x, str) for x in raw_argv):
                raise HostError(-32602, "INVALID_ARGUMENT", '"argv" must be an array of strings')
            i = 0
            while i < len(raw_argv):
                tok = raw_argv[i]
                if tok.startswith("--outdir="):
                    val = tok.split("=", 1)[1]
                    resolved = resolve_workspace_path(val, effective_root) if effective_root else os.path.abspath(val)
                    cli_args.append(f"--outdir={resolved}")
                    resolved_outdir = resolved
                    i += 1
                    continue
                if tok in path_flags and i + 1 < len(raw_argv):
                    val = raw_argv[i + 1]
                    resolved = resolve_workspace_path(val, effective_root) if effective_root else os.path.abspath(val)
                    cli_args.extend([tok, resolved])
                    if tok == "--outdir":
                        resolved_outdir = resolved
                    i += 2
                    continue
                if effective_root and not tok.startswith("-"):
                    if ".." in tok.split(os.sep) or os.path.isabs(tok) or os.path.exists(os.path.join(effective_root, tok)):
                        resolved = resolve_workspace_path(tok, effective_root)
                        cli_args.append(resolved)
                        i += 1
                        continue
                cli_args.append(tok)
                i += 1

            if "outdir" in args and args["outdir"] is not None and "--outdir" not in cli_args:
                resolved_outdir = (
                    resolve_workspace_path(str(args["outdir"]), effective_root)
                    if effective_root
                    else os.path.abspath(str(args["outdir"]))
                )
                cli_args.extend(["--outdir", resolved_outdir])
            return cli_args, resolved_outdir

        # Positional inputs first (config / paths / path / positional)
        if "positional" in args and args["positional"] is not None:
            pos = args["positional"]
            pos_list = pos if isinstance(pos, list) else [pos]
            for item in pos_list:
                s = str(item)
                cli_args.append(resolve_workspace_path(s, effective_root) if effective_root else s)

        for pos_key in ("config", "path"):
            if pos_key in args and args[pos_key] is not None:
                val = str(args[pos_key])
                cli_args.append(resolve_workspace_path(val, effective_root) if effective_root else os.path.abspath(val))

        if "paths" in args and args["paths"] is not None:
            p_list = args["paths"]
            if not isinstance(p_list, list):
                raise HostError(-32602, "INVALID_ARGUMENT", '"paths" must be an array')
            for item in p_list:
                val = str(item)
                cli_args.append(resolve_workspace_path(val, effective_root) if effective_root else os.path.abspath(val))

        skip_keys = {"script", "argv", "positional", "config", "path", "paths", "timeoutMs"}
        for key, val in args.items():
            if key in skip_keys or val is None:
                continue
            flag = "--" + key.replace("_", "-")
            if isinstance(val, bool):
                if val:
                    cli_args.append(flag)
            elif isinstance(val, list):
                is_path_key = key in PATH_ARG_KEYS or key in ("files",) or key.endswith(("_path", "_dir"))
                resolved_items = [
                    (
                        resolve_workspace_path(str(item), effective_root)
                        if effective_root
                        else os.path.abspath(str(item))
                    )
                    if is_path_key
                    else str(item)
                    for item in val
                ]
                if key in MULTI_ARITY_LIST_KEYS:
                    if resolved_items:
                        cli_args.append(flag)
                        cli_args.extend(resolved_items)
                else:
                    for s_item in resolved_items:
                        cli_args.extend([flag, s_item])
            else:
                s_val = str(val)
                if key in PATH_ARG_KEYS or key.endswith(("_path", "_dir")):
                    s_val = resolve_workspace_path(s_val, effective_root) if effective_root else os.path.abspath(s_val)
                    if key == "outdir":
                        resolved_outdir = s_val
                cli_args.extend([flag, s_val])

        return cli_args, resolved_outdir

    def _read_script_outputs(
        self,
        resolved_outdir: Optional[str],
        effective_root: Optional[str],
    ) -> Dict[str, Any]:
        run_osi = None
        summary = None
        qc = None
        status = "ok"

        if resolved_outdir and os.path.isdir(resolved_outdir):
            osi_path = os.path.join(resolved_outdir, "run.osi.json")
            if os.path.isfile(osi_path):
                with open(osi_path, "r", encoding="utf-8") as fh:
                    run_osi = json.load(fh)
                if isinstance(run_osi, dict):
                    qc = run_osi.get("qc")
                    if isinstance(qc, dict):
                        status = map_qc_auto_status(qc.get("auto"))
                    run_osi = strip_local_paths(
                        run_osi,
                        workspace_root=effective_root,
                        extra_roots=self.allowed_script_roots,
                    )

            for candidate_name in ("summary.json", "recount_summary.json"):
                sum_path = os.path.join(resolved_outdir, candidate_name)
                if os.path.isfile(sum_path):
                    with open(sum_path, "r", encoding="utf-8") as fh:
                        raw_summary = json.load(fh)
                    summary = strip_local_paths(
                        raw_summary,
                        workspace_root=effective_root,
                        extra_roots=self.allowed_script_roots,
                    )
                    if qc is None and isinstance(summary, dict) and isinstance(summary.get("qc"), dict):
                        qc = summary["qc"]
                        status = map_qc_auto_status(qc.get("auto"))
                    break

        return {
            "exitCode": 0,
            "status": status,
            "qc": qc,
            "runOsi": run_osi,
            "summary": summary,
        }

    def _execute_script_tool(
        self,
        script_spec: Optional[str],
        args: Dict[str, Any],
        ctx: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not script_spec or not isinstance(script_spec, str):
            raise HostError(-32602, "MISSING_REQUIRED_ARGUMENT", 'Script execution requires non-empty "script" path')

        effective_root = ctx.get("workspaceRoot")
        resolved_script = resolve_allowed_script_path(
            script_spec,
            effective_root,
            self.allowed_script_roots,
        )
        cli_args, resolved_outdir = self._build_script_cli_args(args, effective_root)

        if self.use_uv:
            cmd = build_uv_run_command(
                [resolved_script, *cli_args],
                requirements_lock=self.requirements_lock,
            )
        else:
            cmd = [sys.executable, resolved_script, *cli_args]

        env = dict(os.environ)
        if self.strict_labstyle:
            env["LABSTYLE_STRICT"] = "1"
        if effective_root:
            env["OSI_WORKSPACE_ROOT"] = effective_root
        if self.lab_skills_root:
            existing_pp = env.get("PYTHONPATH", "")
            parts = [p for p in [self.lab_skills_root, existing_pp] if p]
            env["PYTHONPATH"] = os.pathsep.join(parts)

        timeout_sec = float(ctx.get("timeoutSec") or (self.default_timeout_ms / 1000.0))

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=effective_root or None,
            env=env,
            start_new_session=True,
        )

        try:
            proc_stdout, proc_stderr = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc_stdout, proc_stderr = proc.communicate(timeout=1.0)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass
                proc_stdout, proc_stderr = proc.communicate()
            if proc_stdout:
                sys.stderr.write(proc_stdout)
            if proc_stderr:
                sys.stderr.write(proc_stderr)
            raise HostError(
                -32001,
                "JOB_TIMEOUT",
                f"Script timed out after {int(timeout_sec * 1000)}ms",
                executed=True,
            ) from exc

        if proc_stdout:
            sys.stderr.write(proc_stdout)
        if proc_stderr:
            sys.stderr.write(proc_stderr)
        sys.stderr.flush()

        if proc.returncode != 0:
            err_lines = [ln.strip() for ln in (proc_stderr or "").splitlines() if ln.strip()]
            if err_lines:
                try:
                    skill_err = json.loads(err_lines[-1])
                    if isinstance(skill_err, dict) and "code" in skill_err and "message" in skill_err:
                        raise HostError(
                            -32000,
                            str(skill_err["code"]),
                            str(
                                strip_local_paths(
                                    skill_err["message"],
                                    workspace_root=effective_root,
                                    extra_roots=self.allowed_script_roots,
                                )
                            ),
                            executed=bool(skill_err.get("executed", True)),
                        )
                except ValueError:
                    pass
            raise HostError(
                -32000,
                "SUBPROCESS_ERROR",
                f"Script exited with status {proc.returncode}",
                executed=True,
            )

        return self._read_script_outputs(resolved_outdir, effective_root)

    def run_tool(self, params: Any) -> Any:
        if not isinstance(params, dict):
            raise HostError(-32602, "INVALID_ARGUMENT", "run_tool params must be an object")

        raw_args = params.get("args", {})
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            raise HostError(-32602, "INVALID_ARGUMENT", "Tool args must be a JSON object")

        explicit_script = params.get("script") or raw_args.get("script")
        tool_name = params.get("tool")

        if explicit_script and not tool_name:
            tool_name = "run_script"

        if not isinstance(tool_name, str) or not tool_name:
            raise HostError(
                -32602,
                "MISSING_REQUIRED_ARGUMENT",
                'run_tool requires non-empty string "tool" or "script"',
            )

        if explicit_script and (tool_name == "run_script" or tool_name not in self.tools):
            tool = ToolSpec(
                name=tool_name,
                module_name="script",
                kind="script",
                handler=lambda a, ctx, _s=explicit_script: self._execute_script_tool(_s, a, ctx),
            )
        else:
            tool = self.tools.get(tool_name)
            if tool is None:
                raise HostError(
                    -32601,
                    "NOT_FOUND",
                    f"Unknown tool: {tool_name}",
                    did_you_mean=suggest_keys(tool_name, list(self.tools.keys())),
                )

        args = dict(raw_args)
        if explicit_script and "script" not in args:
            args["script"] = explicit_script

        validate_args_against_schema(args, tool.input_schema)

        effective_root = self.workspace_root
        req_root = params.get("workspaceRoot")
        if isinstance(req_root, str) and req_root:
            if self.workspace_root:
                effective_root = resolve_workspace_path(req_root, self.workspace_root)
            else:
                effective_root = os.path.abspath(req_root)

        self._validate_path_args(args, tool.path_keys, effective_root)

        raw_timeout = params.get("timeoutMs")
        if raw_timeout is None:
            raw_timeout = tool.timeout_ms if tool.timeout_ms is not None else self.default_timeout_ms
        if (
            not isinstance(raw_timeout, (int, float))
            or isinstance(raw_timeout, bool)
            or not math.isfinite(raw_timeout)
            or raw_timeout <= 0
        ):
            raise HostError(-32602, "INVALID_ARGUMENT", "timeoutMs must be a positive number")
        timeout_sec = min(float(raw_timeout), float(self.max_timeout_ms)) / 1000.0

        ctx = {
            "tool": tool_name,
            "workspaceRoot": effective_root,
            "workspace_root": effective_root,
            "labstyleStrict": self.strict_labstyle,
            "labstyle_strict": self.strict_labstyle,
            "timeoutSec": timeout_sec,
            "resolvePath": lambda p: resolve_workspace_path(p, effective_root),
            "resolve_path": lambda p: resolve_workspace_path(p, effective_root),
            "sha256": lambda b: hashlib.sha256(
                b if isinstance(b, (bytes, bytearray)) else str(b).encode("utf-8")
            ).hexdigest(),
            "buildUvCommand": build_uv_run_command,
        }

        if tool.kind == "script":
            with contextlib.redirect_stdout(sys.stderr):
                result = tool.handler(args, ctx)
            safe_json_dumps(result)
            return result

        result_holder: Dict[str, Any] = {}
        error_holder: Dict[str, BaseException] = {}
        done_event = threading.Event()

        def _worker() -> None:
            try:
                with contextlib.redirect_stdout(sys.stderr):
                    result_holder["value"] = tool.handler(args, ctx)
            except BaseException as exc:  # noqa: BLE001
                error_holder["exc"] = exc
            finally:
                done_event.set()

        t = threading.Thread(target=_worker, name=f"osi-py-{tool_name}", daemon=True)
        t.start()
        finished = done_event.wait(timeout=timeout_sec)

        if not finished:
            raise HostError(
                -32001,
                "JOB_TIMEOUT",
                f'Tool "{tool_name}" timed out after {int(timeout_sec * 1000)}ms',
                executed=True,
            )

        if "exc" in error_holder:
            exc = error_holder["exc"]
            if isinstance(exc, HostError):
                raise exc
            structured_code = getattr(exc, "error_code", None)
            if isinstance(structured_code, str) and structured_code:
                rpc_code = getattr(exc, "rpc_code", -32000)
                if not isinstance(rpc_code, int):
                    rpc_code = -32000
                raise HostError(
                    rpc_code,
                    structured_code,
                    str(exc),
                    executed=bool(getattr(exc, "executed", False)),
                ) from exc
            raise HostError(
                -32000,
                "SUBPROCESS_ERROR",
                str(exc),
                executed=True,
            ) from exc

        result = result_holder.get("value")
        safe_json_dumps(result)
        return result

    def handle_rpc_request(self, req: Any) -> Any:
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            raise HostError(-32600, "INVALID_ARGUMENT", "Invalid JSON-RPC 2.0 request")

        method = req["method"]
        params = req.get("params")
        if params is None:
            params = {}

        if method == "ping":
            return {
                "ok": True,
                "runtime": "python",
                "pythonVersion": sys.version.split()[0],
                "pid": os.getpid(),
                "labstyleStrict": self.strict_labstyle,
                "packMode": self.pack_mode,
                "workspaceRoot": self.workspace_root,
                "modules": list(self.modules),
                "toolCount": len(self.tools),
            }
        if method == "list_tools":
            return {"tools": self.list_tools()}
        if method == "run_tool":
            return self.run_tool(params)
        if method == "shutdown":
            self.shutting_down = True
            return {"ok": True, "shuttingDown": True}

        raise HostError(-32601, "NOT_FOUND", f"Unknown JSON-RPC method: {method}")


def _install_fd_stdout_isolation():
    """Duplicate real stdout fd for JSON-RPC and redirect fd 1 + sys.stdout to stderr."""
    real_fd = os.dup(1)
    rpc_out = os.fdopen(real_fd, "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    return rpc_out


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OpenScienceInfra Python JSON-RPC 2.0 worker host")
    parser.add_argument("--module", action="append", default=[], help="Python module name or .py file path")
    parser.add_argument("--script", action="append", default=[], help="CLI Python script path (or name=path)")
    parser.add_argument("--script-root", action="append", default=[], help="Allowed root directory for script dispatch")
    parser.add_argument("--pack-mode", default=os.environ.get("OSI_PACK_MODE"), help="Optional pack mode (e.g. lab-skills)")
    parser.add_argument("--lab-skills-root", default=os.environ.get("OSI_LAB_SKILLS_ROOT"))
    parser.add_argument("--workspace-root", default=os.environ.get("OSI_WORKSPACE_ROOT"))
    parser.add_argument("--use-uv", action="store_true", default=os.environ.get("OSI_USE_UV") == "1")
    parser.add_argument("--requirements-lock", default=os.environ.get("OSI_REQUIREMENTS_LOCK"))
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=int(os.environ.get("OSI_TOOL_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS))),
    )
    parser.add_argument(
        "--no-strict",
        action="store_true",
        help="Disable forcing LABSTYLE_STRICT=1 (enabled by default)",
    )
    return parser.parse_args(argv)


def run_stdio_host(argv: Optional[Sequence[str]] = None) -> int:
    rpc_out = _install_fd_stdout_isolation()
    args = _parse_cli_args(argv)

    strict_env = os.environ.get("LABSTYLE_STRICT")
    strict_labstyle = False if (args.no_strict or strict_env == "0") else True

    host = PyWorkerHost(
        workspace_root=args.workspace_root,
        timeout_ms=args.timeout_ms,
        strict_labstyle=strict_labstyle,
        pack_mode=args.pack_mode,
        lab_skills_root=args.lab_skills_root,
        allowed_script_roots=args.script_root,
        use_uv=args.use_uv,
        requirements_lock=args.requirements_lock,
    )

    env_modules = [m for m in os.environ.get("OSI_PY_MODULES", "").split(os.pathsep) if m]
    for mod_spec in [*env_modules, *args.module]:
        host.load_module(mod_spec)

    for script_spec in args.script:
        if "=" in script_spec:
            s_name, s_path = script_spec.split("=", 1)
            host.register_script(s_path, name=s_name)
        else:
            host.register_script(script_spec)

    stop_requested = False
    in_readline = False

    class _SignalShutdown(BaseException):
        pass

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True
        host.shutting_down = True
        if in_readline:
            raise _SignalShutdown()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def _write_rpc(payload: Dict[str, Any]) -> None:
        rpc_out.write(safe_json_dumps(payload) + "\n")
        rpc_out.flush()

    try:
        while not stop_requested:
            try:
                in_readline = True
                raw_line = sys.stdin.readline()
            except (KeyboardInterrupt, _SignalShutdown):
                break
            finally:
                in_readline = False
            if raw_line == "":
                break
            line = raw_line.strip()
            if not line:
                continue

            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                _write_rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32700,
                            "message": f"Parse error: {exc}",
                            "data": {"schemaVersion": "error.v1", "code": "INVALID_ARGUMENT", "executed": False},
                        },
                    }
                )
                continue

            has_id = isinstance(req, dict) and "id" in req
            req_id = req.get("id") if has_id else None

            try:
                result = host.handle_rpc_request(req)
                if has_id:
                    _write_rpc({"jsonrpc": "2.0", "id": req_id, "result": result})
                if isinstance(req, dict) and req.get("method") == "shutdown":
                    break
            except HostError as exc:
                if has_id or not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
                    _write_rpc({"jsonrpc": "2.0", "id": req_id, "error": exc.to_rpc_error()})
            except Exception as exc:  # noqa: BLE001
                if has_id:
                    _write_rpc(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": str(exc),
                                "data": {
                                    "schemaVersion": "error.v1",
                                    "code": "SUBPROCESS_ERROR",
                                    "executed": True,
                                    "message": str(exc),
                                },
                            },
                        }
                    )
    finally:
        try:
            rpc_out.flush()
            rpc_out.close()
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(run_stdio_host())
