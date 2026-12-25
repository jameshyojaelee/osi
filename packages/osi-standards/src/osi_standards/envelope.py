"""OSI `envelope.v1` run record builder, Design validator, and schema validator.

Matches `/OpenScienceInfra/schemas/envelope.v1.schema.json` and extends `lab-skills/_shared/osi_run.py`:
- Metric statuses: `measured`, `bound` (requires `boundOp`), `refused` (`value=null`, `missing` reasons).
- Spatial calibration: canonical `um_per_px` (`umPerPx`), reciprocal conversion from `px_per_um`,
  strict refusal (`status="refused"`, `umPerPx=None`) whenever missing — never fabricates `1.0`.
- Study design (`design.v1`) experimental-unit validation (closed-schema + nested vs crossed conflict detection).
- Prespecification states: `EXPLORATORY`, `LOCKED` (requires 64-hex `plan_sha256`), `UNBLINDED`.
- Claim labels (`verified`, `inferred`, `estimate`) tracked on local summaries while keeping the
  emitted `envelope.v1` strictly closed (`additionalProperties: false`).
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import math
import mimetypes
import os
import re
import secrets
import stat
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np

from osi_standards import style

DEFAULT_APP = "lab-skills"
CHECK_STATES = ("pass", "flagged", "missing_evidence", "import_error", "not_evaluated")
CLAIMS = ("verified", "inferred", "estimate")
BOUND_OPS = (">=", "<=", ">", "<")
STUDY_STATES = ("EXPLORATORY", "LOCKED", "UNBLINDED")
CALIBRATION_SOURCES = ("ome_metadata", "tiff_tags", "user_confirmed", "adapter_converted", "missing")
CALIBRATION_STATUSES = ("measured", "bound", "refused")
ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")
ROLES = ("test", "control_baseline", "control_treatment", "fmo", "unstained", "qc_anchor", "excluded")
FLIP = {">=": "<=", "<=": ">=", "": "", "~": "~"}  # direction of 1/x

ALLOWED_DESIGN_KEYS = frozenset({"schemaVersion", "experimentalUnit", "unitVsCondition", "source", "samples"})
ALLOWED_DESIGN_SAMPLE_KEYS = frozenset(
    {
        "sampleId",
        "unitId",
        "condition",
        "role",
        "batch",
        "cage",
        "timepoint",
        "technicalRepOf",
        "exclusionReason",
    }
)

_ENVELOPE_SCHEMA_CACHE: dict[str, Any] | None = None


class SkillError(SystemExit):
    """Stop with one line of JSON on stderr ({code, executed, message}) and exit status 1."""

    def __init__(self, error_code: str, message: str, executed: bool = False):
        self.error_code = error_code
        self.message = message
        self.executed = executed
        super().__init__(json.dumps(dict(code=error_code, executed=executed, message=message), ensure_ascii=False))


# ------------------------------------------------------------------ values & safe IO
def number(value: Any, where: str, positive: bool = True) -> float | int:
    """Strict finite number parser (handles PyYAML's stringified scientific notation like '1e6')."""
    try:
        if isinstance(value, (bool, np.bool_)):
            raise ValueError
        out = float(value)
    except (TypeError, ValueError):
        raise SkillError("INVALID_ARGUMENT", f"{where}: expected a number, got {value!r}") from None
    if not math.isfinite(out) or (positive and out <= 0):
        raise SkillError(
            "INVALID_ARGUMENT",
            f'{where}: expected a {"positive " if positive else ""}finite number, got {value!r}',
        )
    return out if isinstance(value, str) else value


def clean(obj: Any) -> Any:
    """Convert numpy/Python objects to plain JSON types; non-finite floats become None."""
    if isinstance(obj, dict):
        return {str(k): clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [clean(v) for v in obj]
    if isinstance(obj, np.ndarray):
        return clean(obj.tolist())
    if isinstance(obj, np.generic):
        obj = obj.item()
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    return obj if obj is None or isinstance(obj, (bool, int, str)) else str(obj)


def _reject_symlink_path(path: str | os.PathLike[str]) -> str:
    raw = os.fspath(path)
    is_abs = os.path.isabs(raw)
    if not is_abs:
        # Walk relative components first so relative `./tmp/evil` cannot slip past macOS `/tmp` allowance.
        cur_rel = ""
        for part in Path(raw).parts:
            if part == ".":
                continue
            if part == "..":
                raise SkillError("INVALID_ARGUMENT", "refusing parent traversal (..) in path")
            cur_rel = os.path.join(cur_rel, part) if cur_rel else part
            if os.path.islink(cur_rel):
                raise SkillError("INVALID_ARGUMENT", f"refusing to access symlink component: {part}")

    target = os.path.abspath(raw)
    parts = Path(target).parts
    cur = parts[0] if parts else ""
    for depth, part in enumerate(parts[1:], start=1):
        cur = os.path.join(cur, part)
        is_macos_root_link = (
            sys.platform == "darwin"
            and is_abs
            and depth == 1
            and part in ("var", "tmp", "etc")
        )
        if is_macos_root_link:
            continue
        if os.path.islink(cur):
            raise SkillError("INVALID_ARGUMENT", f"refusing to access symlink component: {part}")
    return target


def _open_regular_read(path: str | os.PathLike[str], *, mode: str = "rb", max_bytes: int | None = None):
    target = _reject_symlink_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise SkillError(
            "INVALID_ARGUMENT",
            f"cannot open regular file {os.path.basename(target)}: {exc.strerror or 'os error'}",
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SkillError("INVALID_ARGUMENT", f"refusing non-regular file: {os.path.basename(target)}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise SkillError("INVALID_ARGUMENT", f"file exceeds size limit: {os.path.basename(target)}")
        if hasattr(os, "O_NONBLOCK"):
            try:
                import fcntl
                cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
            except Exception:
                pass
    except BaseException:
        os.close(fd)
        raise
    if "b" in mode:
        return os.fdopen(fd, mode)
    return os.fdopen(fd, mode, encoding="utf-8")


def dump(obj: Any, path: str | os.PathLike[str]) -> None:
    """Atomically write JSON with 0o600 permissions while refusing symlink targets/ancestors."""
    target = _reject_symlink_path(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
        _reject_symlink_path(parent)
    if os.path.lexists(target):
        st_target = os.lstat(target)
        if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
            raise SkillError("INVALID_ARGUMENT", f"refusing to overwrite non-regular/symlink target: {os.path.basename(target)}")
    payload = (json.dumps(clean(obj), indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = os.path.join(parent, f".{os.path.basename(target)}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(target):
            st_target = os.lstat(target)
            if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
                raise SkillError("INVALID_ARGUMENT", f"refusing to overwrite non-regular/symlink target: {os.path.basename(target)}")
        os.replace(tmp_path, target)
    except BaseException:
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def normalize_media_type(filename_or_type: str) -> str:
    guessed = mimetypes.guess_type(str(filename_or_type))[0]
    raw = guessed or (str(filename_or_type) if "/" in str(filename_or_type) else "application/octet-stream")
    norm = raw.split(";", 1)[0].strip().lower()
    return norm if MEDIA_TYPE_RE.fullmatch(norm) else "application/octet-stream"


def sha256(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with _open_regular_read(path, mode="rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def uuid7() -> str:
    n = (int(time.time() * 1000) & (2**48 - 1)) << 80 | secrets.randbits(80)
    return str(uuid.UUID(int=(n & ~(0xF << 76) & ~(0x3 << 62)) | 0x7 << 76 | 0x2 << 62))


def mean_bound(values: list[float] | np.ndarray, ops: list[str]) -> tuple[float, str]:
    """Mean of values that may carry bound operators; returns ``(mean, op)``."""
    op_set = {o for o in ops if o}
    op = "" if not op_set else op_set.pop() if len(op_set) == 1 else "~"
    return (float(np.mean(values)) if len(values) else float("nan")), op


# ------------------------------------------------------------------ study design & prespecification
def check_design(d: dict[str, Any], *, require_inferential: bool = False) -> dict[str, Any]:
    """Validate a ``design.v1`` block against closed-schema rules; returns counts of independent units and samples."""

    def bad(msg: str, code: str = "INVALID_ARGUMENT") -> SkillError:
        return SkillError(code, "design: " + msg)

    if not isinstance(d, dict):
        raise bad("design must be an object")
    if "schemaVersion" in d and d.get("schemaVersion") != "design.v1":
        raise bad('schemaVersion must be "design.v1"')
    extra_top = set(d.keys()) - ALLOWED_DESIGN_KEYS
    if extra_top:
        raise bad(f'unknown field(s): {", ".join(sorted(map(str, extra_top)))}')
    exp_unit = d.get("experimentalUnit")
    if not isinstance(exp_unit, str) or not ID_RE.fullmatch(exp_unit):
        raise bad("experimentalUnit is required (e.g. mouse, donor, plate)")
    if d.get("unitVsCondition") not in ("nested", "crossed"):
        raise bad("unitVsCondition must be nested or crossed")
    if d.get("source") not in ("user_confirmed", "inferred_from_filename"):
        raise bad("source must be user_confirmed or inferred_from_filename")
    samples = d.get("samples")
    if not isinstance(samples, list) or not samples:
        raise bad("samples must be a non-empty list")

    seen_samples: dict[str, dict[str, Any]] = {}
    conditions: dict[str, set[str]] = {}
    for s in samples:
        if not isinstance(s, dict):
            raise bad("every sample entry must be an object")
        extra_sample = set(s.keys()) - ALLOWED_DESIGN_SAMPLE_KEYS
        if extra_sample:
            raise bad(f'sample has unknown field(s): {", ".join(sorted(map(str, extra_sample)))}')
        for key in ("sampleId", "unitId"):
            val = s.get(key)
            if not isinstance(val, str) or not ID_RE.fullmatch(val):
                raise bad(f"every sample needs a {key} that starts with a letter (letters, digits, _ and -)")
        sid = s["sampleId"]
        if sid in seen_samples:
            raise bad(f"duplicate sampleId {sid!r}")
        cond = s.get("condition")
        if not isinstance(cond, str) or not cond.strip() or s.get("role") not in ROLES:
            raise bad(f'every sample needs a non-empty string condition and a role ({", ".join(ROLES)})')
        for opt_key in ("batch", "cage", "timepoint", "exclusionReason"):
            if opt_key in s and s[opt_key] is not None:
                if not isinstance(s[opt_key], str):
                    raise bad(f"sample {sid!r} {opt_key} must be a string")
                if opt_key == "exclusionReason" and not s[opt_key].strip():
                    raise bad(f"sample {sid!r} exclusionReason cannot be empty")
        if "technicalRepOf" in s and s["technicalRepOf"] is not None:
            rep = s["technicalRepOf"]
            if not isinstance(rep, str) or not ID_RE.fullmatch(rep):
                raise bad(f"sample {sid!r} technicalRepOf must match sampleId format or be null")
        seen_samples[sid] = s
        is_active = s["role"] != "excluded" and not s.get("exclusionReason")
        if is_active:
            conditions.setdefault(s["unitId"], set()).add(cond)

    for sid, s in seen_samples.items():
        rep = s.get("technicalRepOf")
        if rep is not None:
            if rep == sid:
                raise bad(f"sample {sid!r} technicalRepOf cannot reference itself")
            if rep not in seen_samples:
                raise bad(f"sample {sid!r} technicalRepOf references unknown sampleId {rep!r}")
            if seen_samples[rep]["role"] == "excluded" or seen_samples[rep].get("exclusionReason"):
                raise bad(f"sample {sid!r} technicalRepOf cannot reference excluded sample {rep!r}")
            if seen_samples[rep]["unitId"] != s["unitId"]:
                raise bad(f"sample {sid!r} technicalRepOf {rep!r} belongs to a different unitId")
            visited = {sid}
            cur = rep
            while cur is not None:
                if cur in visited:
                    raise bad(f"sample {sid!r} technicalRepOf contains a cycle")
                visited.add(cur)
                cur = seen_samples.get(cur, {}).get("technicalRepOf")

    if d["unitVsCondition"] == "nested" and any(len(c) > 1 for c in conditions.values()):
        raise bad("a unit appears under more than one condition; use crossed or fix unitId", "DESIGN_CROSSED_CONFLICT")

    n_units = len(conditions)
    n_samples = sum(s["role"] != "excluded" and not s.get("exclusionReason") for s in samples)
    cond_to_units: dict[str, set[str]] = {}
    for s in samples:
        if s["role"] != "excluded" and not s.get("exclusionReason") and s.get("technicalRepOf") is None:
            cond_to_units.setdefault(s["condition"], set()).add(s["unitId"])
    active_conditions = set(cond_to_units.keys())
    if n_samples == 0 or n_units == 0:
        raise bad("all samples are excluded; at least one active experimental unit is required")
    if require_inferential:
        if d["source"] != "user_confirmed":
            raise bad(
                "inferential comparison requires a user_confirmed design (not inferred_from_filename)",
                "DESIGN_UNCONFIRMED",
            )
        if n_units < 2:
            raise bad(
                "inferential comparison requires at least 2 independent experimental units",
                "DESIGN_INSUFFICIENT_UNITS",
            )
        if len(active_conditions) < 2:
            raise bad(
                "inferential comparison requires at least 2 distinct conditions",
                "DESIGN_INSUFFICIENT_CONDITIONS",
            )
        if any(len(units) < 2 for units in cond_to_units.values()):
            raise bad(
                "inferential comparison requires at least 2 independent biological units per condition (no N=1 pseudoreplication)",
                "DESIGN_INSUFFICIENT_UNITS",
            )
        if d["unitVsCondition"] == "crossed" and not any(len(c) >= 2 for c in conditions.values()):
            raise bad(
                "crossed design requires at least one unit observed across multiple conditions",
                "INVALID_ARGUMENT",
            )

    return dict(
        experimentalUnit=exp_unit,
        unitVsCondition=d["unitVsCondition"],
        source=d["source"],
        nUnits=n_units,
        nSamples=n_samples,
    )


def study_state(cfg: dict[str, Any]) -> str:
    """Return EXPLORATORY unless the config locks a pre-registered plan with a 64-hex SHA-256."""
    st = cfg.get("study") or {}
    if not isinstance(st, dict):
        raise SkillError("INVALID_ARGUMENT", "study must be an object")
    extra_study = set(st.keys()) - {"state", "plan_sha256"}
    if extra_study:
        raise SkillError("INVALID_ARGUMENT", f'study has unknown field(s): {", ".join(sorted(map(str, extra_study)))}')
    state = st.get("state", "EXPLORATORY")
    if state not in STUDY_STATES:
        raise SkillError("INVALID_ARGUMENT", f'study.state must be one of {", ".join(STUDY_STATES)}')
    plan_sha = st.get("plan_sha256")
    if plan_sha is not None and not re.fullmatch(r"[0-9a-f]{64}", str(plan_sha)):
        raise SkillError(
            "INVALID_ARGUMENT",
            "study.plan_sha256 must be a 64-character lowercase hex SHA-256",
        )
    if state != "EXPLORATORY" and not plan_sha:
        raise SkillError(
            "INVALID_ARGUMENT",
            f"study.state {state} needs study.plan_sha256, the SHA-256 of the written plan",
        )
    return state


def build_calibration(
    *,
    um_per_px: float | None = None,
    px_per_um: float | None = None,
    source: str | None = None,
    status: str | None = None,
    missing_reason: str | None = None,
) -> dict[str, Any]:
    """Build a canonical ``envelope.v1`` calibration object.

    Never fabricates ``1.0`` when scale is absent. If both ``um_per_px`` and ``px_per_um`` are
    provided and conflict by >1%, raises ``SkillError('CALIBRATION_CONFLICT', ...)``.
    Raises ``ValueError`` if ``status='refused'`` is passed alongside a numeric scale, if a
    non-``'missing'`` ``source`` is passed when scale is absent, or if an unsupported status is supplied.
    """
    if status is not None and status not in CALIBRATION_STATUSES:
        raise ValueError(f"Unsupported calibration status: {status!r}; expected one of {CALIBRATION_STATUSES}")
    if (um_per_px is not None or px_per_um is not None) and status == "refused":
        raise ValueError("Cannot specify status='refused' when um_per_px or px_per_um is provided")
    if um_per_px is None and px_per_um is None and status in ("measured", "bound"):
        raise ValueError(f"Cannot specify status={status!r} without um_per_px or px_per_um")
    if um_per_px is None and px_per_um is None and source is not None and source != "missing":
        raise ValueError(f"Cannot specify calibration source={source!r} without um_per_px or px_per_um")

    if um_per_px is not None and px_per_um is not None:
        um_v = float(number(um_per_px, "um_per_px", positive=True))
        px_v = float(number(px_per_um, "px_per_um", positive=True))
        converted = 1.0 / px_v
        if abs(um_v - converted) / max(um_v, converted) > 1e-4:
            raise SkillError(
                "CALIBRATION_CONFLICT",
                f"Conflicting um_per_px={um_v} and px_per_um={px_v} (1/px_per_um={converted})",
            )
        src = source or "user_confirmed"
        if src not in CALIBRATION_SOURCES or src == "missing":
            raise SkillError("INVALID_ARGUMENT", f"Invalid calibration source for measured scale: {src!r}")
        return dict(status=status or "measured", umPerPx=um_v, source=src, originalUnit="um_per_px")

    if um_per_px is not None:
        um_v = float(number(um_per_px, "um_per_px", positive=True))
        src = source or "user_confirmed"
        if src not in CALIBRATION_SOURCES or src == "missing":
            raise SkillError("INVALID_ARGUMENT", f"Invalid calibration source for measured scale: {src!r}")
        return dict(status=status or "measured", umPerPx=um_v, source=src, originalUnit="um_per_px")

    if px_per_um is not None:
        px_v = float(number(px_per_um, "px_per_um", positive=True))
        src = source or "adapter_converted"
        if src not in CALIBRATION_SOURCES or src == "missing":
            raise SkillError("INVALID_ARGUMENT", f"Invalid calibration source for converted scale: {src!r}")
        return dict(status=status or "measured", umPerPx=1.0 / px_v, source=src, originalUnit="px_per_um")

    return dict(
        status="refused",
        umPerPx=None,
        source="missing",
        missingReason=missing_reason or "no image scale in this analysis",
    )


def load_envelope_schema() -> dict[str, Any]:
    """Load the bundled `envelope.v1.schema.json` Draft 2020-12 schema."""
    global _ENVELOPE_SCHEMA_CACHE
    if _ENVELOPE_SCHEMA_CACHE is None:
        text = importlib.resources.files("osi_standards.docs").joinpath("envelope.v1.schema.json").read_text(
            encoding="utf-8"
        )
        _ENVELOPE_SCHEMA_CACHE = json.loads(text)
    return _ENVELOPE_SCHEMA_CACHE


def validate_envelope(doc: dict[str, Any]) -> None:
    """Validate an envelope dict strictly against `envelope.v1.schema.json` plus semantic invariants."""
    schema = load_envelope_schema()
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        formatted = "; ".join(
            f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors
        )
        raise ValueError(f"envelope.v1 validation failed: {formatted}")
    if doc["attemptCount"] < doc["attemptIndex"]:
        raise ValueError("envelope.v1 validation failed: attemptCount must be >= attemptIndex")
    cal = doc.get("calibration") or {}
    if cal.get("status") == "bound" and cal.get("umPerPx") is None:
        raise ValueError("envelope.v1 validation failed: calibration.status='bound' requires numeric umPerPx > 0")
    for idx, m in enumerate(doc.get("measurements") or []):
        if m.get("status") == "bound" and (m.get("value") is None or m.get("boundOp") not in BOUND_OPS):
            raise ValueError(
                f"envelope.v1 validation failed: measurements/{idx} status='bound' requires numeric value and boundOp"
            )


# ------------------------------------------------------------------ run envelope builder
class OsiRunEnvelope:
    """Builder & validator for OSI `envelope.v1` runs and local `summary.json` records."""

    def __init__(
        self,
        tool: str,
        outdir: str | os.PathLike[str],
        cfg: dict[str, Any] | None = None,
        *,
        app: str = DEFAULT_APP,
        journal_preset: str | None = None,
    ) -> None:
        cfg = cfg or {}
        self.app = app
        self.tool = tool
        raw_outdir = _reject_symlink_path(outdir)
        self.outdir = raw_outdir
        self.journal_preset = journal_preset
        self.state = study_state(cfg)
        self.design = check_design(cfg["design"]) if cfg.get("design") else None
        self.calibration = build_calibration()
        self.controls: dict[str, list[str]] = dict(present=[], missing=[])
        self.checks: list[dict[str, Any]] = []
        self.metrics: list[dict[str, Any]] = []
        self.tables: list[dict[str, Any]] = []
        self.inputs: list[dict[str, Any]] = []
        self.handles: dict[str, str] = {}
        existing_osi = os.path.join(self.outdir, "run.osi.json")
        if os.path.lexists(existing_osi):
            st_osi = os.lstat(existing_osi)
            if stat.S_ISLNK(st_osi.st_mode) or not stat.S_ISREG(st_osi.st_mode):
                raise SkillError("INVALID_ARGUMENT", "refusing non-regular or symlinked run.osi.json in output directory")
            try:
                with _open_regular_read(existing_osi, mode="r", max_bytes=4 * 1024 * 1024) as fh:
                    self.attempt = int(json.load(fh)["attemptIndex"]) + 1
            except (OSError, ValueError, KeyError, TypeError):
                self.attempt = 1
        else:
            self.attempt = 1
        style.forget(self.outdir)

    def set_calibration(
        self,
        *,
        um_per_px: float | None = None,
        px_per_um: float | None = None,
        source: str | None = None,
        status: str | None = None,
        missing_reason: str | None = None,
    ) -> dict[str, Any]:
        self.calibration = build_calibration(
            um_per_px=um_per_px,
            px_per_um=px_per_um,
            source=source,
            status=status,
            missing_reason=missing_reason,
        )
        return self.calibration

    def handle(self, name: Any) -> str | None:
        if name is None:
            return None
        return self.handles.setdefault(str(name), "a_" + secrets.token_hex(6))

    def input(self, path: str | os.PathLike[str]) -> None:
        p = os.fspath(path)
        self.inputs.append(dict(file=os.path.basename(p), sha256=sha256(p)))

    def control(self, kind: str, present: bool) -> None:
        self.controls["present" if present else "missing"].append(kind)

    def check(self, check_id: str, status: str, sample: str | None = None, detail: str | None = None) -> None:
        if status not in CHECK_STATES:
            raise ValueError(f"Unsupported check state: {status!r}")
        self.checks.append(dict(id=check_id, status=status, sample=sample, detail=detail))

    def metric(
        self,
        name: str,
        value: Any,
        unit: str,
        sample: str | None = None,
        bound: str = "",
        claim: str = "verified",
        denominator: float | int | None = None,
        missing: tuple[str, ...] | list[str] = (),
    ) -> None:
        if claim not in CLAIMS:
            raise ValueError(f"claimType must be one of {CLAIMS}, got {claim!r}")
        if isinstance(value, (bool, np.bool_)):
            raise SkillError("INVALID_ARGUMENT", f"metric {name}: boolean value is not a valid measurement")
        if value is not None and not isinstance(value, (int, float, np.number)):
            raise SkillError("INVALID_ARGUMENT", f"metric {name}: expected numeric value or None, got {type(value).__name__}")
        if isinstance(denominator, (bool, np.bool_)):
            raise SkillError("INVALID_ARGUMENT", f"metric {name}: boolean denominator is not valid")
        if denominator is not None and not isinstance(denominator, (int, float, np.number)):
            raise SkillError("INVALID_ARGUMENT", f"metric {name}: expected numeric denominator or None, got {type(denominator).__name__}")
        cleaned_value = clean(value)
        cleaned_denom = clean(denominator)
        missing_list = [str(m) for m in missing if str(m)]
        if cleaned_value is None or missing_list or bound == "~":
            status, cleaned_value = "refused", None
            missing_list = missing_list or (
                ["a limit in one direction"] if bound == "~" else ["a finite value"]
            )
            bound_op = None
        else:
            status = "bound" if bound else "measured"
            if bound and bound not in BOUND_OPS:
                raise ValueError(f"boundOp must be one of {BOUND_OPS}, got {bound!r}")
            bound_op = bound if status == "bound" else None
        self.metrics.append(
            dict(
                metric=name,
                sample=sample,
                value=cleaned_value,
                unit=unit,
                status=status,
                bound=bound_op,
                claimType=claim,
                denominator=cleaned_denom,
                missing=missing_list,
            )
        )

    def table(self, file: str, archetype: str | None = None) -> None:
        self.tables.append(dict(file=file, sigcurveArchetype=archetype))

    def qc(self) -> dict[str, Any]:
        states = {c["status"] for c in self.checks}
        findings = [
            f"{c['id']}:{c['status']}" + (f"[{self.handle(c['sample'])}]" if c["sample"] else "")
            for c in self.checks
            if c["status"] != "pass"
        ]
        findings += [f"control_missing:{c}" for c in self.controls["missing"]]
        auto = (
            "failed"
            if "import_error" in states
            else ("flagged" if states - {"pass"} or self.controls["missing"] else "pass")
        )
        return dict(auto=auto, findings=list(dict.fromkeys(findings)))

    @staticmethod
    def _validate_rel_artifact_name(name: str) -> list[str]:
        if not isinstance(name, str) or not name or os.path.isabs(name) or "\\" in name:
            raise SkillError("INVALID_ARGUMENT", f"invalid artifact filename: {name!r}")
        parts = name.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise SkillError("INVALID_ARGUMENT", f"invalid relative artifact path: {name!r}")
        return parts

    def _artifacts(self, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Emit vault:// URIs only when outdir is strictly inside OSI_VAULT_ROOT without symlinks."""
        root = os.environ.get("OSI_VAULT_ROOT")
        if not root:
            return []
        try:
            _reject_symlink_path(root)
            _reject_symlink_path(self.outdir)
        except SkillError:
            return []
        real_root = os.path.realpath(root)
        real_out = os.path.realpath(self.outdir)
        try:
            if os.path.commonpath([real_root, real_out]) != real_root:
                return []
        except ValueError:
            return []
        rel = os.path.relpath(real_out, real_root)
        rel_parts = rel.split(os.sep)
        if rel_parts[0] in (".", ".."):
            return []
        cur = real_root
        for seg in rel_parts:
            cur = os.path.join(cur, seg)
            if os.path.islink(cur):
                return []
        out = []
        for f in files:
            f_parts = self._validate_rel_artifact_name(f["file"])
            f_cur = real_out
            for seg in f_parts:
                f_cur = os.path.join(f_cur, seg)
                if os.path.islink(f_cur):
                    raise SkillError("INVALID_ARGUMENT", f'refusing symlinked artifact inside vault: {f["file"]}')
            if os.path.exists(f_cur):
                try:
                    if os.path.commonpath([real_root, os.path.realpath(f_cur)]) != real_root:
                        continue
                except ValueError:
                    continue
            out.append(
                dict(
                    artifactId=uuid7(),
                    vaultUri="vault://" + "/".join(rel_parts + f_parts),
                    mediaType=normalize_media_type(f.get("mediaType") or f["file"]),
                    sha256=f["sha256"],
                    scope="file-bytes",
                )
            )
        return out

    def envelope(
        self,
        files: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        *,
        validate: bool = True,
    ) -> dict[str, Any]:
        rows = []
        for m in self.metrics:
            row: dict[str, Any] = dict(
                metric=m["metric"] + (f"[{self.handle(m['sample'])}]" if m["sample"] else ""),
                value=m["value"],
                unit=m["unit"],
                status=m["status"],
            )
            if m["bound"]:
                row["boundOp"] = m["bound"]
            if m["denominator"] is not None:
                row["denominator"] = m["denominator"]
            if m["missing"]:
                row["missing"] = m["missing"]
            rows.append(row)
        qc = self.qc()
        meta: dict[str, float | int] = dict(nMeasurements=len(rows))
        if self.design:
            meta.update(nUnits=self.design["nUnits"], nDesignSamples=self.design["nSamples"])
        style_contract: dict[str, Any] = dict(
            paletteId="okabe-ito",
            paletteColors=list(style.OKABE_ITO),
            fontFloorPt=style.MIN_FONT,
        )
        if self.journal_preset:
            style_contract["journalPreset"] = self.journal_preset
        env = dict(
            schemaVersion="envelope.v1",
            runId=uuid7(),
            app=self.app,
            tool=self.tool,
            studyState=self.state,
            attemptIndex=self.attempt,
            attemptCount=self.attempt,
            calibration=self.calibration,
            styleContract=style_contract,
            measurements=rows,
            data=dict(metadata=meta),
            untrusted=[
                dict(ref=h, field="sampleName", chars=len(n), flags=[], text=None)
                for n, h in self.handles.items()
            ],
            artifacts=self._artifacts(list(files)),
            qc=qc,
        )
        if validate:
            validate_envelope(env)
        return env

    def write(self, summary: dict[str, Any], file: str = "summary.json") -> dict[str, Any]:
        if os.path.islink(self.outdir):
            raise SkillError("INVALID_ARGUMENT", f"refusing symlinked output directory: {os.path.basename(self.outdir)}")
        os.makedirs(self.outdir, exist_ok=True)
        figures = style.saved(self.outdir)
        names = [t["file"] for t in self.tables] + [f[k] for f in figures for k in ("pdf", "png") if f[k]]
        files = []
        for n in names:
            self._validate_rel_artifact_name(n)
            full = os.path.join(self.outdir, n)
            if os.path.islink(full):
                raise SkillError("INVALID_ARGUMENT", f"refusing symlinked output artifact: {n}")
            if os.path.exists(full):
                files.append(
                    dict(
                        file=n,
                        sha256=sha256(full),
                        mediaType=normalize_media_type(n),
                    )
                )
        env = self.envelope(files, validate=True)
        dump(
            {
                **summary,
                "studyState": self.state,
                "design": self.design,
                "calibration": self.calibration,
                "controls": self.controls,
                "qc": env["qc"],
                "qcChecks": self.checks,
                "metrics": self.metrics,
                "figures": figures,
                "tables": self.tables,
                "artifacts": files,
                "inputs": self.inputs,
                "sampleHandles": {h: n for n, h in self.handles.items()},
            },
            Path(self.outdir) / file,
        )
        dump(env, Path(self.outdir) / "run.osi.json")
        return env


# Backwards-compatible alias matching lab-skills/_shared/osi_run.py
Run = OsiRunEnvelope

__all__ = [
    "BOUND_OPS",
    "CALIBRATION_SOURCES",
    "CALIBRATION_STATUSES",
    "CHECK_STATES",
    "CLAIMS",
    "DEFAULT_APP",
    "FLIP",
    "ID_RE",
    "ROLES",
    "STUDY_STATES",
    "OsiRunEnvelope",
    "Run",
    "SkillError",
    "build_calibration",
    "check_design",
    "clean",
    "dump",
    "load_envelope_schema",
    "mean_bound",
    "normalize_media_type",
    "number",
    "sha256",
    "study_state",
    "uuid7",
    "validate_envelope",
]
