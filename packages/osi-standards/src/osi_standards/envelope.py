"""OSI `envelope.v1` run record builder, Design validator, and schema validator.

Matches `/OpenScienceInfra/schemas/envelope.v1.schema.json` and extends `lab-skills/_shared/osi_run.py`:
- Metric statuses: `measured`, `bound` (requires `boundOp`), `refused` (`value=null`, `missing` reasons).
- Spatial calibration: canonical `um_per_px` (`umPerPx`), reciprocal conversion from `px_per_um`,
  strict refusal (`status="refused"`, `umPerPx=None`) whenever missing — never fabricates `1.0`.
- Study design (`design.v1`) experimental-unit validation (nested vs crossed conflict detection).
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
ROLES = ("test", "control_baseline", "control_treatment", "fmo", "unstained", "qc_anchor", "excluded")
FLIP = {">=": "<=", "<=": ">=", "": "", "~": "~"}  # direction of 1/x

_ENVELOPE_SCHEMA_CACHE: dict[str, Any] | None = None


class SkillError(SystemExit):
    """Stop with one line of JSON on stderr ({code, executed, message}) and exit status 1."""

    def __init__(self, error_code: str, message: str, executed: bool = False):
        self.error_code = error_code
        self.message = message
        self.executed = executed
        super().__init__(json.dumps(dict(code=error_code, executed=executed, message=message), ensure_ascii=False))


# ------------------------------------------------------------------ values
def number(value: Any, where: str, positive: bool = True) -> float | int:
    """Strict finite number parser (handles PyYAML's stringified scientific notation like '1e6')."""
    try:
        if isinstance(value, bool):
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


def dump(obj: Any, path: str | os.PathLike[str]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(clean(obj), indent=2, ensure_ascii=False, allow_nan=False) + "\n")


def sha256(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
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
def check_design(d: dict[str, Any]) -> dict[str, Any]:
    """Validate a ``design.v1`` block; returns counts of independent units and samples."""

    def bad(msg: str, code: str = "INVALID_ARGUMENT") -> SkillError:
        return SkillError(code, "design: " + msg)

    if not isinstance(d, dict) or not ID_RE.fullmatch(str(d.get("experimentalUnit", ""))):
        raise bad("experimentalUnit is required (e.g. mouse, donor, plate)")
    if d.get("unitVsCondition") not in ("nested", "crossed"):
        raise bad("unitVsCondition must be nested or crossed")
    if d.get("source") not in ("user_confirmed", "inferred_from_filename"):
        raise bad("source must be user_confirmed or inferred_from_filename")
    if not d.get("samples"):
        raise bad("samples is empty")
    conditions: dict[str, set[str]] = {}
    for s in d["samples"]:
        for key in ("sampleId", "unitId"):
            if not ID_RE.fullmatch(str(s.get(key, ""))):
                raise bad(f"every sample needs a {key} that starts with a letter (letters, digits, _ and -)")
        if not s.get("condition") or s.get("role") not in ROLES:
            raise bad(f'every sample needs a condition and a role ({", ".join(ROLES)})')
        if s["role"] != "excluded":
            conditions.setdefault(s["unitId"], set()).add(str(s["condition"]))
    if d["unitVsCondition"] == "nested" and any(len(c) > 1 for c in conditions.values()):
        raise bad("a unit appears under more than one condition; use crossed or fix unitId", "DESIGN_CROSSED_CONFLICT")
    return dict(
        experimentalUnit=d["experimentalUnit"],
        unitVsCondition=d["unitVsCondition"],
        source=d["source"],
        nUnits=len(conditions),
        nSamples=sum(s["role"] != "excluded" for s in d["samples"]),
    )


def study_state(cfg: dict[str, Any]) -> str:
    """Return EXPLORATORY unless the config locks a pre-registered plan with a 64-hex SHA-256."""
    st = cfg.get("study") or {}
    state = st.get("state", "EXPLORATORY")
    if state not in STUDY_STATES:
        raise SkillError("INVALID_ARGUMENT", f'study.state must be one of {", ".join(STUDY_STATES)}')
    if state != "EXPLORATORY" and not re.fullmatch(r"[0-9a-f]{64}", str(st.get("plan_sha256", ""))):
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
    Raises ``ValueError`` if ``status='refused'`` is passed alongside a numeric scale or if an
    unsupported calibration status is supplied.
    """
    if status is not None and status not in CALIBRATION_STATUSES:
        raise ValueError(f"Unsupported calibration status: {status!r}; expected one of {CALIBRATION_STATUSES}")
    if (um_per_px is not None or px_per_um is not None) and status == "refused":
        raise ValueError("Cannot specify status='refused' when um_per_px or px_per_um is provided")
    if um_per_px is None and px_per_um is None and status in ("measured", "bound"):
        raise ValueError(f"Cannot specify status={status!r} without um_per_px or px_per_um")

    if um_per_px is not None and px_per_um is not None:
        um_v = float(number(um_per_px, "um_per_px", positive=True))
        px_v = float(number(px_per_um, "px_per_um", positive=True))
        converted = 1.0 / px_v
        if abs(um_v - converted) / max(um_v, converted) > 0.01:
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
    """Validate an envelope dict strictly against `envelope.v1.schema.json`."""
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
        self.outdir = os.path.abspath(os.fspath(outdir))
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
        try:
            with open(os.path.join(self.outdir, "run.osi.json"), encoding="utf-8") as fh:
                self.attempt = int(json.load(fh)["attemptIndex"]) + 1
        except (OSError, ValueError, KeyError, TypeError):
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
        cleaned_value = clean(value)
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
                denominator=clean(denominator),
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
        auto = "failed" if "import_error" in states else ("flagged" if states - {"pass"} or self.controls["missing"] else "pass")
        return dict(auto=auto, findings=list(dict.fromkeys(findings)))

    def _artifacts(self, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Emit vault:// URIs only when outdir is strictly inside OSI_VAULT_ROOT."""
        root = os.environ.get("OSI_VAULT_ROOT")
        if not root:
            return []
        rel = os.path.relpath(os.path.realpath(self.outdir), os.path.realpath(root))
        if rel.split(os.sep)[0] in (".", ".."):
            return []
        return [
            dict(
                artifactId=uuid7(),
                vaultUri="vault://" + "/".join(rel.split(os.sep) + [f["file"]]),
                mediaType=f["mediaType"],
                sha256=f["sha256"],
                scope="file-bytes",
            )
            for f in files
        ]

    def envelope(self, files: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (), *, validate: bool = True) -> dict[str, Any]:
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
        os.makedirs(self.outdir, exist_ok=True)
        figures = style.saved(self.outdir)
        names = [t["file"] for t in self.tables] + [f[k] for f in figures for k in ("pdf", "png") if f[k]]
        files = [
            dict(
                file=n,
                sha256=sha256(os.path.join(self.outdir, n)),
                mediaType=mimetypes.guess_type(n)[0] or "application/octet-stream",
            )
            for n in names
            if os.path.exists(os.path.join(self.outdir, n))
        ]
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
    "number",
    "sha256",
    "study_state",
    "uuid7",
    "validate_envelope",
]
