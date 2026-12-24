"""Tests for OsiRunEnvelope builder and envelope.v1.schema.json compliance."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from osi_standards import style
from osi_standards.envelope import (
    OsiRunEnvelope,
    SkillError,
    build_calibration,
    check_design,
    study_state,
    validate_envelope,
)


def _valid_design(unit_vs_condition: str = "nested"):
    return {
        "experimentalUnit": "mouse",
        "unitVsCondition": unit_vs_condition,
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "control", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m1", "condition": "control", "role": "control_baseline"},
            {"sampleId": "s3", "unitId": "m2", "condition": "drug", "role": "test"},
        ],
    }


def test_envelope_v1_schema_compliance_with_measured_bound_refused(tmp_path, monkeypatch):
    vault_root = tmp_path / "vault"
    outdir = vault_root / "Stats" / "run1"
    outdir.mkdir(parents=True)
    monkeypatch.setenv("OSI_VAULT_ROOT", str(vault_root))

    cfg = {
        "design": _valid_design("nested"),
        "study": {"state": "LOCKED", "plan_sha256": "a" * 64},
    }
    run = OsiRunEnvelope("gel_quant", outdir, cfg, app="lab-skills", journal_preset="nature")
    run.set_calibration(um_per_px=0.65, source="ome_metadata")
    run.control("size_marker", True)
    run.control("no_rt", False)
    run.check("band_clipping", "flagged", sample="Lane_3", detail="16-bit saturation")
    run.metric("efficiency", 81.2, "%", sample="Lane_3", bound=">=", claim="verified")
    run.metric("yield_pmol", 4.5, "pmol", sample="Lane_1", claim="inferred", denominator=10.0)
    run.metric("bad_metric", float("nan"), "%", sample="Lane_2", claim="estimate")

    # Save a strict figure so artifacts include PDF + PNG
    fig, ax = style.figure("single")
    ax.bar([0, 1], [50, 81.2], color=style.COLORS[:2])
    ax.set_ylabel("Efficiency (%)")
    style.save(fig, outdir / "gel_plot", caption="Gel efficiency summary.", strict=True)

    env = run.write({"note": "synthetic"})
    validate_envelope(env)

    assert env["schemaVersion"] == "envelope.v1"
    assert env["studyState"] == "LOCKED"
    assert env["calibration"] == {
        "status": "measured",
        "umPerPx": 0.65,
        "source": "ome_metadata",
        "originalUnit": "um_per_px",
    }
    assert env["styleContract"]["paletteId"] == "okabe-ito"
    assert env["styleContract"]["fontFloorPt"] >= 7.0
    assert env["data"]["metadata"]["nUnits"] == 2
    assert env["data"]["metadata"]["nDesignSamples"] == 3
    assert env["data"]["metadata"]["nMeasurements"] == 3

    statuses = [m["status"] for m in env["measurements"]]
    assert statuses == ["bound", "measured", "refused"]
    assert env["measurements"][0]["boundOp"] == ">="
    assert env["measurements"][2]["value"] is None
    assert env["measurements"][2]["missing"] == ["a finite value"]
    assert env["qc"]["auto"] == "flagged"
    assert len(env["untrusted"]) == 3
    assert all(u["text"] is None for u in env["untrusted"])
    assert len(env["artifacts"]) == 2
    assert all(a["vaultUri"].startswith("vault://Stats/run1/") for a in env["artifacts"])

    # Verify local summary retains claimType and sampleHandles
    summary = json.loads((outdir / "summary.json").read_text(encoding="utf-8"))
    assert [m["claimType"] for m in summary["metrics"]] == ["verified", "inferred", "estimate"]
    assert set(summary["sampleHandles"].values()) == {"Lane_1", "Lane_2", "Lane_3"}

    # Rerun into same outdir increments attemptIndex
    run2 = OsiRunEnvelope("gel_quant", outdir, cfg)
    env2 = run2.envelope()
    assert env2["attemptIndex"] == 2
    assert env2["attemptCount"] == 2


def test_calibration_conversion_refusal_and_conflict():
    missing = build_calibration()
    assert missing["status"] == "refused"
    assert missing["umPerPx"] is None
    assert missing["source"] == "missing"

    converted = build_calibration(px_per_um=2.0)
    assert converted["status"] == "measured"
    assert math.isclose(converted["umPerPx"], 0.5)
    assert converted["originalUnit"] == "px_per_um"
    assert converted["source"] == "adapter_converted"

    with pytest.raises(SkillError) as exc_info:
        build_calibration(um_per_px=0.5, px_per_um=4.0)
    assert exc_info.value.error_code == "CALIBRATION_CONFLICT"

    with pytest.raises(ValueError, match="refused"):
        build_calibration(um_per_px=0.5, status="refused")

    with pytest.raises(ValueError, match="refused"):
        build_calibration(px_per_um=2.0, status="refused")

    with pytest.raises(ValueError, match="without um_per_px or px_per_um"):
        build_calibration(status="measured")


def test_design_nested_crossed_conflict_and_prespecification():
    crossed_design = {
        "experimentalUnit": "donor",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "d1", "condition": "pre", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "d1", "condition": "post", "role": "test"},
        ],
    }
    with pytest.raises(SkillError) as exc_info:
        check_design(crossed_design)
    assert exc_info.value.error_code == "DESIGN_CROSSED_CONFLICT"

    crossed_design["unitVsCondition"] = "crossed"
    checked = check_design(crossed_design)
    assert checked["nUnits"] == 1
    assert checked["nSamples"] == 2

    # LOCKED without 64-hex plan_sha256 must fail
    with pytest.raises(SkillError):
        study_state({"study": {"state": "LOCKED"}})
    assert study_state({}) == "EXPLORATORY"
    assert study_state({"study": {"state": "UNBLINDED", "plan_sha256": "0" * 64}}) == "UNBLINDED"


def test_validate_envelope_rejects_extra_keys_and_bad_calibration(tmp_path):
    run = OsiRunEnvelope("demo", tmp_path)
    env = run.envelope()
    validate_envelope(env)

    bad = dict(env)
    bad["unexpectedKey"] = True
    with pytest.raises(ValueError, match="envelope.v1 validation failed"):
        validate_envelope(bad)

    bad_cal = dict(env)
    bad_cal["calibration"] = {"status": "refused", "umPerPx": 1.0, "source": "missing"}
    with pytest.raises(ValueError, match="envelope.v1 validation failed"):
        validate_envelope(bad_cal)


def test_bundled_schema_matches_repo_schema():
    repo_schema_path = Path(__file__).resolve().parents[3] / "schemas" / "envelope.v1.schema.json"
    if repo_schema_path.is_file():
        from osi_standards.envelope import load_envelope_schema

        assert load_envelope_schema() == json.loads(repo_schema_path.read_text(encoding="utf-8"))
