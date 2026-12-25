"""Loop 11 regression tests for osi_standards P0/P1/P2 remediations and journal presets."""

from __future__ import annotations

import os
import pytest
import matplotlib.pyplot as plt

from osi_standards import envelope, style


def test_check_design_requires_confirmed_two_conditions_and_acyclic_tech_reps():
    # Inferred design must fail with DESIGN_UNCONFIRMED when require_inferential=True
    inferred = {
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "inferred_from_filename",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m2", "condition": "tx", "role": "test"},
        ],
    }
    with pytest.raises(envelope.SkillError) as exc:
        envelope.check_design(inferred, require_inferential=True)
    assert exc.value.error_code == "DESIGN_UNCONFIRMED"

    # Single condition with >= 2 units must fail when require_inferential=True
    single_cond = dict(inferred, source="user_confirmed", samples=[
        {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
        {"sampleId": "s2", "unitId": "m2", "condition": "ctrl", "role": "control_baseline"},
    ])
    with pytest.raises(envelope.SkillError) as exc2:
        envelope.check_design(single_cond, require_inferential=True)
    assert exc2.value.error_code == "DESIGN_INSUFFICIENT_CONDITIONS"

    # technicalRepOf cycle (s1 -> s2 -> s1) must fail
    cyclic = {
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline", "technicalRepOf": "s2"},
            {"sampleId": "s2", "unitId": "m1", "condition": "ctrl", "role": "control_baseline", "technicalRepOf": "s1"},
            {"sampleId": "s3", "unitId": "m2", "condition": "tx", "role": "test"},
        ],
    }
    with pytest.raises(envelope.SkillError) as exc3:
        envelope.check_design(cyclic, require_inferential=True)
    assert "cycle" in exc3.value.message

    # technicalRepOf pointing to an excluded sample must fail
    excluded_target = {
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "excluded", "exclusionReason": "hemolyzed"},
            {"sampleId": "s2", "unitId": "m1", "condition": "ctrl", "role": "control_baseline", "technicalRepOf": "s1"},
            {"sampleId": "s3", "unitId": "m2", "condition": "tx", "role": "test"},
        ],
    }
    with pytest.raises(envelope.SkillError) as exc4:
        envelope.check_design(excluded_target, require_inferential=True)
    assert "excluded" in exc4.value.message


def test_calibration_conflict_tolerance_matches_1e4_parity():
    # 0.5% discrepancy must now raise CALIBRATION_CONFLICT (1e-4 tolerance)
    with pytest.raises(envelope.SkillError) as exc:
        envelope.build_calibration(um_per_px=0.5, px_per_um=1.99)
    assert exc.value.error_code == "CALIBRATION_CONFLICT"

    # Exact reciprocal within 1e-4 passes
    cal = envelope.build_calibration(um_per_px=0.5, px_per_um=2.0)
    assert cal["status"] == "measured"
    assert cal["umPerPx"] == 0.5


def test_ancestor_symlink_and_fifo_blocked_across_envelope_and_style(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "sub" / "file.json"
    secret.parent.mkdir()
    secret.write_text('{"ok": true}\n', encoding="utf-8")

    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(outside)

    # Grandparent symlink write must fail in dump()
    with pytest.raises(envelope.SkillError):
        envelope.dump({"a": 1}, sym_dir / "sub" / "escaped.json")
    assert not (outside / "sub" / "escaped.json").exists()

    # Grandparent symlink read must fail in sha256()
    with pytest.raises(envelope.SkillError):
        envelope.sha256(sym_dir / "sub" / "file.json")

    # FIFO read must fail immediately without hanging in sha256()
    fifo = tmp_path / "pipe.bin"
    os.mkfifo(fifo)
    with pytest.raises(envelope.SkillError):
        envelope.sha256(fifo)

    # Grandparent symlink write must fail in style._atomic_write_file()
    with pytest.raises(ValueError, match="symlink"):
        style._atomic_write_file(str(sym_dir / "sub" / "fig.pdf"), b"%PDF-1.4")


def test_metric_rejects_non_numeric_string_values(tmp_path):
    run = envelope.OsiRunEnvelope("test_tool", tmp_path)
    with pytest.raises(envelope.SkillError) as exc:
        run.metric("ic50", "not_a_number", "nM")
    assert exc.value.error_code == "INVALID_ARGUMENT"


def test_style_save_forces_type42_accepts_true_strict_env_and_journal_presets(tmp_path, monkeypatch):
    # Journal presets compute exact mm -> inch dimensions
    w_in, h_in = style.journal_size("nature", "single", height_mm=63.5)
    assert abs(w_in - (89.0 / 25.4)) < 1e-6
    assert abs(h_in - 2.5) < 1e-6
    w2, _ = style.journal_size("cell", "double", height_mm=80.0)
    assert abs(w2 - (174.0 / 25.4)) < 1e-6
    with pytest.raises(ValueError):
        style.journal_size("unknown_journal")
    with pytest.raises(ValueError):
        style.journal_size("nature", "single", height_mm=999.0)

    # LABSTYLE_STRICT=true enforces strict mode
    monkeypatch.setenv("LABSTYLE_STRICT", "true")
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.set_xlabel("Time (h)")
    ax.set_ylabel("Signal (AU)")
    with pytest.raises(ValueError, match="missing caption sidecar"):
        style.save(fig, tmp_path / "no_caption", strict=False, require_caption=False, quiet=True)

    # save() enforces Type-42 PDF fonts even if caller resets pdf.fonttype=3 under non-strict
    monkeypatch.delenv("LABSTYLE_STRICT", raising=False)
    fig2, ax2 = style.figure("single")
    ax2.plot([0, 1], [0, 1])
    ax2.set_xlabel("Time (h)")
    ax2.set_ylabel("Signal (AU)")
    plt.rcParams["pdf.fonttype"] = 3
    style.save(fig2, tmp_path / "type42_check", caption="Test caption.", png=False, strict=False, quiet=True)
    pdf_bytes = (tmp_path / "type42_check.pdf").read_bytes()
    assert b"/Type3" not in pdf_bytes


def test_loop14_design_n1_exclusion_reason_study_state_and_fifo_run_osi(tmp_path):
    # N=1 per condition (with exclusionReason on second ctrl mouse) must fail require_inferential=True
    n1_with_excl = {
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": [
            {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
            {"sampleId": "s2", "unitId": "m2", "condition": "ctrl", "role": "control_baseline", "exclusionReason": "clogged"},
            {"sampleId": "s3", "unitId": "m3", "condition": "tx", "role": "test"},
            {"sampleId": "s4", "unitId": "m4", "condition": "tx", "role": "test"},
        ],
    }
    res_non_inf = envelope.check_design(n1_with_excl, require_inferential=False)
    assert res_non_inf["nUnits"] == 3
    with pytest.raises(envelope.SkillError) as exc:
        envelope.check_design(n1_with_excl, require_inferential=True)
    assert exc.value.error_code == "DESIGN_INSUFFICIENT_UNITS"

    # study_state rejects unknown keys and malformed plan_sha256 even when EXPLORATORY
    with pytest.raises(envelope.SkillError):
        envelope.study_state({"study": {"state": "EXPLORATORY", "rogue": 1}})
    with pytest.raises(envelope.SkillError):
        envelope.study_state({"study": {"state": "EXPLORATORY", "plan_sha256": "not-hex"}})

    # FIFO at run.osi.json must raise SkillError (never silently reset attempt = 1)
    fifo_dir = tmp_path / "fifo_out"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "run.osi.json")
    with pytest.raises(envelope.SkillError):
        envelope.OsiRunEnvelope("test_tool", fifo_dir)

