"""Loop 5 adversarial hardening tests for osi-standards (P0-6, P1-3, P2-1)."""

from __future__ import annotations

import json
import stat

import matplotlib.pyplot as plt
import numpy as np
import pytest

from osi_standards import style
from osi_standards.envelope import (
    OsiRunEnvelope,
    SkillError,
    build_calibration,
    check_design,
    dump,
    validate_envelope,
)


def test_strict_env_is_non_overridable_and_closes_all_style_bypasses(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSTYLE_STRICT", "1")

    # Bypass A: strict=False / require_caption=False cannot override LABSTYLE_STRICT=1
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    with pytest.raises(ValueError, match="missing caption sidecar"):
        style.save(fig, tmp_path / "no_cap", strict=False, require_caption=False)

    # Bypass C: fig.legend() >6 entries & CVD conflict via markerfacecolor with color='none'
    fig, ax = style.figure("single")
    ax.plot([0], [1], linestyle="none", color="none", marker="o", markerfacecolor="#E69F00", label="Orange")
    ax.plot([1], [1], linestyle="none", color="none", marker="o", markerfacecolor="#F0E442", label="Yellow")
    fig.legend()
    with pytest.raises(ValueError, match="colour-blind"):
        style.save(fig, tmp_path / "fig_leg_cvd", caption="Caption.")

    fig, ax = style.figure("single")
    for idx in range(8):
        ax.plot([0, 1], [idx, idx + 1], color=style.BLUE, label=f"S{idx}")
    fig.legend()
    with pytest.raises(ValueError, match="8 legend entries"):
        style.save(fig, tmp_path / "fig_leg_cap", caption="Caption.")

    # Bypass D: single-panel + colorbar + suptitle banned
    fig, ax = style.figure("single")
    im = ax.imshow(np.arange(9).reshape(3, 3))
    fig.colorbar(im, ax=ax)
    fig.suptitle("Banned suptitle")
    with pytest.raises(ValueError, match="figure-wide title on a single panel"):
        style.save(fig, tmp_path / "cbar_sup", caption="Caption.")

    # Bypass E: disallowed font family & pdf.fonttype != 42
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.set_title("Bad Font", fontfamily="Comic Sans MS")
    with pytest.raises(ValueError, match="font"):
        style.save(fig, tmp_path / "bad_font", caption="Caption.")

    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    plt.rcParams["pdf.fonttype"] = 3
    try:
        with pytest.raises(ValueError, match="pdf.fonttype"):
            style.save(fig, tmp_path / "bad_pdf", caption="Caption.")
    finally:
        style.setup()

    # Bypass F: direct-labeled CVD conflict without legend
    fig, ax = style.figure("single")
    ax.bar([0, 1], [2, 3], color=["#E69F00", "#F0E442"])
    with pytest.raises(ValueError, match="colour-blind"):
        style.save(fig, tmp_path / "direct_cvd", caption="Caption.")

    # P2-1: -45 degree colliding rotated labels of different lengths
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.text(0.5, 0.5, "VeryLongRotatedLabelAlpha", transform=ax.transAxes, rotation=-45, ha="center", va="center")
    ax.text(0.51, 0.5, "Short", transform=ax.transAxes, rotation=-45, ha="center", va="center")
    with pytest.raises(ValueError, match="text overlap"):
        style.save(fig, tmp_path / "rot_overlap", caption="Caption.")


def test_closed_design_boolean_rejection_calibration_source_and_atomic_non_symlink_io(tmp_path):
    run = OsiRunEnvelope("demo", tmp_path / "run")
    with pytest.raises(SkillError):
        run.metric("bool_val", True, "%")
    with pytest.raises(SkillError):
        run.metric("bool_den", 1.0, "%", denominator=False)

    run.metric("zero_denom", None, "%", denominator=0, missing=["objects"])
    env = run.write({})
    assert env["measurements"][0]["denominator"] == 0
    assert stat.S_IMODE((tmp_path / "run" / "run.osi.json").stat().st_mode) == 0o600

    # Calibration refuses non-missing source when um_per_px is absent, and validate_envelope rejects bound+null
    with pytest.raises(ValueError, match="source"):
        build_calibration(um_per_px=None, source="ome_metadata")

    bad_bound_cal = dict(env)
    bad_bound_cal["calibration"] = {"status": "bound", "umPerPx": None}
    with pytest.raises(ValueError, match="calibration.status='bound'"):
        validate_envelope(bad_bound_cal)

    # Closed design.v1 checks (N >= 2 biological units per condition for inferential tests)
    base = [
        {"sampleId": "s1", "unitId": "u1", "condition": "ctrl", "role": "control_baseline"},
        {"sampleId": "s2", "unitId": "u2", "condition": "ctrl", "role": "control_baseline"},
        {"sampleId": "s3", "unitId": "u3", "condition": "drug", "role": "test"},
        {"sampleId": "s4", "unitId": "u4", "condition": "drug", "role": "test"},
    ]
    valid = {
        "schemaVersion": "design.v1",
        "experimentalUnit": "mouse",
        "unitVsCondition": "nested",
        "source": "user_confirmed",
        "samples": base,
    }
    assert check_design(valid, require_inferential=True)["nUnits"] == 4

    for bad_d, expected_code in [
        ({**valid, "schemaVersion": "design.v9"}, "INVALID_ARGUMENT"),
        ({**valid, "extra": 1}, "INVALID_ARGUMENT"),
        ({**valid, "samples": [{**base[0], "bogus": 1}]}, "INVALID_ARGUMENT"),
        ({**valid, "samples": [base[0], base[0]]}, "INVALID_ARGUMENT"),
        ({**valid, "samples": [base[0], {**base[1], "technicalRepOf": "s1"}]}, "INVALID_ARGUMENT"),
        ({**valid, "samples": [{**base[0], "role": "excluded"}]}, "INVALID_ARGUMENT"),
        ({**valid, "samples": [base[0]]}, "DESIGN_INSUFFICIENT_UNITS"),
        ({**valid, "samples": [base[0], base[2]]}, "DESIGN_INSUFFICIENT_UNITS"),
    ]:
        with pytest.raises(SkillError) as exc_info:
            check_design(bad_d, require_inferential=(expected_code == "DESIGN_INSUFFICIENT_UNITS"))
        assert exc_info.value.error_code == expected_code

    # Symlink writes refused
    victim = tmp_path / "victim.json"
    victim.write_text('{"safe": true}\n', encoding="utf-8")
    sym = tmp_path / "sym.json"
    sym.symlink_to(victim)
    with pytest.raises(SkillError):
        dump({"clobber": True}, sym)
    assert json.loads(victim.read_text(encoding="utf-8")) == {"safe": True}
