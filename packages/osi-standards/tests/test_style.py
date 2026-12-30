"""Tests for osi_standards.style / osi_style (FIG-001..FIG-015 & LABSTYLE_STRICT=1)."""

from __future__ import annotations

import os
import pytest
import numpy as np

import osi_style
from osi_standards import style


def test_alias_and_palette_cvd_compliance():
    assert osi_style.COLORS == style.COLORS
    assert len(style.COLORS) == 6
    assert len(style.OKABE_ITO) == 8
    # All pairs in categorical COLORS must pass FIG-004 (CIEDE2000 >= 12 under protan & deutan)
    assert style.cvd_conflicts(style.COLORS) == []
    # Yellow (#F0E442) and Orange (#E69F00) are too close for CVD readers (justifies omitting yellow)
    conflicts = style.cvd_conflicts(["#E69F00", "#F0E442"])
    assert len(conflicts) == 1
    assert conflicts[0][2] < style.MIN_DELTA_E


def test_font_stack_and_setup():
    text, families = style.setup()
    assert text in style.FONTS
    assert families[0] == text
    assert "DejaVu Sans" in families or text == "DejaVu Sans"


def test_synthetic_clean_figures_pass_strict(tmp_path):
    # 1. Single grouped bar figure with target line and value labels
    fig, ax = style.figure("single")
    x = np.arange(3)
    bars = ax.bar(x, [62.0, 81.5, 93.0], color=style.COLORS[:3], width=0.55)
    ax.set_ylim(0, 120)
    ax.set_xticks(x)
    ax.set_xticklabels(["Ctrl", "Low", "High"])
    ax.set_ylabel("Yield (%)")
    ax.set_title("Synthetic Assay Yield")
    style.target_line(ax, 102.0, "Target 102%")
    style.bar_labels(ax, bars, fmt="{:.1f}")
    stem = tmp_path / "clean_bar"
    issues = style.save(fig, stem, caption="Yield (%) across three arms (n = 3 units).", strict=True)
    assert issues == []
    assert (tmp_path / "clean_bar.pdf").is_file()
    assert (tmp_path / "clean_bar.png").is_file()
    assert (tmp_path / "clean_bar.caption.txt").read_text(encoding="utf-8").strip() == (
        "Yield (%) across three arms (n = 3 units)."
    )

    # 2. Double panel figure with panel labels and legend (<= 6 entries, okabe-ito)
    fig2, (ax1, ax2) = style.figure("double")
    t = np.linspace(0, 10, 15)
    ax1.plot(t, np.exp(-0.2 * t), "-o", color=style.BLUE, label="Arm A")
    ax1.plot(t, np.exp(-0.4 * t), "-s", color=style.ORANGE, label="Arm B")
    ax1.set_xlabel("Time (h)")
    ax1.set_ylabel("Fraction remaining")
    ax1.legend(loc="upper right")
    style.panel_label(ax1, "A")

    style.empty(ax2, "Control panel")
    style.panel_label(ax2, "B")
    stem2 = tmp_path / "clean_double"
    issues2 = style.save(fig2, stem2, caption="Two-panel synthetic kinetics plot.", strict=True)
    assert issues2 == []
    assert len(style.saved(tmp_path)) == 2


@pytest.mark.parametrize("horizontal", [False, True])
@pytest.mark.parametrize("inverted", [False, True])
@pytest.mark.parametrize("inside", [False, True])
def test_bar_labels_follow_signed_segments(horizontal, inverted, inside):
    fig, ax = style.figure()
    values = [18, -42]
    starts = [30, 55]
    if horizontal:
        bars = ax.barh([0, 1], values, left=starts)
        ax.set_xlim((70, 0) if inverted else (0, 70))
    else:
        bars = ax.bar([0, 1], values, bottom=starts)
        ax.set_ylim((70, 0) if inverted else (0, 70))

    try:
        style.bar_labels(ax, bars, fmt="{:.1f}", prefix=["A ", "B "], inside=inside)
        fig.canvas.draw()
        assert [t.get_text() for t in ax.texts] == ["A 18.0", "B -42.0"]
        for i, (label, start, value) in enumerate(zip(ax.texts, starts, values)):
            center = label.get_window_extent().get_points().mean(axis=0)
            x, y = ax.transData.inverted().transform(center)
            along, across = (x, y) if horizontal else (y, x)
            assert across == pytest.approx(i)
            fraction = (along - start) / value
            if inside:
                assert 0 < fraction < 1
            else:
                assert fraction > 1
    finally:
        style.plt.close(fig)


def test_strict_catches_font_floor_violation(tmp_path):
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.set_xlabel("X (units)", fontsize=5.0)
    with pytest.raises(ValueError, match="font 5.0 pt < 7.0 pt"):
        style.save(fig, tmp_path / "tiny_font", caption="Tiny font test.", strict=True)


def test_strict_catches_text_overlap(tmp_path):
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.text(0.5, 0.5, "Label Alpha", transform=ax.transAxes)
    ax.text(0.51, 0.5, "Label Beta", transform=ax.transAxes)
    with pytest.raises(ValueError, match="text overlap"):
        style.save(fig, tmp_path / "overlap", caption="Overlap test.", strict=True)


def test_strict_catches_data_marker_collision(tmp_path):
    fig, ax = style.figure("single")
    ax.scatter([0.5], [0.5], color=style.BLUE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.text(0.5, 0.5, "Collision", ha="center", va="center")
    with pytest.raises(ValueError, match="text on a data point"):
        style.save(fig, tmp_path / "marker_hit", caption="Marker collision test.", strict=True)


def test_strict_catches_clipping(tmp_path):
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.text(1.35, 0.5, "Clipped Outside Canvas", transform=ax.transAxes, clip_on=False)
    with pytest.raises(ValueError, match="clipped"):
        style.save(fig, tmp_path / "clipped", caption="Clipping test.", strict=True)


def test_strict_catches_single_panel_suptitle_and_caption_figtext(tmp_path):
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    fig.suptitle("Single panel suptitle")
    with pytest.raises(ValueError, match="figure-wide title on a single panel"):
        style.save(fig, tmp_path / "suptitle", caption="Suptitle test.", strict=True)

    fig2, ax2 = style.figure("single")
    ax2.plot([0, 1], [0, 1])
    fig2.text(0.1, 0.02, "Line 1 of caption\nLine 2 of caption inside figure")
    with pytest.raises(ValueError, match="caption-like text inside the figure"):
        style.save(fig2, tmp_path / "figtext", caption="Figtext test.", strict=True)


def test_strict_catches_cvd_and_legend_cap(tmp_path):
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1], color="#E69F00", label="Orange")
    ax.plot([0, 1], [1, 0], color="#F0E442", label="Yellow")
    ax.legend()
    with pytest.raises(ValueError, match="colour-blind"):
        style.save(fig, tmp_path / "cvd_bad", caption="CVD conflict test.", strict=True)

    fig2, ax2 = style.figure("single")
    for idx in range(7):
        ax2.plot([0, 1], [idx, idx + 1], label=f"S{idx}")
    ax2.legend()
    with pytest.raises(ValueError, match="7 legend entries"):
        style.save(fig2, tmp_path / "legend_cap", caption="Legend cap test.", strict=True)


def test_strict_requires_caption_sidecar(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSTYLE_STRICT", "1")
    fig, ax = style.figure("single")
    ax.plot([0, 1], [0, 1])
    ax.set_xlabel("X (uM)")
    ax.set_ylabel("Y (%)")
    with pytest.raises(ValueError, match="missing caption sidecar"):
        style.save(fig, tmp_path / "no_caption")
    assert not (tmp_path / "no_caption.caption.txt").exists()


def test_strict_catches_oversized_canvas(tmp_path):
    fig, ax = style.figure(size=(8.0, 3.0))
    ax.plot([0, 1], [0, 1])
    with pytest.raises(ValueError, match="max 7.2 x 9.0"):
        style.save(fig, tmp_path / "too_wide", caption="Oversized canvas test.", strict=True)


def test_bar_labels_clamp_log_cropped_nonfinite_and_zero_inverted():
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots()
    bars = ax.bar([0, 1], [1.05, 100.0])
    ax.set_yscale("log")
    ax.set_ylim(1.0, 1000.0)
    style.bar_labels(ax, bars, fmt="{:.2f}")
    texts = ax.texts
    assert [t.get_text() for t in texts] == ["1.05", "100.00"]
    assert 1.05 < texts[0].get_position()[1] < 1000.0
    assert texts[0].get_fontweight() != "bold"
    assert 1.0 < texts[1].get_position()[1] < 100.0
    assert texts[1].get_fontweight() == "bold"
    plt.close(fig)

    fig, ax = plt.subplots()
    bars = ax.bar([0, 1, 2], [10.0, float("nan"), 20.0], bottom=[0.0, 0.0, float("nan")])
    ax.set_ylim(0.0, 50.0)
    style.bar_labels(ax, bars)
    assert [t.get_text() for t in ax.texts] == ["10"]
    plt.close(fig)

    fig, ax = plt.subplots()
    bars = ax.bar([0], [0.0])
    ax.set_ylim(70.0, 0.0)
    style.bar_labels(ax, bars)
    assert len(ax.texts) == 1
    assert 0.0 < ax.texts[0].get_position()[1] < 70.0
    plt.close(fig)
