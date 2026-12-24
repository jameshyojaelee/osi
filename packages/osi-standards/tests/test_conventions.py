"""Tests for bundled CONVENTIONS.md, FIGURES.md, and FIG-001..FIG-015 rule registry."""

from __future__ import annotations

import pytest

from osi_standards.conventions import FIG_RULES, get_fig_rule, read_conventions_md, read_figures_md


def test_bundled_markdown_docs_present():
    conventions = read_conventions_md()
    figures = read_figures_md()
    assert "experimentalUnit" in conventions
    assert "DESIGN_CROSSED_CONFLICT" in conventions
    assert "EXPLORATORY" in conventions
    assert "LOCKED" in conventions
    assert "CIEDE2000" in figures
    assert "Arimo" in figures


def test_fig_rules_complete():
    codes = [r.code for r in FIG_RULES]
    assert codes == [f"FIG-{i:03d}" for i in range(1, 16)]
    assert get_fig_rule("FIG-004").checked_in_style is True
    assert get_fig_rule("fig-007").title == "No label clipping"
    with pytest.raises(KeyError):
        get_fig_rule("FIG-999")
