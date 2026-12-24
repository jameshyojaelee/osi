"""Programmatic access to OSI scientific reporting conventions and FIG-001..FIG-015 rules."""

from __future__ import annotations

import importlib.resources
from dataclasses import dataclass


@dataclass(frozen=True)
class FigureRule:
    code: str
    title: str
    checked_in_style: bool
    summary: str


FIG_RULES: tuple[FigureRule, ...] = (
    FigureRule("FIG-001", "Canvas bounds", True, "Figure dimensions must stay within 7.2 x 9.0 in."),
    FigureRule("FIG-002", "Minimum font floor", True, "All rendered text must be >= 7.0 pt."),
    FigureRule("FIG-003", "Font family stack", True, "Use Arimo/Arial/Helvetica/Liberation Sans + STIX Two Math fallback."),
    FigureRule("FIG-004", "CVD colour separation", True, "Legend categorical colors must satisfy CIEDE2000 delta-E >= 12 under protan & deutan."),
    FigureRule("FIG-005", "No text overlaps", True, "Rendered labels and ticks must not overlap each other."),
    FigureRule("FIG-006", "No text on data markers", True, "Annotations and value labels must not cover data markers or dense traces."),
    FigureRule("FIG-007", "No label clipping", True, "Rendered text must not be clipped by axes or figure boundaries."),
    FigureRule("FIG-008", "External caption sidecar", True, "Long/multi-line captions live in <stem>.caption.txt, never burned into the figure."),
    FigureRule("FIG-009", "Single-panel suptitle ban", True, "Single-panel figures must not carry a figure-wide suptitle."),
    FigureRule("FIG-010", "Legend entry cap", True, "At most 6 legend entries; otherwise split the figure or label directly."),
    FigureRule("FIG-011", "Editable vector master", True, "Save editable Type-42 PDF master alongside 300-dpi PNG preview."),
    FigureRule("FIG-012", "One question per figure", False, "Separate raw data images (gels, micrographs) from summary plots."),
    FigureRule("FIG-013", "Entity-bound colour identity", False, "Assign COLORS by biological entity, never by rank."),
    FigureRule("FIG-014", "Explicit units on axes", False, "Axis labels state both quantity and unit; avoid meaningless decimals."),
    FigureRule("FIG-015", "Self-contained caption metadata", False, "Caption declares mark meaning, metric formula, interval type, n, and exclusions."),
)


def read_conventions_md() -> str:
    """Return the bundled CONVENTIONS.md text."""
    return importlib.resources.files("osi_standards.docs").joinpath("CONVENTIONS.md").read_text(encoding="utf-8")


def read_figures_md() -> str:
    """Return the bundled FIGURES.md text."""
    return importlib.resources.files("osi_standards.docs").joinpath("FIGURES.md").read_text(encoding="utf-8")


def get_fig_rule(code: str) -> FigureRule:
    """Look up a FIG-001..FIG-015 rule by code."""
    key = code.strip().upper()
    for rule in FIG_RULES:
        if rule.code == key:
            return rule
    raise KeyError(f"Unknown figure rule: {code!r}")


__all__ = [
    "FIG_RULES",
    "FigureRule",
    "get_fig_rule",
    "read_conventions_md",
    "read_figures_md",
]
