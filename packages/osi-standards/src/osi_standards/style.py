"""Shared figure style for OpenScienceInfra tools (`osi_style`).

Aligned with FigSmith FIG-001..FIG-015 and bundled FIGURES.md:
- 6-color categorical okabe-ito palette (`COLORS`) passing CIEDE2000 ΔE >= 12 under protan & deutan CVD
- `Arimo` -> `Arial` -> `Helvetica` -> `Liberation Sans` -> `DejaVu Sans` with `STIX Two Math` symbol fallback
- Type-42 editable PDF vector master + 300-dpi PNG preview + `<stem>.caption.txt` sidecar
- Non-overridable `LABSTYLE_STRICT=1` CI gate checking canvas/tight-bbox bounds, 7 pt font floor,
  approved font family (FIG-003), Type-42 PDF fonts (FIG-011), oriented text overlaps, marker/curve collisions,
  label clipping, single-panel suptitle ban (excluding colorbars/twins), axis & figure legend size/CVD limits,
  direct-labeled categorical CVD conflicts, and `.caption.txt` presence.
"""

from __future__ import annotations

import io
import itertools
import math
import os
import secrets
import stat
import sys
import textwrap
from pathlib import Path
from typing import Any, Iterable, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib import colors as mcolors, font_manager
from matplotlib.image import AxesImage
from matplotlib.text import Text

# ---------------------------------------------------------------- palette
STAGES = ["#0b3d91", "#2a78d6", "#8fb8ea", "#cfe0f6"]
OKABE_ITO = [
    "#E69F00",
    "#56B4E9",
    "#009E73",
    "#F0E442",
    "#0072B2",
    "#D55E00",
    "#CC79A7",
    "#000000",
]
COLORS = ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#56B4E9", "#D55E00"]
BLUE, ORANGE, GREEN, PURPLE, SKY, VERMILION = COLORS
GREY = "#6b6b6b"
INK, MUTED, RULE = "#222222", "#666666", "#dddddd"
TARGET = "#888888"

# ---------------------------------------------------------------- sizes (inches) & journal presets (mm)
MM_PER_INCH = 25.4
SIZES = {
    "single": (3.5, 2.6),
    "double": (7.0, 2.6),
    "triple": (7.0, 2.4),
    "full": (7.0, 4.8),
    "image": (3.5, 3.0),
}
JOURNAL_PRESETS: dict[str, dict[str, float]] = {
    "nature": {"single_mm": 89.0, "one_and_half_mm": 120.0, "double_mm": 183.0, "max_height_mm": 247.0},
    "science": {"single_mm": 55.0, "one_and_half_mm": 120.0, "double_mm": 175.0, "max_height_mm": 230.0},
    "cell": {"single_mm": 85.0, "one_and_half_mm": 114.0, "double_mm": 174.0, "max_height_mm": 230.0},
    "pnas": {"single_mm": 87.0, "one_and_half_mm": 114.0, "double_mm": 178.0, "max_height_mm": 230.0},
    "acs": {"single_mm": 82.5, "one_and_half_mm": 114.0, "double_mm": 177.8, "max_height_mm": 240.0},
    "elife": {"single_mm": 89.0, "one_and_half_mm": 120.0, "double_mm": 180.0, "max_height_mm": 235.0},
}


def journal_size(preset: str, column: str = "single", height_mm: float = 70.0) -> tuple[float, float]:
    """Return ``(width_in, height_in)`` for a publication journal preset and column width."""
    key = preset.strip().lower()
    if key not in JOURNAL_PRESETS:
        raise ValueError(f"Unknown journal preset {preset!r}; expected one of {sorted(JOURNAL_PRESETS)}")
    col_map = {"single": "single_mm", "1.5": "one_and_half_mm", "one_and_half": "one_and_half_mm", "double": "double_mm"}
    col_key = col_map.get(column.strip().lower())
    if col_key is None:
        raise ValueError(f"Unknown column width {column!r}; expected single, 1.5, or double")
    spec = JOURNAL_PRESETS[key]
    if not math.isfinite(height_mm) or height_mm <= 0 or height_mm > spec["max_height_mm"]:
        raise ValueError(f"height_mm={height_mm} must be in (0, {spec['max_height_mm']}] for preset {key!r}")
    return (spec[col_key] / MM_PER_INCH, float(height_mm) / MM_PER_INCH)
MAX_W, MAX_H = 7.2, 9.0
MIN_FONT = 7.0
MIN_DELTA_E = 12.0
FONTS = ["Arimo", "Arial", "Helvetica", "Liberation Sans", "DejaVu Sans"]
SYMBOLS = ["STIX Two Math", "DejaVu Sans"]
_ALLOWED_FONTS_LOWER = {f.lower() for f in (FONTS + SYMBOLS)}
_NEUTRAL_HEX = {mcolors.to_hex(c) for c in (INK, GREY, MUTED, TARGET, RULE, "#ffffff", "#000000")}


def _families() -> tuple[str, list[str]]:
    installed = {f.name for f in font_manager.fontManager.ttflist}
    text = next((f for f in FONTS if f in installed), "DejaVu Sans")
    families = list(dict.fromkeys([text] + [f for f in SYMBOLS if f in installed] + ["DejaVu Sans"]))
    return text, families


def setup() -> tuple[str, list[str]]:
    """Configure matplotlib rcParams for OSI publication figures."""
    text, families = _families()
    plt.rcParams.update(
        {
            "font.family": families,
            "mathtext.fontset": "custom",
            "mathtext.rm": text,
            "mathtext.it": f"{text}:italic",
            "mathtext.bf": f"{text}:bold",
            "mathtext.fallback": "stix",
            "font.size": 7,
            "axes.titlesize": 8,
            "axes.labelsize": 7,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 7,
            "axes.titleweight": "normal",
            "axes.titlelocation": "left",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.linewidth": 0.6,
            "xtick.major.width": 0.6,
            "ytick.major.width": 0.6,
            "xtick.major.size": 2.5,
            "ytick.major.size": 2.5,
            "axes.edgecolor": INK,
            "axes.labelcolor": INK,
            "text.color": INK,
            "xtick.color": INK,
            "ytick.color": INK,
            "axes.grid": False,
            "grid.color": RULE,
            "grid.linewidth": 0.4,
            "lines.linewidth": 1.0,
            "lines.markersize": 4,
            "errorbar.capsize": 2,
            "legend.frameon": False,
            "legend.handlelength": 1.2,
            "legend.borderaxespad": 0.2,
            "axes.prop_cycle": matplotlib.cycler(color=COLORS),
            "figure.dpi": 150,
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.03,
            "figure.facecolor": "white",
            "savefig.facecolor": "white",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "svg.fonttype": "none",
        }
    )
    return text, families


def figure(
    kind: str = "single",
    nrows: int = 1,
    ncols: int | None = None,
    size: tuple[float, float] | None = None,
    **kw: Any,
):
    """Fixed-size figure with constrained layout."""
    setup()
    w, h = size or SIZES[kind]
    if ncols is None:
        ncols = {"double": 2, "triple": 3}.get(kind, 1)
    return plt.subplots(nrows, ncols, figsize=(w, h), layout="constrained", **kw)


def panel_label(ax, letter: str):
    return ax.text(
        -0.02,
        1.02,
        letter,
        transform=ax.transAxes,
        ha="right",
        va="bottom",
        fontsize=8,
        fontweight="bold",
    )


def empty(ax, msg: str = "not in export") -> None:
    """Mark a panel whose data is missing instead of drawing blank axes."""
    ax.set_xticks([])
    ax.set_yticks([])
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.text(0.5, 0.5, msg, transform=ax.transAxes, ha="center", va="center", fontsize=7, color=MUTED)


def target_line(ax, y: float, label: str | None = None) -> None:
    ax.axhline(y, ls=(0, (3, 2)), lw=0.7, color=TARGET, zorder=0)
    if label:
        ax.annotate(
            label,
            (1, y),
            xycoords=("axes fraction", "data"),
            xytext=(0, 2),
            textcoords="offset points",
            ha="right",
            va="bottom",
            fontsize=7,
            color=MUTED,
        )


def bar_labels(ax, bars, fmt: str = "{:.0f}", prefix: Sequence[str] | None = None, inside: bool = True) -> None:
    """Label each bar's signed value near its end, inside the segment when it fits."""
    horizontal = getattr(bars, "orientation", None) == "horizontal"
    axis = ax.xaxis if horizontal else ax.yaxis
    scale = axis.get_transform()
    low, high = scale.transform(axis.get_view_interval())
    span = high - low
    if not (math.isfinite(span) and span != 0):
        return
    lo_bound, hi_bound = (low, high) if low <= high else (high, low)
    for i, b in enumerate(bars):
        v = b.get_width() if horizontal else b.get_height()
        base = b.get_x() if horizontal else b.get_y()
        if not (math.isfinite(v) and math.isfinite(base)):
            continue
        txt = (prefix[i] if prefix else "") + fmt.format(v)
        start, end = scale.transform([base, base + v])
        if not math.isfinite(end):
            continue
        # Clamp start to the visible axis range (e.g., base=0 on log or cropped axes).
        start = low if not math.isfinite(start) else min(max(start, lo_bound), hi_bound)
        # Measure the visible segment and padding in axis fractions, including on inverted axes.
        length = (end - start) / span
        inset = inside and abs(length) > 0.12
        direction = -1 if (length < 0 or (length == 0 and span < 0)) else 1
        offset = (-0.02 if inset else 0.01) * direction
        pos = scale.inverted().transform(end + offset * span)
        if not math.isfinite(pos):
            continue
        if horizontal:
            x, y = pos, b.get_y() + b.get_height() / 2
            ha, va = ("left" if offset > 0 else "right"), "center"
        else:
            x, y = b.get_x() + b.get_width() / 2, pos
            ha, va = "center", ("bottom" if offset > 0 else "top")
        if inset:
            lum = float(np.dot(mcolors.to_rgb(b.get_facecolor()), (0.3, 0.59, 0.11)))
            ax.text(
                x,
                y,
                txt,
                ha=ha,
                va=va,
                fontsize=7,
                fontweight="bold",
                color="white" if lum < 0.6 else INK,
            )
        else:
            ax.text(x, y, txt, ha=ha, va=va, fontsize=7, color=INK)


def group_axis(
    ax,
    positions: Sequence[float],
    labels: Sequence[str],
    groups: Sequence[tuple[str, Sequence[float]]],
    y: float = -0.16,
) -> None:
    """Tick labels per bar plus a bold group label underneath. ``groups: [(label, [positions])]``."""
    ax.set_xticks(positions)
    ax.set_xticklabels(labels)
    ax.tick_params(axis="x", length=0)
    for lab, xs in groups:
        ax.text(
            sum(xs) / len(xs),
            y,
            lab,
            transform=ax.get_xaxis_transform(),
            ha="center",
            va="top",
            fontsize=7,
            fontweight="bold",
        )


# ---------------------------------------------------------------- colour vision (FIG-004)
_CVD = {
    "protan": [
        [0.152286, 1.052583, -0.204868],
        [0.114503, 0.786281, 0.099216],
        [-0.003882, -0.048116, 1.051998],
    ],
    "deutan": [
        [0.367322, 0.860646, -0.227968],
        [0.280085, 0.672501, 0.047413],
        [-0.011820, 0.042940, 0.968881],
    ],
}
_XYZ = [
    [0.4124564, 0.3575761, 0.1804375],
    [0.2126729, 0.7151522, 0.0721750],
    [0.0193339, 0.1191920, 0.9503041],
]


def _lab(color: Any, mode: str) -> tuple[float, float, float]:
    c = np.array(mcolors.to_rgb(color))
    lin = np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)
    t = np.array(_XYZ) @ np.clip(np.array(_CVD[mode]) @ lin, 0, 1) / [0.95047, 1.0, 1.08883]
    d = 6 / 29
    f = np.where(t > d**3, np.cbrt(t), t / (3 * d * d) + 4 / 29)
    return float(116 * f[1] - 16), float(500 * (f[0] - f[1])), float(200 * (f[1] - f[2]))


def ciede2000(lab1: tuple[float, float, float], lab2: tuple[float, float, float]) -> float:
    """CIEDE2000 colour difference, unit weights (Sharma, Wu and Dalal 2005)."""
    (l1, a1, b1), (l2, a2, b2) = lab1, lab2
    c7 = ((math.hypot(a1, b1) + math.hypot(a2, b2)) / 2) ** 7
    g = 1.5 - 0.5 * math.sqrt(c7 / (c7 + 25**7))
    a1, a2 = a1 * g, a2 * g
    c1, c2 = math.hypot(a1, b1), math.hypot(a2, b2)
    h1, h2 = math.degrees(math.atan2(b1, a1)) % 360, math.degrees(math.atan2(b2, a2)) % 360
    grey = c1 * c2 == 0
    dh = 0.0 if grey else (h2 - h1 + 180) % 360 - 180
    hue = math.radians(h1 + h2 if grey else (h1 + dh / 2) % 360)
    dl, dc, dhh = l2 - l1, c2 - c1, 2 * math.sqrt(c1 * c2) * math.sin(math.radians(dh / 2))
    lm, cm = (l1 + l2) / 2 - 50, (c1 + c2) / 2
    t = (
        1
        - 0.17 * math.cos(hue - math.radians(30))
        + 0.24 * math.cos(2 * hue)
        + 0.32 * math.cos(3 * hue + math.radians(6))
        - 0.20 * math.cos(4 * hue - math.radians(63))
    )
    sl = 1 + 0.015 * lm**2 / math.sqrt(20 + lm**2)
    sc = 1 + 0.045 * cm
    sh = 1 + 0.015 * cm * t
    turn = math.radians(60 * math.exp(-((math.degrees(hue) - 275) / 25) ** 2))
    rt = -math.sin(turn) * 2 * math.sqrt(cm**7 / (cm**7 + 25**7))
    return math.sqrt((dl / sl) ** 2 + (dc / sc) ** 2 + (dhh / sh) ** 2 + rt * (dc / sc) * (dhh / sh))


def cvd_conflicts(colors: Iterable[Any]) -> list[tuple[str, str, float]]:
    """Pairs of different colours that a protan or deutan reader cannot tell apart: [(a, b, delta E)]."""
    out: list[tuple[str, str, float]] = []
    for a, b in itertools.combinations(dict.fromkeys(mcolors.to_hex(c) for c in colors), 2):
        de = min(ciede2000(_lab(a, m), _lab(b, m)) for m in _CVD)
        if de < MIN_DELTA_E:
            out.append((a, b, round(de, 1)))
    return out


def _extract_rgba(c: Any) -> Any:
    if c is None:
        return None
    try:
        arr = mcolors.to_rgba_array(c)
    except ValueError:
        return None
    if len(arr) and arr[0][3] > 0:
        return arr[0][:3]
    return None


def _legend_colors(legend) -> list[Any]:
    out = []
    for h in getattr(legend, "legend_handles", None) or getattr(legend, "legendHandles", []):
        candidates = []
        if hasattr(h, "get_color"):
            candidates.append(h.get_color())
        if hasattr(h, "get_markerfacecolor"):
            candidates.append(h.get_markerfacecolor())
        if hasattr(h, "get_facecolor"):
            candidates.append(h.get_facecolor())
        if hasattr(h, "get_markeredgecolor"):
            candidates.append(h.get_markeredgecolor())
        if hasattr(h, "get_edgecolor"):
            candidates.append(h.get_edgecolor())
        for cand in candidates:
            rgb = _extract_rgba(cand)
            if rgb is not None:
                out.append(rgb)
                break
    return out


def _direct_series_colors(ax) -> list[str]:
    found: list[str] = []
    for ln in ax.get_lines():
        if not ln.get_visible():
            continue
        for cand in (ln.get_color(), ln.get_markerfacecolor(), ln.get_markeredgecolor()):
            rgb = _extract_rgba(cand)
            if rgb is not None:
                hx = mcolors.to_hex(rgb)
                if hx not in _NEUTRAL_HEX:
                    found.append(hx)
                break
    patch_colors: list[str] = []
    for p in ax.patches:
        if not p.get_visible():
            continue
        rgb = _extract_rgba(p.get_facecolor())
        if rgb is not None:
            hx = mcolors.to_hex(rgb)
            if hx not in _NEUTRAL_HEX and hx not in patch_colors:
                patch_colors.append(hx)
    if len(patch_colors) <= 12:
        found.extend(patch_colors)
    for col in ax.collections:
        if (
            not col.get_visible()
            or isinstance(col, AxesImage)
            or (getattr(col, "cmap", None) is not None and col.get_array() is not None)
        ):
            continue
        fc = col.get_facecolor()
        if len(fc) == 1 and fc[0][3] > 0:
            hx = mcolors.to_hex(fc[0][:3])
            if hx not in _NEUTRAL_HEX:
                found.append(hx)
    return list(dict.fromkeys(found))


def _data_panel_count(fig) -> int:
    panels = set()
    for ax in fig.axes:
        if getattr(ax, "_colorbar", None) is not None or ax.get_label() == "<colorbar>":
            continue
        b = ax.get_position().bounds
        panels.add(tuple(round(v, 2) for v in b))
    return len(panels)


def _check_text_font(t: Text) -> str | None:
    fams = [f for f in t.get_fontfamily() if f]
    generic = {"sans-serif", "sans"}
    explicit = [f for f in fams if f.lower() not in generic]
    if explicit and not any(f.lower() in _ALLOWED_FONTS_LOWER for f in explicit):
        return f'disallowed font family {explicit[0]!r}; use {", ".join(FONTS)}'
    try:
        fp = font_manager.findfont(t.get_fontproperties(), fallback_to_default=True)
        resolved = font_manager.get_font(fp).family_name
        if resolved and resolved.lower() not in _ALLOWED_FONTS_LOWER:
            return f'disallowed resolved font {resolved!r}; use {", ".join(FONTS)}'
    except Exception:
        pass
    return None


def _obb_overlap(bb_i, rot_i: float, fs_i: float, bb_j, rot_j: float, fs_j: float, dpi: float) -> bool:
    def obb(bb, deg: float, fs: float):
        cx, cy = 0.5 * (bb.x0 + bb.x1), 0.5 * (bb.y0 + bb.y1)
        th = math.radians(deg % 180)
        ux, uy = math.cos(th), math.sin(th)
        vx, vy = -uy, ux
        half_h = max(1.0, 0.45 * fs * dpi / 72.0)
        ca, sa = abs(ux), abs(uy)
        est_l1 = (bb.width * 0.98 - 2.0 * half_h * sa) / ca if ca > 0.35 else 0.0
        est_l2 = (bb.height * 0.98 - 2.0 * half_h * ca) / sa if sa > 0.35 else 0.0
        half_l = max(half_h, 0.5 * max(est_l1, est_l2))
        return cx, cy, (ux, uy), (vx, vy), half_l, half_h

    cxi, cyi, ui, vi, li, hi = obb(bb_i, rot_i, fs_i)
    cxj, cyj, uj, vj, lj, hj = obb(bb_j, rot_j, fs_j)
    dx, dy = cxj - cxi, cyj - cyi
    for ax_x, ax_y in (ui, vi, uj, vj):
        dist = abs(dx * ax_x + dy * ax_y)
        ri_proj = li * abs(ui[0] * ax_x + ui[1] * ax_y) + hi * abs(vi[0] * ax_x + vi[1] * ax_y)
        rj_proj = lj * abs(uj[0] * ax_x + uj[1] * ax_y) + hj * abs(vj[0] * ax_x + vj[1] * ax_y)
        if dist >= ri_proj + rj_proj:
            return False
    return True


# ---------------------------------------------------------------- checks
def _texts(fig) -> list[Text]:
    """Visible, non-empty texts that are actually drawn (tick labels outside view limits are skipped)."""
    ticklabels, drawn = set(), []
    for ax in fig.axes:
        for axis in (ax.xaxis, ax.yaxis):
            lo, hi = sorted(axis.get_view_interval())
            for tick in axis.get_major_ticks() + axis.get_minor_ticks():
                for lab in (tick.label1, tick.label2):
                    ticklabels.add(id(lab))
                    loc = tick.get_loc()
                    if (
                        lab.get_visible()
                        and lab.get_text().strip()
                        and loc is not None
                        and lo - 1e-9 * abs(hi - lo) <= loc <= hi + 1e-9 * abs(hi - lo)
                    ):
                        drawn.append(lab)
    for t in fig.findobj(Text):
        if id(t) in ticklabels:
            continue
        if t.get_visible() and t.get_text().strip() and t.get_alpha() != 0:
            drawn.append(t)
    return drawn


def check(fig) -> list[str]:
    """Return a sorted list of rule violations (FIG-001..FIG-015 / FIGURES.md)."""
    issues: list[str] = []
    w, h = fig.get_size_inches()
    if w > MAX_W + 0.01 or h > MAX_H + 0.01:
        issues.append(f"figure is {w:.1f} x {h:.1f} in; max {MAX_W} x {MAX_H}")
    if plt.rcParams.get("pdf.fonttype") != 42:
        issues.append(f"pdf.fonttype is {plt.rcParams.get('pdf.fonttype')!r}; must be 42 (editable TrueType)")
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    tb = fig.get_tightbbox(r)
    if tb is not None and plt.rcParams.get("savefig.bbox") == "tight":
        pad = float(plt.rcParams.get("savefig.pad_inches", 0.03) or 0.0)
        tw, th = tb.width + 2 * pad, tb.height + 2 * pad
        if tw > MAX_W + 0.05 or th > MAX_H + 0.05:
            issues.append(f"tight exported figure is {tw:.1f} x {th:.1f} in; max {MAX_W} x {MAX_H}")

    texts = _texts(fig)
    fig_bb = fig.bbox
    clip_tol = 3.0 * fig.dpi / 72.0

    for t in texts:
        if t.get_fontsize() < MIN_FONT - 0.01:
            issues.append(f'font {t.get_fontsize():.1f} pt < {MIN_FONT} pt: "{t.get_text()[:30]}"')
        font_issue = _check_text_font(t)
        if font_issue:
            issues.append(font_issue)
        bb = t.get_window_extent(r)
        if (
            bb.x0 < fig_bb.x0 - clip_tol
            or bb.x1 > fig_bb.x1 + clip_tol
            or bb.y0 < fig_bb.y0 - clip_tol
            or bb.y1 > fig_bb.y1 + clip_tol
        ):
            issues.append(f'text clipped by figure bounds: "{t.get_text()[:30]}"')

    figtexts = [t for t in fig.texts if t.get_text().strip()]
    for t in figtexts:
        if "\n" in t.get_text() or len(t.get_text()) > 120:
            issues.append(f'caption-like text inside the figure ("{t.get_text()[:40]}..."); put it in the caption')
    if fig._suptitle is not None and fig._suptitle.get_text().strip() and _data_panel_count(fig) <= 1:
        issues.append("figure-wide title on a single panel; use the axis title or the caption")

    boxes = [(t, t.get_window_extent(r), t.get_window_extent(r).expanded(0.98, 0.9)) for t in texts]
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            ti, raw_i, a = boxes[i]
            tj, raw_j, b = boxes[j]
            ri, rj = ti.get_rotation() % 180, tj.get_rotation() % 180
            ov = max(0, min(a.x1, b.x1) - max(a.x0, b.x0)) * max(0, min(a.y1, b.y1) - max(a.y0, b.y0))
            if ov <= 4:
                continue
            if (ri not in (0, 90) or rj not in (0, 90)) and not _obb_overlap(
                raw_i, ri, ti.get_fontsize(), raw_j, rj, tj.get_fontsize(), fig.dpi
            ):
                continue
            issues.append(f'text overlap: "{ti.get_text()[:20]}" / "{tj.get_text()[:20]}"')

    # Text on top of data markers/curves + axes-clipped text
    for ax in fig.axes:
        ax_bb = ax.get_window_extent(r)
        pts = []
        for ln in ax.get_lines():
            if not ln.get_visible():
                continue
            xy = np.asarray(ln.get_xydata(), dtype=float)
            if not len(xy):
                continue
            has_marker = ln.get_marker() not in (None, "", "None", " ")
            if has_marker or len(xy) > 20:
                pts += list(ln.get_transform().transform(xy))
            elif len(xy) >= 3 and ln.get_clip_on():
                rgb = _extract_rgba(ln.get_color())
                if rgb is not None and mcolors.to_hex(rgb) not in _NEUTRAL_HEX:
                    t_xy = ln.get_transform().transform(xy)
                    for k in range(len(t_xy) - 1):
                        p0, p1 = t_xy[k], t_xy[k + 1]
                        if np.all(np.isfinite(p0)) and np.all(np.isfinite(p1)):
                            alphas = np.linspace(0.0, 1.0, 9)[:, None]
                            pts.extend(p0 * (1.0 - alphas) + p1 * alphas)
        for c in ax.collections:
            try:
                off = c.get_offsets()
                if len(off) and c.get_visible():
                    pts += list(c.get_offset_transform().transform(off))
            except Exception:
                pass
        for t in ax.texts:
            if not t.get_text().strip():
                continue
            bb = t.get_window_extent(r)
            ann_clip = getattr(t, "get_annotation_clip", lambda: True)()
            if (
                t.get_clip_on()
                and ann_clip is not False
                and (
                    bb.x0 < ax_bb.x0 - clip_tol
                    or bb.x1 > ax_bb.x1 + clip_tol
                    or bb.y0 < ax_bb.y0 - clip_tol
                    or bb.y1 > ax_bb.y1 + clip_tol
                )
            ):
                issues.append(f'text clipped by axes bounds: "{t.get_text()[:30]}"')
            pad = 2.0 * fig.dpi / 72
            for x, y in pts:
                if bb.x0 - pad < x < bb.x1 + pad and bb.y0 - pad < y < bb.y1 + pad:
                    issues.append(f'text on a data point: "{t.get_text()[:20]}"')
                    break

    seen_leg_ids = set()
    all_legends = []
    for leg in [ax.get_legend() for ax in fig.axes if ax.get_legend()] + list(getattr(fig, "legends", []) or []):
        if id(leg) not in seen_leg_ids:
            seen_leg_ids.add(id(leg))
            all_legends.append(leg)

    n_legend_entries = sum(len(leg.get_texts()) for leg in all_legends)
    if n_legend_entries > 6:
        issues.append(f"{n_legend_entries} legend entries; split the figure or label directly")
    for leg in all_legends:
        issues += [
            f"legend colours {a} and {b} look alike to colour-blind readers (delta E {de} < {MIN_DELTA_E:g})"
            for a, b, de in cvd_conflicts(_legend_colors(leg))
        ]
    for ax in fig.axes:
        if not ax.get_legend() and not getattr(fig, "legends", None):
            issues += [
                f"series colours {a} and {b} look alike to colour-blind readers (delta E {de} < {MIN_DELTA_E:g})"
                for a, b, de in cvd_conflicts(_direct_series_colors(ax))
            ]
    return sorted(set(issues))


_SAVED: dict[str, dict[str, Any]] = {}


def saved(outdir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Records of the figures saved into ``outdir`` since ``forget(outdir)``."""
    target = os.path.abspath(outdir)
    return [r for stem, r in _SAVED.items() if os.path.dirname(stem) == target]


def forget(outdir: str | os.PathLike[str]) -> None:
    target = os.path.abspath(outdir)
    for stem in [s for s in _SAVED if os.path.dirname(s) == target]:
        del _SAVED[stem]


def _reject_symlink_ancestors(path: str) -> str:
    is_abs = os.path.isabs(path)
    if not is_abs:
        cur_rel = ""
        for part in Path(path).parts:
            if part == ".":
                continue
            if part == "..":
                raise ValueError("refusing parent traversal (..) in figure output path")
            cur_rel = os.path.join(cur_rel, part) if cur_rel else part
            if os.path.islink(cur_rel):
                raise ValueError(f"refusing to write figure output through symlink: {part}")
    target = os.path.abspath(path)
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
            raise ValueError(f"refusing to write figure output through symlink: {part}")
    return target


def _atomic_write_file(path: str, payload: bytes, mode: int = 0o600) -> None:
    target = _reject_symlink_ancestors(path)
    parent = os.path.dirname(target)
    os.makedirs(parent, exist_ok=True)
    _reject_symlink_ancestors(parent)
    if os.path.lexists(target):
        st_target = os.lstat(target)
        if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
            raise ValueError(f"refusing to overwrite non-regular/symlink figure output: {os.path.basename(target)}")
    tmp_path = os.path.join(parent, f".{os.path.basename(target)}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(target):
            st_target = os.lstat(target)
            if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
                raise ValueError(f"refusing to overwrite non-regular/symlink figure output: {os.path.basename(target)}")
        os.replace(tmp_path, target)
    except BaseException:
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def save(
    fig,
    stem: str | os.PathLike[str],
    caption: str | None = None,
    png: bool = True,
    strict: bool | None = None,
    require_caption: bool | None = None,
    quiet: bool = False,
) -> list[str]:
    """Write ``<stem>.pdf`` (+ ``.png``, + ``.caption.txt``) after checking against FIGURES.md.

    When ``LABSTYLE_STRICT=1`` (or ``true``) is set in the environment, ``strict`` and
    ``require_caption`` cannot be bypassed by passing ``False``.
    """
    stem_str = os.fspath(stem)
    env_strict = os.environ.get("LABSTYLE_STRICT", "").strip().lower() in ("1", "true", "yes")
    strict = True if env_strict else (bool(strict) if strict is not None else False)
    must_have_caption = True if env_strict else (strict if require_caption is None else bool(require_caption))
    issues = check(fig)
    cleaned_caption = textwrap.dedent(caption).strip() if isinstance(caption, str) else ""
    if must_have_caption and not cleaned_caption:
        issues = sorted(set(issues + [f"missing caption sidecar: pass caption=... to write {os.path.basename(stem_str)}.caption.txt"]))
    if issues:
        msg = f"{os.path.basename(stem_str)}: " + "; ".join(issues)
        if strict:
            plt.close(fig)
            raise ValueError("figure rules: " + msg)
        if not quiet:
            print("FIGURE WARNING", msg)
    pdf_buf = io.BytesIO()
    with plt.rc_context({"pdf.fonttype": 42, "ps.fonttype": 42}):
        fig.savefig(pdf_buf, format="pdf")
    _atomic_write_file(stem_str + ".pdf", pdf_buf.getvalue())
    if png:
        png_buf = io.BytesIO()
        fig.savefig(png_buf, format="png", dpi=300)
        _atomic_write_file(stem_str + ".png", png_buf.getvalue())
    if cleaned_caption:
        _atomic_write_file(stem_str + ".caption.txt", (cleaned_caption + "\n").encode("utf-8"))
    plt.close(fig)
    name = os.path.basename(stem_str)
    _SAVED[os.path.abspath(stem_str)] = dict(
        pdf=name + ".pdf",
        png=name + ".png" if png else None,
        captionFile=name + ".caption.txt" if cleaned_caption else None,
        styleAudit=dict(status="flagged" if issues else "pass", issues=issues),
    )
    return issues


__all__ = [
    "BLUE",
    "COLORS",
    "FONTS",
    "GREEN",
    "GREY",
    "INK",
    "JOURNAL_PRESETS",
    "MAX_H",
    "MAX_W",
    "MIN_DELTA_E",
    "MIN_FONT",
    "MM_PER_INCH",
    "MUTED",
    "OKABE_ITO",
    "ORANGE",
    "PURPLE",
    "RULE",
    "SIZES",
    "SKY",
    "STAGES",
    "SYMBOLS",
    "TARGET",
    "VERMILION",
    "bar_labels",
    "check",
    "ciede2000",
    "cvd_conflicts",
    "empty",
    "figure",
    "forget",
    "group_axis",
    "journal_size",
    "panel_label",
    "save",
    "saved",
    "setup",
    "target_line",
]
