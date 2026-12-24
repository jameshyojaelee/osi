"""Shared figure style for OpenScienceInfra tools (`osi_style`).

Aligned with FigSmith FIG-001..FIG-015 and bundled FIGURES.md:
- 6-color categorical okabe-ito palette (`COLORS`) passing CIEDE2000 ΔE >= 12 under protan & deutan CVD
- `Arimo` -> `Arial` -> `Helvetica` -> `Liberation Sans` -> `DejaVu Sans` with `STIX Two Math` symbol fallback
- Type-42 editable PDF vector master + 300-dpi PNG preview + `<stem>.caption.txt` sidecar
- `LABSTYLE_STRICT=1` CI gate checking canvas bounds, 7 pt font floor, overlaps, marker collisions,
  label clipping, single-panel suptitle ban, legend size/CVD limits, and `.caption.txt` presence.
"""

from __future__ import annotations

import itertools
import math
import os
import textwrap
from typing import Any, Iterable, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib import colors as mcolors, font_manager
from matplotlib.text import Text

# ---------------------------------------------------------------- palette
# Stage / magnitude family (dark = furthest along / most). Same meaning in every figure.
STAGES = ["#0b3d91", "#2a78d6", "#8fb8ea", "#cfe0f6"]
# Full okabe-ito set in the canonical order OSI records in styleContract.paletteColors.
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
# Categorical, fixed order: the six okabe-ito colors FigSmith uses. Every pair passes FIG-004
# (CIEDE2000 >= 12 under protan & deutan); yellow is omitted because it is too close to orange
# for deuteranopes. Assign by entity, never by rank; a filter must not repaint survivors.
COLORS = ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#56B4E9", "#D55E00"]
BLUE, ORANGE, GREEN, PURPLE, SKY, VERMILION = COLORS
GREY = "#6b6b6b"  # neutral: no-signal points, fit lines
INK, MUTED, RULE = "#222222", "#666666", "#dddddd"
TARGET = "#888888"  # reference / target lines (dashed)

# ---------------------------------------------------------------- sizes (inches)
SIZES = {
    "single": (3.5, 2.6),  # one panel
    "double": (7.0, 2.6),  # two panels in a row
    "triple": (7.0, 2.4),  # three panels in a row
    "full": (7.0, 4.8),  # 2 x 2 or a tall panel
    "image": (3.5, 3.0),  # gel / micrograph with labels
}
MAX_W, MAX_H = 7.2, 9.0
MIN_FONT = 7.0
MIN_DELTA_E = 12.0  # FIG-004: smallest CIEDE2000 between two colors, protan and deutan
FONTS = ["Arimo", "Arial", "Helvetica", "Liberation Sans", "DejaVu Sans"]
SYMBOLS = ["STIX Two Math", "DejaVu Sans"]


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
            "svg.fonttype": "none",  # editable text in FigSmith / Illustrator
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
    """Fixed-size figure with constrained layout.

    ``kind`` sets the default size; ``'double'`` and ``'triple'`` default to 2 and 3 panels in a row
    unless ``ncols`` is explicitly given.
    """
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
    """Value labels on bars: inside the top when tall enough, else just above."""
    ymax = ax.get_ylim()[1]
    for i, b in enumerate(bars):
        v = b.get_height()
        if v != v:
            continue
        txt = (prefix[i] if prefix else "") + fmt.format(v)
        x = b.get_x() + b.get_width() / 2
        if inside and v > 0.12 * ymax:
            lum = float(np.dot(mcolors.to_rgb(b.get_facecolor()), (0.3, 0.59, 0.11)))
            ax.text(
                x,
                v - 0.02 * ymax,
                txt,
                ha="center",
                va="top",
                fontsize=7,
                fontweight="bold",
                color="white" if lum < 0.6 else INK,
            )
        else:
            ax.text(x, v + 0.01 * ymax, txt, ha="center", va="bottom", fontsize=7, color=INK)


def group_axis(ax, positions: Sequence[float], labels: Sequence[str], groups: Sequence[tuple[str, Sequence[float]]], y: float = -0.16) -> None:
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


# ---------------------------------------------------------------- colour vision (same math as FigSmith FIG-004)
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


def _legend_colors(legend) -> list[Any]:
    out = []
    for h in getattr(legend, "legend_handles", None) or getattr(legend, "legendHandles", []):
        c = h.get_color() if hasattr(h, "get_color") else h.get_facecolor()
        c = mcolors.to_rgba_array(c)
        if len(c) and c[0][3] > 0:
            out.append(c[0][:3])
    return out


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
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    texts = _texts(fig)
    fig_bb = fig.bbox
    clip_tol = 3.0 * fig.dpi / 72.0  # 3 pt tolerance for antialiasing / subpixel overhangs

    for t in texts:
        if t.get_fontsize() < MIN_FONT - 0.01:
            issues.append(f'font {t.get_fontsize():.1f} pt < {MIN_FONT} pt: "{t.get_text()[:30]}"')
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
    if fig._suptitle is not None and fig._suptitle.get_text().strip() and len(fig.axes) == 1:
        issues.append("figure-wide title on a single panel; use the axis title or the caption")

    boxes = [(t, t.get_window_extent(r).expanded(0.98, 0.9)) for t in texts]
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            ti, tj = boxes[i][0], boxes[j][0]
            ri, rj = ti.get_rotation() % 180, tj.get_rotation() % 180
            if ri == rj and ri not in (0, 90):
                # Parallel rotated labels (e.g. slanted tick labels): collide only if perpendicular
                # anchor distance is smaller than text height.
                (xi, yi), (xj, yj) = ti.get_window_extent(r).p0, tj.get_window_extent(r).p0
                th = math.radians(ri)
                perp = abs(-(xj - xi) * math.sin(th) + (yj - yi) * math.cos(th))
                if perp >= 0.9 * ti.get_fontsize() * fig.dpi / 72:
                    continue
            a, b = boxes[i][1], boxes[j][1]
            ov = max(0, min(a.x1, b.x1) - max(a.x0, b.x0)) * max(0, min(a.y1, b.y1) - max(a.y0, b.y0))
            if ov > 4:
                issues.append(f'text overlap: "{boxes[i][0].get_text()[:20]}" / "{boxes[j][0].get_text()[:20]}"')

    # Text on top of data markers + axes-clipped text
    for ax in fig.axes:
        ax_bb = ax.get_window_extent(r)
        pts = []
        for ln in ax.get_lines():
            if not ln.get_visible():
                continue
            xy = ln.get_xydata()
            if len(xy) and (ln.get_marker() not in (None, "", "None", " ") or len(xy) > 20):
                pts += list(ln.get_transform().transform(xy))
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
            if t.get_clip_on() and (
                bb.x0 < ax_bb.x0 - clip_tol
                or bb.x1 > ax_bb.x1 + clip_tol
                or bb.y0 < ax_bb.y0 - clip_tol
                or bb.y1 > ax_bb.y1 + clip_tol
            ):
                issues.append(f'text clipped by axes bounds: "{t.get_text()[:30]}"')
            pad = 2.0 * fig.dpi / 72  # about a marker radius
            for x, y in pts:
                if bb.x0 - pad < x < bb.x1 + pad and bb.y0 - pad < y < bb.y1 + pad:
                    issues.append(f'text on a data point: "{t.get_text()[:20]}"')
                    break

    n_legend_entries = sum(len(ax.get_legend().get_texts()) for ax in fig.axes if ax.get_legend())
    if n_legend_entries > 6:
        issues.append(f"{n_legend_entries} legend entries; split the figure or label directly")
    for ax in fig.axes:
        if ax.get_legend():
            issues += [
                f"legend colours {a} and {b} look alike to colour-blind readers (delta E {de} < {MIN_DELTA_E:g})"
                for a, b, de in cvd_conflicts(_legend_colors(ax.get_legend()))
            ]
    return sorted(set(issues))


_SAVED: dict[str, dict[str, Any]] = {}  # absolute stem -> record, for OsiRunEnvelope


def saved(outdir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Records of the figures saved into ``outdir`` since ``forget(outdir)``."""
    target = os.path.abspath(outdir)
    return [r for stem, r in _SAVED.items() if os.path.dirname(stem) == target]


def forget(outdir: str | os.PathLike[str]) -> None:
    target = os.path.abspath(outdir)
    for stem in [s for s in _SAVED if os.path.dirname(s) == target]:
        del _SAVED[stem]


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

    When ``strict=True`` (or ``LABSTYLE_STRICT=1``), rule violations — including a missing
    caption sidecar unless ``require_caption=False`` — raise ``ValueError``.
    """
    stem_str = os.fspath(stem)
    strict = strict if strict is not None else os.environ.get("LABSTYLE_STRICT") == "1"
    must_have_caption = strict if require_caption is None else require_caption
    issues = check(fig)
    cleaned_caption = textwrap.dedent(caption).strip() if isinstance(caption, str) else ""
    if must_have_caption and not cleaned_caption:
        issues = sorted(set(issues + ["missing caption sidecar: pass caption=... to write <stem>.caption.txt"]))
    if issues:
        msg = f"{os.path.basename(stem_str)}: " + "; ".join(issues)
        if strict:
            plt.close(fig)
            raise ValueError("figure rules: " + msg)
        if not quiet:
            print("FIGURE WARNING", msg)
    os.makedirs(os.path.dirname(os.path.abspath(stem_str)), exist_ok=True)
    fig.savefig(stem_str + ".pdf")
    if png:
        fig.savefig(stem_str + ".png", dpi=300)
    if cleaned_caption:
        with open(stem_str + ".caption.txt", "w", encoding="utf-8") as fh:
            fh.write(cleaned_caption + "\n")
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
    "MAX_H",
    "MAX_W",
    "MIN_DELTA_E",
    "MIN_FONT",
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
    "panel_label",
    "save",
    "saved",
    "setup",
    "target_line",
]
