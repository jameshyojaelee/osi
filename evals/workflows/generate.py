#!/usr/bin/env python3
"""Write the synthetic golden data for WF1 to WF5: `<workflow>/input/` and `<workflow>/expected.json`.

Expected values come from the numbers used to build each file, or from a second method (numerical
integration, closed form). They never come from the adapters under test. Standard library only, no
clock and no global random state, so a rerun gives the same bytes. Nothing here is real data.

    python3 generate.py            rewrite the fixtures
    python3 generate.py --check    fail if the files on disk differ
"""
import cmath, hashlib, json, math, random, struct, sys, zlib
from pathlib import Path
from statistics import mean, variance

HERE = Path(__file__).resolve().parent
FILES = {}


def put(name, data):
    FILES[name] = data if isinstance(data, bytes) else data.encode()


def put_json(name, value):
    put(name, json.dumps(value, indent=1) + "\n")


def table(rows):
    return "".join(",".join(str(cell) for cell in row) + "\n" for row in rows)


def tiff(width, height, samples, pixels):
    """Uncompressed 8-bit TIFF, one strip."""
    entries = [
        (256, 3, 1, width), (257, 3, 1, height),
        (258, 3, 1, 8) if samples == 1 else (258, 3, 3, 134), (259, 3, 1, 1),
        (262, 3, 1, 1 if samples == 1 else 2), (273, 4, 1, 140), (277, 3, 1, samples),
        (278, 3, 1, height), (279, 4, 1, len(pixels)),
    ]
    body = b"II*\0" + struct.pack("<IH", 8, len(entries))
    for tag, kind, count, value in entries:
        packed = struct.pack("<HH", value, 0) if kind == 3 and count == 1 else struct.pack("<I", value)
        body += struct.pack("<HHI", tag, kind, count) + packed
    body += struct.pack("<I", 0)
    return body.ljust(134, b"\0") + struct.pack("<HHH", 8, 8, 8) + pixels


def png(width, height, pixels):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + pixels[y * width:(y + 1) * width] for y in range(height))
    head = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head)
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def fcs(names, events):
    data = b"".join(struct.pack(f"<{len(names)}f", *event) for event in events)
    start = 1024
    text = {"$BEGINDATA": start, "$ENDDATA": start + len(data) - 1, "$BYTEORD": "1,2,3,4",
            "$DATATYPE": "F", "$MODE": "L", "$NEXTDATA": 0, "$PAR": len(names), "$TOT": len(events)}
    for i, name in enumerate(names, 1):
        text.update({f"$P{i}N": name, f"$P{i}B": 32, f"$P{i}E": "0,0", f"$P{i}R": 262144})
    segment = "|" + "".join(f"{key}|{value}|" for key, value in text.items())
    head = "FCS3.0    " + "".join(f"{n:8d}" for n in (58, 57 + len(segment), start, start + len(data) - 1, 0, 0))
    return (head + segment).encode().ljust(start) + data


def t_two_sided(t, df):
    """Two-sided p by integrating the t density with Simpson's rule (substitution x = tan u)."""
    log_c = math.lgamma((df + 1) / 2) - math.lgamma(df / 2) - math.log(df * math.pi) / 2

    def f(u):
        x = math.tan(u)
        return math.exp(log_c - (df + 1) / 2 * math.log1p(x * x / df)) * (1 + x * x)

    a, b, n = math.atan(abs(t)), math.pi / 2 - 1e-9, 200000
    h = (b - a) / n
    odd = sum(f(a + i * h) for i in range(1, n, 2))
    even = sum(f(a + i * h) for i in range(2, n, 2))
    return 2 * h / 3 * (f(a) + f(b) + 4 * odd + 2 * even)


def welch(a, b):
    va, vb = variance(a) / len(a), variance(b) / len(b)
    t = (mean(b) - mean(a)) / math.sqrt(va + vb)
    df = (va + vb) ** 2 / (va ** 2 / (len(a) - 1) + vb ** 2 / (len(b) - 1))
    return {"n_a": len(a), "n_b": len(b), "difference": mean(b) - mean(a),
            "t": t, "df": df, "p": t_two_sided(t, df)}


# ---- WF1 --------------------------------------------------------------------------------------

def wf1():
    """12 mice, six per arm, two stained sections and two cytometry acquisitions per mouse."""
    root = "wf1_liver_histology_flow"
    rng = random.Random(1)
    side = 32
    samples, images, tubes = [], {}, {}
    per_mouse = {}
    for m in range(1, 13):
        arm = "control" if m <= 6 else "treated"
        mouse = f"m{m:02d}"
        stain = [40 + 3 * m, 52 + 3 * m] if m <= 6 else [130 + 4 * m, 118 + 4 * m]
        for k in (0, 1):
            tissue = 700 + 10 * ((m * 7 + k) % 9)
            order = list(range(side * side))
            rng.shuffle(order)
            pixels = bytearray(b"\xf0" * (side * side * 3))
            for rank, i in enumerate(order[:tissue]):
                pixels[3 * i:3 * i + 3] = bytes((120, 70, 30) if rank < stain[k] else (110, 120, 190))
            name = f"{mouse}_s{k + 1}.tif"
            put(f"{root}/input/histology/{name}", tiff(side, side, 3, bytes(pixels)))
            images[name] = {"tissue_px": tissue, "positive_px": stain[k],
                            "positive_pct": 100 * stain[k] / tissue}

            total = 150
            parent = 80 + (m * 5 + 11 * k) % 40
            # One acquisition lost its leukocytes. Its child fraction is 0/0, not 0 %.
            if (m, k) == (7, 1):
                parent = 0
            child = 0 if parent == 0 else (12 if m <= 6 else 34) + (m * 3 + k) % 7
            events = []
            for i in range(total):
                cd45 = rng.uniform(2000, 9000) if i < parent else rng.uniform(1, 900)
                # Macrophage signal outside the parent gate must not be counted.
                f480 = rng.uniform(800, 5000) if i < child or i >= total - 9 else rng.uniform(1, 450)
                events.append((rng.uniform(1e4, 9e4), rng.uniform(1e4, 9e4), cd45, f480))
            rng.shuffle(events)
            name = f"{mouse}_a{k + 1}.fcs"
            put(f"{root}/input/flow/{name}", fcs(["FSC-A", "SSC-A", "CD45", "F4-80"], events))
            tubes[name] = [total, parent, child, 100 * child / parent if parent else None]

            sample = {"sampleId": f"{mouse}_r{k + 1}", "unitId": mouse, "condition": arm,
                      "role": "control_baseline" if m <= 6 else "test"}
            if k:
                sample["technicalRepOf"] = f"{mouse}_r1"
            samples.append(sample)
        flow = [tubes[f"{mouse}_a{k}.fcs"][3] for k in (1, 2)]
        per_mouse[mouse] = {
            "arm": arm,
            "positive_pct": mean(images[f"{mouse}_s{k}.tif"]["positive_pct"] for k in (1, 2)),
            "macrophage_pct": mean(v for v in flow if v is not None),
        }
    put_json(f"{root}/input/design.json", {
        "schemaVersion": "design.v1", "experimentalUnit": "mouse", "unitVsCondition": "nested",
        "source": "user_confirmed", "samples": samples})
    arms = {c: {a: [v[c] for v in per_mouse.values() if v["arm"] == a] for a in ("control", "treated")}
            for c in ("positive_pct", "macrophage_pct")}
    sections = {a: [v["positive_pct"] for n, v in images.items() if (n < "m07") == (a == "control")]
                for a in ("control", "treated")}
    put_json(f"{root}/expected.json", {
        "images": images, "tubes": tubes, "per_mouse": per_mouse,
        "tests": {c: welch(a["control"], a["treated"]) for c, a in arms.items()},
        "wrong_n24": welch(sections["control"], sections["treated"])})


# ---- WF2 --------------------------------------------------------------------------------------

def abif(calls, quality):
    """The two ABIF records a base caller writes: PBAS2 (bases) and PCON2 (quality)."""
    records = [(b"PBAS", 2, calls.encode()), (b"PCON", 2, bytes(quality))]
    data, entries = b"", b""
    for name, number, body in records:
        entries += struct.pack(">4sIHHIIII", name, number, 2, 1, len(body), len(body), 128 + len(data), 0)
        data += body
    head = b"ABIF" + struct.pack(">H", 101)
    head += struct.pack(">4sIHHIIII", b"tdir", 1, 1023, 28, len(records), len(entries), 128 + len(data), 0)
    return head.ljust(128, b"\0") + data + entries


def wf2():
    """Four tubes with four photos each, one construct with two reads, and one gel."""
    root = "wf2_cell_cloning_qc"
    rng = random.Random(2)
    side, px_per_um, dilution, depth_mm = 1024, 1.1481, 2, 0.1
    tubes = {}
    for tube in "ABCD":
        photos = []
        for shot in range(1, 5):
            pixels = bytearray(b"\xb4" * (side * side))
            pixels[:16] = bytes(rng.randrange(256) for _ in range(16))
            data = png(side, side, bytes(pixels))
            put(f"{root}/input/photos/tube{tube}_{shot}.png", data)
            # The pack's built-in reference engine derives a count from the file hash.
            count = 120 + int(hashlib.sha256(data).hexdigest()[:8], 16) % 85
            viable = math.floor(count * 0.92 + 0.5)
            # Imaged volume in mL: pixels x area per pixel (mm2) x depth (mm) / 1000.
            volume_ml = side * side * (1 / px_per_um / 1000) ** 2 * depth_mm / 1000
            photos.append({"total_cells": count, "viable_cells": viable,
                           "total_cells_per_ml": count / volume_ml * dilution})
        tubes[tube] = {
            "photos": photos,
            "cells_per_ml": mean(p["total_cells_per_ml"] for p in photos),
            "viable_pct": 100 * sum(p["viable_cells"] for p in photos) / sum(p["total_cells"] for p in photos)}
    target, stock_ul = 1.0e6, 500
    for tube in tubes.values():
        need = target / (tube["cells_per_ml"] * tube["viable_pct"] / 100) * 1000
        tube["required_ul"] = need

    ref = "".join(rng.choice("ACGT") for _ in range(600))
    snp = 120
    clone = ref[:snp] + {"A": "G", "C": "T", "G": "A", "T": "C"}[ref[snp]] + ref[snp + 1:]
    revcomp = lambda s: s[::-1].translate(str.maketrans("ACGT", "TGCA"))
    # Bases 260 to 379 are not covered by any good base. The last 30 calls of read 1 are noise.
    fwd, rev = clone[0:260] + "".join(rng.choice("ACGT") for _ in range(30)), revcomp(clone[380:600])
    put(f"{root}/input/bench/reference.fasta", ">synthetic_600bp\n" + ref + "\n")
    put(f"{root}/input/bench/fwd.ab1", abif(fwd, [40] * 260 + [5] * 30))
    put(f"{root}/input/bench/rev.ab1", abif(rev, [40] * 220))

    # Two lanes, two bands each, 10 x 6 px per band on a background of 20.
    width, height, back = 60, 50, 20
    bands = {"lane1": [100, 25], "lane2": [255, 45]}
    gel = bytearray([back] * (width * height))
    for lane, (x0, name) in enumerate(((5, "lane1"), (35, "lane2"))):
        for y0, level in zip((10, 30), bands[name]):
            for y in range(y0, y0 + 6):
                for x in range(x0, x0 + 10):
                    gel[y * width + x] = min(255, back + level if level != 255 else 255)
    put(f"{root}/input/bench/gel.tif", tiff(width, height, 1, bytes(gel)))
    put_json(f"{root}/input/bench/gel.json", {
        "image": "Raw/bench/gel.tif", "background": back, "saturated": 255,
        "lanes": [{"id": "lane1", "x": [5, 15]}, {"id": "lane2", "x": [35, 45]}],
        "bands": [{"id": "product", "y": [10, 16]}, {"id": "byproduct", "y": [30, 36]}]})
    put_json(f"{root}/expected.json", {
        "px_per_um": px_per_um, "dilution": dilution, "target_viable_cells": target,
        "stock_ul": stock_ul, "tubes": tubes,
        "sanger": {"reference_bp": 600, "covered_bp": 480, "coverage_pct": 80.0,
                   "variants": 1, "variant_position": snp + 1},
        # lane2 product is saturated: (255 - 20) is the least it can be.
        "gel": {"lane1_product_pct": 100 * 100 / 125, "lane2_product_pct_at_least": 100 * 235 / 280,
                "clipped_px": [0, 60]}})


# ---- WF3 --------------------------------------------------------------------------------------

def wf3():
    """Six compounds, eight concentrations, three technical readings, and one NMR acquisition."""
    root = "wf3_medchem_sar"
    compounds = {  # bottom, top, log10 IC50 in molar, Hill slope
        "CMP-1@B1": (2, 98, -7.3, -1.0), "CMP-2@B1": (0, 100, -6.55, -1.4),
        "CMP-3@B2": (5, 95, -8.1, -0.8), "CMP-4@B1": (1, 101, -6.9, -2.0),
        "CMP-5@B3": (3, 97, -3.6, -1.0),   # half inhibition lies beyond the top dose
        "CMP-6@B1": (100, 100, None, None)}  # inactive
    doses_nm = [10 ** (0.7 * i) for i in range(8)]  # 1 nM to 79 uM
    rows_nm, rows_log = [["conc_nM", "series", "reading", "response"]], [["log10_molar", "series", "reading", "response"]]
    for series, (bottom, top, log_ic50, hill) in compounds.items():
        for dose in doses_nm:
            x = math.log10(dose) - 9
            y = top if log_ic50 is None else bottom + (top - bottom) / (1 + 10 ** ((log_ic50 - x) * hill))
            for reading, shift in enumerate((-1.5, 0.0, 1.5), 1):
                rows_nm.append([repr(dose), series, reading, repr(y + shift)])
                rows_log.append([repr(x), series, reading, repr(y + shift)])
    put(f"{root}/input/response_nM.csv", table(rows_nm))
    put(f"{root}/input/response_log10_molar.csv", table(rows_log))

    # A free induction decay with three lines on exact frequency bins.
    n, sweep_hz, field_mhz, offset_hz = 512, 5120.0, 400.0, 2000.0
    lines = [(-150, 3.0), (20, 1.0), (101, 2.0)]  # bin, relative area
    fid = b""
    for k in range(n):
        value = sum(a * cmath.exp(2j * math.pi * b * k / n) for b, a in lines) * math.exp(-k / 400) * 1e6
        fid += struct.pack("<ii", round(value.real), round(value.imag))
    acqus = (f"##TITLE= synthetic\n##$BYTORDA= 0\n##$DTYPA= 0\n##$O1= {offset_hz}\n##$SFO1= {field_mhz}\n"
             f"##$SW_h= {sweep_hz}\n##$TD= {2 * n}\n##END=\n")
    put(f"{root}/input/nmr/complete/fid", fid)
    put(f"{root}/input/nmr/complete/acqus", acqus)
    put_json(f"{root}/expected.json", {
        "fits": {s: {"bottom": p[0], "top": p[1], "log10_ic50": p[2], "hill": p[3]}
                 for s, p in compounds.items()},
        "identifiable": ["CMP-1@B1", "CMP-2@B1", "CMP-3@B2", "CMP-4@B1"],
        "top_dose_log10_molar": math.log10(doses_nm[-1]) - 9,
        "nmr": {"ppm": sorted((offset_hz + b * sweep_hz / n) / field_mhz for b, _ in lines),
                "bin_ppm": sweep_hz / n / field_mhz}})


# ---- WF4 --------------------------------------------------------------------------------------

def wf4():
    """Cells in microscope pixels, genes in another order, and an affine map to tissue micrometres."""
    root = "wf4_spatial_roundtrip"
    rng = random.Random(4)
    angle, scale = math.radians(17), 0.65
    a, b = scale * math.cos(angle), -scale * math.sin(angle)
    c, d = scale * math.sin(angle), scale * math.cos(angle)
    matrix = [[a, b, 120.0], [c, d, -45.0]]
    move = lambda x, y: [m[0] * x + m[1] * y + m[2] for m in matrix]
    marks = [(10, 10), (900, 40), (870, 780), (30, 820), (450, 400)]
    put(f"{root}/input/landmarks.csv", table(
        [["x_px", "y_px", "x_um", "y_um"]] + [[x, y, *map(repr, move(x, y))] for x, y in marks]))

    genes = ["ALB", "GLUL", "CYP2E1", "COL1A1", "ACTA2"]
    cells = {}
    for i in range(60):
        x, y = rng.randrange(20, 880), rng.randrange(20, 800)
        if abs(x - 450) < 4:  # keep clear of the region border
            x += 10
        cells[f"cell_{i:03d}"] = {"x": x, "y": y, "region": "left" if x < 450 else "right"}
    # The target signature is raised in the left region.
    counts = {name: [rng.randrange(5, 15) + (30 if cell["region"] == "left" and g >= 3 else 0)
                     for g in range(5)] for name, cell in cells.items()}
    left = [move(0, 0), move(450, 0), move(450, 900), move(0, 900)]
    right = [move(450, 0), move(900, 0), move(900, 900), move(450, 900)]
    put_json(f"{root}/input/regions.json", {"left": left, "right": right})
    order = list(cells)
    for version in ("", "_shuffled"):
        rng.shuffle(order)
        put(f"{root}/input/cells{version}.csv", table(
            [["cell_id", "x_px", "y_px"]] + [[n, cells[n]["x"], cells[n]["y"]] for n in order]))
        rng.shuffle(order)
        put(f"{root}/input/expression{version}.csv", table(
            [["cell_id", *genes]] + [[n, *counts[n]] for n in order]))
    put(f"{root}/input/osi.yaml", """osi: 1
project: {id: spatial, title: Spatial round trip}
engines: {spatial: "1.0.0"}
inputs:
  landmarks: {type: text/csv, refs: Raw/landmarks.csv}
  cells: {type: text/csv, refs: Raw/cells.csv}
  expression: {type: text/csv, refs: Raw/expression.csv}
  regions: {type: application/json, refs: Raw/regions.json}
steps:
  - id: register
    op: spatial.register/1
    in: {landmarks: inputs.landmarks}
    out: {rows: osi.table}
  - id: assign
    op: spatial.assign/1
    in: {cells: inputs.cells, expression: inputs.expression, regions: inputs.regions, transform: register.rows}
    with: {signature: [COL1A1, ACTA2]}
    out: {rows: osi.table}
outputs: [assign.rows]
""")
    regions = []
    for name in ("left", "right"):
        members = [n for n in cells if cells[n]["region"] == name]
        totals = [sum(counts[n][g] for n in members) for g in range(5)]
        regions.append([len(members), *totals, (totals[3] + totals[4]) / len(members)])
    put_json(f"{root}/expected.json", {"matrix": matrix, "determinant": scale ** 2, "genes": genes,
                                       "regions": regions})


# ---- WF5 --------------------------------------------------------------------------------------

def wf5():
    """An ELISA plate: eight standards and four unknowns, read in duplicate."""
    root = "wf5_elisalab_app_factory"
    bottom, top, log_ec50, hill = 0.05, 2.4, 2.1, 1.1  # absorbance, log10 pg/mL
    curve = lambda x: bottom + (top - bottom) / (1 + 10 ** ((log_ec50 - x) * hill))
    standards = [["log10_pg_ml", "series", "reading", "response"]]
    for i in range(8):
        x = 0.3 + 0.5 * i
        for reading, shift in ((1, -0.004), (2, 0.004)):
            standards.append([repr(x), "standard", reading, repr(curve(x) + shift)])
    unknowns = {"s1": 25.0, "s2": 140.0, "s3": 900.0}
    wells = [["sample", "reading", "absorbance"]]
    for name, conc in unknowns.items():
        for reading, shift in ((1, -0.003), (2, 0.003)):
            wells.append([name, reading, repr(curve(math.log10(conc)) + shift)])
    wells += [["s4", 1, 2.45], ["s4", 2, 2.47]]  # above the top of the curve
    put(f"{root}/input/standards.csv", table(standards))
    put(f"{root}/input/plate.csv", table(wells))
    put_json(f"{root}/expected.json", {
        "curve": {"bottom": bottom, "top": top, "log10_ic50": log_ec50, "hill": hill},
        "pg_ml": [*unknowns.values(), None]})


for build in (wf1, wf2, wf3, wf4, wf5):
    build()
if "--check" in sys.argv:
    stale = [n for n, data in FILES.items() if not (HERE / n).is_file() or (HERE / n).read_bytes() != data]
    sys.exit(f"differs: {stale}" if stale else 0)
for name, data in FILES.items():
    (HERE / name).parent.mkdir(parents=True, exist_ok=True)
    (HERE / name).write_bytes(data)
print(f"{len(FILES)} files, {sum(map(len, FILES.values()))} bytes")
