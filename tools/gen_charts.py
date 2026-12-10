#!/usr/bin/env python3
"""Generate the benchmark SVG charts in docs/charts/ from the raw logs in bench/results/.

Every number drawn is parsed from a result file; nothing is hardcoded.

    python3 tools/gen_charts.py          # write docs/charts/*.svg and print geomeans
    python3 tools/gen_charts.py --md     # also print the markdown tables used in BENCHMARKS.md
"""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "bench" / "results"
OUT = ROOT / "docs" / "charts"

SLH_SETS = [
    "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
    "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
]
OPS = ["KeyGen", "Sign", "Verify"]


def geomean(xs):
    xs = list(xs)
    return math.exp(sum(math.log(x) for x in xs) / len(xs))


# --------------------------------------------------------------------------- parsers

_NATIVE_SLH = re.compile(
    r"^(SHA2|SHAKE)-(\d+[sf]) (KeyGen|Sign|Verify)\s+\d+ \|\s+([\d.]+) us \|\s+([\d.]+) us\s+([\d.]+)x p\s+[\d.]+x \|"
    r"(?:\s+([\d.]+) us\s+[\d.]+x p\s+[\d.]+x \|)?"
)


def _checked(printed, computed, ctx, tol=0.03):
    """Use the ratio the log prints; sanity-check it against the medians it sits next to."""
    assert abs(printed - computed) <= tol * computed + 0.006, (printed, computed, ctx)
    return printed


def parse_slh_native(path: Path) -> dict[str, list[dict]]:
    """Clever vs fastslhdsa 12-set logs. Returns {section_name: rows}. Sections split on '=== ... ==='."""
    sections: dict[str, list[dict]] = {}
    name = "main"
    for line in path.read_text().splitlines():
        m = re.match(r"^=== (.+?) ===", line)
        if m:
            name = m.group(1)
            continue
        m = _NATIVE_SLH.match(line)
        if m:
            fam, size, op, clever, fast, ratio, oneshot = m.groups()
            sections.setdefault(name, []).append({
                "set": f"{fam}-{size}", "op": op, "clever_us": float(clever), "fast_us": float(fast),
                "ratio": _checked(float(ratio), float(fast) / float(clever), line),
                "oneshot_us": float(oneshot) if oneshot else None,
            })
    for rows in sections.values():
        assert len(rows) == 36, (path, len(rows))
    return sections


def parse_slh_wasm(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text().splitlines():
        m = re.match(r"^(sha2|shake)_(\d+[sf]) (KeyGen|Sign|Verify)\s+\d+\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+\S+\s+([\d.]+)x\s+([\d.]+)x\s*$", line)
        if m:
            fam, size, op, d, l, f, fd, fl = m.groups()
            d, l, f = float(d), float(l), float(f)
            rows.append({"set": f"{fam.upper()}-{size}", "op": op, "direct_us": d, "llvm_us": l, "fast_us": f,
                         "r_direct": _checked(float(fd), f / d, line, 0.05), "r_llvm": _checked(float(fl), f / l, line, 0.05)})
    assert len(rows) == 36, len(rows)
    return rows


_PAR_COLS = ("set T L clever_bytes clever_init_ms clever_first_ms clever_median_ms clever_min_ms clever_p95_ms "
             "fast_bytes fast_init_ms fast_first_ms fast_median_ms fast_min_ms fast_p95_ms ratio ci_low ci_high").split()


def _par_row(fields):
    r = dict(zip(_PAR_COLS, fields))
    for k in _PAR_COLS[1:]:
        r[k] = float(r[k]) if "." in r[k] else int(r[k])
    return r


def parse_slh_parallel(path: Path):
    """Current (uncommented) 144-config matrix + the independent 101-round 16T/L2 confirmation block."""
    lines = path.read_text().splitlines()
    current, confirm = [], []
    in_confirm = False
    for line in lines:
        if line.startswith("# Independent final-build confirmation"):
            in_confirm = True
            continue
        if in_confirm:
            if not line.strip():
                in_confirm = False
                continue
            f = line.lstrip("# ").split()
            if len(f) == len(_PAR_COLS) and re.match(r"^(sha2|shake)_", f[0]):
                confirm.append(_par_row(f))
            continue
        if line.startswith("#"):
            continue
        f = line.split()
        if len(f) == len(_PAR_COLS) and re.match(r"^(sha2|shake)_", f[0]):
            current.append(_par_row(f))
    assert len(current) == 144, len(current)
    for r in current + confirm:
        r["cls"] = "W" if r["ci_low"] > 1 else ("L" if r["ci_high"] < 1 else "P")
    return current, confirm


def _lib_name(header: str) -> str:
    h = header.strip()
    m = re.match(r"^(OpenSSL [\d.]+)", h)
    return m.group(1) if m else h


def parse_native(path: Path) -> list[dict]:
    """ML-KEM / ML-DSA logs. Drops the 'Baseline' column and trailing paired-baseline note."""
    rows, header = [], None
    for line in path.read_text().splitlines():
        if line.startswith("Operation"):
            header = [c.strip() for c in line.split("|")]
            continue
        m = re.match(r"^(ML-(?:KEM|DSA)-\d+) (KeyGen|Encaps|Decaps|Sign|Verify)\s*\|", line)
        if not m or header is None:
            continue
        cells = [c.strip() for c in line.split("|")]
        row = {"alg": m.group(1), "op": m.group(2), "libs": {}, "ratio": {}}
        for name, cell in zip(header[1:], cells[1:]):
            v = re.match(r"^([\d.]+) us(?:\s*\(\s*([\d.]+)x\))?", cell)
            if not v:
                continue
            if name == "Clever":
                row["clever_us"] = float(v.group(1))
            elif name == "Baseline":
                continue
            else:
                row["libs"][_lib_name(name)] = float(v.group(1))
                row["ratio"][_lib_name(name)] = _checked(float(v.group(2)), float(v.group(1)) / row["clever_us"], line)
        rows.append(row)
    assert len(rows) == 15, (path, len(rows))
    return rows


def parse_wasm_pq(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text().splitlines():
        m = re.match(r"^(ML-(?:KEM|DSA)-\d+) (\w+)\s*\|\s*([\d.]+) us \|\s*([\d.]+) us \| ([\d.]+)x", line)
        if m:
            d, l = float(m.group(3)), float(m.group(4))
            rows.append({"alg": m.group(1), "op": m.group(2), "direct_us": d, "llvm_us": l,
                         "r_dl": _checked(float(m.group(5)), d / l, line)})
    assert len(rows) == 15, len(rows)
    return rows


def load_compare(path: Path) -> dict:
    d = json.loads(path.read_text())
    d["by_key"] = {(r["id"], r["scenario"], r["threads"]): r for r in d["rows"]}
    return d


# --------------------------------------------------------------------------- data model

def load_all():
    D = {}
    D["m5"] = parse_slh_native(RES / "slhdsa-m5-w4-5r.txt")["main"]
    zen = parse_slh_native(RES / "slhdsa-zen5-w6-5r.txt")
    D["zen5_rev"] = zen["UNIFIED DIST REVERSED LINK ORDER (5 rounds, hardened)"]
    D["zen5_std"] = zen["UNIFIED DIST STANDARD LINK ORDER (5 rounds, hardened)"]
    D["wasm_slh"] = parse_slh_wasm(RES / "slhdsa-wasm-w4-5r.txt")
    D["par"], D["par_confirm"] = parse_slh_parallel(RES / "slhdsa-m5-parallel-w4.txt")
    D["nat_m5"] = parse_native(RES / "native-m5-15r.txt")
    D["nat_zen5"] = parse_native(RES / "native-zen5-15r.txt")
    D["wasm_pq"] = parse_wasm_pq(RES / "wasm-r3-11r.txt")
    D["cmp_m5"] = load_compare(RES / "slhdsa-compare-m5.json")
    D["cmp_zen5"] = load_compare(RES / "slhdsa-compare-zen5.json")
    D["unh"] = json.loads((RES / "slhdsa-unhardened-bench.json").read_text())
    return D


def slh_stats(rows, key="ratio"):
    rs = [r[key] for r in rows]
    wins = sum(x > 1 for x in rs)
    return {"geomean": geomean(rs), "min": min(rs), "max": max(rs), "wins": wins, "n": len(rs)}


LIB_ORDER = ["OpenSSL", "liboqs", "RustCrypto", "libcrux"]


def lib_key(name):
    for i, k in enumerate(LIB_ORDER):
        if name.startswith(k):
            return i
    return 99


def family(lib):
    """'RustCrypto 0.3.4' (ml-kem) and 'RustCrypto 0.1.2' (ml-dsa) are one project."""
    return "RustCrypto" if lib.startswith("RustCrypto") else lib


def native_geomeans(rows):
    """{lib: (geomean, n_ops)} over every op the library has."""
    acc: dict[str, list[float]] = {}
    for r in rows:
        for lib, x in r["ratio"].items():
            acc.setdefault(family(lib), []).append(x)
    return {lib: (geomean(v), len(v)) for lib, v in sorted(acc.items(), key=lambda kv: lib_key(kv[0]))}


def native_set_geomeans(rows):
    """{alg: {lib: geomean}}, plus clever latencies per alg."""
    out, lat = {}, {}
    for r in rows:
        out.setdefault(r["alg"], {})
        lat.setdefault(r["alg"], []).append((r["op"], r["clever_us"]))
        for lib, x in r["ratio"].items():
            out[r["alg"]].setdefault(family(lib), []).append(x)
    return {a: {l: geomean(v) for l, v in sorted(d.items(), key=lambda kv: lib_key(kv[0]))} for a, d in out.items()}, lat


def overview(D):
    s = {
        "slh_m5": slh_stats(D["m5"]),
        "slh_zen5": slh_stats(D["zen5_rev"]),
        "slh_zen5_std": slh_stats(D["zen5_std"]),
        "slh_wasm_direct": slh_stats(D["wasm_slh"], "r_direct"),
        "slh_wasm_llvm": slh_stats(D["wasm_slh"], "r_llvm"),
        "pq_m5": native_geomeans(D["nat_m5"]),
        "pq_zen5": native_geomeans(D["nat_zen5"]),
    }
    return s


# --------------------------------------------------------------------------- svg helpers

FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Roboto, 'Helvetica Neue', Arial, sans-serif"
W = 880    # overview and ML-KEM/ML-DSA charts
WS = 1000  # SLH-DSA speed charts (long library names + time labels)
PAD = 24

# CleverLang brand palette: warm obsidian / paper cards, Clever vermilion for the shipped clever-pq,
# warning amber for benchmark-only builds without self-checks, green for fastslhdsa, warm stone for OpenSSL.
CLEVER_GRAD = ("#ff3d1f", "#ff7a1f")  # dark-theme vermilion -> orange bar gradient
THEMES = {
    "dark": dict(card="#110e0c", border="#ffffff18", fg="#faf6ef", fg2="#d6cfc7", fg3="#9c948b",
                 grid="#ffffff14", grid2="#ffffff33", clever="url(#clever)",
                 amber="#ffc531", warn_bg="#ffc53114", green="#2bd47d", green_soft="#2bd47d7a",
                 openssl="#a8a29e", other="#4e4843"),
    "light": dict(card="#faf6ef", border="#17120d1a", fg="#17120d", fg2="#574f48", fg3="#787068",
                  grid="#17120d14", grid2="#17120d33", clever="#e03316",
                  amber="#d97706", warn_bg="#d977060f", green="#15803d", green_soft="#15803d66",
                  openssl="#57534e", other="#b8b1a8"),
}


def tw(s: str, fs: float, bold=False) -> float:
    """Conservative text-width estimate (system sans); verified later in a real browser."""
    w = 0.0
    for ch in s:
        if ch in "il.,:;|'!·()[] ":
            w += 0.32
        elif ch in "mwMW":
            w += 0.9
        elif ch.isupper() or ch.isdigit() or ch in "×µ†":
            w += 0.66
        else:
            w += 0.56
    return w * fs * (1.06 if bold else 1.0)


class Svg:
    def __init__(self, title, theme, width=W):
        self.t = THEMES[theme]
        self.w = width
        self.title = title
        self.items: list[str] = []

    def text(self, x, y, s, fs=12, fill="fg", anchor="start", weight=None, cls=None, halo=False):
        attrs = f'x="{x:.2f}" y="{y:.2f}" fill="{self.t.get(fill, fill)}" font-size="{fs}"'
        if halo:  # card-coloured outline so labels stay legible where they cross the 1.0x line
            attrs += f' stroke="{self.t["card"]}" stroke-width="4" stroke-linejoin="round" paint-order="stroke"'
        if weight:
            attrs += f' font-weight="{weight}"'
        if anchor != "start":
            attrs += f' text-anchor="{anchor}"'
        self.items.append(f'<text {attrs} font-variant-numeric="tabular-nums">{escape(s)}</text>')

    def rect(self, x, y, w, h, fill, rx=3, cls="bar"):
        self.items.append(f'<rect class="{cls}" x="{x:.2f}" y="{y:.2f}" width="{max(w, 0.5):.2f}" height="{h:.2f}" rx="{rx}" fill="{self.t.get(fill, fill)}"/>')

    def line(self, x1, y1, x2, y2, stroke="grid", dash="2 4", width=1):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.items.append(f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" stroke="{self.t.get(stroke, stroke)}" stroke-width="{width}"{d}/>')

    def render(self, height):
        t = self.t
        W = self.w
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height:.0f}" viewBox="0 0 {W} {height:.0f}" '
                f'role="img" aria-label="{escape(self.title)}" font-family="{escape(FONT)}">\n'
                f'<title>{escape(self.title)}</title>\n'
                + (f'<defs><linearGradient id="clever" x1="0" y1="0" x2="1" y2="0">'
                   f'<stop offset="0" stop-color="{CLEVER_GRAD[0]}"/><stop offset="1" stop-color="{CLEVER_GRAD[1]}"/>'
                   f'</linearGradient></defs>\n' if t["clever"].startswith("url(") else "") +
                f'<rect x="0.5" y="0.5" width="{W - 1}" height="{height - 1:.0f}" rx="16" fill="{t["card"]}" stroke="{t["border"]}"/>\n')
        return head + "\n".join(self.items) + "\n</svg>\n"


def header(svg: Svg, title, subtitle):
    svg.text(PAD, 40, title, fs=16, weight=600)
    svg.text(PAD, 62, subtitle, fs=12, fill="fg2")


def legend(svg: Svg, y, entries, width=W):
    """Swatch legend, wrapping onto further lines; returns the baseline of the last line."""
    x = PAD
    for color, label in entries:
        need = 16 + tw(label, 12)
        if x > PAD and x + need > width - PAD:
            x, y = PAD, y + 20
        svg.rect(x, y - 9, 10, 10, color, rx=2, cls="swatch")
        svg.text(x + 16, y, label, fs=12, fill="fg2")
        x += need + 22
    return y


def fmt_x(r):
    return f"{r:.2f}×"


def fmt_time_ms(ms):
    if ms < 1:
        us = ms * 1000
        return f"{us:.1f} µs" if us < 100 else f"{us:.0f} µs"
    return f"{ms:.2f} ms" if ms < 100 else f"{ms:.1f} ms"


def fmt_us(us):
    if us >= 1_000_000:
        return f"{us / 1e6:.2f} s"
    if us >= 1000:
        ms = us / 1000
        return f"{ms:.2f} ms" if ms < 100 else f"{ms:.1f} ms"
    return f"{us:.1f} µs" if us < 100 else f"{us:.0f} µs"


def nice_step(maxv, target=6):
    raw = maxv / target
    mag = 10 ** math.floor(math.log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if m * mag >= raw:
            return m * mag
    return 10 * mag


# --------------------------------------------------------------------------- chart 1: overview

def chart_overview(S, theme):
    title = "clever-pq geomean speedup across ML-KEM, ML-DSA and SLH-DSA"
    svg = Svg(title, theme)
    header(svg, title, "Geomean of competitor time ÷ clever-pq time over every measured operation · longer bar = faster · 1.0× = same speed")

    pm5, pz5 = S["pq_m5"], S["pq_zen5"]

    def lab(lib, n):
        return f"{lib} (ML-KEM only)" if n == 6 else lib

    groups = [
        ("SLH-DSA (FIPS 205) vs fastslhdsa 0.1.0 · both fault-hardened · 12 sets × KeyGen, Sign, Verify", [
            ("Apple M5 Max", S["slh_m5"]["geomean"]),
            ("AMD EPYC 9B45 (Zen 5)", S["slh_zen5"]["geomean"]),
            ("WebAssembly · direct emitter", S["slh_wasm_direct"]["geomean"]),
            ("WebAssembly · LLVM SIMD128", S["slh_wasm_llvm"]["geomean"]),
        ]),
        ("ML-KEM-768/1024 + ML-DSA-44/65/87 · Apple M5 Max", [
            (lab(l, n), g) for l, (g, n) in sorted(pm5.items(), key=lambda kv: -kv[1][0])]),
        ("ML-KEM-768/1024 + ML-DSA-44/65/87 · AMD EPYC 9B45 (Zen 5)", [
            (lab(l, n), g) for l, (g, n) in sorted(pz5.items(), key=lambda kv: -kv[1][0])]),
    ]
    allv = [v for _, rows in groups for _, v in rows]
    step = nice_step(max(allv), 6)
    vmax = math.ceil(max(allv) / step) * step
    label_w = max(tw(l, 12) for _, rows in groups for l, _ in rows)
    x0 = PAD + label_w + 16
    x1 = W - PAD - 64
    sx = lambda v: x0 + (x1 - x0) * v / vmax

    y = 96
    row_h, bar_h = 26, 16
    layout, segments = [], []
    for gi, (gtitle, rows) in enumerate(groups):
        if gi:
            y += 14
        layout.append(("g", y, gtitle))
        y += 14
        seg_top = y
        for l, v in rows:
            layout.append(("r", y, (l, v)))
            y += row_h
        segments.append((seg_top - 4, y - row_h + bar_h + 4))
    bottom = segments[-1][1]
    # grid: drawn per group so lines never cross the group headings
    ticks = []
    t = 0.0
    while t <= vmax + 1e-9:
        ticks.append(t)
        t += step
    for a, b in segments:
        for t in ticks:
            if abs(t - 1) > 1e-9:
                svg.line(sx(t), a, sx(t), b, stroke="grid", dash="2 4")
    for t in ticks:
        svg.text(sx(t), bottom + 18, f"{t:g}×", fs=11, fill="fg3", anchor="middle")
    svg.text(sx(1), bottom + 33, "1.0× = same speed", fs=11, fill="fg2", anchor="middle", weight=600)
    for kind, yy, payload in layout:
        if kind == "g":
            svg.text(PAD, yy, payload, fs=12, fill="fg2", weight=600)
        else:
            l, v = payload
            svg.text(x0 - 12, yy + bar_h / 2 + 4, l, fs=12, anchor="end")
            svg.rect(x0, yy, sx(v) - x0, bar_h, "clever")
            svg.text(sx(v) + 8, yy + bar_h / 2 + 4, fmt_x(v), fs=12, weight=600, halo=True)
    for a, b in segments:
        svg.line(sx(1), a - 2, sx(1), b + 2, stroke="fg2", dash="5 4", width=1.5)
    fy = bottom + 58
    svg.text(PAD, fy, "Full tables and raw logs: BENCHMARKS.md · interactive charts: cleverlang.org/pq", fs=11, fill="fg3")
    return svg.render(fy + 22)


# --------------------------------------------------------------------------- charts 2/3: SLH-DSA-SHA2-128s speed vs OpenSSL

SHORT = {
    "clever-pq": "clever-pq",
    "clever-pq-signer": "clever-pq Signer",
    "clever-pq-no-self-checks": "clever-pq, no self-checks",
    "clever-pq-signer-no-self-checks": "clever-pq Signer, no self-checks",
    "fastslhdsa": "fastslhdsa",
    "fastslhdsa-signer": "fastslhdsa Signer",
    "fastslhdsa-unhardened": "fastslhdsa, no self-checks",
    "fastslhdsa-unhardened-signer": "fastslhdsa Signer, no self-checks",
    "rust-pq": "rust-pq",
    "rust-pq-cached": "rust-pq, top-tree cache",
    "rust-pq-parallel": "rust-pq parallel",
    "rust-pq-parallel-cached": "rust-pq parallel, top-tree cache",
    "conduition": "conduition",
    "conduition-cached": "conduition, root-tree cache",
    "conduition-multithread": "conduition multithread",
    "pycryptodome": "PyCryptodome",
    "rustcrypto": "RustCrypto slh-dsa",
    "boringssl": "BoringSSL",
    "openssl": "OpenSSL",
    "wolfssl": "wolfSSL",
    "circl": "CIRCL",
    "botan": "Botan",
    "slhdsa-c": "slhdsa-c",
    "liboqs": "liboqs",
    "fips205": "fips205",
    "fluhrer": "Fluhrer parallel-sphincsplus",
    "sphincsplus-ref": "SPHINCS+ ref †",
    "sphincsplus-sha2-avx2": "SPHINCS+ sha2-avx2 †",
    "pqclean-clean": "PQClean clean †",
    "pqclean-avx2": "PQClean avx2 †",
}

VARIANT_SUFFIX = ("-signer", "-unhardened-signer", "-unhardened", "-cached", "-parallel-cached", "-parallel",
                  "-multithread", "-no-self-checks", "-signer-no-self-checks")

BASELINE_ID = "openssl"  # every SLH-DSA speed panel is relative to OpenSSL's 1-thread median of that operation


def base_id(i):
    for suf in sorted(VARIANT_SUFFIX, key=len, reverse=True):
        if i.endswith(suf):
            return i[: -len(suf)]
    return i


def is_bench_only(r):
    return bool(r.get("benchmark_only")) or "unhardened" in r["id"]


def label_for(r):
    lab = SHORT.get(r["id"], r["library"])
    if r["scenario"] == "sign" and r["id"] in ("clever-pq", "fastslhdsa", "clever-pq-no-self-checks", "fastslhdsa-unhardened"):
        lab = lab.replace(",", " one-shot,") if "," in lab else lab + " one-shot"
    return lab


def color_for(r):
    if r["id"].startswith("clever-pq"):
        return "amber" if is_bench_only(r) else "clever"
    if r["id"].startswith("fastslhdsa"):
        return "green_soft" if is_bench_only(r) else "green"
    return "openssl" if r["id"] == BASELINE_ID else "other"


def competitors(cmp):
    return sorted({base_id(r["id"]) for r in cmp["rows"]} - {"clever-pq"})


def merged_rows(cmp, unh):
    """Compare-file rows + the benchmark-only no-self-checks rows (never the in-run hardened anchors)."""
    extra = [dict(r) for r in unh["rows"] if r["benchmark_only"]]
    rows = cmp["rows"] + extra
    # Only clever-pq and fastslhdsa fault-harden signing; the chart colours every other library "unhardened".
    for r in rows:
        hardened_family = r["id"].startswith(("clever-pq", "fastslhdsa"))
        assert bool(r.get("hardened")) == (hardened_family and not is_bench_only(r)), r["id"]
    return rows


def fmt_speed(v):
    """'9.66×' below 10×, '43.8×' from 10× up (three significant figures)."""
    return f"{v:.2f}×" if round(v, 2) < 10 else f"{v:.1f}×"


def speed_panels(cmp, unh):
    """[(title, scenario, threads, baseline_row, [(row, speed)])], speed = OpenSSL 1-thread median / row median.

    OpenSSL has no multi-thread signer, so the multi-thread Sign panel is also relative to OpenSSL 1-thread Sign."""
    rows = merged_rows(cmp, unh)
    mt = max(r["threads"] for r in rows if r["scenario"] == "sign")
    out = []
    for title, sc, th in [("Sign · 1 thread", "sign", 1), (f"Sign · {mt} threads (vs OpenSSL 1 thread)", "sign", mt),
                          ("Verify · 1 thread", "verify", 1), ("KeyGen · 1 thread", "keygen", 1)]:
        (base,) = [r for r in rows if r["id"] == BASELINE_ID and r["scenario"] == sc and r["threads"] == 1]
        pr = [r for r in rows if r["scenario"] == sc and r["threads"] == th]
        sp = sorted(((r, base["median_ms"] / r["median_ms"]) for r in pr), key=lambda t: -t[1])
        out.append((title, sc, th, base, sp))
    return out


def anchor_drift(unh):
    """Sign-scenario drift of the hardened anchors between the no-self-checks run and the compare run, in %."""
    return [a["deviation_pct"] for a in unh["anchor_check_vs_published"] if a["scenario"] == "sign"]


FAULT_WARNING = [
    "In SLH-DSA, a single transient bit-flip during signing can leak secret key material that lets an attacker forge signatures",
    "(grafting-trees fault attack). OpenSSL, BoringSSL, RustCrypto, liboqs, rust-pq and every other grey library here, and the",
    "amber benchmark-only “no self-checks” builds, omit per-signature fault checks. Do not use unhardened SLH-DSA signing in",
    "hardware wallets, HSMs, validator/sequencer keys, firmware/code signers or long-lived production keys.",
    "clever-pq’s public API, bindings and dist/ always sign fault-hardened; there is no unhardened public signing path.",
]


def chart_speed(cmp, unh, machine, theme, expect):
    panels = speed_panels(cmp, unh)
    # Every figure quoted in the docs is re-derived here from the unrounded JSON medians; fail loudly on any drift.
    for (pi, rid), (want_base_ms, want_ms, want_label) in expect.items():
        _, sc, _, base, sp = panels[pi]
        r, v = next((r, v) for r, v in sp if r["id"] == rid)
        assert base["median_ms"] == want_base_ms and r["median_ms"] == want_ms, (machine, pi, rid, base["median_ms"], r["median_ms"])
        assert v == want_base_ms / want_ms, (machine, pi, rid, v)
        got = f"{fmt_speed(v)} · {fmt_time_ms(r['median_ms'])}"
        assert got == want_label, (machine, pi, rid, got, want_label)

    n_comp = len(competitors(cmp))
    title = f"SLH-DSA-SHA2-128s on {machine}: how much faster than OpenSSL, vs {n_comp} other implementations"
    svg = Svg(title, theme, width=WS)
    header(svg, title, "Speed vs OpenSSL 1 thread (= 1.00×) · linear scale · higher / longer bar = faster · each bar ends with speed · median time")
    has_fast_unh = any(r["id"].startswith("fastslhdsa-unhardened") for r in cmp["rows"])
    ent = [("clever", "clever-pq (fault-hardened public API)"),
           ("amber", "clever-pq, no self-checks (benchmark-only, unhardened)"),
           ("green", "fastslhdsa (fault-hardened)")]
    if has_fast_unh:
        ent.append(("green_soft", "fastslhdsa, no self-checks (benchmark-only)"))
    ent += [("openssl", "OpenSSL (1.00× baseline)"), ("other", "other unhardened libraries")]
    y = legend(svg, 92, ent, svg.w)

    # Fault-injection callout.
    y += 18
    box_top = y
    lines_y = y + 22
    body_y = lines_y + 19
    box_h = (body_y - box_top) + 17 * (len(FAULT_WARNING) - 1) + 13
    svg.rect(PAD, box_top, svg.w - 2 * PAD, box_h, "warn_bg", rx=8, cls="callout")
    svg.items.append(f'<rect class="callout" x="{PAD + 0.75:.2f}" y="{box_top + 0.75:.2f}" width="{svg.w - 2 * PAD - 1.5:.2f}" '
                     f'height="{box_h - 1.5:.2f}" rx="8" fill="none" stroke="{svg.t["amber"]}" stroke-opacity="0.6" stroke-width="1.5"/>')
    svg.text(PAD + 14, lines_y, "⚠ Fault-injection warning: do not use unhardened SLH-DSA signing for keys that matter",
             fs=12.5, fill="amber", weight=700)
    for i, line in enumerate(FAULT_WARNING):
        svg.text(PAD + 14, body_y + 17 * i, line, fs=11.5, fill="fg" if i == len(FAULT_WARNING) - 1 else "fg2",
                 weight=600 if i == len(FAULT_WARNING) - 1 else None)
    y = box_top + box_h

    all_labels = [label_for(r) for p in panels for r, _ in p[4]]
    label_w = max(tw(l, 12, bold=True) for l in all_labels)
    x0 = PAD + label_w + 14

    def value_label(r, v):
        return f"{fmt_speed(v)} · {fmt_time_ms(r['median_ms'])}"

    row_h, bar_h = 20, 13
    y += 36
    for ptitle, sc, th, base, sp in panels:
        vmax_raw = max(v for _, v in sp)
        step = nice_step(vmax_raw, 5)
        vmax = math.ceil(vmax_raw / step - 1e-9) * step
        ref = vmax <= 12  # dashed 1.0x reference only where it is readable on the linear scale
        # Widest x1 such that every value label still fits inside the card.
        x1 = svg.w - PAD - 60
        for r, v in sp:
            need = tw(value_label(r, v), 12, bold=True) + 10
            f = v / vmax
            x1 = min(x1, x0 + (svg.w - PAD - need - x0) / f)
        sx = lambda v, x1=x1, vmax=vmax: x0 + (x1 - x0) * v / vmax

        svg.text(PAD, y, ptitle, fs=13, weight=600)
        svg.text(svg.w - PAD, y, f"1.00× = OpenSSL · 1 thread · {fmt_time_ms(base['median_ms'])}", fs=11, fill="fg3", anchor="end")
        y += 14
        ytop = y
        y_end = ytop + row_h * len(sp)
        t = 0.0
        while t <= vmax + 1e-9:
            if not (ref and abs(t - 1) < 1e-9):
                svg.line(sx(t), ytop - 3, sx(t), y_end + 1, stroke="grid", dash="2 4")
            svg.text(sx(t), y_end + 15, f"{t:g}×", fs=11, fill="fg3", anchor="middle")
            t = round(t + step, 6)
        for r, v in sp:
            strong = r["id"].startswith(("clever-pq", "fastslhdsa")) or r["id"] == BASELINE_ID
            svg.text(x0 - 12, y + bar_h / 2 + 4, label_for(r), fs=12, anchor="end",
                     fill="fg" if strong else "fg2", weight=600 if r["id"].startswith("clever-pq") else None)
            svg.rect(x0, y, sx(v) - x0, bar_h, color_for(r))
            y += row_h
        if ref:
            # 1.0x reference on top of the bars, broken wherever a value label would cross it.
            xr = sx(1)
            keep = []
            for r, v in sp:
                lx = sx(v) + 8
                lw = tw(value_label(r, v), 12, bold=True)
                keep.append(not (lx - 6 <= xr <= lx + lw + 6))
            seg = None
            for i, k in enumerate(keep + [False]):
                top = ytop + i * row_h - (6 if i == 0 else 3.5)
                if k and seg is None:
                    seg = top
                elif not k and seg is not None:
                    svg.line(xr, seg, xr, ytop + i * row_h - 3.5 if i < len(sp) else y_end + 2,
                             stroke="fg2", dash="5 4", width=1.5)
                    seg = None
        yy = ytop
        for r, v in sp:
            hero = r["id"].startswith("clever-pq")
            svg.text(sx(v) + 8, yy + bar_h / 2 + 4, value_label(r, v), fs=12,
                     fill="fg" if hero else "fg2", weight=600 if hero else None, halo=True)
            yy += row_h
        if ref:
            svg.text(sx(1), y_end + 29, "1.0× (OpenSSL)", fs=11, fill="fg2", anchor="middle", weight=600)
            y = y_end + 62
        else:
            y = y_end + 48

    drift = anchor_drift(unh)
    lo, hi = min(drift), max(drift)
    notes = [
        "Speed = OpenSSL 1-thread median ÷ library median (the multi-thread panel too). Hedged signing, 32-byte message, pooled",
        "medians of 3 interleaved rounds. No-self-checks rows are benchmark-only builds for a like-for-like comparison with unhardened",
        "libraries; they come from a separate interleaved run on the same machine, where the hardened builds re-measured "
        + (f"within {max(abs(lo), abs(hi)):.1f}%." if max(abs(lo), abs(hi)) < 1 else f"{lo:.0f}–{hi:.0f}% slower (conservative)."),
        "† SPHINCS+ round 3.1 code: same cost structure as FIPS 205, not byte-compatible.",
    ]
    if any(r["id"] == "conduition-multithread" and r["threads"] > 8 for r in cmp["rows"]):
        notes.append(f"conduition multithread spawns its own threads with no limit (up to {cmp['logical_cpus']} logical CPUs).")
    y -= 14
    for n in notes:
        svg.text(PAD, y, n, fs=11, fill="fg3")
        y += 16
    y += 4
    svg.text(PAD, y, "Full tables and raw samples: BENCHMARKS.md · interactive charts: cleverlang.org/pq", fs=11, fill="fg3")
    return svg.render(y + 22)


# --------------------------------------------------------------------------- chart 4: ML-KEM / ML-DSA

def chart_mlkem_mldsa(D, theme):
    title = "ML-KEM and ML-DSA: clever-pq speedup vs OpenSSL, liboqs, RustCrypto and libcrux"
    svg = Svg(title, theme)
    header(svg, title, "Per parameter set: geomean of competitor ÷ clever-pq median over its 3 operations · longer bar = faster · 1.0× = same speed")

    panels = [("Apple M5 Max", D["nat_m5"]), ("AMD EPYC 9B45 (Zen 5)", D["nat_zen5"])]
    data = [native_set_geomeans(rows) for _, rows in panels]
    vmax_raw = max(v for g, _ in data for d in g.values() for v in d.values())
    step = nice_step(vmax_raw, 4)
    vmax = math.ceil(vmax_raw / step) * step
    gap = 32
    pw = (W - 2 * PAD - gap) / 2
    libs_all = [l for g, _ in data for d in g.values() for l in d]
    lab_w = max(tw(l, 12) for l in libs_all)
    row_h, bar_h = 19, 13

    end_y = 0
    for pi, ((pname, _), (g, lat)) in enumerate(zip(panels, data)):
        px = PAD + pi * (pw + gap)
        x0 = px + lab_w + 10
        x1 = px + pw - 46
        sx = lambda v: x0 + (x1 - x0) * v / vmax
        y = 98
        svg.text(px, y, pname, fs=13, weight=600)
        y += 12
        ytop = y
        layout = []
        segs = []
        for alg, libs in g.items():
            y += 22
            layout.append(("g", y, alg))
            y += 8
            seg_top = y
            for lib, v in libs.items():
                layout.append(("r", y, (lib, v)))
                y += row_h
            segs.append((seg_top - 3, y - row_h + bar_h + 3))
        ybot = y + 2
        ticks = []
        t = 0.0
        while t <= vmax + 1e-9:
            ticks.append(t)
            t += step
        for a_, b_ in segs:  # grid only behind bar rows, never through the group headings
            for t in ticks:
                svg.line(sx(t), a_, sx(t), b_, stroke="grid", dash="2 4")
            svg.line(sx(1), a_, sx(1), b_, stroke="grid2", dash=None)
        for t in ticks:
            svg.text(sx(t), ybot + 16, f"{t:g}×", fs=11, fill="fg3", anchor="middle")
        for kind, yy, p in layout:
            if kind == "g":
                svg.text(px, yy, p, fs=12, weight=600)
                ops = lat[p]
                s = "clever-pq " + " / ".join(f"{v:.1f}" for _, v in ops) + " µs"
                svg.text(px + pw, yy, s, fs=11, fill="fg3", anchor="end")
            else:
                lib, v = p
                svg.text(x0 - 10, yy + bar_h / 2 + 4, lib, fs=12, fill="fg2", anchor="end")
                svg.rect(x0, yy, sx(v) - x0, bar_h, "clever")
                svg.text(sx(v) + 6, yy + bar_h / 2 + 4, fmt_x(v), fs=11, weight=600)
        end_y = max(end_y, ybot + 16)
    y = end_y + 30
    svg.text(PAD, y, "clever-pq latency per set: KeyGen / Encaps / Decaps (ML-KEM), KeyGen / Sign / Verify (ML-DSA). libcrux is ML-KEM only.", fs=11, fill="fg3")
    y += 17
    svg.text(PAD, y, "15 paired rounds, -O3 native builds. Per-operation tables: BENCHMARKS.md · cleverlang.org/pq", fs=11, fill="fg3")
    return svg.render(y + 22)


# --------------------------------------------------------------------------- markdown

def md_tables(D, S):
    o = []
    p = o.append

    p("## OVERVIEW")
    p("| Suite | Hardware | Compared against | Geomean speedup |")
    p("|---|---|---|---:|")
    for k, hw in [("slh_m5", "Apple M5 Max"), ("slh_zen5", "AMD EPYC 9B45 (Zen 5)"),
                  ("slh_wasm_direct", "WebAssembly (direct emitter)"), ("slh_wasm_llvm", "WebAssembly (LLVM SIMD128)")]:
        s = S[k]
        p(f"| SLH-DSA, 12 sets | {hw} | fastslhdsa 0.1.0 ({s['wins']}/{s['n']} ops faster, {s['min']:.2f}–{s['max']:.2f}×) | **{s['geomean']:.2f}×** |")
    for k, hw in [("pq_m5", "Apple M5 Max"), ("pq_zen5", "AMD EPYC 9B45 (Zen 5)")]:
        for lib, (g, n) in S[k].items():
            suite = "ML-KEM" if n == 6 else "ML-KEM + ML-DSA"
            p(f"| {suite} | {hw} | {lib} ({n} ops) | **{g:.2f}×** |")
    p(f"\nzen5 std link order geomean {S['slh_zen5_std']['geomean']:.3f} wins {S['slh_zen5_std']['wins']}")

    for key, ukey, name in [("cmp_zen5", "zen5", "ZEN5"), ("cmp_m5", "m5", "M5")]:
        cmp, unh = D[key], D["unh"]["platforms"][ukey]
        panels = speed_panels(cmp, unh)
        mt = panels[1][2]
        p(f"\n## SPEED {name} (competitors={len(competitors(cmp))}) drift={anchor_drift(unh)}")
        p("OpenSSL 1T baselines: " + " · ".join(f"{t}: {fmt_time_ms(b['median_ms'])}" for t, _, _, b, _ in panels))
        cells: dict[str, dict] = {}
        order = []
        for pi, (_, sc, th, base, sp) in enumerate(panels):
            for r, v in sp:
                if r["id"] not in cells:
                    cells[r["id"]] = {"r": r}
                    order.append(r["id"])
                cells[r["id"]][pi] = (r, v)
        def sk(i):
            e = cells[i]
            return (0, -e[0][1]) if 0 in e else (1, -e[1][1])
        order.sort(key=sk)
        def cell(e, pi):
            if pi not in e:
                return "—"
            r, v = e[pi]
            c = f"{fmt_speed(v)} · {fmt_time_ms(r['median_ms'])}"
            return f"**{c}**" if r["id"].startswith("clever-pq") else c
        p(f"| Library | Fault-hardened | Sign 1T | Sign {mt}T (vs OpenSSL 1T) | Verify 1T | KeyGen 1T |")
        p("|---|:-:|---:|---:|---:|---:|")
        for i in order:
            e = cells[i]; r = e["r"]
            n = label_for(dict(r, scenario="sign"))
            if is_bench_only(r):
                n += " (benchmark-only)"
            if i.startswith("clever-pq"):
                n = f"**{n}**"
            p(f"| {n} | {'✓' if r['hardened'] else ''} | {cell(e, 0)} | {cell(e, 1)} | {cell(e, 2)} | {cell(e, 3)} |")

    def slh12(rows, title):
        p(f"\n## SLH12 {title}")
        p("| Parameter set | KeyGen | Sign | Verify |")
        p("|---|---:|---:|---:|")
        idx = {(r["set"], r["op"]): r for r in rows}
        for s in SLH_SETS:
            cells = []
            for op in OPS:
                r = idx[(s, op)]
                cells.append(f"{fmt_us(r['clever_us'])} vs {fmt_us(r['fast_us'])} (**{r['ratio']:.2f}×**)")
            p(f"| SLH-DSA-{s} | " + " | ".join(cells) + " |")

    slh12(D["m5"], "M5")
    slh12(D["zen5_rev"], "ZEN5 reversed")
    slh12(D["zen5_std"], "ZEN5 std")

    p("\n## SLH12 WASM")
    p("| Parameter set | KeyGen (direct / LLVM / fastslhdsa) | Sign | Verify |")
    p("|---|---:|---:|---:|")
    idx = {(r["set"], r["op"]): r for r in D["wasm_slh"]}
    for s in SLH_SETS:
        cells = []
        for op in OPS:
            r = idx[(s, op)]
            cells.append(f"{fmt_us(r['direct_us'])} / {fmt_us(r['llvm_us'])} / {fmt_us(r['fast_us'])} "
                         f"(**{r['r_direct']:.2f}×** / {r['r_llvm']:.2f}×)")
        p(f"| SLH-DSA-{s} | " + " | ".join(cells) + " |")
    dfast = sum(r["direct_us"] < r["llvm_us"] for r in D["wasm_slh"])
    p(f"\ndirect faster than llvm: {dfast}/36; slower: " + ", ".join(f"{r['set']} {r['op']}" for r in D["wasm_slh"] if r["direct_us"] >= r["llvm_us"]))

    par, conf = D["par"], D["par_confirm"]
    cnt = {c: sum(r["cls"] == c for r in par) for c in "WPL"}
    fav = sum(r["ratio"] > 1 for r in par)
    p(f"\n## PARALLEL W/P/L {cnt} favorable medians {fav}/144; P rows: " + ", ".join(f"{r['set']} T{r['T']} L{r['L']}" for r in par if r["cls"] == "P"))
    p("| Parameter set | Threads | clever-pq | fastslhdsa | Ratio | 95% CI |")
    p("|---|---:|---:|---:|---:|---|")
    for r in conf:
        p(f"| {r['set']} | {r['T']} | {r['clever_median_ms']:.3f} ms | {r['fast_median_ms']:.3f} ms | {r['ratio']:.3f}× | {r['ci_low']:.3f}–{r['ci_high']:.3f} |")
    p("\n## PARALLEL FULL L=2")
    p("| Parameter set | 1T | 4T | 8T | 16T |")
    p("|---|---:|---:|---:|---:|")
    pidx = {(r["set"], r["T"], r["L"]): r for r in par}
    for s in dict.fromkeys(r["set"] for r in par):
        cells = []
        for T in (1, 4, 8, 16):
            r = pidx[(s, T, 2)]
            c = f"{r['clever_median_ms']:.3f} vs {r['fast_median_ms']:.3f} ms ({r['ratio']:.2f}×)"
            cells.append(f"**{c}**" if r["cls"] == "W" else c + ", tie")
        p(f"| {s} | " + " | ".join(cells) + " |")

    for key, name in [("nat_m5", "M5"), ("nat_zen5", "ZEN5")]:
        rows = D[key]
        for fam in ("ML-KEM", "ML-DSA"):
            fr = [r for r in rows if r["alg"].startswith(fam)]
            libs = list(fr[0]["libs"].keys())
            p(f"\n## {fam} {name}")
            p("| Operation | clever-pq | " + " | ".join(libs) + " |")
            p("|---|---:|" + "---:|" * len(libs))
            for r in fr:
                cs = []
                for l in libs:
                    x = r["ratio"][l]
                    cs.append(f"{r['libs'][l]:.2f} ({'**' + f'{x:.2f}×' + '**' if x >= 1 else f'{x:.2f}×'})")
                p(f"| {r['alg']} {r['op']} | **{r['clever_us']:.2f}** | " + " | ".join(cs) + " |")

    p("\n## WASM PQ")
    p("| Operation | Wasm direct | Wasm LLVM SIMD128 |")
    p("|---|---:|---:|")
    for r in D["wasm_pq"]:
        p(f"| {r['alg']} {r['op']} | {r['direct_us']:.1f} µs | {r['llvm_us']:.1f} µs |")
    llvm_wins = sum(r["llvm_us"] < r["direct_us"] for r in D["wasm_pq"])
    p(f"llvm faster on {llvm_wins}/15; geomean direct/llvm {geomean(r['r_dl'] for r in D['wasm_pq']):.2f}")
    return "\n".join(o)


# --------------------------------------------------------------------------- main

# Figures quoted in README.md / BENCHMARKS.md, asserted on every run against the unrounded JSON medians:
# (panel, row id) -> (OpenSSL 1-thread median ms, row median ms, label drawn at the end of the bar).
# Panels: 0 Sign 1T, 1 Sign multi-thread (vs OpenSSL 1T), 2 Verify 1T, 3 KeyGen 1T.
EXPECT_ZEN5 = {
    (0, "clever-pq-signer-no-self-checks"): (111.8518, 11.5791, "9.66× · 11.58 ms"),
    (1, "clever-pq-signer-no-self-checks"): (111.8518, 2.553, "43.8× · 2.55 ms"),
    (2, "clever-pq"): (0.1129, 0.0271, "4.17× · 27.1 µs"),
    (3, "clever-pq"): (14.5511, 2.0173, "7.21× · 2.02 ms"),
    (0, "clever-pq-signer"): (111.8518, 23.1799, "4.83× · 23.18 ms"),
    (1, "clever-pq-signer"): (111.8518, 5.1008, "21.9× · 5.10 ms"),
}
EXPECT_M5 = {
    (0, "clever-pq-signer-no-self-checks"): (58.4454, 23.2395, "2.51× · 23.24 ms"),
    (1, "clever-pq-signer-no-self-checks"): (58.4454, 1.6162, "36.2× · 1.62 ms"),
    (2, "clever-pq"): (0.0591, 0.0321, "1.84× · 32.1 µs"),
    (3, "clever-pq"): (7.6163, 3.9555, "1.93× · 3.96 ms"),
    (0, "clever-pq-signer"): (58.4454, 44.4847, "1.31× · 44.48 ms"),
    (1, "clever-pq-signer"): (58.4454, 3.0907, "18.9× · 3.09 ms"),
}


def main():
    D = load_all()
    S = overview(D)
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.svg"):  # drop charts that are no longer generated
        old.unlink()
    for theme in ("dark", "light"):
        (OUT / f"geomean-overview-{theme}.svg").write_text(chart_overview(S, theme))
        (OUT / f"slhdsa-speed-zen5-{theme}.svg").write_text(chart_speed(
            D["cmp_zen5"], D["unh"]["platforms"]["zen5"], "AMD EPYC 9B45 (Zen 5)", theme, EXPECT_ZEN5))
        (OUT / f"slhdsa-speed-m5-{theme}.svg").write_text(chart_speed(
            D["cmp_m5"], D["unh"]["platforms"]["m5"], "Apple M5 Max", theme, EXPECT_M5))
        (OUT / f"mlkem-mldsa-{theme}.svg").write_text(chart_mlkem_mldsa(D, theme))

    print("SLH-DSA vs fastslhdsa (geomean over 36 ops; Sign vs prevalidated 1T signer):")
    for k in ("slh_m5", "slh_zen5", "slh_zen5_std", "slh_wasm_direct", "slh_wasm_llvm"):
        s = S[k]
        print(f"  {k:16s} geomean {s['geomean']:.3f}x  range {s['min']:.2f}-{s['max']:.2f}x  faster on {s['wins']}/{s['n']}")
    for k in ("pq_m5", "pq_zen5"):
        print(f"ML-KEM + ML-DSA {k}:")
        for lib, (g, n) in S[k].items():
            print(f"  {lib:16s} geomean {g:.3f}x over {n} ops")
    print(f"wrote {len(list(OUT.glob('*.svg')))} SVGs to {OUT.relative_to(ROOT)}/")
    if "--md" in sys.argv:
        print()
        print(md_tables(D, S))


if __name__ == "__main__":
    main()
