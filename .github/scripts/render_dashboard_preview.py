#!/usr/bin/env python3
"""
Render a schematic 16:9 preview of a dashboard from its widget grid (fallback when a
contribution has no screenshot.png). Pure layout, no data – nothing tenant-specific can leak.

CLI:
  python render_dashboard_preview.py dashboards/<slug>                 # writes dashboards/<slug>/preview.png
  python render_dashboard_preview.py dashboards/<slug> --out x.png
  python render_dashboard_preview.py --missing-only                    # all folders without screenshot (CI)
  python render_dashboard_preview.py --all                             # regenerate every preview
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dashboardlib import DashboardContribution, Widget, contribution_folders, load_contribution  # noqa: E402

W, H = 1600, 900
BASE = (30, 30, 30)        # #1e1e1e
CARD = (36, 36, 36)        # #242424
LINE = (58, 58, 58)        # #3a3a3a
TEXT = (255, 255, 255)
MUTED = (169, 169, 169)
DIM = (124, 124, 124)
GRADIENT = [(108, 88, 141), (162, 183, 159), (216, 163, 115), (224, 131, 92)]  # violet, sage, sand, terracotta

VIZ_COLOR = {
    "single-value": GRADIENT[3],
    "time-chart": GRADIENT[0],
    "bar-chart": GRADIENT[0],
    "table-view": GRADIENT[1],
    "pie-chart": GRADIENT[2],
    "world-map": GRADIENT[2],
    "gauge": GRADIENT[3],
    "heat-map": GRADIENT[2],
    "note": DIM,
}


def _font(size: int, bold: bool = False):
    for name in (["DejaVuSans-Bold.ttf", "Arial Bold.ttf"] if bold else ["DejaVuSans.ttf", "Arial.ttf"]):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def _gradient_bar(img: Image.Image, box: tuple[int, int, int, int]) -> None:
    x0, y0, x1, y1 = box
    px = img.load()
    n = len(GRADIENT) - 1
    for x in range(x0, x1):
        t = (x - x0) / max(1, x1 - x0 - 1) * n
        i = min(int(t), n - 1)
        c = _lerp(GRADIENT[i], GRADIENT[i + 1], t - i)
        for y in range(y0, y1):
            px[x, y] = c


def _blobs(img: Image.Image) -> None:
    layer = Image.new("RGB", img.size, BASE)
    d = ImageDraw.Draw(layer)
    d.ellipse((W * 0.55, -H * 0.35, W * 1.15, H * 0.45), fill=_lerp(BASE, GRADIENT[0], 0.55))
    d.ellipse((-W * 0.2, H * 0.6, W * 0.35, H * 1.3), fill=_lerp(BASE, GRADIENT[3], 0.35))
    layer = layer.filter(ImageFilter.GaussianBlur(140))
    img.paste(Image.blend(img, layer, 0.5))


def _fit(draw: ImageDraw.ImageDraw, text: str, font, max_w: int) -> str:
    if draw.textlength(text, font=font) <= max_w:
        return text
    while text and draw.textlength(text + "…", font=font) > max_w:
        text = text[:-1]
    return text.rstrip() + "…"


def _glyph(draw: ImageDraw.ImageDraw, w: Widget, box: tuple[int, int, int, int], color) -> None:
    """A tiny iconic stand-in for the widget's visualization."""
    x0, y0, x1, y1 = box
    iw, ih = x1 - x0, y1 - y0
    if iw < 40 or ih < 10:
        return
    viz = w.visualization or w.type
    faint = _lerp(CARD, color, 0.55)
    if viz == "single-value":
        fs = max(12, min(ih, 64))
        f = _font(fs, bold=True)
        draw.text((x0, y0 + max(0, (ih - fs) // 2)), "1 234", font=f, fill=color)
    elif viz in ("time-chart", "bar-chart", "heat-map"):
        n = max(6, iw // 28)
        bw = iw / n
        heights = [0.3, 0.5, 0.42, 0.7, 0.55, 0.85, 0.6, 0.75, 0.5, 0.9, 0.65, 0.8, 0.45, 0.7, 0.6]
        for i in range(n):
            hh = heights[i % len(heights)] * ih
            draw.rectangle((x0 + i * bw + 2, y1 - hh, x0 + (i + 1) * bw - 2, y1), fill=faint if i % 3 else color)
    elif viz == "pie-chart":
        r = min(iw, ih) // 2
        cx, cy = x0 + r, y0 + ih // 2
        draw.pieslice((cx - r, cy - r, cx + r, cy + r), 0, 200, fill=color)
        draw.pieslice((cx - r, cy - r, cx + r, cy + r), 200, 300, fill=faint)
        draw.pieslice((cx - r, cy - r, cx + r, cy + r), 300, 360, fill=LINE)
    elif viz == "gauge":
        r = min(iw, ih)
        cx, cy = x0 + iw // 2, y1
        draw.arc((cx - r, cy - r, cx + r, cy + r), 180, 360, fill=LINE, width=max(4, r // 8))
        draw.arc((cx - r, cy - r, cx + r, cy + r), 180, 300, fill=color, width=max(4, r // 8))
    elif viz == "world-map":
        for i in range(12):
            cx = x0 + (i * 37 + 11) % iw
            cy = y0 + (i * 53 + 7) % ih
            draw.ellipse((cx - 3, cy - 3, cx + 3, cy + 3), fill=color if i % 2 else faint)
    elif viz == "note":
        rows = max(1, min(6, ih // 14))
        for i in range(rows):
            yy = y0 + i * 14
            draw.rounded_rectangle((x0, yy, x0 + iw * (0.95 if i % 2 == 0 else 0.7), yy + 6), 3, fill=LINE)
    else:  # table-view and anything list-like
        rows = max(2, min(8, ih // 16))
        for i in range(rows):
            yy = y0 + i * 16
            draw.rounded_rectangle((x0, yy, x1, yy + 10), 3, fill=color if i == 0 else LINE)
            if i:
                draw.rounded_rectangle((x0 + iw * 0.45, yy, x0 + iw * 0.6, yy + 10), 3, fill=faint)


def render(c: DashboardContribution, out: Path) -> Path:
    img = Image.new("RGB", (W, H), BASE)
    _blobs(img)
    draw = ImageDraw.Draw(img)

    # dot grid
    for y in range(0, H, 24):
        for x in range(0, W, 24):
            draw.point((x, y), fill=_lerp(BASE, TEXT, 0.06))

    margin, top = 48, 56
    f_title, f_meta, f_w, f_sec = _font(30, True), _font(16), _font(14), _font(15, True)
    title = _fit(draw, c.meta.get("name") or c.dashboard.get("name") or c.slug, f_title, W - 2 * margin - 260)
    draw.text((margin, 24), title, font=f_title, fill=TEXT)
    nq = len(c.query_widgets)
    meta = f"{nq} queries · {len(c.sections) or 1} sections · schematic preview"
    draw.text((W - margin - draw.textlength(meta, font=f_meta), 36), meta, font=f_meta, fill=MUTED)
    _gradient_bar(img, (margin, 70, W - margin, 73))

    # layout: sections stacked, each its own 12-col grid; row height scaled to fit
    sections = c.sections or [{"id": "_all", "title": "", "widgetIds": [w.id for w in c.widgets]}]
    by_id = {w.id: w for w in c.widgets}
    blocks = []
    for s in sections:
        ws = [by_id[i] for i in s["widgetIds"] if i in by_id]
        if not ws:
            continue
        rows = max(w.y + max(1, w.height) for w in ws)
        blocks.append((s, ws, rows))
    total_rows = sum(r for _, _, r in blocks) or 1
    header_h = 26 if c.sections else 0
    avail = H - 90 - 56 - header_h * len(blocks)
    row_h = max(10, min(44, avail / total_rows))
    col_w = (W - 2 * margin) / 12
    gap = 6

    y = 90
    for s, ws, rows in blocks:
        if header_h:
            draw.text((margin, y + 2), _fit(draw, str(s["title"]), f_sec, W - 2 * margin), font=f_sec, fill=MUTED)
            y += header_h
        for w in ws:
            x0 = margin + w.x * col_w + gap / 2
            x1 = margin + (w.x + w.width) * col_w - gap / 2
            y0 = y + w.y * row_h + gap / 2
            y1 = y + (w.y + max(1, w.height)) * row_h - gap / 2
            color = VIZ_COLOR.get(w.visualization or w.type, GRADIENT[1])
            draw.rounded_rectangle((x0, y0, x1, y1), 8, fill=CARD, outline=LINE)
            draw.rounded_rectangle((x0, y0, x0 + 4, y1), 2, fill=color)
            inner_h = y1 - y0
            if inner_h >= 24:
                draw.text((x0 + 14, y0 + 6), _fit(draw, w.title or w.id, f_w, x1 - x0 - 28), font=f_w, fill=TEXT)
            if inner_h >= 40:
                _glyph(draw, w, (int(x0 + 14), int(y0 + 28), int(x1 - 14), int(y1 - 8)), color)
        y += rows * row_h + 10

    # footer
    f_foot = _font(14)
    draw.text((margin, H - 34), "byteray.com/cql-hub · layout generated from dashboard.yaml", font=f_foot, fill=DIM)

    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out, "PNG", optimize=True)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folders", nargs="*", help="dashboards/<slug> folders")
    p.add_argument("--out", help="output file (single folder only)")
    p.add_argument("--missing-only", action="store_true", help="all folders without screenshot and without preview")
    p.add_argument("--all", action="store_true", help="(re)generate preview.png for every folder without screenshot")
    a = p.parse_args()

    if a.folders:
        folders = [Path(f) for f in a.folders]
    else:
        folders = contribution_folders(Path("dashboards"))
    written = []
    for f in folders:
        c = load_contribution(f)
        if c.errors:
            print(f"✗ {f}: {c.errors[0]} (skipped)")
            continue
        if a.missing_only and (c.screenshot or c.preview):
            continue
        if a.all and c.screenshot:
            continue
        out = Path(a.out) if (a.out and len(folders) == 1) else f / "preview.png"
        render(c, out)
        written.append(out)
        print(f"✓ {out}")
    print(f"{len(written)} preview(s) written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
