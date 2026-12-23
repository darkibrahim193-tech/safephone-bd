#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""SafePhone BD official S-Monogram icon generator.

Original geometric S: angular diagonal-spine monogram, silver body with one
blood-red terminal segment separated by a diagonal cut, on matte black.
Brand tokens match Phase 60 design system (--p60-bg / --p60-accent / --p60-text).
Regenerates every icon asset (Android, PWA, favicon, Play, master) from the
single geometry below so all platforms stay identical. Requires Pillow.
"""
import json, math, os
from PIL import Image, ImageDraw

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BG = (11, 12, 13)        # #0B0C0D matte black (--p60-bg)
SILVER = (236, 238, 237) # #ECEEED (--p60-text)
RED = (179, 13, 40)      # #B30D28 blood red (--p60-accent)
T = 112.0                # stroke thickness in 1024 master space
# Silver spine centerline (top terminal is the red segment, see RED_POLY).
SPINE = [(544, 296), (448, 296), (392, 428), (632, 596), (576, 728), (356, 728)]
RED_POLY = [(596, 240), (668, 240), (668, 352), (540, 352)]

def _unit(a, b):
    dx, dy = b[0] - a[0], b[1] - a[1]
    n = math.hypot(dx, dy)
    return dx / n, dy / n

def stroke_polygon(pts, t, angled_start=False):
    """Filled polygon for a polyline stroke with miter/bevel joins."""
    half = t / 2
    dirs = [_unit(pts[i], pts[i + 1]) for i in range(len(pts) - 1)]
    normals = [(-dy, dx) for dx, dy in dirs]
    def side(sign):
        out = []
        for i, p in enumerate(pts):
            if i == 0:
                nx, ny = normals[0]
                q = (p[0] + sign * nx * half, p[1] + sign * ny * half)
                if angled_start:  # diagonal cut parallel to red segment edge
                    q = (q[0] - sign * dirs[0][0] * t / 4,
                         q[1] - sign * dirs[0][1] * t / 4)
                out.append(q)
            elif i == len(pts) - 1:
                nx, ny = normals[-1]
                out.append((p[0] + sign * nx * half, p[1] + sign * ny * half))
            else:
                # miter: intersect the two offset lines
                n1, n2 = normals[i - 1], normals[i]
                d1, d2 = dirs[i - 1], dirs[i]
                a = (p[0] + sign * n1[0] * half, p[1] + sign * n1[1] * half)
                b = (p[0] + sign * n2[0] * half, p[1] + sign * n2[1] * half)
                den = d1[0] * d2[1] - d1[1] * d2[0]
                if abs(den) < 1e-9:
                    out.append(b); continue
                s = ((b[0] - a[0]) * d2[1] - (b[1] - a[1]) * d2[0]) / den
                m = (a[0] + s * d1[0], a[1] + s * d1[1])
                if math.hypot(m[0] - p[0], m[1] - p[1]) > 2.2 * half:
                    out.extend([a, b])  # bevel
                else:
                    out.append(m)
        return out
    return side(1) + side(-1)[::-1]

SILVER_POLY = stroke_polygon(SPINE, T, angled_start=True)
_all = SILVER_POLY + RED_POLY
DX = 512 - (min(p[0] for p in _all) + max(p[0] for p in _all)) / 2  # optical centering
SILVER_POLY = [(x + DX, y) for x, y in SILVER_POLY]
RED_POLY = [(x + DX, y) for x, y in RED_POLY]
BOUNDS = (min(p[0] for p in SILVER_POLY + RED_POLY), min(p[1] for p in SILVER_POLY + RED_POLY),
          max(p[0] for p in SILVER_POLY + RED_POLY), max(p[1] for p in SILVER_POLY + RED_POLY))
GLYPH_H = BOUNDS[3] - BOUNDS[1]

def transform(poly, size, scale, t_scale=1.0):
    """Master 1024 space -> target canvas, glyph scaled about center.
    t_scale thickens stroke for tiny sizes by scaling about spine approx:
    implemented as extra uniform scale of polygon about its centroid axis."""
    s = size / 1024 * scale
    return [(size / 2 + (x - 512) * s, size / 2 + (y - 512) * s) for x, y in poly]

def render(size, scale=1.08, bg=True, circle=False, mono=False, favicon=False):
    ss = 8 if size <= 64 else 4
    S = size * ss
    if favicon:
        scale, thick = 1.30, 1.18
    else:
        thick = 1.0
    # thickness variant: re-stroke with thicker T then same transform
    if thick != 1.0:
        sp = stroke_polygon(SPINE, T * thick, angled_start=True)
        sp = [(x + DX, y) for x, y in sp]
        rp = [(x + DX, y) for x, y in RED_POLY]
    else:
        sp, rp = SILVER_POLY, RED_POLY
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    if bg:
        if circle:
            d.ellipse([0, 0, S - 1, S - 1], fill=BG + (255,))
        else:
            d.rectangle([0, 0, S, S], fill=BG + (255,))
    d.polygon(transform(sp, S, scale), fill=(SILVER if not mono else (255, 255, 255)) + (255,))
    d.polygon(transform(rp, S, scale), fill=(RED if not mono else (255, 255, 255)) + (255,))
    im = im.resize((size, size), Image.LANCZOS)
    return im

def save(im, path, flatten=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if flatten:
        base = Image.new("RGB", im.size, BG)
        base.paste(im, (0, 0), im)
        base.save(path, "PNG", optimize=True)
    else:
        im.save(path, "PNG", optimize=True)
    return path

def path_d(poly, size, scale):
    pts = transform(poly, size, scale)
    return "M" + " L".join(f"{x:.2f},{y:.2f}" for x, y in pts) + " Z"

def main():
    made = []
    brand = os.path.join(ROOT, "assets", "branding")
    # Master SVG (1024) + PNG + Play Store
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <title>SafePhone BD — S Monogram</title>
  <rect width="1024" height="1024" fill="#0B0C0D"/>
  <path fill="#ECEEED" d="{path_d(SILVER_POLY, 1024, 1.08)}"/>
  <path fill="#B30D28" d="{path_d(RED_POLY, 1024, 1.08)}"/>
</svg>
'''
    with open(os.path.join(brand, "safephone-icon-master.svg"), "w") as f:
        f.write(svg)
    made.append(save(render(1024), os.path.join(brand, "safephone-icon-master-1024.png"), flatten=True))
    made.append(save(render(512), os.path.join(brand, "play-store-icon-512.png"), flatten=True))
    # Web / PWA / favicon
    icons = os.path.join(ROOT, "web", "public", "icons")
    made.append(save(render(192), os.path.join(icons, "icon-192.png"), flatten=True))
    made.append(save(render(512), os.path.join(icons, "icon-512.png"), flatten=True))
    made.append(save(render(512, scale=1.0), os.path.join(icons, "icon-maskable-512.png"), flatten=True))
    made.append(save(render(180), os.path.join(icons, "apple-touch-icon.png"), flatten=True))
    made.append(save(render(16, favicon=True), os.path.join(icons, "favicon-16.png"), flatten=True))
    made.append(save(render(32, favicon=True), os.path.join(icons, "favicon-32.png"), flatten=True))
    ico_base = render(48, favicon=True).convert("RGBA")
    ico_path = os.path.join(icons, "favicon.ico")
    ico_base.save(ico_path, "ICO", sizes=[(16, 16), (32, 32), (48, 48)])
    made.append(ico_path)
    # Android legacy mipmaps
    for dpi, px in [("mdpi", 48), ("hdpi", 72), ("xhdpi", 96), ("xxhdpi", 144), ("xxxhdpi", 192)]:
        d = os.path.join(ROOT, "app", "src", "main", "res", f"mipmap-{dpi}")
        made.append(save(render(px, scale=1.14), os.path.join(d, "ic_launcher.png"), flatten=True))
        made.append(save(render(px, scale=1.02, circle=True), os.path.join(d, "ic_launcher_round.png")))
    # Android adaptive foreground + monochrome vectors (108 viewport).
    # Glyph height 56dp: inside the 72dp visible mask area and clear of the
    # 66dp safe-zone circle at every glyph corner (verified in icon sheet).
    scale108 = (56 / 108) * (1024 / GLYPH_H)
    for name, mono in [("ic_launcher_foreground", False), ("ic_launcher_monochrome", True)]:
        silver = "#FFFFFF" if mono else "#ECEEED"
        red = "#FFFFFF" if mono else "#B30D28"
        xml = f'''<?xml version="1.0" encoding="utf-8"?>
<!-- SafePhone BD S-Monogram adaptive {'monochrome' if mono else 'foreground'}.
     Generated by assets/branding/generate_icons.py — do not hand-edit paths. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp" android:height="108dp"
    android:viewportWidth="108" android:viewportHeight="108">
    <path android:fillColor="{silver}" android:pathData="{path_d(SILVER_POLY, 108, scale108)}"/>
    <path android:fillColor="{red}" android:pathData="{path_d(RED_POLY, 108, scale108)}"/>
</vector>
'''
        p = os.path.join(ROOT, "app", "src", "main", "res", "drawable", name + ".xml")
        with open(p, "w") as f:
            f.write(xml)
        made.append(p)
    # Legacy vector fallback drawable (48 viewport, full-bleed)
    scale48 = (30 / 48) * (1024 / GLYPH_H)
    xml = f'''<?xml version="1.0" encoding="utf-8"?>
<!-- SafePhone BD S-Monogram legacy launcher vector.
     Generated by assets/branding/generate_icons.py — do not hand-edit paths. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="48dp" android:height="48dp"
    android:viewportWidth="48" android:viewportHeight="48">
    <path android:fillColor="#0B0C0D" android:pathData="M0,0h48v48h-48z"/>
    <path android:fillColor="#ECEEED" android:pathData="{path_d(SILVER_POLY, 48, scale48)}"/>
    <path android:fillColor="#B30D28" android:pathData="{path_d(RED_POLY, 48, scale48)}"/>
</vector>
'''
    p = os.path.join(ROOT, "app", "src", "main", "res", "drawable", "ic_launcher.xml")
    with open(p, "w") as f:
        f.write(xml)
    made.append(p)
    print(json.dumps({"bounds": BOUNDS, "glyph_h": GLYPH_H, "dx": DX,
                      "files": [os.path.relpath(m, ROOT) for m in made]}, indent=1))

if __name__ == "__main__":
    main()
