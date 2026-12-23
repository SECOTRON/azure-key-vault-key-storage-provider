#!/usr/bin/env python3
"""SECOTRON diagrams: one .drawio with two pages (dark, light), two SVG exports.

  python3 scripts/diagrams.py sync   [files]   # rewrite the 'light' page from the 'dark' page
  python3 scripts/diagrams.py export [files]   # sync, then <name>.dark.svg + <name>.light.svg
  python3 scripts/diagrams.py check  [files]   # CI: pages in sync, exports match the manifest

Without files: every docs/diagrams/*.drawio. `make diagrams` runs export, `make diagrams-check`
runs check.

Draw only the 'dark' page, in the www.secotron.eu palette below. 'sync' maps every colour of
that page through PALETTE into the 'light' page, so both pages keep the same layout. 'export'
runs the draw.io CLI per page and embeds Inter (latin, variable weight, OFL, see
scripts/fonts/) so the SVG renders the same inside <img> on any machine, then records the
hashes of the .drawio and both SVGs in scripts/diagrams.sha256. 'check' needs no draw.io: it
fails when a light page is out of sync, when an SVG is missing or hand-edited, or when a
.drawio changed after its last export.

Markdown shows both variants, each hidden in the other colour scheme:
  ![alt](../diagrams/x.light.svg#gh-light-mode-only)
  ![alt](../diagrams/x.dark.svg#gh-dark-mode-only)
GitHub reads the fragments; the docs site strips them and hides img[src*='.dark.'] in light
mode and img[src*='.light.'] in dark mode.
"""
import base64
import hashlib
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIAGRAMS = ROOT / "docs" / "diagrams"
MANIFEST = ROOT / "scripts" / "diagrams.sha256"
FONT = pathlib.Path(os.environ.get("INTER_WOFF2", ROOT / "scripts" / "fonts" / "inter-latin-wght-normal.woff2"))
DRAWIO = os.environ.get("DRAWIO", "drawio")
FALLBACK = "Inter, 'Segoe UI', -apple-system, Helvetica, Arial, sans-serif"

# dark -> light, from www.secotron.eu assets/img/akv-ksp/*.drawio
PALETTE = {
    "#0f1430": "#ffffff",  # canvas card
    "#232a4d": "#d9dee7",  # canvas border
    "#131939": "#f6f8fc",  # group fill
    "#151a35": "#e8eef6",  # group fill (alt), pills, code
    "#2a3157": "#d9dee7",  # group border
    "#1a2047": "#ffffff",  # node fill
    "#323a66": "#cfd6e2",  # node border
    "#1e2044": "#f7efdc",  # gold-soft fill
    "#12284a": "#dcebf7",  # blue-soft fill
    "#13303a": "#dcf5ec",  # mint-soft fill
    "#2a1b33": "#fbe1e1",  # red-soft fill
    "#e4e6eb": "#0b1220",  # text
    "#b0b3c1": "#3a4b61",  # secondary text
    "#8a90a8": "#6b7a90",  # dashed / optional lines
    "#3e92cc": "#30638e",  # accent (blue): local CNG calls
    "#97d8c4": "#2f8f72",  # ok / yes (mint)
    "#ff6b6b": "#d64545",  # no / risk (red)
    "#0a0e27": "#ffffff",  # text on gold / blue / mint
}
# Brand gold #c29532 stays for fills and strokes; as text it becomes #a87f22 on light.
GOLD_TEXT = (("fontColor=#c29532", "fontColor=#a87f22"), ("color:#c29532", "color:#a87f22"))


def pages(xml):
    return {pid: body for body, pid in re.findall(r'(<diagram id="(\w+)"[^>]*>.*?</diagram>)', xml, re.S)}


def light_of(dark):
    light = dark.replace('id="dark" name="dark"', 'id="light" name="light"', 1)
    light = re.sub(r"#[0-9a-fA-F]{6}\b", lambda m: PALETTE.get(m.group(0).lower(), m.group(0)), light)
    for a, b in GOLD_TEXT:
        light = light.replace(a, b)
    return light


def synced(path):
    xml = path.read_text()
    found = pages(xml)
    if "dark" not in found:
        sys.exit(f"{path}: no page with id 'dark'")
    light = light_of(found["dark"])
    if "light" in found:
        return xml.replace(found["light"], light)
    return xml.replace("</mxfile>", light + "</mxfile>")


def sync(path):
    xml = synced(path)
    if xml != path.read_text():
        path.write_text(xml)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def svgs(path):
    return [path.with_suffix(f".{theme}.svg") for theme in ("dark", "light")]


def rel(path):
    return path.resolve().relative_to(ROOT).as_posix()


def read_manifest():
    if not MANIFEST.exists():
        return {}
    return {name: digest for digest, name in (line.split("  ", 1) for line in MANIFEST.read_text().splitlines() if line)}


def write_manifest(entries):
    MANIFEST.write_text("".join(f"{entries[k]}  {k}\n" for k in sorted(entries)))


def export(path):
    sync(path)
    font = base64.b64encode(FONT.read_bytes()).decode()
    face = ("@font-face{font-family:'Inter';font-style:normal;font-weight:100 900;"
            f"src:url(data:font/woff2;base64,{font}) format('woff2');}}")
    for idx, out in enumerate(svgs(path), start=1):
        # --theme light for both pages: the palette is explicit, no adaptive colour inversion.
        subprocess.run([DRAWIO, "-x", "-f", "svg", "-p", str(idx), "--embed-svg-images",
                        "--embed-svg-fonts", "false", "--theme", "light", "-o", str(out), str(path)],
                       check=True, capture_output=True)
        svg = out.read_text()
        svg = re.sub(r"font-family: ?Inter;", f"font-family: {FALLBACK};", svg)
        svg = svg.replace("color-scheme: dark;", "color-scheme: light dark;")
        if "<defs>" in svg:
            svg = svg.replace("<defs>", f"<defs><style>{face}</style>", 1)
        else:
            svg = re.sub(r"(<svg[^>]*>)", rf"\1<defs><style>{face}</style></defs>", svg, count=1)
        out.write_text(svg)
    entries = read_manifest()
    for f in [path, *svgs(path)]:
        entries[rel(f)] = sha(f)
    write_manifest(entries)


def check(files):
    entries, errors = read_manifest(), []
    for path in files:
        if path.read_text() != synced(path):
            errors.append(f"{rel(path)}: the light page is not in sync with the dark page")
        for f in [path, *svgs(path)]:
            if not f.exists():
                errors.append(f"{rel(f)} is missing")
            elif entries.get(rel(f)) != sha(f):
                errors.append(f"{rel(f)} changed since the last export")
    for name in entries:
        if not (ROOT / name).exists():
            errors.append(f"{MANIFEST.name} lists {name}, which no longer exists")
    if errors:
        sys.exit("\n".join(f"error: {e}" for e in errors) + "\nrun: make diagrams (needs draw.io)")
    print(f"{len(files)} diagrams, light pages in sync, exports up to date")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("sync", "export", "check"):
        sys.exit(__doc__)
    files = [pathlib.Path(f) for f in sys.argv[2:]] or sorted(DIAGRAMS.glob("*.drawio"))
    if sys.argv[1] == "check":
        check(files)
        return
    for f in files:
        (sync if sys.argv[1] == "sync" else export)(f)
        print(f"{sys.argv[1]}: {rel(f)}")


if __name__ == "__main__":
    main()
