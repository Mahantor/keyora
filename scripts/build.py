#!/usr/bin/env python3
"""Pack the two Keyora builds from the repo layout.

    python3 scripts/build.py

Outputs into ./dist:
    keyora-firefox-<version>.xpi   (manifest.json first, as Firefox expects)
    keyora-chrome-<version>.zip    (Load unpacked / Chromium package)
    SHA256SUMS.txt

Both archives are re-read and CRC-checked after writing: a build log that says
"created" is not evidence that the archive is sound.
"""

import hashlib
import json
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")

TARGETS = (
    ("firefox", "keyora-firefox", ".xpi"),
    ("chrome", "keyora-chrome", ".zip"),
)


def version_of(tree):
    with open(os.path.join(tree, "manifest.json"), encoding="utf-8") as fh:
        return json.load(fh)["version"]


def files_of(tree):
    out = []
    for base, dirs, names in os.walk(tree):
        dirs.sort()
        for name in sorted(names):
            if name.endswith(".map") or name == ".DS_Store":
                continue
            path = os.path.join(base, name)
            out.append((os.path.relpath(path, tree).replace("\\", "/"), path))
    return out


def pack(tree, out_path):
    files = files_of(tree)
    # manifest first: Firefox reads it before anything else
    files.sort(key=lambda item: (item[0] != "manifest.json", item[0]))
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, path in files:
            zf.write(path, rel)
    with zipfile.ZipFile(out_path) as zf:
        bad = zf.testzip()
        if bad is not None:
            raise SystemExit(f"corrupt entry in {out_path}: {bad}")
        names = zf.namelist()
        if "manifest.json" not in names:
            raise SystemExit(f"{out_path}: manifest.json missing")
    return len(files)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    os.makedirs(DIST, exist_ok=True)
    sums = []
    for folder, prefix, ext in TARGETS:
        tree = os.path.join(ROOT, folder)
        if not os.path.isfile(os.path.join(tree, "manifest.json")):
            raise SystemExit(f"missing tree: {tree}")
        ver = version_of(tree)
        out = os.path.join(DIST, f"{prefix}-{ver}{ext}")
        count = pack(tree, out)
        sums.append(f"{sha256(out)}  {os.path.basename(out)}")
        print(f"built {out} ({count} files, version {ver})")

    with open(os.path.join(DIST, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(sums) + "\n")
    print("checksums written")


if __name__ == "__main__":
    sys.exit(main())
