"""Deploy the write-ups site to Cloudflare Pages from a filtered staging folder.

The write-up pages inline their screenshots, so the only files the browser
asks for are index.html, the sixteen writeups/*.html pages and the handful
of assets index.html points at. This copies those into .deploy/ and hands
that to wrangler, keeping the 14 MB of source screenshots, challenge files
and work/ out of the upload.

Usage: python scripts/deploy_pages.py
"""

import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STAGE = os.path.join(ROOT, ".deploy")
PROJECT = "asean-starquest-2026-writeups"
WRANGLER_CANDIDATES = [
    os.path.join(os.path.dirname(ROOT), "portfolio", "node_modules", ".bin", "wrangler.cmd"),
    os.path.join(os.path.dirname(ROOT), "portfolio", "node_modules", ".bin", "wrangler"),
]


def main():
    index = os.path.join(ROOT, "index.html")
    if not os.path.exists(index):
        sys.exit("index.html not found")

    if os.path.isdir(STAGE):
        shutil.rmtree(STAGE)
    os.makedirs(os.path.join(STAGE, "assets"))
    os.makedirs(os.path.join(STAGE, "writeups"))

    n = 0
    shutil.copy2(index, os.path.join(STAGE, "index.html"))
    n += 1
    if os.path.exists(os.path.join(ROOT, "404.html")):
        shutil.copy2(os.path.join(ROOT, "404.html"), os.path.join(STAGE, "404.html"))
        n += 1

    for slug in sorted(os.listdir(os.path.join(ROOT, "writeups"))):
        if slug.endswith(".html"):
            shutil.copy2(os.path.join(ROOT, "writeups", slug), os.path.join(STAGE, "writeups", slug))
            n += 1

    html = open(index, encoding="utf-8").read()
    refs = sorted(set(re.findall(r'(?:src|href)="(assets/[A-Za-z0-9._-]+)"', html)))
    for ref in refs:
        src = os.path.join(ROOT, ref)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(STAGE, ref))
            n += 1
        else:
            print("missing referenced asset:", ref)

    print(f"staged {n} files in .deploy")

    wrangler = next((w for w in WRANGLER_CANDIDATES if os.path.exists(w)), None)
    cmd = [wrangler] if wrangler else ["npx", "wrangler"]
    cmd += ["pages", "deploy", STAGE, "--project-name", PROJECT, "--branch", "main"]
    raise SystemExit(subprocess.call(cmd, cwd=ROOT))


if __name__ == "__main__":
    main()
