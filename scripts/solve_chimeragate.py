#!/usr/bin/env python3
"""CHIMERA GATE - ASEAN StarQuest CTF 2026 (steganography / PNG-ZIP trailer polyglot)

chimera-gate.zip ships one file: badge_verification.png (640x960 RGB).  It is a
PNG/ZIP polyglot -- a complete PKWARE ZIP archive is concatenated right after
the PNG IEND chunk:

    ... 00 00 00 00 49 45 4E 44 AE 42 60 82 | 50 4B 03 04 ...
                              IEND + CRC      | PK local file header

PNG decoders stop at IEND and never look at the trailing bytes, while ZIP
tools scan backwards from the End of Central Directory (EOCD) and accept the
prepended image (Info-ZIP warns "43619 extra bytes at beginning or within
zipfile" and proceeds).  A DLP that only checks image magic bytes and
dimensions sees an ordinary employee badge.

The solver walks the PNG chunks to find the exact IEND boundary, reports the
size mismatch, carves the trailing bytes and opens them as a ZIP in memory
(stdlib zipfile), lists the smuggled records and scans the text files for the
AJCCBC{...} incident token.

Usage:
    python3 solve_chimeragate.py [challenge/chimera-gate.zip | badge_verification.png]

Accepts either the original attachment (a normal ZIP that holds the PNG) or the
extracted badge_verification.png.  Needs: Python 3.8+ standard library only.
"""
import io
import os
import re
import struct
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG_RE = re.compile(r"AJCCBC\{[A-Za-z0-9_\-]+\}")
PNG_SIG = b"\x89PNG\r\n\x1a\n"
COLOR_TYPES = {0: "gray", 2: "RGB", 3: "palette", 4: "gray+alpha", 6: "RGBA"}


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


def load_png(path):
    """Return (label, png_bytes, outer_zip_names) from a .zip or a .png."""
    data = open(path, "rb").read()
    if data[:4] == b"PK\x03\x04":                       # original attachment: zip with the PNG inside
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            pngs = [n for n in names if n.lower().endswith(".png")]
            if len(pngs) != 1:
                raise SystemExit(f"expected one PNG in the outer zip, found {pngs}")
            return pngs[0], z.read(pngs[0]), names
    return os.path.basename(path), data, None


def png_chunks(data):
    """Walk the PNG chunk stream; return (chunks, end_offset) where end_offset is just past IEND."""
    if data[:8] != PNG_SIG:
        raise SystemExit("not a PNG file")
    pos, chunks = 8, []
    while pos + 12 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8].decode("latin1")
        body = data[pos + 8:pos + 8 + ln]
        chunks.append((typ, ln, pos, body))
        pos += 12 + ln
        if typ == "IEND":
            return chunks, pos
    raise SystemExit("PNG has no IEND chunk")


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/chimera-gate.zip"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    label, png, outer = load_png(path)
    line("[*]", f"reading {arg}")
    if outer is not None:
        line("[*]", f"outer attachment is a normal ZIP -> {label}")
    line("[*]", f"{os.path.basename(label)}: {len(png):,} bytes")

    # ---- 1. walk the PNG chunks to the exact IEND boundary ------------------- #
    chunks, end = png_chunks(png)
    summary = []
    for typ, ln, _, body in chunks:
        if typ == "IHDR":
            w, h, depth, ctype = struct.unpack(">IIBB", body[:10])
            summary.append(f"IHDR ({ln} B, {w}x{h} {COLOR_TYPES.get(ctype, ctype)})")
        else:
            summary.append(f"{typ} ({ln:,} B)")
    line("[*]", "PNG chunks: " + " -> ".join(summary))
    line("[+]", f"PNG stream ends at offset {end:,} ({end / 1024:.1f} KB) -- right after IEND")

    # ---- 2. size mismatch -> trailing payload -------------------------------- #
    trailing = png[end:]
    if not trailing:
        raise SystemExit("no trailing data after IEND: not a trailer polyglot")
    line("[+]", f"file has {len(png):,} bytes -> {len(trailing):,} trailing bytes ({len(trailing) / 1024:.1f} KB) after IEND")
    sig = trailing[:4]
    kind = "ZIP local file header (PK\\x03\\x04)" if sig == b"PK\x03\x04" else f"unknown signature {sig!r}"
    line("[+]", f"trailing payload starts with {kind}")

    eocd = trailing.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise SystemExit("no EOCD record in the trailing payload")
    _, _, _, _, total, cd_size, cd_off, _ = struct.unpack("<4sHHHHIIH", trailing[eocd:eocd + 22])
    line("[*]", f"EOCD PK\\x05\\x06 at offset {len(png) - len(trailing) + eocd:,} (file end); {total} central-directory entries")

    # ---- 3. carve and open the ZIP in memory -------------------------------- #
    line("[*]", "carving the trailing bytes and opening them as a ZIP archive ...")
    with zipfile.ZipFile(io.BytesIO(trailing)) as z:
        bad = z.testzip()
        if bad is not None:
            raise SystemExit(f"CRC failure in {bad}")
        texts = {}
        for info in z.infolist():
            stamp = "%04d-%02d-%02d %02d:%02d" % info.date_time[:5]
            line("[+]", f"{info.filename:<24} {info.file_size:>8,} B   crc {info.CRC:08x}   {stamp}")
            blob = z.read(info.filename)
            if info.filename.lower().endswith((".txt", ".json")):
                texts[info.filename] = blob.decode("utf-8", errors="replace")
        line("[+]", "archive integrity (CRC of every entry) ... OK")

    # ---- 4. read the smuggled report and pull the token ---------------------- #
    report_name = next((n for n in texts if n.endswith(".txt")), None)
    if report_name:
        lines = [l.strip() for l in texts[report_name].splitlines()]
        header = [l for l in lines if l and not set(l) <= set("=- ")]
        line("[*]", f"{report_name}:")
        for l in header[:3]:
            print("    " + l)
        token_line = next((l for l in lines if FLAG_RE.search(l)), None)
        if token_line:
            line("[+]", f"report says: {token_line}")
    manifest = next((n for n in texts if n.endswith(".json")), None)
    if manifest:
        proj = re.search(r'"project":\s*"([^"]+)"', texts[manifest])
        ver = re.search(r'"version":\s*"([^"]+)"', texts[manifest])
        tensors = len(re.findall(r'"name":', texts[manifest]))
        if proj:
            line("[*]", f"{manifest}: project {proj.group(1)} v{ver.group(1) if ver else '?'}, {tensors} tensor records")

    flag = None
    for name, text in texts.items():
        m = FLAG_RE.search(text)
        if m:
            flag = m.group(0)
            break
    if flag is None:
        raise SystemExit("no AJCCBC{...} token found in the smuggled text records")
    line("[+]", f"FLAG: {flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
