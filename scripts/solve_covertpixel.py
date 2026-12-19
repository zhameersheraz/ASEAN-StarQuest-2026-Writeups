#!/usr/bin/env python3
"""
ASEAN StarQuest CTF 2026 -- Covert Pixel Dispatcher (challenge 444, [ASEAN] Steganography, 200 PTS)

The stager hides its payload in the LSBs of a 300x300 PNG, but not in raster order and not in a
fixed colour plane:

  1. seed  = CRC32 of the 13-byte IHDR chunk data
  2. order = all pixel coordinates in row-major order, shuffled with random.seed(seed)
  3. plane = channel (x + y) % 3  (0 = R, 1 = G, 2 = B), LSB of that channel is the payload bit
  4. frame = 32-bit big-endian bit length L, then L bytes of zlib-compressed JSON

Pure standard library (a small PNG decoder is included so it runs on a stock Kali without Pillow).
Read-only: the archive is opened in memory and nothing is executed.

Usage:
    python3 scripts/solve_covertpixel.py [challenge/covert-pixel-dispatcher.zip | profile_avatar.png]
"""
import io
import json
import os
import random
import re
import struct
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT = os.path.join(ROOT, "challenge", "covert-pixel-dispatcher.zip")
FLAG_RE = re.compile(r"AJCCBC\{[^}]+\}")
CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}
CHANNEL_NAME = "RGB"


def load_avatar(path):
    """Return (png_bytes, label) from the outer ZIP, a directory or a bare PNG."""
    if os.path.isdir(path):
        path = os.path.join(path, "profile_avatar.png")
    if zipfile.is_zipfile(path):
        print(f"[*] reading {os.path.relpath(path, ROOT) if path.startswith(ROOT) else path}")
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            pngs = [n for n in names if n.lower().endswith(".png")]
            if not pngs:
                raise SystemExit("[!] no PNG inside the archive")
            folder = names[0].split("/")[0] if "/" in names[0] else ""
            short = [n.split("/")[-1] for n in names]
            print(f"[*] outer attachment is a normal ZIP -> {folder}/ ({', '.join(short)})")
            return z.read(pngs[0]), os.path.basename(pngs[0])
    print(f"[*] reading {path}")
    with open(path, "rb") as fh:
        return fh.read(), os.path.basename(path)


def parse_png(data):
    """Walk the PNG chunks, verify CRCs and return IHDR fields, chunk list and the raw IDAT stream."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit("[!] not a PNG (bad signature)")
    pos = 8
    ihdr = None
    chunks = []
    idat = bytearray()
    while pos + 8 <= len(data):
        ln, typ = struct.unpack(">I4s", data[pos:pos + 8])
        chunk = data[pos + 8:pos + 8 + ln]
        crc = struct.unpack(">I", data[pos + 8 + ln:pos + 12 + ln])[0]
        if zlib.crc32(typ + chunk) & 0xffffffff != crc:
            raise SystemExit(f"[!] CRC mismatch in {typ.decode()} chunk at offset {pos}")
        chunks.append((pos, typ.decode("latin1"), ln))
        if typ == b"IHDR":
            ihdr = chunk
        elif typ == b"IDAT":
            idat += chunk
        elif typ == b"IEND":
            break
        pos += 12 + ln
    w, h, depth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", ihdr)
    return (w, h, depth, ctype, comp, filt, inter), ihdr, chunks, bytes(idat)


def decode_png(data, ihdr_fields, idat):
    """Decode a non-interlaced 8-bit PNG (grey / RGB / grey+alpha / RGBA) into rows of samples."""
    w, h, depth, ctype, comp, filt, inter = ihdr_fields
    if depth != 8 or inter != 0 or ctype not in CHANNELS:
        raise SystemExit(f"[!] unsupported PNG layout (depth={depth}, colour type={ctype}, interlace={inter})")
    nch = CHANNELS[ctype]
    stride = w * nch
    raw = zlib.decompress(idat)
    rows = []
    prev = bytearray(stride)
    p = 0
    for _ in range(h):
        ft = raw[p]
        p += 1
        line = bytearray(raw[p:p + stride])
        p += stride
        if ft == 1:      # Sub
            for i in range(nch, stride):
                line[i] = (line[i] + line[i - nch]) & 0xFF
        elif ft == 2:    # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ft == 3:    # Average
            for i in range(stride):
                a = line[i - nch] if i >= nch else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:    # Paeth
            for i in range(stride):
                a = line[i - nch] if i >= nch else 0
                b = prev[i]
                c = prev[i - nch] if i >= nch else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 0xFF
        elif ft != 0:
            raise SystemExit(f"[!] unknown PNG filter type {ft}")
        rows.append(line)
        prev = line
    return rows, nch


def bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        out.append(v)
    return bytes(out)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    png, name = load_avatar(path)
    print(f"[*] {name}: {len(png):,} bytes")
    fields, ihdr, chunks, idat = parse_png(png)
    w, h, depth, ctype, _, _, _ = fields
    print(f"[*] PNG chunks: {chunks[0][1]} ({chunks[0][2]} B, {w}x{h} {CHANNEL_NAME}) -> "
          f"{chunks[1][1]} ({chunks[1][2]:,} B) -> {chunks[-1][1]} ({chunks[-1][2]} B)")

    seed = zlib.crc32(ihdr) & 0xFFFFFFFF
    print(f"[+] IHDR data (13 B): {ihdr.hex()}")
    print(f"[+] seed = CRC32(IHDR) = 0x{seed:08x} ({seed})")

    rows, nch = decode_png(png, fields, idat)
    coords = [(x, y) for y in range(h) for x in range(w)]
    random.seed(seed)
    random.shuffle(coords)
    print(f"[*] permuting {len(coords):,} pixel coordinates with random.seed(seed); random.shuffle(coords)")
    print("[*] reading bit = LSB of channel (x + y) % 3 for each permuted pixel (R=0, G=1, B=2)")

    bits = []
    for (x, y) in coords:
        row = rows[y]
        c = nch if nch == 1 else (x + y) % 3
        bits.append(row[x * nch + c] & 1)

    length = struct.unpack(">I", bits_to_bytes(bits[:32]))[0]
    print(f"[+] first 32 bits -> big-endian length L = {length} bytes")
    payload = bits_to_bytes(bits[32:32 + length * 8])
    print(f"[+] payload starts {payload[:8].hex(' ')} ... (zlib header 78 da = DEFLATE, best compression)")
    try:
        plain = zlib.decompress(payload)
    except zlib.error as exc:
        raise SystemExit(f"[!] zlib.decompress failed: {exc}")

    cfg = json.loads(plain.decode("utf-8"))
    print(f"[+] zlib.decompress(payload) -> {len(plain):,} bytes of JSON")
    print("[*] C2 staging configuration:")
    shell = cfg.get("stage2_shellcode_b64", "")
    per = cfg.get("persistence", {})
    rows_out = [
        ("implant", cfg.get("implant")),
        ("architecture", cfg.get("architecture")),
        ("target_host", cfg.get("target_host")),
        ("task_id", cfg.get("task_id")),
        ("beacon_endpoint", cfg.get("beacon_endpoint")),
        ("action", cfg.get("action")),
        ("stage2_shellcode", f"{shell[:48]}... ({len(shell)} hex chars)"),
        ("persistence", f"{per.get('method')} ({per.get('consumer_name')}, every {per.get('interval_seconds')} s)"),
        ("operator_notes", cfg.get("operator_notes")),
    ]
    for k, v in rows_out:
        print(f"    {k:<17}: {v}")
    flag = cfg.get("operator_flag") or (FLAG_RE.search(plain.decode("utf-8", "replace")) or [""])[0]
    print(f"[+] operator_flag field: {flag}")
    print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
