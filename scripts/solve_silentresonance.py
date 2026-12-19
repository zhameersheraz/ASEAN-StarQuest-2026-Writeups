#!/usr/bin/env python3
"""
ASEAN StarQuest CTF 2026 -- Silent Resonance (challenge 445, [ASEAN] Steganography, 300 PTS)

An auditorium ambient recording carries a covert near-ultrasonic FSK transmission between
18.5 kHz and 20.5 kHz (inaudible to the people in the room):

  1. find the two carrier tones in the 18.5-20.5 kHz band (spectral scan / Goertzel)
  2. find the burst window and the symbol period from the 1 ms carrier envelope (20 ms -> 50 baud)
  3. demodulate the binary FSK stream (19 kHz = 1, 20 kHz = 0)
  4. frame: preamble 55 aa ff | 1-byte length L | L payload bytes, all bit-inverted (XOR 0xFF) -> ASCII

Pure standard library (wave + struct + math); the Goertzel filter is implemented inline so it runs
on a stock Kali without numpy/scipy.

Usage:
    python3 scripts/solve_silentresonance.py [challenge/silent-resonance.zip | auditorium_ambient.wav]
"""
import io
import math
import os
import re
import struct
import sys
import wave
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT = os.path.join(ROOT, "challenge", "silent-resonance.zip")
FLAG_RE = re.compile(r"AJCCBC\{[^}]+\}")


def load_capture(path):
    """Return (wav_bytes, wav_name, log_text_or_None) from the outer ZIP or a bare WAV."""
    if zipfile.is_zipfile(path):
        print(f"[*] reading {os.path.relpath(path, ROOT) if path.startswith(ROOT) else path}")
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            wav_name = [n for n in names if n.lower().endswith(".wav")][0]
            log_name = [n for n in names if n.lower().endswith(".log")]
            folder = names[0].split("/")[0] if "/" in names[0] else ""
            short = [n.split("/")[-1] for n in names]
            print(f"[*] outer attachment is a normal ZIP -> {folder}/ ({', '.join(short)})")
            log = z.read(log_name[0]).decode("utf-8", "replace") if log_name else None
            return z.read(wav_name), os.path.basename(wav_name), log
    print(f"[*] reading {path}")
    with open(path, "rb") as fh:
        return fh.read(), os.path.basename(path), None


def read_pcm(wav_bytes):
    with wave.open(io.BytesIO(wav_bytes), "rb") as w:
        sr, n, ch, sw = w.getframerate(), w.getnframes(), w.getnchannels(), w.getsampwidth()
        raw = w.readframes(n)
    if sw != 2:
        raise SystemExit(f"[!] expected 16-bit PCM, got {sw * 8}-bit")
    samples = struct.unpack(f"<{n * ch}h", raw)
    if ch > 1:
        samples = samples[::ch]
    return sr, samples, ch, sw


def goertzel(x, start, count, freq, sr):
    """Power of frequency `freq` in x[start:start+count] (Goertzel, one bin)."""
    k = 2.0 * math.cos(2.0 * math.pi * freq / sr)
    s1 = s2 = 0.0
    for j in range(start, start + count):
        s0 = x[j] + k * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - k * s1 * s2


class Carrier:
    """Complex demodulator for one tone: returns |sum x[n] * e^{-j2*pi*f*n/sr}| / count."""
    def __init__(self, freq, sr):
        per = sr // math.gcd(int(freq), sr)
        self.per = per
        self.cos = [math.cos(2.0 * math.pi * freq * i / sr) for i in range(per)]
        self.sin = [math.sin(2.0 * math.pi * freq * i / sr) for i in range(per)]

    def envelope(self, x, start, count):
        per, c, s = self.per, self.cos, self.sin
        re = im = 0.0
        for j in range(start, start + count):
            v = x[j]
            idx = j % per
            re += v * c[idx]
            im -= v * s[idx]
        return math.hypot(re, im) / count


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    wav_bytes, wav_name, log = load_capture(path)
    sr, x, ch, sw = read_pcm(wav_bytes)
    n = len(x)
    print(f"[*] {wav_name}: {len(wav_bytes):,} bytes, RIFF/WAVE PCM, {ch} ch, {sw * 8}-bit, "
          f"{sr:,} Hz, {n:,} samples ({n / sr:.3f} s)")

    band = (18500, 20500)
    if log:
        m = re.search(r"Band Of Interest\s*:\s*([\d,]+)\s*Hz\s*-\s*([\d,]+)\s*Hz", log)
        if m:
            band = (int(m.group(1).replace(",", "")), int(m.group(2).replace(",", "")))
        w = re.search(r"\+00:(\d+\.\d+)s to \+00:(\d+\.\d+)s", log)
        if w:
            print(f"[*] sensor log: band of interest {band[0]:,}-{band[1]:,} Hz, "
                  f"reported burst +{float(w.group(1)):.3f} s .. +{float(w.group(2)):.3f} s")

    # ---- 1. spectral scan: which tones are in the near-ultrasonic band? --------------------------
    scan_start = int(2.0 * sr)
    scan_len = sr // 2
    print(f"[*] spectral scan 17,000-21,000 Hz (100 Hz steps) on {scan_len / sr:.3f} s from +2.000 s ...")
    power = [(f, goertzel(x, scan_start, scan_len, f, sr)) for f in range(17000, 21001, 100)]
    power.sort(key=lambda t: -t[1])
    f1, f2 = sorted((power[0][0], power[1][0]))
    floor = power[2][1]
    print(f"[+] carrier tones: {f1:,} Hz (power {power[0][1]:.3e}) and {f2:,} Hz (power {power[1][1]:.3e})")
    print(f"[+] next-strongest bin {power[2][0]:,} Hz is {power[1][1] / floor:,.0f}x weaker "
          f"-> two discrete carriers, everything else is noise")

    # ---- 2. burst window + symbol timing from the 1 ms envelope ---------------------------------
    step = sr // 1000
    c1, c2 = Carrier(f1, sr), Carrier(f2, sr)
    env = []
    for i in range(0, n - step + 1, step):
        env.append((c1.envelope(x, i, step), c2.envelope(x, i, step)))
    peak = max(max(a, b) for a, b in env)
    on = [k for k, (a, b) in enumerate(env) if max(a, b) > 0.5 * peak]
    t0, t1 = on[0] / 1000.0, (on[-1] + 1) / 1000.0
    print(f"[*] 1 ms carrier envelope over {n / sr:.3f} s ...")
    print(f"[+] burst: {t0:.3f} s .. {t1:.3f} s ({t1 - t0:.3f} s of carrier on air)")

    decisions = [1 if a > b else 0 for a, b in env[on[0]:on[-1] + 1]]
    runs = []
    cur, ln = decisions[0], 0
    for b in decisions:
        if b == cur:
            ln += 1
        else:
            runs.append(ln)
            cur, ln = b, 1
    runs.append(ln)
    ts_ms = min(runs)
    if any(r % ts_ms for r in runs):
        raise SystemExit("[!] run lengths are not multiples of the shortest run -- timing is off")
    nsym = sum(runs) // ts_ms
    print(f"[+] carrier decisions at 1 ms: {len(runs):,} runs, shortest run {ts_ms} ms, "
          f"every run is a multiple of {ts_ms} ms")
    print(f"[+] symbol period Ts = {ts_ms} ms ({1000 // ts_ms} baud) -> {nsym:,} symbols")
    ts = ts_ms / 1000.0

    # ---- 3. demodulate at symbol centres --------------------------------------------------------
    print(f"[*] demodulating at symbol centres ({ts * 500:.0f} ms window, Goertzel at {f1} / {f2} Hz) ...")
    bits = []
    margin = 1e18
    for k in range(nsym):
        centre = int(round((t0 + (k + 0.5) * ts) * sr))
        half = int(ts * sr / 2)
        p1 = goertzel(x, centre - half, 2 * half, f1, sr)
        p2 = goertzel(x, centre - half, 2 * half, f2, sr)
        bits.append(1 if p1 > p2 else 0)
        margin = min(margin, abs(p1 - p2) / max(p1, p2))
    if bits[:8] != [0, 1, 0, 1, 0, 1, 0, 1] and bits[:8] != [1, 0, 1, 0, 1, 0, 1, 0]:
        raise SystemExit("[!] no alternating preamble at symbol 0 -- check the symbol timing")

    def to_bytes(bs):
        out = bytearray()
        for i in range(0, len(bs) - 7, 8):
            v = 0
            for j in range(8):
                v = (v << 1) | bs[i + j]
            out.append(v)
        return bytes(out)

    data = to_bytes(bits)
    print(f"[+] first 48 bits: {''.join(str(b) for b in bits[:48])}")
    print(f"[+] -> {data[:6].hex(' ')}  (minimum tone-power margin {margin * 100:.0f}% -- clean FSK)")
    if data[:3] != b"\x55\xaa\xff":
        raise SystemExit("[!] preamble mismatch: expected 55 aa ff")
    print("[+] preamble 55 aa ff found at symbol 0")
    frame = bytes(b ^ 0xFF for b in data[3:])
    length = frame[0]
    payload = frame[1:1 + length]
    print(f"[+] bytes after the preamble are bit-inverted (XOR 0xFF): length byte 0x{length:02x} = {length} bytes")
    if len(payload) != length:
        raise SystemExit("[!] frame length mismatch")
    text = payload.decode("ascii", "replace")
    print("[+] decoded frame (fields split on '|'):")
    for part in text.split("|"):
        print(f"    {part}")
    fields = dict(kv.split(":", 1) for kv in text.split("|") if ":" in kv)
    print(f"[+] fields: " + ", ".join(f"{k}={v}" for k, v in fields.items() if k != "DATA"))
    flag = fields.get("DATA") or (FLAG_RE.search(text) or [""])[0]
    print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
