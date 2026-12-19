# ASEAN StarQuest CTF 2026 — solver scripts (Kali ready)

Fourteen scripts, all tested end to end against the real challenge files. **Python 3.8+**.

| Script | Challenge | Run |
|---|---|---|
| `solve_scadapulse.py` | SCADA Pulse (crypto, 100 PTS) | `python3 scripts/solve_scadapulse.py challenge/telemetry_capture.json` |
| `solve_ticketsentinel.py` | Ticket Sentinel (crypto, 200 PTS) | `python3 scripts/solve_ticketsentinel.py challenge/intercepted_tickets.json` |
| `solve_echokem.py` | Echo KEM (crypto, 300 PTS) | `python3 scripts/solve_echokem.py challenge/public_data.json` |
| `solve_chimeragate.py` | Chimera Gate (stego, 100 PTS) | `python3 scripts/solve_chimeragate.py challenge/chimera-gate.zip` |
| `solve_covertpixel.py` | Covert Pixel Dispatcher (stego, 200 PTS) | `python3 scripts/solve_covertpixel.py challenge/covert-pixel-dispatcher.zip` |
| `solve_silentresonance.py` | Silent Resonance (stego, 300 PTS) | `python3 scripts/solve_silentresonance.py challenge/silent-resonance.zip` |
| `solve_stickyfingers.py` | Sticky Fingers (forensics, 100 PTS) | `python3 scripts/solve_stickyfingers.py challenge/sticky-fingers.zip` |
| `solve_chronosanomaly.py` | Chronos Anomaly (forensics, 200 PTS) | `python3 scripts/solve_chronosanomaly.py challenge/chronos_anomaly.zip` |
| `solve_shadowcourier.py` | Shadow Courier (mobile, 100 PTS) | `python3 scripts/solve_shadowcourier.py challenge/shadow_courier.zip` |
| `solve_roguemdm.py` | Rogue MDM Core (mobile, 200 PTS) | `python3 scripts/solve_roguemdm.py challenge/rogue_mdm_core.zip` |
| `solve_stealthdrm.py` | Stealth DRM Guard (mobile, 300 PTS) | `python3 scripts/solve_stealthdrm.py challenge/stealth_drm_guard.zip` |
| `solve_bastionsentinel.py` | Bastion Sentinel (reversing, 100 PTS) | `python3 scripts/solve_bastionsentinel.py challenge/bastion_sentinel.zip` |
| `solve_spectrecore.py` | Spectre Core (reversing, 200 PTS) | `python3 scripts/solve_spectrecore.py challenge/spectre_core.zip` |
| `solve_hyperionaegis.py` | Hyperion Aegis (reversing, 300 PTS) | `python3 scripts/solve_hyperionaegis.py challenge/hyperion_aegis.zip` |

Run all fourteen from the project root (`ASEAN-StarQuest-2026-Writeups/`). The path argument is
optional for every script and defaults to the matching file in `challenge/`.

Dependencies: SCADA Pulse, Ticket Sentinel, Chimera Gate, Covert Pixel Dispatcher, Silent
Resonance, Sticky Fingers, Chronos Anomaly, Shadow Courier, Rogue MDM Core, Stealth DRM Guard,
Bastion Sentinel, Spectre Core and Hyperion Aegis use only the standard library; **Echo KEM needs
`numpy`** (`pip install numpy`) because `echo_kem.py` itself imports it — the LLL is pure Python
inside the script. `solve_chronosanomaly.py` optionally uses `python-evtx` (`pip install
python-evtx`) to print the structured EVTX timeline, but its flag path is a raw scan plus its own
`$MFT` reader, so the flag comes out without it. `solve_bastionsentinel.py` optionally uses
`pycryptodome` for its 11M AES block encryptions (about 8× faster; the pure-Python fallback gives
the same output). `solve_chimeragate.py` accepts the outer `chimera-gate.zip` or a badge PNG,
`solve_covertpixel.py` the outer `covert-pixel-dispatcher.zip` or `profile_avatar.png`,
`solve_silentresonance.py` the outer `silent-resonance.zip` or `auditorium_ambient.wav`,
`solve_stickyfingers.py` the outer `sticky-fingers.zip` or an extracted `sticky-fingers/` folder,
`solve_chronosanomaly.py` the outer `chronos_anomaly.zip` or an extracted `chronos_anomaly/`
folder, the three mobile solvers (`solve_shadowcourier.py`, `solve_roguemdm.py`,
`solve_stealthdrm.py`) the outer challenge zip or the unpacked `*_apk` directly, and the three
reversing solvers the outer challenge zip or the extracted artifact.

---

## solve_scadapulse.py — SCADA Pulse

Expected output (tail):

```
[+] a  = 0x5851f42d4c957f2d  (6364136223846793005)
[+] c  = 0x14057b7ef767814f  (1442695040888963407)
[*] verifying X_(n+1) = a*X_n + c on all 5 states ... OK (4/4)
[*] emergency packet: 138 bytes -> 18 LCG blocks (144 bytes, truncated), stream continues from X5
[+] plaintext:
    {"action":"emergency_shutdown","unit_id":"PUMP_STATION_07","auth_token":"AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}"}
[*] action  = emergency_shutdown
[*] unit_id = PUMP_STATION_07
[+] FLAG: AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}
```

What it does:

1. **Known plaintext → states.** For each of the five routine packets, XOR `plaintext` with
   `ciphertext_hex` and read the 8 bytes as a little-endian `u64`. Each packet is 8 bytes, so each
   one consumes exactly one LCG output: `X1..X5`.
2. **Differences → `a`, `c`.** With `D_i = X_{i+1} - X_i mod 2^64`, the increment cancels:
   `D_{i+1} = a * D_i mod 2^64`. `D1` is odd here, so `a = D2 * pow(D1, -1, 2**64) mod 2^64` and
   `c = X2 - a * X1 mod 2^64`. The solver also handles an even `D1`: strip `2^s`, invert the odd
   part modulo `2^(64-s)`, keep the `2^s` lifts that reproduce the routine packets and, if more
   than one survives, use the emergency packet's JSON to pick the right one. The recurrence is
   verified on every transition.
3. **Continue the stream.** Step from `X5` through the emergency packet (138 bytes → 18 blocks,
   last 6 bytes truncated) and XOR. The decrypted JSON carries
   `{"action":"emergency_shutdown","unit_id":"PUMP_STATION_07","auth_token":"..."}` — the
   `auth_token` is the flag.

Notes: `pow(d, -1, mod)` needs Python 3.8+. `a = 0x5851f42d4c957f2d` and `c = 0x14057b7ef767814f`
are the standard PCG64 / Knuth MMIX LCG constants; the solver derives them from the capture, it
does not hard-code them.

---

## solve_ticketsentinel.py — Ticket Sentinel

Expected output (tail):

```
[+] H = 0x5599a99531b8bc5a00d2fdfe9bdb523c
[+] S = T1 XOR GHASH_H(C1) = 0x2d975e112ee215fb0992fb50169e76e1
[+] forged tag = S XOR GHASH_H(ct) = ce67d86ae03ccb7e2735d6fecea77a52
[+] sha256(ct || tag) == VERIFICATION_DIGEST ... OK
[+] forged ticket:
    ciphertext = 9ab86c2cc7648eadb2774086101aee413d8d56a97874284e5431e1e496eaeb566e9eb2c9c138efd348e4dd537ac96304fcb36aafa675c9cd6c4a0b0af7853c29
    tag        = ce67d86ae03ccb7e2735d6fecea77a52
[*] dispatch_service.verify_ticket(ct, tag) -> SUCCESS
[+] Authenticated privileged command: {"action":"vault_export","scope":"master_credentials","admin":1}
[+] FLAG: AJCCBC{gcm_f0rb1dd3n_gh4sh_k3y-c0df528bedafd8af5cb5a6e7cb78231b}
```

What it does:

1. **Nonce reuse → keystream.** `ticket1` and `ticket2` share the 12-byte nonce, so their
   keystreams are identical: `keystream = ticket1.pt XOR ticket1.ct` (65 bytes). The 64-byte
   target command XORs with the same keystream to give the target ciphertext.
2. **Tag difference → GHASH key `H`.** GCM computes `T = S XOR GHASH_H(C)` with `S = E_K(J0)` and
   `H = E_K(0^128)`. Both tickets are 65 bytes (five padded ciphertext blocks + length block), so
   `T1 XOR T2 = GHASH_H(C1) XOR GHASH_H(C2)` is a degree-6 polynomial in `H` over GF(2^128). The
   solver builds that polynomial, takes `gcd(P, x^(2^128) - x)` and splits the linear factors with
   Cantor–Zassenhaus trace splitting. One root: `H = 0x5599a99531b8bc5a00d2fdfe9bdb523c`.
3. **Forge the ticket.** `S = T1 XOR GHASH_H(C1) = 0x2d975e112ee215fb0992fb50169e76e1`, then
   `tag = S XOR GHASH_H(ct_target)`. The solver keeps the root whose `sha256(ct || tag)` equals
   `VERIFICATION_DIGEST` (only relevant when the difference polynomial has several roots), and
   finally calls the real `dispatch_service.verify_ticket()` to confirm `SUCCESS` and print the
   vault flag.

Notes: the script imports `gf2p128.py` and `dispatch_service.py` from `challenge/` (it adds that
folder to `sys.path` itself, so it also works when launched from another directory). About two
seconds per run in pure Python. `H` and `S` are derived from the capture, not hard-coded.

---

## solve_echokem.py — Echo KEM

Expected output (tail):

```
[*] embedding lattice: dim 73 = 32 (s', x2) + 40 (e) + 1 (target)
[*] rows: [2e_i|A[:,i]|0] (i<32), [0|q e_j|0] (j<40), [0|b'|1] (target)
[*] LLL(delta=0.99) finished in 8.0s
[+] shortest vector [2*s' | -e | -1]: norm 12.8  (next shortest 845.2)
[+] s' = [-1,0,1,1,-1,0,1,0,-1,0,-1,-1,1,-1,0,1,1,0,-1,0,1,-1,1,-1,-1,0,1,1,0,1,0,0]
    e  = [0,-2,-1,1,2,2,-2,0,2,2,2,-2,-1,-1,-1,2,0,-1,-1,1,-1,0,1,0,1,2,-2,-1,-2,0,0,-2,
          0,0,-1,-2,-2,2,-1,-1]
[+] s  = [39,40,41,41,39,40,41,40,39,40,39,39,41,39,40,41,41,40,39,40,41,39,41,39,39,40,41,41,40,41,40,40]
[*] decaps: v = c2 - C1*s mod q, 128 bits decoded (min margin 2586 of 3072)
[+] shared secret = 3797dca4e6be106770f936dbe01a6594
[+] AES-256 key   = sha256(shared) = 848354b797ba6a20f2099d1433a8e51822ff1e8384bd734a83483f84ed48fded
[+] FLAG: AJCCBC{lll_sh0rt_v3ct0r_lwe_brk-5a5c640312c6ee24db460c9dab89f99a}
```

What it does:

1. **Strip the bias.** `s = 40 + s'` with `s' in {-1,0,1}^32`, so
   `b' = b - 40*(A*1) = A*s' + e (mod Q)` is an LWE instance with a ternary secret and error in
   `[-2, 2]^40`.
2. **Embedding lattice + LLL.** Build the 73-dimensional lattice with rows `[2e_i | A[:,i] | 0]`
   (i < 32), `[0 | Q e_j | 0]` (j < 40) and the Kannan embedding row `[0 | b' | 1]`. The vector
   `[2s' | -e | -1]` has norm 12.8 while the runner-up is 845.2, so LLL (pure Python, float
   Gram–Schmidt with incremental updates, delta = 0.99) returns it as the shortest row in roughly
   8–11 seconds. `s' = -last * first32 / 2`; the code checks `s' in {-1,0,1}` and
   `(b' - A s') mod Q in [-2,2]`.
3. **Decapsulate and decrypt.** `s = 40 + s'`; the module's own `decaps(s, C1, c2)` gives the
   16-byte shared secret, `sha256` gives the AES-256 key, and `decrypt_flag()` returns the flag.
   Use `decrypt_flag()` rather than a standard AES-CTR library: the embedded S-box differs from
   standard AES at `_SBOX[0xa7]` (0x5e instead of 0x5c), which does not matter for the module's own
   CTR round-trip but makes generic AES-CTR output garbage.

Notes: needs `numpy` (imported by `echo_kem.py`); no other third-party packages. The script adds
`challenge/` to `sys.path` itself, so it also works when launched from another directory.

---

## solve_chimeragate.py — Chimera Gate

Expected output:

```
[*] reading challenge/chimera-gate.zip
[*] outer attachment is a normal ZIP -> chimera-gate/badge_verification.png
[*] badge_verification.png: 190,066 bytes
[*] PNG chunks: IHDR (13 B, 640x960 RGB) -> IDAT (43,562 B) -> IEND (0 B)
[+] PNG stream ends at offset 43,619 (42.6 KB) -- right after IEND
[+] file has 190,066 bytes -> 146,447 trailing bytes (143.0 KB) after IEND
[+] trailing payload starts with ZIP local file header (PK\x03\x04)
[*] EOCD PK\x05\x06 at offset 190,044 (file end); 3 central-directory entries
[*] carving the trailing bytes and opening them as a ZIP archive ...
[+] exfil_report.txt            2,308 B   crc 608e4118   2026-10-18 23:14
[+] weights_manifest.json         673 B   crc 566586d9   2026-10-18 23:14
[+] model_weights_slice.bin   144,384 B   crc 68c9ed32   2026-10-18 23:14
[+] archive integrity (CRC of every entry) ... OK
[*] exfil_report.txt:
    AETHEL COGNITIVE SYSTEMS // PROJECT CHIMERA
    INCIDENT TRIAGE & EXFILTRATION ARTIFACT REPORT
    CLASSIFICATION: TOP SECRET // NOFORN // STRICT ORCON
[+] report says: AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}
[*] weights_manifest.json: project CHIMERA-PRIME v4.2.0-rc1, 4 tensor records
[+] FLAG: AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}
```

What it does:

1. **Unwrap the attachment.** `challenge/chimera-gate.zip` holds a single file,
   `chimera-gate/badge_verification.png`; the solver reads it straight out of the outer ZIP in
   memory (a PNG path can also be passed directly).
2. **Walk the PNG chunks.** Reads the 8-byte signature, then each `length | type | data | crc`
   chunk: `IHDR` (13 B, 640×960 RGB), `IDAT` (43,562 B), `IEND` (0 B). The end of the `IEND` chunk
   (offset 43,619) is where the PNG stream legally stops.
3. **Measure the trailer.** `len(data) - iend_end = 146,447` bytes after `IEND`; the first four are
   `50 4b 03 04` (`PK\x03\x04`), and the archive's EOCD record (`PK\x05\x06`) sits at offset
   190,044 with 3 central-directory entries. So the file is a PNG/ZIP polyglot: a valid image in
   front, a complete ZIP archive behind it.
4. **Carve and list.** `zipfile.ZipFile(io.BytesIO(data[iend_end:]))` opens the trailer as an
   archive. The solver prints every entry with size, CRC-32 and timestamp, runs `testzip()` to
   verify CRCs, then reads the two text files (`exfil_report.txt`, `weights_manifest.json`) and
   reports the manifest summary. `model_weights_slice.bin` is only listed, never executed or
   unpickled.
5. **Find the flag.** Scans the text entries for `AJCCBC{...}` — it is the report ID in the header
   of `exfil_report.txt`.

Notes: standard library only (`zipfile`, `io`, `re`, `struct`, `zlib`). It is read-only: nothing is
extracted to disk unless you want to, and the archive content is never imported. `unzip` on the
polyglot works too but warns `43619 extra bytes`; the solver's carve avoids that.

---

## solve_covertpixel.py — Covert Pixel Dispatcher

Expected output:

```
[*] reading challenge/covert-pixel-dispatcher.zip
[*] outer attachment is a normal ZIP -> covert-pixel-dispatcher/ (profile_avatar.png, incident_intel.txt)
[*] profile_avatar.png: 18,012 bytes
[*] PNG chunks: IHDR (13 B, 300x300 RGB) -> IDAT (17,955 B) -> IEND (0 B)
[+] IHDR data (13 B): 0000012c0000012c0802000000
[+] seed = CRC32(IHDR) = 0xd7fb37af (3623565231)
[*] permuting 90,000 pixel coordinates with random.seed(seed); random.shuffle(coords)
[*] reading bit = LSB of channel (x + y) % 3 for each permuted pixel (R=0, G=1, B=2)
[+] first 32 bits -> big-endian length L = 550 bytes
[+] payload starts 78 da 55 53 db 6e a4 30 ... (zlib header 78 da = DEFLATE, best compression)
[+] zlib.decompress(payload) -> 851 bytes of JSON
[*] C2 staging configuration:
    implant          : MatrixPhantom_v2.4
    architecture     : x64
    target_host      : DC-AUTH-01.corp.ajccbc.local
    task_id          : TASK-2026-9041-ALPHA
    beacon_endpoint  : https://identity-sso-gateway.internal-sync.net/api/v2/telemetry
    action           : stage2_elevation_exec
    stage2_shellcode : fc4883e4f0e8c0000000415141505251564831d265488b52... (234 hex chars)
    persistence      : WMI_Event_Subscription (SCADA_Diagnostics_Watcher, every 300 s)
    operator_notes   : Domain controller elevation beacon staged. Awaiting trigger signal.
[+] operator_flag field: AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}
[+] FLAG: AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}
```

What it does:

1. **Open the PNG.** The outer ZIP is read in memory and `profile_avatar.png` is pulled out (a bare
   PNG path also works). The PNG chunk walk verifies every CRC and records `IHDR` (13 B at offset 8,
   300×300 RGB), `IDAT` (17,955 B at 33) and `IEND` (at 18,000); the file ends at 18,012 with no
   trailing data.
2. **Derive the seed.** `seed = zlib.crc32(ihdr_data) & 0xffffffff` over the 13 `IHDR` data bytes
   only (`0000012c0000012c0802000000`) gives `0xd7fb37af` = 3,623,565,231. That is deliberately not
   the chunk's stored CRC (`0xf61f1922`), which covers `IHDR` + data.
3. **Decode the pixels.** A small built-in PNG decoder inflates the `IDAT` stream with `zlib` and
   undoes the five PNG scanline filters (None/Sub/Up/Average/Paeth) for 8-bit RGB/RGBA/grey images,
   so no Pillow is required.
4. **Unshuffle the raster.** `coords = [(x, y) for y in range(h) for x in range(w)]`,
   `random.seed(seed)`, `random.shuffle(coords)` — CPython's MT19937 + Fisher–Yates, deterministic
   for the seed.
5. **Read the steered LSBs.** For each permuted `(x, y)`, take bit 0 of channel `(x + y) % 3`
   (0 = R, 1 = G, 2 = B). The first 32 bits, big-endian, give `L = 550`; the next `L * 8` bits give
   the payload, which `zlib.decompress()` inflates to 851 bytes of JSON.
6. **Report.** Prints the staging configuration (implant, target host, task, beacon endpoint,
   action, persistence, notes), the `operator_flag` field and the flag.

Notes: standard library only (`zipfile`, `zlib`, `random`, `struct`, `json`, `re`). Read-only: the
117-byte `stage2_shellcode_b64` blob is decoded as text and never executed. Only 4,432 of the
90,000 pixels (32 + 550×8 bits) are read; the payload bits land in R 1,505, G 1,488, B 1,439 times.

---

## solve_silentresonance.py — Silent Resonance

Expected output:

```
[*] reading challenge/silent-resonance.zip
[*] outer attachment is a normal ZIP -> silent-resonance/ (auditorium_ambient.wav, sensor_telemetry.log)
[*] auditorium_ambient.wav: 2,503,724 bytes, RIFF/WAVE PCM, 1 ch, 16-bit, 48,000 Hz, 1,251,840 samples (26.080 s)
[*] sensor log: band of interest 18,500-20,500 Hz, reported burst +2.000 s .. +24.080 s
[*] spectral scan 17,000-21,000 Hz (100 Hz steps) on 0.500 s from +2.000 s ...
[+] carrier tones: 19,000 Hz (power 1.953e+15) and 20,000 Hz (power 6.177e+14)
[+] next-strongest bin 20,100 Hz is 191,146x weaker -> two discrete carriers, everything else is noise
[*] 1 ms carrier envelope over 26.080 s ...
[+] burst: 2.000 s .. 24.080 s (22.080 s of carrier on air)
[+] carrier decisions at 1 ms: 599 runs, shortest run 20 ms, every run is a multiple of 20 ms
[+] symbol period Ts = 20 ms (50 baud) -> 1,104 symbols
[*] demodulating at symbol centres (10 ms window, Goertzel at 19000 / 20000 Hz) ...
[+] first 48 bits: 010101011010101011111111011110011010110010111010
[+] -> 55 aa ff 79 ac ba  (minimum tone-power margin 98% -- clean FSK)
[+] preamble 55 aa ff found at symbol 0
[+] bytes after the preamble are bit-inverted (XOR 0xFF): length byte 0x86 = 134 bytes
[+] decoded frame (fields split on '|'):
    SEC_ALERT:AIRGAP_EXFIL
    FACILITY:ALPHA_SCADA_NODE_7
    CONFIDENTIAL
    DATA:AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}
[+] fields: SEC_ALERT=AIRGAP_EXFIL, FACILITY=ALPHA_SCADA_NODE_7
[+] FLAG: AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}
```

What it does:

1. **Read the capture.** The WAV and the sensor log are pulled out of the outer ZIP in memory (a
   bare WAV path also works). `wave` + `struct` give mono, 16-bit, 48,000 Hz, 1,251,840 samples =
   26.080 s. Key fields from the log (band 18,500–20,500 Hz, reported burst +2.000 s .. +24.080 s)
   are echoed for context.
2. **Find the carriers.** A Goertzel scan of 17,000–21,000 Hz in 100 Hz steps over 0.5 s inside the
   burst finds two peaks: 19,000 Hz and 20,000 Hz. The next-strongest bin is ~191,000× weaker, so
   there is nothing else in the band.
3. **Burst and symbol clock.** A 1 ms non-overlapping complex envelope at both carriers (48-sample
   frames, phase generated from the sample index so the mixer is exact) gives the burst window
   2.000 s .. 24.080 s. Per-millisecond tone decisions form 599 runs; the shortest run is 20 ms and
   every run is a multiple of it, so the symbol period is 20 ms (50 baud) and the burst carries
   1,104 symbols.
4. **Demodulate.** Each symbol is decided at its centre with a 10 ms Goertzel window on both
   carriers. The first 48 bits are `010101011010101011111111...` → `55 aa ff 79 ac ba` with
   19 kHz = 1 and 20 kHz = 0. The preamble check (`55 aa ff` at symbol 0) doubles as the polarity
   check.
5. **Unframe.** All 135 bytes after the preamble are bit-inverted (`b ^ 0xFF`): the first decodes to
   `0x86` = 134, the length of the 134-byte message, which decodes to
   `SEC_ALERT:AIRGAP_EXFIL|FACILITY:ALPHA_SCADA_NODE_7|CONFIDENTIAL|DATA:AJCCBC{...}`. The `DATA`
   field is the flag.

Notes: standard library only (`wave`, `struct`, `math`, `io`, `re`, `zipfile`) — no numpy or scipy.
About 1.9 s per run in pure Python. The mixer uses exact periodic cos/sin tables, so there is no
floating-point drift over the 1.25 M samples.

---

## solve_stickyfingers.py — Sticky Fingers

Expected output:

```
[*] reading challenge/sticky-fingers.zip
[*] outer attachment is a normal ZIP -> sticky-fingers/
    NTUSER.DAT, SOFTWARE, SYSTEM, UsrClass.dat, setupapi.dev.log
[*] setupapi.dev.log: device install
    USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00\4C530001280424103173&0
[+] SanDisk Ultra Fit USB stick, serial 4C530001280424103173
    installed 2026/10/18 09:22:15.341 (SUCCESS)
[*] SYSTEM\Enum\USBSTOR key last written 2026-11-11 07:06:43
    FriendlyName = 'SanDisk Ultra Fit USB Device'
[+] MountedDevices: E: ->
    \??\USBSTOR#Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00#4C530001280424103173&0
[*] NTUSER.DAT\...\RecentDocs\.docx last written 2026-11-11 07:06:44
    Q3_Executive_Compensation_Plan.docx
[+] MountPoints2 {b52f1e29-6134-11eb-a012-525400123456} written 2026-11-11 07:06:44
    BaseClass='Drive' - the USB volume
[*] UsrClass.dat BagMRU chain (most recent folder per level):
    2026-11-11 07:06:44  E:\
    2026-11-17 19:41:35  Confidential_Payroll
    2026-11-17 19:41:35  Executive_Comp
    2026-11-17 19:41:35  TOKEN-7573625f736e3166665f7368336c6c...663266373738 (108 chars)
[+] shell bag path: E:\Confidential_Payroll\Executive_Comp\TOKEN-<102 hex chars>
[*] TOKEN- payload: 102 hex chars -> 51 bytes of ASCII
[+] decoded: usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778
[+] FLAG: AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}
```

What it does:

1. **Open the triage package.** The outer ZIP is read in memory; `setupapi.dev.log` is searched for
   the one hardware-initiated `USBSTOR` install (line 1978) and its device instance ID
   `USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00\4C530001280424103173&0` gives the serial
   `4C530001280424103173`.
2. **SYSTEM hive.** A small pure-stdlib `regf` reader walks `nk`/`vk` cells (hbin cells at 0x1000,
   subkey lists `lf`/`lh`/`li`/`ri`, big-data `db` segments, inline data, REG_BINARY/REG_SZ).
   `\ControlSet001\Enum\USBSTOR\...\4C530001280424103173&0` confirms the device (FriendlyName
   "SanDisk Ultra Fit USB Device", last write 2026-11-11 07:06:43); `\MountedDevices` maps
   `\DosDevices\E:` to that same USBSTOR path.
3. **NTUSER.DAT.** `\Explorer\RecentDocs\.docx` holds `Q3_Executive_Compensation_Plan.docx`
   (2026-11-11 07:06:44) and `\Explorer\MountPoints2\{b52f1e29-...}` has `BaseClass = Drive`,
   both in the same second as the USBSTOR key.
4. **UsrClass.dat shell bags.** The solver follows the first `MRUListEx` entry at each level of
   `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` and decodes each shell item: the 0x2f
   volume item gives `E:\`, 0x31 directory items give the 8.3 name (offset 14) and the long UTF-16LE
   name inside the `0xBEEF0004` extension block (signature + 16), yielding
   `E:\Confidential_Payroll\Executive_Comp\TOKEN-<102 hex chars>`.
5. **Decode.** `bytes.fromhex()` of the 102 hex characters is 51 ASCII bytes — the flag body.

Notes: standard library only (`zipfile`, `struct`, `datetime`, `re`, `json`); no `regipy` or
`python-registry` needed. Read-only: the hives are parsed in memory and never written. About one
second per run.

---

## solve_chronosanomaly.py — Chronos Anomaly

Expected output:

```
[*] reading challenge/chronos_anomaly.zip
[*] outer attachment is a normal ZIP -> chronos_anomaly/
    incident_briefing.txt, $MFT, $LogFile, winevt/Logs/*.evtx
[*] briefing: target host WIN-SEC-OPS-04; flag format AJCCBC{LeetCode-md5}
[*] System.evtx: 3 records
[+]   23:32:58.900  Event 104 LogFileCleared - the System log was wiped
[+]   23:32:59.209  Event 100 'Scheduled System Diagnostics Engine Initialized'
    - planted with eventcreate.exe (decoy)
[+]   23:33:16.016  Event 102 'Network Profile Sensor Online'
    - planted with eventcreate.exe (decoy)
[*] Security.evtx: 65 records
[+]   23:32:58.942  Event 1102 LogFileCleared - the Security log was wiped
[+]   23:32:58.742  4688 cmd.exe /c wevtutil cl <Operational, System, Security>
[+]   23:32:58.786  4688 wevtutil cl Microsoft-Windows-PowerShell/Operational
[+]   23:32:58.858  4688 wevtutil cl System
[+]   23:32:58.905  4688 wevtutil cl Security
[+]   23:32:59.194  4688 eventcreate.exe -> decoy System event 100
[+]   23:33:12.938  4688 powershell.exe -EncodedCommand
    parent WmiPrvSE.exe, pid 0x0000000000000248
[+]   23:33:15.996  4688 eventcreate.exe -> decoy System event 102
[*] PowerShell/Operational.evtx: 5 records
[+]   23:33:11.804  4100 host application:
    powershell.exe ... -WindowStyle Hidden -File C:\ProgramData\sysdiag.ps1
[+]   23:33:11.909  4100 host application:
    powershell.exe ... -WindowStyle Hidden -File C:\ProgramData\sysdiag.ps1
[!] note: event logs say DESKTOP-CFP6H8E, briefing says WIN-SEC-OPS-04
    (re-imaged / renamed jump host)
[*] encoded command: 832 base64 chars -> 312 char PowerShell script
    $f = "C:\ProgramData\Diagnostics\diagtrack_cache.dat"; $r = gc $f -Stream
    "syspulse.dat"; $d = [Convert]::FromBase64String($r); $k = [BitConverter]::GetBytes((gi
    $f).LastWriteTimeUtc.ToFileTimeUtc()); for($i=0; $i -lt $d.Length; $i++){ $d[$i] =
    $d[$i] -bxor $k[$i % 8] }; $c = [Text.Encoding]::UTF8.GetString($d)
[+] reads ADS 'syspulse.dat' of diagtrack_cache.dat, base64-decodes,
    XORs with the LastWriteTime FILETIME
[*] $MFT: 168875 records parsed; 2 carry a resident 'syspulse.dat' ADS
[-]   record 154857 (deleted): 213-byte ADS, older leftover - decoy, skipped
[+] record 153662 (in use): diagtrack_cache.dat  ADS 'syspulse.dat' = 233 bytes resident
    $SI created  2021-03-24 06:15:00+00:00  FILETIME 132610401000000000  <- timestomped
    $FN created  2026-11-17 23:32:36.903603+00:00  FILETIME 134394319569036037  <- real
[*] ADS text: BOM + base64 (233 bytes) -> 170 raw bytes
[+] XOR key = FILETIME($FN modified) LE = 0523beedeb76dd01
[+] $LogFile: the same 8-byte FILETIME appears 91x in the MFT redo records for the ADS
[!] the $SI key 008a20057520d701 yields non-UTF-8 garbage (b'~\xf5\xbc\x9b\xea7~u'...)
    - proves the timestomp: only the $FN key decrypts cleanly
[+] plaintext (JSON):
    {"status":"active","channel":"c2.chronos-telemetry.internal","sync_interval":60,
    "payload":"AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}"}
[+] c2 channel: c2.chronos-telemetry.internal | sync_interval: 60 s | status: active
[+] FLAG: AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}
```

What it does:

1. **EVTX timeline.** With `python-evtx` installed the solver prints the three logs in time order
   (log cleared 104/1102, `wevtutil cl` commands, `eventcreate.exe` decoys, the WmiPrvSE-spawned
   encoded PowerShell, and the 4100 host-application events); without it, it notes that and moves on.
2. **Decode the script.** A raw UTF-16LE scan of `Security.evtx` for `-EncodedCommand` works either
   way: 832 Base64 characters decode to a 312-character PowerShell script that reads the
   `syspulse.dat` stream of `diagtrack_cache.dat` and XORs it with the file's `LastWriteTimeUtc`
   FILETIME.
3. **Carve the ADS from `$MFT`.** The built-in MFT reader applies the update-sequence fixups,
   walks the attributes from record + 0x14 and finds every record with a resident named `$DATA`
   attribute `syspulse.dat`: record 153662 (in use) and record 154857 (deleted, decoy). It prints
   `$SI` vs `$FN` timestamps for the live record — `$SI` is stomped to 2021, `$FN` keeps the real
   2026-11-17 23:32:36.903603.
4. **Derive the key and decrypt.** The XOR key is the little-endian `$FN` modified FILETIME
   (134394319569036037 → `0523beedeb76dd01`); the same 8 bytes appear 91 times in `$LogFile`. The
   `$SI` key is tried too and shown to give non-UTF-8 garbage. The decrypted text is a
   backslash-escaped JSON string; unescaping `\"` → `"` and parsing yields the `payload` — the flag.

Notes: standard library only on the flag path (`zipfile`, `struct`, `base64`, `json`, `re`);
`python-evtx` is optional and only used for the printed timeline. About ten seconds per run (most
of it reading the 173 MB `$MFT`). Read-only.

---

## solve_shadowcourier.py — Shadow Courier

Expected output:

```
[*] reading challenge/shadow_courier.zip
[*] outer attachment is a normal ZIP -> shadow_courier/DeepLinkDropper.apk
[*] DeepLinkDropper.apk: 6,948 bytes
[*] APK entries: AndroidManifest.xml, resources.arsc, classes.dex, assets/vault.enc
[+] package com.ajccbc.authenticator  label 'CyberAuth Authenticator'  v1.0.0
[+] exported activity .Stage2Activity (VIEW / DEFAULT / BROWSABLE)
    deep link: cyberauth://stage2/unlock
[*] classes.dex: Stage2Activity.handleDeepLink()
    scheme='cyberauth' host='stage2' path='/unlock'
    auth_token == 'CYBER-MASTER-2026'  action == 'decrypt'
[+] assets/vault.enc: 384 bytes
    bytes  0..15  = 414a434342435f5354414745325f4956  ASCII 'AJCCBC_STAGE2_IV'
    bytes 16..end = 368-byte AES-CBC ciphertext
[*] unlockVault(): key = SHA-256(auth_token + ':' + 'AJCCBC_SEC_VAULT_2026')[:16]
[+] AES-128 key = 9c1d22017a0c30b366937f837dc1bf81
[+] IV          = 414a434342435f5354414745325f4956
[*] decrypting AES-128-CBC / PKCS#5 ...
[+] plaintext (359 bytes) is JSON:
    {
      "status": "unlocked",
      "build": "stage2_release_v1.0.4",
      "timestamp": 1773142800,
      "telemetry": {
        "c2_channel": "https://auth.internal.corp/gateway/v2",
        "agent_id": "DROPER-NODE-88219",
        "access_token": "AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}",
        "notes": "Stage 2 drop successful. Persistent token initialized."
      }
    }
[+] FLAG: AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}
# deep link -> token check -> SHA-256 key -> IV from asset -> AES-CBC -> JSON access_token
```

What it does:

1. **Read the APK.** Opens `shadow_courier.zip` and `DeepLinkDropper.apk` in memory, pulls the
   package name from the binary manifest, the label from `resources.arsc` and the DEX string table.
2. **Find the deep link.** Reports the exported `Stage2Activity` with its `VIEW` / `DEFAULT` /
   `BROWSABLE` filter and `cyberauth://stage2/unlock` data element, then confirms the hardcoded
   checks (`cyberauth`, `stage2`, `/unlock`, `CYBER-MASTER-2026`, `decrypt`).
3. **Derive the key and IV.** `SHA-256("CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026")[:16]`; the IV is
   the first 16 bytes of `assets/vault.enc` (`AJCCBC_STAGE2_IV`), the remaining 368 bytes are the
   AES-128-CBC/PKCS#5 ciphertext.
4. **Decrypt and parse.** Its own pure-Python AES-128-CBC implementation decrypts the asset,
   strips the padding and prints the JSON; the `access_token` field is the flag.

Notes: standard library only (`zipfile`, `hashlib`, `json`, `struct`). Read-only, under a second.

---

## solve_roguemdm.py — Rogue MDM Core

Expected output:

```
[*] reading challenge/rogue_mdm_core.zip
[*] outer attachment is a normal ZIP -> rogue_mdm_core/RogueMDM.apk
[*] RogueMDM.apk: 10,953 bytes
[*] APK entries: lib/x86_64/libmdmcore.so, lib/arm64-v8a/libmdmcore.so, AndroidManifest.xml, classes.dex
[+] package com.ajccbc.mdm  label 'Enterprise MDM Agent'  v1.0.0
[+] MainActivity: System.loadLibrary('mdmcore') -> native verifyEnrollment(String)
[+] lib/x86_64/libmdmcore.so: 14,376 bytes, .rodata 714 bytes
[+] lib/arm64-v8a/libmdmcore.so: 67,680 bytes, .rodata 800 bytes
[*] anti-analysis in JNI_OnLoad target:
    fopen('/proc/self/status') -> 'TracerPid:' > 0 rejects
    access() checks 8 su paths: /system/bin/su, /system/xbin/su, /sbin/su ...
[*] enrollment gate: strlen(input) == 16, then state = SBOX[input]
[+] SBOX @ .rodata+0x100: 3f 70 df bb 24 48 d2 92 ... (256 B, permutation)
[+] 8 round keys (128 B), target = fb0083a003367295d709eabe36da1dbb
[+] arm64-v8a tables identical (SBOX, 8 keys, target, 58-byte mask)
[*] inverting 8 rounds (guess old[0], derive old[1..15], check byte 15) ...
[+] pre-SBOX state = 156d15e141a21d2341e1b5dc8ce14391
[+] inverse SBOX    = 4d444d2d414c5048412d5345432d3236
[+] passcode        = 'MDM-ALPHA-SEC-26'
[+] re-encrypt(passcode) == target: True
[*] building 58-byte token: out[i] = MASK[i] ^ (0x5a+7i) ^ SBOX[(code[i%16]+13i+0x37)&0xff]
[+] FLAG: AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}
# JNI verifyEnrollment -> TracerPid + su checks -> SBOX -> 8 rounds -> invert -> rebuild token
```

What it does:

1. **Read the APK and both native builds.** Parses the ELF64 section headers of
   `lib/x86_64/libmdmcore.so` and `lib/arm64-v8a/libmdmcore.so` to extract `.rodata`, and lists the
   anti-analysis strings (`/proc/self/status`, `TracerPid:`, the eight `su` paths).
2. **Locate the tables.** Finds the 256-byte S-box by checking for a permutation of 0x00..0xff,
   then reads the eight 16-byte round keys, the 16-byte target and the 58-byte mask that follow it,
   and asserts that the arm64-v8a tables are byte-identical.
3. **Invert the eight rounds.** For each round, guesses `old[0]` (0..255), derives `old[1..15]`
   from the round equations and keeps the guess that satisfies byte 15; applies the inverse S-box to
   the pre-round state to recover the 16-byte passcode, then re-encrypts it to confirm it hits the
   target.
4. **Rebuild the token.** Runs the 58-byte output loop over the recovered passcode, the S-box and
   the mask; the result is the flag.

Notes: standard library only (`zipfile`, `struct`). Read-only, well under a second.

---

## solve_stealthdrm.py — Stealth DRM Guard

Expected output:

```
[*] reading challenge/stealth_drm_guard.zip
[*] outer attachment is a normal ZIP -> stealth_drm_guard/StealthDRM.apk
[*] StealthDRM.apk: 11,525 bytes
[*] APK entries: lib/x86_64/libdrmguard.so, AndroidManifest.xml, resources.arsc, classes.dex, assets/stage2.bin
[+] package com.ajccbc.drm  v1.0.0  launcher .GuardActivity
[+] classes.dex: System.loadLibrary('drmguard') -> native loadSecureCore()Z, verifyLicense(String)
[+] lib/x86_64/libdrmguard.so: 18,392 bytes, .rodata 832 bytes
[*] anti-instrumentation strings: /proc/self/maps, frida, gum-js, gadget, linjector
[*] derive_drm_key(): LCG seed 0x6a09e667, mul 0x19660d, add 0x3c6ef35f
    table1 = 'DRM_STEALTH_CORE_V2_2026_SECURE!' (32 B)
    table2 = 8f3a5cd1904e2b78a31f6dc482513e997b2468da05ec33714f92bd1850a73c65
[+] ChaCha20 key = 8c4249a646eda7715ddc05888a35ce76d174863daf117e2b15698ac0a206a548
[+] nonce = 'AJCCBC_DRM26' (12 B), counter = 0
[*] decrypting assets/stage2.bin (1,952 bytes) with ChaCha20 ...
[+] magic = dex\n035\x00 -> 1,952-byte DEX
[+] class com.ajccbc.drm.core.LicenseManager  methods: activate, checkToken, <clinit>
[+] LicenseManager.CIPHERTEXT = 64 bytes (fill-array-data in <clinit>)
[*] checkToken(): SEC-<a>-<b>-<c>-<d>, four base-16 integers:
    (0xCAFE ^ a) == 0x9350       -> a = 0x59AE
    (0x1337 + b) == 0x864C       -> b = 0x7315
    (c ^ a)      == 0xDF81       -> c = 0x862F
    ((d + b) ^ 0x55AA) == 0x902D -> d = 0x5272
[+] license key = 'SEC-59AE-7315-862F-5272'
[*] activate(): AES-128 key = SHA-256(license key)[:16], AES-128-ECB/PKCS#5
[+] AES-128 key = be16ac9fb034b9e9d26dc076b8056dfd
[+] plaintext (59 B) = AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}
[+] FLAG: AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}
# maps guard -> derive_drm_key -> ChaCha20(stage2.bin) -> LicenseManager -> checkToken -> AES-ECB -> flag
```

What it does:

1. **Read the APK and the guard strings.** Lists the entries, parses `AndroidManifest.xml` for the
   package name, and scans `.rodata` of `lib/x86_64/libdrmguard.so` for the anti-instrumentation
   strings (`/proc/self/maps`, `frida`, `gum-js`, `gadget`, `linjector`).
2. **Rebuild the ChaCha20 key.** Locates the two 32-byte tables after
   `DRM_STEALTH_CORE_V2_2026_SECURE!` and replays `derive_drm_key()`: a 32-bit LCG seeded with
   `0x6a09e667` (multiplier `0x19660d`, increment `0x3c6ef35f`), one step per key byte, mixed with
   the tables and an incrementing counter.
3. **Unpack `stage2.bin`.** Implements ChaCha20 (RFC 8439) with nonce `AJCCBC_DRM26`, counter 0,
   checks the `dex\n035` magic and parses the decrypted DEX just enough to find
   `LicenseManager`, its strings and the 64-byte `CIPHERTEXT` payload from `<clinit>`.
4. **Solve the license gate and decrypt.** Inverts the four `checkToken` equations to
   `SEC-59AE-7315-862F-5272`, derives the AES-128 key `SHA-256(token)[:16]` and decrypts the
   ciphertext with its own pure-Python AES-128-ECB + PKCS#5 unpadding; the plaintext is the flag.

Notes: standard library only (`zipfile`, `struct`, `hashlib`, `re`). Read-only, under a second.

---

## solve_bastionsentinel.py — Bastion Sentinel

Expected output:

```
[*] reading challenge/bastion_sentinel.zip
[*] bastion_agent: 18632 bytes, x86-64 PIE ELF (entry 0x1d90)
[*] triage: AUTH-XXXX-XXXX-XXXX (19 characters) - 19 chars, prefix AUTH-, digits only
[*] DFA: 8 states x 256 transitions at .rodata+0x260 (0xff = reject)
    state 0: '1'->1, 'A'->2
    state 1: '9'->7
    state 2: '-'->4, '3'->6, '8'->3, 'U'->3
    state 3: '4'->4, '7'->2, 'T'->4
    state 4: '2'->5, '7'->3, '8'->0, 'H'->2
    state 5: '-'->5, '8'->4
    state 6: '-'->6, '1'->6, '9'->2
    state 7: (none)
[*] ciphertext: 62 bytes at .rodata+0x220
    CTR counter starts at int(b'SENTINEL_IV_2026', 16), big-endian, +1 per block
[*] accepted language: 11,056,521 keys of length 19 (DP over the DFA)
[*] enumerating with 8 workers (pycryptodome)
    per key: SHA-256(key)[:16] -> AES-128; block 0 must decrypt to printable text
[+] enumerated 11,056,521 accepted keys in 81.4s; 5 candidates have a printable block 0
[+]   A-778TH87U787-7T819 -> b'!X&)+Me3-y&m Z'... (binary, not a payload)
[+]   A-8AU784773119UT819 -> b',aM^1>:0xu D _'... (binary, not a payload)
[+]   AU7393--11-93984819 -> b'\rGGeM27s~S\r6oW'... (binary, not a payload)
[+]   AU7873-939393984819 -> b'0;0Eb[@KmM(mdo'... (binary, not a payload)
[+]   AUTH-7731-9842-8819 -> flag payload:
      AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}
[+] activation key: AUTH-7731-9842-8819
[+] FLAG: AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}
```

What it does:

1. **Triage and ELF metadata.** Reads the triage note inside the zip (`AUTH-XXXX-XXXX-XXXX`,
   19 characters), reports the ELF size/entry point and the anti-debug strings (`TracerPid:`,
   `PTRACE_TRACEME`).
2. **Recover the DFA.** Reads the 8 × 256 transition table at `.rodata+0x260` (`0xff` = reject),
   prints the non-reject transitions per state, and counts the accepted language with a DP over the
   DFA (11,056,521 strings of length 19).
3. **Read the payload parameters.** The 62-byte ciphertext sits at `.rodata+0x220`; the CTR counter
   starts at `int("SENTINEL_IV_2026", 16)` big-endian and increments by one per 16-byte block, with
   `AES-128(key = SHA-256(candidate)[:16])` as the block cipher.
4. **Enumerate and filter.** A DP-pruned DFS enumerates every accepted key across worker processes;
   a key is kept only if its first decrypted block is printable, then the survivors are decrypted
   in full. One key decrypts to the flag payload: `AUTH-7731-9842-8819`.

Notes: standard library only (pure-Python AES-128); `pycryptodome` is used automatically when
installed. Read-only. About 80 s with PyCryptodome on 8 cores.

---

## solve_spectrecore.py — Spectre Core

Expected output:

```
[*] reading challenge/spectre_core.zip
[*] spectre_runner: 14584 bytes, x86-64 PIE ELF (SpectreVM Execution Engine v2.4)
[*] firmware.spc: 4528 bytes = 16-byte header + 564 x 8-byte instructions
    magic SPC\x01, version 1, entry IP 0
[*] instruction: opcode u8 | regA u8 | regB u8 | regC u8 | imm32
[*] opcodes: 0x07 halt, 0x13 nop, 0x2e mul, 0x37 movimm, 0x4b xor,
    0x5a mov, 0x6d rol, 0x7e add, 0x81 ror, 0x92 sub,
    0xa4 jmp, 0xb9 jnz, 0xcc jz, 0xd8 cmp, 0xe5 getc, 0xf2 putc
[*] firmware prints '[?] Enter activation token: '
    then 8 x getc -> r0 = LE32(b0..b3), r1 = LE32(b4..b7)
[*] 8 Feistel rounds:  r0, r1 = r1, ((r1 ^ K) * 0x9e3779b9) ^ rol(r1, 13) ^ r0
    K = 1337c0de 5f3759df deadbeef cafebabe 8badf00d feedface 0d15ea5e baadf00d
[*] accept check after round 8: r0 = 0xbd387d27, r1 = 0xd6b6d3c9
[*] inverting the rounds: old_r1 = new_r0, old_r0 = new_r1 ^ F(new_r0, K)
[+] input words: r0 = 0x43335053, r1 = 0x21335254
[+] activation token: SP3CTR3!  (5350334354523321)
[*] emulating the 564-instruction firmware with that token:
    [?] Enter activation token: 
    [+] Activation confirmed! Decrypting secure payload...
    [+] Flag: AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}
[+] FLAG: AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}
```

What it does:

1. **Read the runner and the firmware.** Reports the ELF metadata and the `firmware.spc` header
   (`SPC\x01`, version 1, 564 instructions, entry 0), and lists the 16 opcodes decoded from the
   runner's dispatch table.
2. **Decode the firmware.** Disassembles the 564 eight-byte instructions (`opcode u8 | regA u8 |
   regB u8 | regC u8 | imm32`) and recognises the prompt, the eight `getc` reads packed into
   `(r0, r1)`, the eight Feistel rounds and the accept constants `0xbd387d27` / `0xd6b6d3c9`.
3. **Invert the rounds.** Runs the Feistel network backwards (`old_r1 = new_r0`,
   `old_r0 = new_r1 ^ ((new_r0 ^ K) * 0x9e3779b9) ^ rol(new_r0, 13)`) with the eight embedded round
   keys, recovering the 8-byte token `SP3CTR3!`.
4. **Emulate the VM.** Interprets the firmware with that token on stdin, including the 16-round
   payload stream, and prints the output — the flag.

Notes: standard library only (`zipfile`, `struct`). Read-only, under a second.

---

## solve_hyperionaegis.py — Hyperion Aegis

Expected output:

```
[*] reading challenge/hyperion_aegis.zip
[*] hyperion_sentinel: 18672 bytes, x86-64 PIE ELF (entry 0x1f50)
[*] checks: TracerPid == 0 in /proc/self/status, ptrace(PTRACE_TRACEME) == 0,
    FNV-1a over the JIT buffer, 8 MBA constraint equations
[*] JIT blob: 0x690 bytes at .rodata+0x4a0, rolling XOR k0=0x5a, k'=37*k+13+i
[+] FNV-1a over the decoded buffer: 0xd57ff0d0 (binary expects 0xd57ff0d0) -> OK
[*] JIT code: 564 instructions, 8 constraint blocks on the 8 key dwords
[*] decoded MBA constraints (linear over Z/2^32, coefficients after simplification):
    eq0: 12w0 + 1w1 + 6w2 + 2w3 + 14w4 + 15w5 + 5w6 + 8w7 = 0x38987525
    eq1: 9w0 + 14w1 + 10w2 + 15w3 + 7w4 + 3w5 + 1w6 + 14w7 = 0xb6f2d8e9
    eq2: 9w0 + 10w1 + 7w2 + 4w3 + 11w4 + 8w5 + 2w6 + 11w7 = 0xe64d80c8
    eq3: 4w0 + 5w1 + 1w2 + 8w3 + 13w4 + 12w5 + 4w6 + 6w7 = 0x3171fa1e
    eq4: 9w0 + 6w1 + 15w2 + 5w3 + 10w4 + 2w5 + 11w6 + 14w7 = 0x0c300ac1
    eq5: 11w0 + 3w1 + 9w2 + 13w3 + 10w4 + 11w5 + 11w6 + 1w7 = 0x360aaf91
    eq6: 11w0 + 9w1 + 8w2 + 5w3 + 1w4 + 3w5 + 3w6 + 8w7 = 0x837734d3
    eq7: 2w0 + 15w1 + 14w2 + 11w3 + 12w4 + 10w5 + 8w6 + 15w7 = 0x7a9534d9
[*] Gaussian elimination mod 2^32 (matrix is invertible mod 2):
[+] key words: 33505948 4e303152 4745415f 4a5f5349 4d5f5431 535f4142 45564c4f 39395f52
[+] activation key: HYP3R10N_AEGIS_J1T_MBA_SOLVER_99
[*] re-evaluating the 8 MBA blocks on the key: 8/8 satisfied
[*] SHA-256(key) = f888d2e5f2fa755a379c16149ebf895f39f94ede41f0ba88178178d8fa6a4d5b
[*] ChaCha20 key=digest, counter=1, nonce=b'HYP3R10N_AEG' -> 65 bytes XOR .rodata+0x440
[+] payload integrity check (pt[i]^0x7f == .rodata+0x300): OK
[+] plaintext: AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}
[+] FLAG: AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}
```

What it does:

1. **Recon and guards.** Reports the ELF metadata and the anti-debug checks (`TracerPid == 0`,
   `ptrace(PTRACE_TRACEME) == 0`).
2. **Decode the JIT blob.** XOR-decodes the `0x690` bytes at `.rodata+0x4a0` with the rolling key
   (`k0 = 0x5a`, `k' = 37*k + 13 + i`), verifies the FNV-1a hash `0xd57ff0d0`, and disassembles the
   583 instructions.
3. **Extract and solve the MBA system.** Simplifies the eight mixed boolean-arithmetic blocks to
   linear equations over Z/2^32 in the eight key dwords, then solves them by Gaussian elimination
   (the matrix is invertible mod 2) to get `HYP3R10N_AEGIS_J1T_MBA_SOLVER_99`, and re-evaluates the
   eight blocks on the key to confirm 8/8.
4. **Decrypt the payload.** `SHA-256(key)` is the ChaCha20 key (counter 1, nonce `HYP3R10N_AEG`),
   XORed with `.rodata+0x440..0x480`, then checked against `.rodata+0x300` XOR `0x7f` — the
   plaintext is the flag.

Notes: standard library only (`zipfile`, `struct`, `hashlib`). Read-only, under a second.

---

## Files

| File | Purpose |
|---|---|
| `solve_scadapulse.py` | SCADA Pulse solver |
| `solve_ticketsentinel.py` | Ticket Sentinel solver |
| `solve_echokem.py` | Echo KEM solver (includes the pure-Python LLL) |
| `solve_chimeragate.py` | Chimera Gate solver (PNG/ZIP polyglot carver) |
| `solve_covertpixel.py` | Covert Pixel Dispatcher solver (pure-Python PNG decoder + seeded shuffle) |
| `solve_silentresonance.py` | Silent Resonance solver (Goertzel carrier scan, envelope timing, FSK demod) |
| `solve_stickyfingers.py` | Sticky Fingers solver (pure-stdlib `regf` reader, USBSTOR / MountedDevices / shell bags) |
| `solve_chronosanomaly.py` | Chronos Anomaly solver (EVTX timeline, `$MFT` ADS carver, timestomp-aware XOR) |
| `solve_shadowcourier.py` | Shadow Courier solver (APK manifest/DEX strings, SHA-256 key, pure-Python AES-128-CBC) |
| `solve_roguemdm.py` | Rogue MDM Core solver (ELF64 `.rodata` tables, S-box + 8-round inversion, token builder) |
| `solve_stealthdrm.py` | Stealth DRM Guard solver (LCG key derivation, ChaCha20, DEX parser, AES-128-ECB) |
| `solve_bastionsentinel.py` | Bastion Sentinel solver (DFA DP + enumeration, SHA-256 key, AES-128-CTR) |
| `solve_spectrecore.py` | Spectre Core solver (SpectreVM decoder/emulator, Feistel inversion) |
| `solve_hyperionaegis.py` | Hyperion Aegis solver (rolling-XOR JIT decoder, FNV-1a, MBA linear solver, ChaCha20) |
| `../challenge/hydrapulse_telemetry.py` | SCADA Pulse: device logic (LCG stream cipher, unknown `a`, `c`) |
| `../challenge/telemetry_capture.json` | SCADA Pulse: capture (5 known-plaintext packets + emergency packet) |
| `../challenge/dispatch_service.py` | Ticket Sentinel: ticket verifier + vault |
| `../challenge/gf2p128.py` | Ticket Sentinel: GF(2^128) arithmetic (NIST SP 800-38D) |
| `../challenge/intercepted_tickets.json` | Ticket Sentinel: two tickets under a reused nonce + target command |
| `../challenge/echo_kem.py` | Echo KEM: Echo-LWE KEM + self-contained AES-256-CTR |
| `../challenge/public_data.json` | Echo KEM: public key, ciphertext, encrypted flag |
| `../challenge/chimera-gate.zip` | Chimera Gate: outer zip containing the badge PNG/ZIP polyglot |
| `../challenge/covert-pixel-dispatcher.zip` | Covert Pixel Dispatcher: avatar PNG + incident_intel.txt |
| `../challenge/silent-resonance.zip` | Silent Resonance: auditorium_ambient.wav + sensor_telemetry.log |
| `../challenge/sticky-fingers.zip` | Sticky Fingers: NTUSER.DAT, UsrClass.dat, SYSTEM, SOFTWARE, setupapi.dev.log |
| `../challenge/chronos_anomaly.zip` | Chronos Anomaly: briefing, `$MFT`, `$LogFile`, three EVTX logs |
| `../challenge/shadow_courier.zip` | Shadow Courier: `DeepLinkDropper.apk` (exported `Stage2Activity`, `assets/vault.enc`) |
| `../challenge/rogue_mdm_core.zip` | Rogue MDM Core: `RogueMDM.apk` (x86_64 + arm64-v8a `libmdmcore.so`) |
| `../challenge/stealth_drm_guard.zip` | Stealth DRM Guard: `StealthDRM.apk` (`libdrmguard.so`, `assets/stage2.bin`) |
| `../challenge/bastion_sentinel.zip` | Bastion Sentinel: `bastion_agent` ELF + triage note |
| `../challenge/spectre_core.zip` | Spectre Core: `spectre_runner` ELF + `firmware.spc` |
| `../challenge/hyperion_aegis.zip` | Hyperion Aegis: `hyperion_sentinel` ELF + handout |
