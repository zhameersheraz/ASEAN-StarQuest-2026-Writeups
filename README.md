<p align="center">
  <img src="assets/asean-logo.png" alt="ASEAN StarQuest CTF 2026" width="150">
</p>

<h1 align="center">ASEAN StarQuest CTF 2026 — write-ups</h1>

Sixteen challenges in six categories — `[ASEAN] Cryptography` (3), `[ASEAN] Steganography` (3), `[ASEAN] Forensics` (2), `[ASEAN] Mobile Security` (3), `[ASEAN] Reverse Engineering` (3) and `[ASEAN] Web Exploitation` (2) — individual entry, solved by **zham**:

| # | Challenge | Category | Points | Flag |
|---|---|---|---|---|
| 01 | **SCADA Pulse** (challenge 429) | [ASEAN] Cryptography | 100 PTS | `AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}` |
| 02 | **Ticket Sentinel** (challenge 430) | [ASEAN] Cryptography | 200 PTS | `AJCCBC{gcm_f0rb1dd3n_gh4sh_k3y-c0df528bedafd8af5cb5a6e7cb78231b}` |
| 03 | **Echo KEM** (challenge 428) | [ASEAN] Cryptography | 300 PTS | `AJCCBC{lll_sh0rt_v3ct0r_lwe_brk-5a5c640312c6ee24db460c9dab89f99a}` |
| 04 | **Chimera Gate** (challenge 443) | [ASEAN] Steganography | 100 PTS | `AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}` |
| 05 | **Covert Pixel Dispatcher** (challenge 444) | [ASEAN] Steganography | 200 PTS | `AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}` |
| 06 | **Silent Resonance** (challenge 445) | [ASEAN] Steganography | 300 PTS | `AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}` |
| 07 | **Sticky Fingers** (challenge 433) | [ASEAN] Forensics | 100 PTS | `AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}` |
| 08 | **Chronos Anomaly** (challenge 431) | [ASEAN] Forensics | 200 PTS | `AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}` |
| 09 | **Shadow Courier** (challenge 435) | [ASEAN] Mobile Security | 100 PTS | `AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}` |
| 10 | **Rogue MDM Core** (challenge 434) | [ASEAN] Mobile Security | 200 PTS | `AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}` |
| 11 | **Stealth DRM Guard** (challenge 436) | [ASEAN] Mobile Security | 300 PTS | `AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}` |
| 12 | **Bastion Sentinel** (challenge 440) | [ASEAN] Reverse Engineering | 100 PTS | `AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}` |
| 13 | **Spectre Core** (challenge 442) | [ASEAN] Reverse Engineering | 200 PTS | `AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}` |
| 14 | **Hyperion Aegis** (challenge 441) | [ASEAN] Reverse Engineering | 300 PTS | `AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}` |
| 15 | **Naval Struts** (challenge 454, port 10090) | [ASEAN] Web Exploitation | 200 PTS | `AJCCBC{struts2_s2_016_d3cl4ss1f13d_0gnl_rce_v4ult_X6zk4CUjS9c2kt2q}` |
| 16 | **Iron Monolith rock band** (challenge 452, Monsta FTP on port 10070) | [ASEAN] Web Exploitation | 200 PTS | `AJCCBC{d3stroy_3v1l_c0rp_w1th_p4r1ty_zjG0LrJS5Pd32jI8}` |

> Read them online: **https://asean-starquest-2026-writeups.pages.dev/** (Cloudflare Pages,
> deployed from this repository). Every `writeups/*.html` is also self-contained — the
> screenshots are inlined — so a single file opens from disk with no server.

## What is inside

```
ASEAN-StarQuest-2026-Writeups/
├── README.md                          # this file
├── index.html                         # landing page: 16 cards in 6 category sections, event poster, card thumbnails
├── 404.html                           # not-found page in the same theme
├── writeups/
│   ├── scada-pulse.html               # 01 — LCG keystream recovery (single self-contained HTML)
│   ├── ticket-sentinel.html           # 02 — AES-GCM nonce reuse + GHASH key recovery
│   ├── echo-kem.html                  # 03 — biased-secret LWE, embedding lattice + LLL
│   ├── chimera-gate.html              # 04 — PNG/ZIP trailer polyglot, carving after IEND
│   ├── covert-pixel-dispatcher.html   # 05 — CRC32-seeded shuffled LSB stego in a PNG avatar
│   ├── silent-resonance.html          # 06 — near-ultrasonic 50-baud FSK in a WAV recording
│   ├── sticky-fingers.html            # 07 — Windows registry USB / shell-bag trace
│   ├── chronos-anomaly.html           # 08 — EVTX timeline, $MFT alternate data stream, timestomping
│   ├── shadow-courier.html            # 09 — exported Android deep link, SHA-256 key, AES-CBC vault
│   ├── rogue-mdm-core.html            # 10 — JNI S-box + eight-round block, token rebuild
│   ├── stealth-drm-guard.html         # 11 — anti-Frida native guard, ChaCha20-packed DEX, AES-ECB
│   ├── bastion-sentinel.html          # 12 — 8-state DFA validator, SHA-256 + AES-128-CTR enumeration
│   ├── spectre-core.html              # 13 — custom 16-opcode VM, Feistel firmware inversion
│   ├── hyperion-aegis.html            # 14 — rolling-XOR JIT, FNV-1a, MBA linear system, ChaCha20
│   ├── naval-struts.html              # 15 — Struts 2 OGNL injection through a Content-Type header
│   └── iron-monsta-ftp.html           # 16 — anonymous Monsta FTP share, edit action in the login POST
├── assets/                            # screenshots used in the write-ups (also inlined in the HTML)
│   ├── asean-logo-src.png             # event logo source (astronaut helmet over the wordmark)
│   ├── asean-logo.png                 # full logo, transparent background
│   ├── asean-mark.png                 # helmet only, used as the header mark
│   ├── favicon.png                    # 64 px favicon
│   ├── apple-touch-icon.png           # 180 px touch icon
│   ├── scadapulse-00-card.jpg         # SCADA Pulse challenge card
│   ├── scadapulse-01-recon.png        # ls + HydraPulseCipher docstring / keystream()
│   ├── scadapulse-02-keystream.png    # known plaintext XOR ciphertext -> X1..X5
│   ├── scadapulse-03-params.png       # differences -> a, c mod 2^64, recurrence check
│   ├── scadapulse-04-solve.png        # full solver run -> flag
│   ├── ticketsentinel-00-card.jpg     # Ticket Sentinel challenge card
│   ├── ticketsentinel-01-recon.png    # ls + digest / commitment / vault-unlock code
│   ├── ticketsentinel-02-nonce.png    # same nonce -> same keystream -> target ciphertext
│   ├── ticketsentinel-03-forge.png    # degree-6 polynomial -> H, S, forged tag
│   ├── ticketsentinel-04-solve.png    # full solver run -> flag
│   ├── echokem-00-card.jpg            # Echo KEM challenge card
│   ├── echokem-01-recon.png           # parameters, biased keygen, public_data.json summary
│   ├── echokem-02-lattice.png         # 73-dim embedding lattice + LLL -> s'
│   ├── echokem-03-solve.png           # full solver run -> flag
│   ├── chimera-00-card.png            # Chimera Gate challenge card (100 PTS, Steganography)
│   ├── chimera-01-badge.png           # the badge_verification.png employee badge itself
│   ├── chimera-02-recon.png           # unzip + file/ls on the badge PNG
│   ├── chimera-03-carve.png           # IEND boundary -> trailing ZIP carved and listed
│   ├── chimera-04-solve.png           # full solver run -> flag
│   ├── covertpixel-00-card.png        # Covert Pixel Dispatcher challenge card (200 PTS)
│   ├── covertpixel-01-avatar.png      # the profile_avatar.png pixel-art avatar itself
│   ├── covertpixel-02-recon.png       # unzip, file, intel excerpt, PNG chunk walk / CRC32(IHDR)
│   ├── covertpixel-03-extract.png     # seeded shuffle + steered LSBs -> L=550 -> JSON
│   ├── covertpixel-04-solve.png       # full solver run -> flag
│   ├── silentresonance-00-card.png    # Silent Resonance challenge card (300 PTS)
│   ├── silentresonance-01-recon.png   # unzip, WAV params, spectral anomaly report excerpt
│   ├── silentresonance-02-spectrum.png    # FFT top bins: 19,000 / 20,000 Hz, band dB deltas
│   ├── silentresonance-03-demod.png   # 1 ms envelope, 20 ms runs, FSK demod -> frame
│   ├── silentresonance-04-solve.png   # full solver run -> flag
│   ├── silentresonance-05-spectrogram.png # 17-21 kHz spectrogram of the whole capture (rendered)
│   ├── stickyfingers-00-card.png      # Sticky Fingers challenge card (100 PTS, Forensics)
│   ├── stickyfingers-01-recon.png     # unzip, file listing, setupapi.dev.log grep/sed
│   ├── stickyfingers-02-usb.png       # USBSTOR serial, E: mapping, RecentDocs, MountPoints2
│   ├── stickyfingers-03-shellbag.png  # BagMRU chain E: -> ... -> TOKEN-<hex> -> ASCII
│   ├── stickyfingers-04-solve.png     # full solver run -> flag
│   ├── chronosanomaly-00-card.png     # Chronos Anomaly challenge card (200 PTS, Forensics)
│   ├── chronosanomaly-01-recon.png    # unzip, file sizes, briefing excerpt
│   ├── chronosanomaly-02-evtx.png     # EVTX timeline: wiped logs, decoys, WmiPrvSE encoded PS
│   ├── chronosanomaly-03-decode.png   # decode -EncodedCommand -> PowerShell script
│   ├── chronosanomaly-04-mft.png      # $MFT records with the syspulse.dat ADS, $SI vs $FN
│   ├── chronosanomaly-05-solve.png    # full solver run -> flag
│   ├── shadowcourier-00-card.png      # Shadow Courier challenge card (100 PTS, Mobile Security)
│   ├── shadowcourier-01-recon.png     # unzip, APK listing, debug certificate, vault.enc IV
│   ├── shadowcourier-02-deeplink.png  # manifest intent filter + DEX deep-link constants
│   ├── shadowcourier-03-vault.png     # SHA-256 key + AES-CBC decryption -> JSON
│   ├── shadowcourier-04-solve.png     # full solver run -> flag
│   ├── roguemdm-00-card.png           # Rogue MDM Core challenge card (200 PTS, Mobile Security)
│   ├── roguemdm-01-recon.png          # unzip, APK entries, two ABI builds, signing certificate
│   ├── roguemdm-02-native.png         # JNI strings: TracerPid, su paths, verifyEnrollment
│   ├── roguemdm-03-cipher.png         # S-box row, round keys, target, 58-byte mask
│   ├── roguemdm-04-solve.png          # full solver run -> flag
│   ├── stealthdrm-00-card.png         # Stealth DRM Guard challenge card (300 PTS, Mobile Security)
│   ├── stealthdrm-01-recon.png        # unzip, APK sizes (928-byte DEX, 18 KB .so), certificate
│   ├── stealthdrm-02-key.png          # guard strings, stage2.bin entropy, LCG key derivation
│   ├── stealthdrm-03-dex.png          # decrypted stage2.dex strings + dex\n035 magic
│   ├── stealthdrm-04-solve.png        # full solver run -> flag
│   ├── bastionsentinel-00-card.png    # Bastion Sentinel challenge card (100 PTS, Reverse Engineering)
│   ├── bastionsentinel-01-recon.png   # unzip, ELF metadata, triage note, anti-debug strings
│   ├── bastionsentinel-02-dfa.png     # DFA transition table and accepted-language count
│   ├── bastionsentinel-03-brute.png   # CTR ciphertext, key derivation, enumeration -> AUTH key
│   ├── bastionsentinel-04-solve.png   # full solver run -> flag
│   ├── spectrecore-00-card.png        # Spectre Core challenge card (200 PTS, Reverse Engineering)
│   ├── spectrecore-01-recon.png       # unzip, ELF strings, firmware header and instruction layout
│   ├── spectrecore-02-vm.png          # opcode table and firmware disassembly
│   ├── spectrecore-03-rounds.png      # Feistel rounds, round keys, inversion -> SP3CTR3!
│   ├── spectrecore-04-solve.png       # full solver run -> flag
│   ├── hyperionaegis-00-card.png      # Hyperion Aegis challenge card (300 PTS, Reverse Engineering)
│   ├── hyperionaegis-01-recon.png     # unzip, ELF metadata, handout, anti-debug strings
│   ├── hyperionaegis-02-jit.png       # rolling-XOR JIT blob, FNV-1a check, JIT disassembly
│   ├── hyperionaegis-03-mba.png       # eight MBA blocks simplified to linear equations
│   ├── hyperionaegis-04-solve.png     # full solver run -> flag
│   ├── navalstruts-00-card.png        # Naval Struts challenge card (200 PTS, Web Exploitation)
│   ├── ironmonsta-00-card.png         # Iron Monolith rock band challenge card (200 PTS, Web Exploitation)
│   └── asean-starquest-poster.jpg     # event poster on the landing page
├── scripts/
│   ├── solve_scadapulse.py            # Kali-ready solver (Python 3.8+, stdlib only)
│   ├── solve_ticketsentinel.py        # Kali-ready solver (Python 3.8+, stdlib + challenge modules)
│   ├── solve_echokem.py               # Kali-ready solver (Python 3.8+, numpy + pure-Python LLL)
│   ├── solve_chimeragate.py           # Kali-ready solver (Python 3.8+, stdlib only)
│   ├── solve_covertpixel.py           # Kali-ready solver (Python 3.8+, stdlib only, built-in PNG decoder)
│   ├── solve_silentresonance.py       # Kali-ready solver (Python 3.8+, stdlib only, Goertzel demod)
│   ├── solve_stickyfingers.py         # Kali-ready solver (Python 3.8+, stdlib only, built-in regf reader)
│   ├── solve_chronosanomaly.py        # Kali-ready solver (Python 3.8+, stdlib; python-evtx optional)
│   ├── solve_shadowcourier.py         # Kali-ready solver (Python 3.8+, stdlib only, built-in AES-CBC + DEX strings)
│   ├── solve_roguemdm.py              # Kali-ready solver (Python 3.8+, stdlib only, built-in ELF64 + S-box inversion)
│   ├── solve_stealthdrm.py            # Kali-ready solver (Python 3.8+, stdlib only, ChaCha20 + AES-128 + DEX parser)
│   ├── solve_bastionsentinel.py       # Kali-ready solver (Python 3.8+, stdlib; pycryptodome optional, ~8x faster)
│   ├── solve_spectrecore.py           # Kali-ready solver (Python 3.8+, stdlib only, firmware decoder + VM emulator)
│   ├── solve_hyperionaegis.py         # Kali-ready solver (Python 3.8+, stdlib only, JIT decoder + Gaussian elimination + ChaCha20)
│   └── README.md                      # usage for all fourteen
└── challenge/                         # original challenge files, untouched
    ├── hydrapulse_telemetry.py        # SCADA Pulse
    ├── telemetry_capture.json         # SCADA Pulse
    ├── dispatch_service.py            # Ticket Sentinel
    ├── gf2p128.py                     # Ticket Sentinel
    ├── intercepted_tickets.json       # Ticket Sentinel
    ├── echo_kem.py                    # Echo KEM
    ├── public_data.json               # Echo KEM
    ├── chimera-gate.zip               # Chimera Gate
    ├── covert-pixel-dispatcher.zip    # Covert Pixel Dispatcher
    ├── silent-resonance.zip           # Silent Resonance
    ├── sticky-fingers.zip             # Sticky Fingers
    ├── chronos_anomaly.zip            # Chronos Anomaly
    ├── shadow_courier.zip             # Shadow Courier
    ├── rogue_mdm_core.zip             # Rogue MDM Core
    ├── stealth_drm_guard.zip          # Stealth DRM Guard
    ├── bastion_sentinel.zip           # Bastion Sentinel
    ├── spectre_core.zip               # Spectre Core
    └── hyperion_aegis.zip             # Hyperion Aegis
```

## SCADA Pulse — the short version

- `hydrapulse_telemetry.py`: `HydraPulseCipher` XORs each payload with 8-byte little-endian outputs
  of a 64-bit LCG, `X_{n+1} = (a * X_n + c) mod 2^64`. `a`, `c` and the seed are not in the file
  (the docstring says they live in eFUSE).
- `telemetry_capture.json`: 5 routine packets, each 8 bytes with known plaintext (`{"t":21}`,
  `{"p":45}`, `{"f":80}`, `{"l":92}`, `{"v":12}`), plus a 138-byte emergency packet with no plaintext.
- Each known plaintext gives one keystream block = one LCG state, so the five packets leak five
  consecutive outputs `X1..X5`.
- Differences cancel `c`: `D_i = X_{i+1} - X_i`, `D_{i+1} = a * D_i (mod 2^64)`. `D1` is odd, so
  `a = D2 * D1^-1 mod 2^64` and `c = X2 - a * X1 mod 2^64`.
  Result: `a = 0x5851f42d4c957f2d`, `c = 0x14057b7ef767814f` (the PCG64 / Knuth MMIX constants);
  the recurrence checks out on all four transitions.
- Continuing the stream from `X5` through the emergency packet gives
  `{"action":"emergency_shutdown","unit_id":"PUMP_STATION_07","auth_token":"..."}` — the
  `auth_token` is the flag.

## Ticket Sentinel — the short version

- `dispatch_service.py`: accepts a ticket only if `sha256(ct || tag) == VERIFICATION_DIGEST`, then
  decrypts the vault with a keystream derived from `sha256(tag || ":vault_release_token")`. The
  target command is `{"action":"vault_export","scope":"master_credentials","admin":1}`.
- `intercepted_tickets.json`: two 65-byte tickets encrypted with AES-128-GCM under the **same
  12-byte nonce** `7e05f72a42592d7b6d61736a`, with known plaintexts and tags.
- Nonce reuse means the same CTR keystream: `keystream = ticket1.pt XOR ticket1.ct` (65 bytes),
  so `ct_target = target_command XOR keystream[:64]`.
- GCM tag is `T = S XOR GHASH_H(C)` with `H = E_K(0^128)` and `S = E_K(J0)`. XOR-ing the two tags
  cancels `S`: `T1 XOR T2 = GHASH_H(C1) XOR GHASH_H(C2)`, a degree-6 polynomial in `H` over
  GF(2^128). Root finding (gcd with `x^(2^128) - x`, Cantor–Zassenhaus trace split) gives
  `H = 0x5599a99531b8bc5a00d2fdfe9bdb523c`, then `S = 0x2d975e112ee215fb0992fb50169e76e1`.
- Forge `tag = S XOR GHASH_H(ct_target) = ce67d86ae03ccb7e2735d6fecea77a52`; its
  `sha256(ct || tag)` equals `VERIFICATION_DIGEST`, so `verify_ticket()` returns `SUCCESS` and the
  vault releases the flag.

## Echo KEM — the short version

- `echo_kem.py`: Echo-LWE KEM with `Q = 12289`, `N = 32`, `M = 40`, `L = 128`, `BIAS = 40`.
  Keygen: `s = choice([-1,0,1], 32) + 40` (so every `s_i` is **39, 40 or 41**), `e in [-2,2]^40`,
  `b = A s + e mod Q`. Ciphertext `C1 = R A + E1`, `c2 = R b + e2 + (Q//2) m`.
- Strip the bias: `b' = b - 40*(A*1) = A s' + e mod Q` with `s' in {-1,0,1}^32` and `e in [-2,2]^40`
  — a tiny-secret, tiny-error LWE instance.
- Build the 73-dim Kannan embedding lattice: rows `[2e_i | A[:,i] | 0]` (i<32),
  `[0 | Q e_j | 0]` (j<40) and `[0 | b' | 1]`. LLL finds the short vector `[2s' | -e | -1]`
  (norm 12.8; next shortest 845.2), which yields `s'` and `e`.
- `s = 40 + s'`; decapsulate with the module's own `decaps()`: shared secret
  `3797dca4e6be106770f936dbe01a6594`, AES key `sha256(shared)`, then `decrypt_flag()` (use the
  module's own AES-CTR: its S-box differs from standard AES at `_SBOX[0xa7]`) gives the flag.

## Chimera Gate — the short version

- `chimera-gate.zip` contains one file: `chimera-gate/badge_verification.png`, a 640×960 RGB PNG of
  an Aethel Cognitive Systems employee badge (Dr. Elena Rostova, EMP-94021-ALPHA). The picture is a
  real, valid PNG — and also a ZIP polyglot.
- Walking the PNG chunks: `IHDR` (13 B) → `IDAT` (43,562 B) → `IEND` (0 B). The `IEND` chunk ends at
  offset **43,619**, but the file is **190,066 bytes** long: **146,447 bytes** of extra data sit
  after the end of the PNG stream.
- Those trailing bytes start with `50 4b 03 04` (`PK\x03\x04`, a ZIP local file header) and the
  archive's EOCD (`PK\x05\x06`) sits at offset 190,044, right at the end of the file. So the PNG is
  the "front" of the polyglot and a complete ZIP archive is glued behind it. Image viewers stop at
  `IEND`; `unzip` skips the leading PNG (with a harmless "43619 extra bytes" warning).
- Carve `data[iend_end:]` and open it as a ZIP: three entries, all stamped `2026-10-18 23:14`:

  | Entry | Size | CRC-32 |
  |---|---|---|
  | `exfil_report.txt` | 2,308 B | `608e4118` |
  | `weights_manifest.json` | 673 B | `566586d9` |
  | `model_weights_slice.bin` | 144,384 B | `68c9ed32` |

- `exfil_report.txt` is an "AETHEL COGNITIVE SYSTEMS // PROJECT CHIMERA" incident report marked
  `TOP SECRET // NOFORN // STRICT ORCON`; its header line carries the flag.
  `weights_manifest.json` describes `CHIMERA-PRIME v4.2.0-rc1` with four tensor records;
  `model_weights_slice.bin` is a 141 KB slice of float32 weights (padding / context, no flag in it).
- The solver is read-only: it opens the outer zip in memory, locates the `IEND` boundary, prints the
  hexdump around it, carves the trailer, lists and CRC-checks every entry, and scans the text files
  for `AJCCBC{...}`. It never runs or unpickles anything from the archive.

## Covert Pixel Dispatcher — the short version

- `covert-pixel-dispatcher.zip` holds `covert-pixel-dispatcher/profile_avatar.png` (18,012 B, a
  300×300 RGB pixel-art avatar) and `covert-pixel-dispatcher/incident_intel.txt` (3,297 B), a blue-team
  triage report for incident `INC-2026-9041` that describes the stager's extraction routine.
- The PNG is clean: `IHDR` (13 B) at offset 8, one `IDAT` (17,955 B) at 33, `IEND` at 18,000, file
  ends at 18,012. No appended archive — the payload is inside the pixels.
- Per the report: **seed** = CRC32 of the 13 `IHDR` data bytes
  (`0000012c0000012c0802000000`) = `0xd7fb37af` (3,623,565,231). Note this is not the chunk's
  stored CRC `0xf61f1922`, which also covers the `IHDR` type tag. Then
  `coords = [(x, y) for y in range(h) for x in range(w)]`, `random.seed(seed)`, `random.shuffle(coords)`.
- Each visited pixel contributes the LSB of channel `(x + y) % 3` (0 = R, 1 = G, 2 = B). The first
  32 bits, big-endian, give the payload length **L = 550** (`0x00000226`); the next 4,400 bits give
  550 bytes starting `78 da 55 53 db 6e a4 30 ...`.
- `zlib.decompress()` returns 851 bytes of JSON: implant `MatrixPhantom_v2.4` (x64) targeting
  `DC-AUTH-01.corp.ajccbc.local`, task `TASK-2026-9041-ALPHA`, beacon endpoint
  `https://identity-sso-gateway.internal-sync.net/api/v2/telemetry`, action `stage2_elevation_exec`,
  a 117-byte base64 x64 shellcode blob (never executed), WMI event-subscription persistence
  (`SCADA_Diagnostics_Watcher`, every 300 s) and `operator_flag` — the flag.
- Only 4,432 of the 90,000 pixels (under 5%) carry data; the bits are spread across R/G/B roughly
  evenly (1,505 / 1,488 / 1,439), which is why sequential single-plane LSB tools see nothing.
- The solver carries its own pure-Python PNG decoder (zlib inflate + the five scanline filters), so
  it needs nothing beyond the standard library.

## Silent Resonance — the short version

- `silent-resonance.zip` holds `silent-resonance/auditorium_ambient.wav` (2,503,724 B) and
  `silent-resonance/sensor_telemetry.log` (1,726 B). The WAV is RIFF/WAVE PCM: mono, 48,000 Hz,
  16-bit, 1,251,840 samples = **26.080 s**, only `fmt ` and `data` chunks (no metadata, no trailer).
- The sensor log (`ACOUSTIC SPECTRUM MONITOR v3.19`, report `#AC-2026-8841`) flags a narrow-band
  anomaly in the **18,500–20,500 Hz** near-ultrasonic band from **+00:02.000 s to +00:24.080 s**,
  with rapid transitions between two discrete carriers — i.e. binary FSK.
- FFT of the ambient (0.2–1.8 s): 60 Hz HVAC hum with harmonics at 120/180 Hz. FFT of the burst
  (2.0–2.5 s): two dominant bins, **19,000.0 Hz** and **20,000.0 Hz**, everything else 5+ orders of
  magnitude weaker. Band deltas vs ambient: +27.5 dB (18–19 kHz), +35.4 dB (19–20 kHz), +28.8 dB
  (20–21 kHz), +3.3 dB (21–22 kHz).
- A 1 ms complex envelope at both carriers puts the burst at **2.000 s .. 24.080 s** (22.080 s). The
  tone decisions come in runs that are all multiples of **20 ms** (50 baud): 599 runs, shortest 20 ms,
  longest 160 ms, giving **1,104 symbols**.
- Demodulating at symbol centres (10 ms Goertzel window; 19 kHz = 1, 20 kHz = 0): the first 48 bits
  are `55 aa ff 79 ac ba` — preamble `55 AA FF`, then 135 frame bytes. Those bytes are bit-inverted
  ASCII (`^ 0xFF`): the first becomes `0x86` = **134**, the length of the remaining 134 bytes.
- The frame is `SEC_ALERT:AIRGAP_EXFIL|FACILITY:ALPHA_SCADA_NODE_7|CONFIDENTIAL|DATA:AJCCBC{...}` —
  the `DATA` field is the flag.
- The solver uses only `wave`, `struct` and `math`: Goertzel scan for the two carriers, complex
  envelope for burst and symbol timing, Goertzel demodulation at symbol centres, frame unframing.

## Sticky Fingers — the short version

- `sticky-fingers.zip` holds one folder `sticky-fingers/` with five files: `Users/jdoe/NTUSER.DAT`
  (1,089,536 B), `Users/jdoe/AppData/Local/Microsoft/Windows/UsrClass.dat` (1,568,768 B),
  `Windows/INF/setupapi.dev.log` (144,608 B, 1,992 lines), `Windows/System32/config/SYSTEM`
  (12,230,656 B) and `Windows/System32/config/SOFTWARE` (77,611,008 B). There is no `plum.sqlite`,
  no disk image and no `$MFT`, and a raw scan of all five files for `AJCCBC` returns zero hits.
- `setupapi.dev.log` line 1978 records one hardware-initiated install, dated 2026/10/18 09:22:15
  and marked SUCCESS: `USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00\4C530001280424103173&0`.
  The serial `4C530001280424103173` is the join key for everything else.
- In the SYSTEM hive, `ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00\4C530001280424103173&0`
  was last written 2026-11-11 07:06:43 with `FriendlyName = SanDisk Ultra Fit USB Device`, `Mfg = SanDisk`,
  `Service = disk`. `MountedDevices` maps `\DosDevices\E:` to
  `\??\USBSTOR#Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00#4C530001280424103173&0#{53f56307-...}`.
- NTUSER.DAT, same second (2026-11-11 07:06:44): `RecentDocs\.docx` holds one entry,
  `Q3_Executive_Compensation_Plan.docx`, and `MountPoints2\{b52f1e29-6134-11eb-a012-525400123456}`
  has `BaseClass = Drive`. UserAssist (ROT13) only shows VM provisioning tooling
  (`virtio-win-guest-tools.exe`), not the user's activity.
- `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` still remembers the folders
  opened from `E:\`: `E:\` → `Confidential_Payroll` → `Executive_Comp` → `TOKEN-<102 hex chars>`
  (shell items 0x2f volume and 0x31 directory, 8.3 names `CONFID~1`, `EXECUT~1`, `TOKEN~1`, long
  name stored in the `0xBEEF0004` extension block; item timestamps 2026-11-17 19:41:35).
- Hex-decoding the 102 hex characters gives 51 ASCII bytes:
  `usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778` — the flag body.
- `solve_stickyfingers.py` carries a minimal pure-stdlib `regf` reader (hbin cells, `nk`/`vk`
  records, `lf`/`lh`/`li`/`ri` subkey lists, big-data segments) and never needs `regipy` or
  `python-registry`.

## Chronos Anomaly — the short version

- `chronos_anomaly.zip` unpacks to `chronos_anomaly/`: `incident_briefing.txt` (1,325 B — ticket
  `IR-2026-1110-8841`, target host `WIN-SEC-OPS-04`, flag format `AJCCBC{LeetCode-md5}`), `$MFT`
  (173,015,040 B = 168,875 records), `$LogFile` (67,108,842 B) and three EVTX files of 69,632 B each:
  `System.evtx` (3 records), `Security.evtx` (65) and `Microsoft-Windows-PowerShell%4Operational.evtx` (5).
- `System.evtx`: Event 104 `LogFileCleared` at 23:32:58.900, then Event 100 "Scheduled System
  Diagnostics Engine Initialized" (23:32:59.209) and Event 102 "Network Profile Sensor Online"
  (23:33:16.016) — both planted with `eventcreate.exe` to make the freshly wiped log look busy.
- `Security.evtx`: 1102 `LogFileCleared` at 23:32:58.942; 4688 at 23:32:58.742 running
  `cmd.exe /c "wevtutil cl Microsoft-Windows-PowerShell/Operational & wevtutil cl System & wevtutil cl Security"`
  from a `powershell.exe` parent, plus the three individual `wevtutil cl` calls; audit-policy re-enable,
  discovery commands, and at 23:33:12.938 a 4688 for `powershell.exe -ExecutionPolicy Bypass -NoProfile
  -EncodedCommand ...` whose parent is `WmiPrvSE.exe`.
- PowerShell Operational log: two 4100 events (23:33:11.804 and .909) with Host Application
  `powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\ProgramData\sysdiag.ps1`
  running as `WORKGROUP\SYSTEM`. The logs name the host `DESKTOP-CFP6H8E`; the briefing says
  `WIN-SEC-OPS-04` (renamed jump host).
- The 832-char Base64 `-EncodedCommand` decodes to a 312-char script: read stream `syspulse.dat` of
  `C:\ProgramData\Diagnostics\diagtrack_cache.dat`, Base64-decode it, XOR every byte with the 8-byte
  little-endian FILETIME of the file's `LastWriteTimeUtc`, then UTF-8 decode.
- `$MFT` record 153662 (in use, parent 466 `Diagnostics`) is `diagtrack_cache.dat`: unnamed `$DATA`
  is a 62-byte `DIAG_CACHE_HEADER_V2.0 / STATUS=ACTIVE / SESSION=88A4F10C` header; the named ADS
  `syspulse.dat` is 233 resident bytes (UTF-8 BOM + Base64 + CRLF → 170 raw bytes). Its `$SI` times
  say 2021-03-24 06:15:00 (timestomped), but `$FN` still holds 2026-11-17 23:32:36.903603. Record
  154857 (deleted, 213-byte ADS, `$FN` 2026-11-11) is an older decoy.
- Key = LE64(`$FN` modified FILETIME 134394319569036037) = `0523beedeb76dd01`; the same 8 bytes
  appear 91 times in `$LogFile`. XOR yields a backslash-escaped JSON string:
  `{\"status\":\"active\",\"channel\":\"c2.chronos-telemetry.internal\",\"sync_interval\":60,\"payload\":\"AJCCBC{...}\"}`.
  Unescape `\"` → `"`, parse, and the `payload` is the flag.
- `solve_chronosanomaly.py` is stdlib-only on the flag path (its own MFT reader with USA fixups and
  an attribute walk); `python-evtx` is optional and only used to print the structured EVTX timeline.

## Shadow Courier — the short version

- `shadow_courier.zip` holds `shadow_courier/DeepLinkDropper.apk` (6,948 B): package
  `com.ajccbc.authenticator`, label "CyberAuth Authenticator", signed with the Android debug key.
  The DEX has only two classes; `MainActivity` just logs a decoy line.
- `AndroidManifest.xml` exports `Stage2Activity` with an intent filter for `VIEW` + `DEFAULT` +
  `BROWSABLE` on the custom URI `cyberauth://stage2/unlock`. `handleDeepLink()` requires scheme
  `cyberauth`, host `stage2`, path `/unlock`, `auth_token=CYBER-MASTER-2026` and
  `action=decrypt` — i.e. the single URI
  `cyberauth://stage2/unlock?action=decrypt&auth_token=CYBER-MASTER-2026`.
- `unlockVault(token)` derives the AES-128 key as `SHA-256(token + ":" + "AJCCBC_SEC_VAULT_2026")[:16]`
  = `9c1d22017a0c30b366937f837dc1bf81` (the salt is also the `vault_salt` string in `resources.arsc`).
  `assets/vault.enc` (384 B) is 16 bytes of IV — the ASCII string `AJCCBC_STAGE2_IV` — followed by
  368 bytes of AES-128-CBC/PKCS5 ciphertext.
- Decrypting gives 359 bytes of JSON: build `stage2_release_v1.0.4`, timestamp `1773142800`
  (2026-03-10 11:40 UTC), `c2_channel https://auth.internal.corp/gateway/v2`, `agent_id
  DROPER-NODE-88219`, and `access_token` — the flag.
- `solve_shadowcourier.py` is stdlib-only: its own AES-128-CBC decryptor and a small DEX string-table
  reader; it reads the APK in memory and never needs a device.

## Rogue MDM Core — the short version

- `rogue_mdm_core.zip` holds `rogue_mdm_core/RogueMDM.apk` (10,953 B): package `com.ajccbc.mdm`,
  label "Enterprise MDM Agent", certificate `C=US, O=AJCCBC, OU=SecOps, CN=Enterprise MDM`. The Java
  layer is a 1,144-byte `classes.dex`; the logic is in `lib/x86_64/libmdmcore.so` (14,376 B) and
  `lib/arm64-v8a/libmdmcore.so` (67,680 B), which carry byte-identical tables.
- `JNI_OnLoad` registers one native method via `RegisterNatives`: `verifyEnrollment` at `0x1180`
  (`(Ljava/lang/String;)Ljava/lang/String;`). Before touching the input it checks
  `/proc/self/status` for `TracerPid:` > 0 and tests eight `su` paths with `access()`, then requires
  `strlen(input) == 16`.
- The 16-byte input goes through a 256-byte S-box (`.rodata+0x100`) and eight rounds with 16-byte
  round keys (`.rodata+0x200`): `new[0..7] = old[0..7] ^ old[1..8] ^ K[0..7]`,
  `new[8..14] = old[8..14] ^ old[9..15] ^ K[8..14]`, `new[15] = old[15] ^ new[0] ^ K[15]`. The result
  must equal the target `fb0083a003367295d709eabe36da1dbb` (`.rodata+0x280`).
- The round is invertible: guess `old[0]`, derive `old[1..15]`, check byte 15. Eight inverse rounds
  give pre-SBOX state `156d15e141a21d2341e1b5dc8ce14391`; the inverse S-box gives
  `4d444d2d414c5048412d5345432d3236` = **`MDM-ALPHA-SEC-26`**.
- The flag is not stored in the APK: it is built from the passcode over 58 bytes with the mask at
  `.rodata+0x290`: `idx = (13*i + passcode[i % 16] + 0x37) & 0xff`,
  `out[i] = mask[i] ^ ((0x5a + 7*i) & 0xff) ^ SBOX[idx]`.
- `solve_roguemdm.py` parses both ELF64 builds with the standard library, cross-checks the tables,
  inverts the rounds, re-encrypts the passcode as a sanity check and runs the token builder.

## Stealth DRM Guard — the short version

- `stealth_drm_guard.zip` holds `stealth_drm_guard/StealthDRM.apk` (11,525 B): package
  `com.ajccbc.drm` v1.0.0, label "StealthDRM Guard", minSdk 26, certificate `C=US, O=CyberDefense
  Corp, OU=Mobile Security, CN=AJCCBC DRM Guard`. `classes.dex` is 928 B (just
  `System.loadLibrary("drmguard")` and two native methods); the weight is in
  `lib/x86_64/libdrmguard.so` (18,392 B) and `assets/stage2.bin` (1,952 B).
- The native guard scans `/proc/self/maps` for `frida`, `gum-js`, `gadget` and `linjector` — the
  "anomalous runtime protection behavior" from the briefing. It is irrelevant to a static solve.
- `derive_drm_key()` builds the 32-byte ChaCha20 key with an LCG (seed `0x6a09e667`, mul `0x19660d`,
  add `0x3c6ef35f`, one step per byte) mixed with two 32-byte `.rodata` tables
  (`DRM_STEALTH_CORE_V2_2026_SECURE!` and `8f3a5cd1...a73c65`) → key
  `8c4249a646eda7715ddc05888a35ce76d174863daf117e2b15698ac0a206a548`.
- ChaCha20 (nonce `AJCCBC_DRM26`, counter 0) decrypts `assets/stage2.bin` into a 1,952-byte DEX
  (`dex\n035`), which the library would load in memory. It contains
  `com.ajccbc.drm.core.LicenseManager` with `<clinit>`, `checkToken` and `activate`.
- `checkToken` expects `SEC-<a>-<b>-<c>-<d>` (base-16): `(0xCAFE ^ a) == 0x9350` → `a = 0x59AE`,
  `(0x1337 + b) == 0x864C` → `b = 0x7315`, `(c ^ a) == 0xDF81` → `c = 0x862F`,
  `((d + b) ^ 0x55AA) == 0x902D` → `d = 0x5272`; the license key is `SEC-59AE-7315-862F-5272`.
- `activate` uses AES-128-ECB/PKCS5 with key `SHA-256(license)[:16]` =
  `be16ac9fb034b9e9d26dc076b8056dfd` on the 64-byte `CIPHERTEXT` array (a `fill-array-data` payload
  in `<clinit>`) → 59-byte flag + `0x05` padding.
- `solve_stealthdrm.py` is stdlib-only: ELF section parser, LCG + ChaCha20, a minimal DEX parser for
  the string table and the `fill-array-data` payload, and a pure-Python AES-128-ECB decryptor.

## Bastion Sentinel — the short version

- `bastion_sentinel.zip` holds `bastion_agent` (18,632 B, stripped x86-64 PIE ELF) plus a triage note
  that gives the token shape `AUTH-XXXX-XXXX-XXXX` (19 characters, digits only).
- Anti-debug first: it reads `/proc/self/status` and bails out when `TracerPid:` is non-zero, and
  calls `ptrace(PTRACE_TRACEME, 0, 1, 0)`, folding the result into the initial DFA state (0 when
  untraced).
- The check is a DFA: 8 states × 256 byte transitions at `.rodata+0x260` (`0xff` = reject). The
  argument must be exactly 19 characters and finish in state 7. Counting accepted words with a DP
  over the DFA gives **11,056,521** valid keys.
- After accept: `key = SHA-256(input)[:16]` is an AES-128 key and the 62-byte ciphertext at
  `.rodata+0x220` is decrypted in CTR style — `AES-ECB(counter)` XOR ciphertext block, counter
  starting at `int("SENTINEL_IV_2026", 16)` big-endian and incremented per block.
- Enumerating the 11M keys (DP-pruned DFS, multiprocessing, PyCryptodome acceleration) and keeping
  those whose first decrypted block is printable leaves five candidates; only one decrypts to a
  payload: **`AUTH-7731-9842-8819`** → the flag.
- `solve_bastionsentinel.py` is standard library only (pure-Python AES-128); if `pycryptodome` is
  installed it is used automatically for the 11M block encryptions (~8× faster; about 80 s on
  8 cores).

## Spectre Core — the short version

- `spectre_core.zip` holds `spectre_runner` (14,584 B x86-64 PIE ELF, "SpectreVM Execution Engine
  v2.4") and `firmware.spc` (4,528 B = 16-byte header + 564 × 8-byte instructions).
- Firmware header: `SPC\x01`, version 1, count 564, entry 0. Instruction layout: opcode u8, regA u8,
  regB u8, regC u8, imm32. Sixteen opcodes (halt, nop, mul, movimm, xor, mov, rol, add, ror, sub,
  jmp, jnz, jz, cmp, getc, putc); state is 8 × u32 registers, an equality flag and a PC.
- The firmware prints `[?] Enter activation token: `, reads 8 raw bytes as two little-endian u32
  words `(r0, r1)`, runs **8 Feistel rounds** `r0, r1 = r1, ((r1 ^ K_i) * 0x9e3779b9) ^ rol(r1, 13) ^ r0`
  with keys `1337c0de 5f3759df deadbeef cafebabe 8badf00d feedface 0d15ea5e baadf00d`, and accepts
  only `r0 = 0xbd387d27`, `r1 = 0xd6b6d3c9`.
- Each round is invertible (`old_r1 = new_r0`, `old_r0 = new_r1 ^ F(new_r0, K)`), so running the
  rounds backwards gives the unique token `SP3CTR3!` (`5350334354523321`).
- With the token the VM decrypts its payload: `r3 = 0x5a5a5a5a ^ r0 ^ r1`, then 16 rounds of
  `r3 = ((r3 ^ C_i) * 0x9e3779b9) ^ rol(r3, 13)` emitting `LE32(r3 ^ D_i)` — the flag.
- `solve_spectrecore.py` decodes the firmware, inverts the rounds, then emulates the VM to print the
  real output; pure standard library.

## Hyperion Aegis — the short version

- `hyperion_aegis.zip` holds `hyperion_sentinel` (18,672 B x86-64 PIE ELF) and a handout describing a
  staging agent that only runs its payload for a valid 32-character operator key.
- Anti-debug: `/proc/self/status` `TracerPid:` must be 0 and `ptrace(PTRACE_TRACEME, 0, 0, 0)` must
  not fail.
- JIT: `0x690` bytes at `.rodata+0x4a0` are decoded with a rolling XOR (`k0 = 0x5a`,
  `k' = 37*k + 13 + i`), hashed with FNV-1a (must equal `0xd57ff0d0`), then `mmap`'d RW,
  `mprotect`'d RX and called with the key.
- The JIT buffer is 8 blocks of mixed boolean-arithmetic constraints on the 8 little-endian dwords
  of the key. Every block is linear over Z/2^32 (identities such as `(a|b)+(a&b) = a+b`), so the
  eight comparisons are an 8×8 linear system mod 2^32; Gaussian elimination (the matrix is
  invertible mod 2) gives the key **`HYP3R10N_AEGIS_J1T_MBA_SOLVER_99`**.
- Payload: `key32 = SHA-256(key)`, `stream = ChaCha20(key32, counter=1, nonce "HYP3R10N_AEG")`,
  plaintext = `.rodata[0x440:0x481] XOR stream`, checked against `.rodata+0x300` XOR `0x7f` (the
  `AJCCBC{` prefix) — the plaintext is the flag.
- `solve_hyperionaegis.py` decodes the JIT blob, interprets its 564 decoded instructions with a small
  built-in decoder, extracts and solves the linear system, re-verifies the key on the interpreter
  and re-implements the SHA-256 + ChaCha20 decryption; pure standard library.

## Using the scripts on Kali

Copy the folder to Kali and run from the project root (`ASEAN-StarQuest-2026-Writeups/`):

```bash
python3 scripts/solve_scadapulse.py challenge/telemetry_capture.json
python3 scripts/solve_ticketsentinel.py challenge/intercepted_tickets.json
python3 scripts/solve_echokem.py challenge/public_data.json
python3 scripts/solve_chimeragate.py challenge/chimera-gate.zip
python3 scripts/solve_covertpixel.py challenge/covert-pixel-dispatcher.zip
python3 scripts/solve_silentresonance.py challenge/silent-resonance.zip
python3 scripts/solve_stickyfingers.py challenge/sticky-fingers.zip
python3 scripts/solve_chronosanomaly.py challenge/chronos_anomaly.zip
python3 scripts/solve_shadowcourier.py challenge/shadow_courier.zip
python3 scripts/solve_roguemdm.py challenge/rogue_mdm_core.zip
python3 scripts/solve_stealthdrm.py challenge/stealth_drm_guard.zip
python3 scripts/solve_bastionsentinel.py challenge/bastion_sentinel.zip
python3 scripts/solve_spectrecore.py challenge/spectre_core.zip
python3 scripts/solve_hyperionaegis.py challenge/hyperion_aegis.zip
# or with the default paths:
python3 scripts/solve_scadapulse.py
python3 scripts/solve_ticketsentinel.py
python3 scripts/solve_echokem.py
python3 scripts/solve_chimeragate.py
python3 scripts/solve_covertpixel.py
python3 scripts/solve_silentresonance.py
python3 scripts/solve_stickyfingers.py
python3 scripts/solve_chronosanomaly.py
python3 scripts/solve_shadowcourier.py
python3 scripts/solve_roguemdm.py
python3 scripts/solve_stealthdrm.py
python3 scripts/solve_bastionsentinel.py
python3 scripts/solve_spectrecore.py
python3 scripts/solve_hyperionaegis.py
```

Requirements: **Python 3.8+**. SCADA Pulse, Ticket Sentinel, Chimera Gate, Covert Pixel Dispatcher,
Silent Resonance, Sticky Fingers, Chronos Anomaly, Shadow Courier, Rogue MDM Core, Stealth DRM
Guard, Bastion Sentinel, Spectre Core and Hyperion Aegis use only the standard library (Chronos
Anomaly optionally uses `python-evtx` for the printed timeline; Bastion Sentinel optionally uses
`pycryptodome` to speed up its 11M AES blocks, roughly 8× faster on 8 cores); Echo KEM needs
`numpy` (`pip install numpy`), which `echo_kem.py` itself imports, plus a pure-Python LLL included
in the solver. All fourteen print the same `[*] ... / [+] ...` lines shown in the write-up
screenshots and end with `[+] FLAG: ...`. See `scripts/README.md` for details.

## About the write-ups

- **Open `index.html` first**. It lists the challenges in six category sections —
  `[ASEAN] Cryptography` (SCADA Pulse, Ticket Sentinel, Echo KEM), `[ASEAN] Steganography`
  (Chimera Gate, Covert Pixel Dispatcher, Silent Resonance), `[ASEAN] Forensics` (Sticky Fingers,
  Chronos Anomaly), `[ASEAN] Mobile Security` (Shadow Courier, Rogue MDM Core, Stealth DRM Guard),
  `[ASEAN] Reverse Engineering` (Bastion Sentinel, Spectre Core, Hyperion Aegis) and
  `[ASEAN] Web Exploitation` (Naval Struts, Iron Monolith rock band) — and each
  card links to its page (`writeups/scada-pulse.html`, `writeups/ticket-sentinel.html`,
  `writeups/echo-kem.html`, `writeups/chimera-gate.html`, `writeups/covert-pixel-dispatcher.html`,
  `writeups/silent-resonance.html`, `writeups/sticky-fingers.html`,
  `writeups/chronos-anomaly.html`, `writeups/shadow-courier.html`,
  `writeups/rogue-mdm-core.html`, `writeups/stealth-drm-guard.html`,
  `writeups/bastion-sentinel.html`, `writeups/spectre-core.html`,
  `writeups/hyperion-aegis.html`, `writeups/naval-struts.html`,
  `writeups/iron-monsta-ftp.html`). No server needed — double-click the file.
- Each page is a single self-contained HTML file: the CSS is inlined in a `<style>` block and every
  screenshot is embedded as a base64 `data:` URI, so it renders fully styled with images even if
  you move the file on its own. The only network request is the Google Fonts stylesheet (Chakra
  Petch, IBM Plex Sans, JetBrains Mono); offline, the page falls back to system faces.
- Theme: "mission console" — deep navy ground, one lime signal, Chakra Petch display type, mono
  instrument labels, hairline rules, flat panels, Kali console blocks, figure captions and a
  blurred spoiler flag — with the event's astronaut-helmet logo as the header mark and favicon. Same design language as the
  portfolio at `zhameer.tampugao.workers.dev`; the landing page carries the event poster and a
  thumbnail of each challenge card.
- Each write-up follows its solve in order: challenge card → recon → step-by-step analysis →
  solver run → flag → lessons learned → references. Every step has a terminal screenshot in
  `assets/` (also embedded in the page). Chimera Gate also includes the badge image and a hexdump
  around the `IEND`/`PK` boundary; Covert Pixel Dispatcher includes the avatar itself; Silent
  Resonance includes a 17–21 kHz spectrogram rendered from the WAV for the write-up. The two
  forensics pages include the original challenge cards and terminal captures of every analysis step
  (registry queries, EVTX timeline, script decode, `$MFT` records, full solver run). The three
  mobile-security pages follow the same pattern: the original challenge card, a recon capture, one
  capture per analysis step (deep link, native tables, key derivation, decrypted DEX) and the full
  solver run. The three reverse-engineering pages do the same: challenge card, recon, one capture
  per analysis step (DFA table and enumeration, VM opcodes and firmware, JIT blob and MBA
  equations) and the full solver run.
- Identity appears once per page in the meta grid: Player `zham`, Team `Individual`,
  Category `[ASEAN] Cryptography`, `[ASEAN] Steganography`, `[ASEAN] Forensics`,
  `[ASEAN] Mobile Security` or `[ASEAN] Reverse Engineering`, Reward (100 / 200 / 300 PTS),
  Flag format `AJCCBC{...}`.
- The build scripts used to render the terminal screenshots and inline the assets were kept out of
  this folder on purpose; `assets/` holds the editable PNG/JPG sources.

## Deploy

Live at <https://asean-starquest-2026-writeups.pages.dev> on Cloudflare Pages (project
`asean-starquest-2026-writeups`, static, no build step).

```bash
python scripts/make_logo.py      # optional: regenerate the mark, favicon and touch icon from assets/asean-logo-src.png
python scripts/deploy_pages.py   # stage index.html, 404.html, writeups/*.html and the referenced assets, then push with wrangler
```

`deploy_pages.py` stages only what the browser requests, so the source screenshots, the challenge
archives and `work/` stay out of the upload.

---

## Web challenges (2 of 10 solved)

The ten web targets from the same event were worked separately and are written up in the same
theme:

| # | Challenge | Port | Points | Flag |
|---|---|---|---|---|
| 15 | **Naval Struts** | 10090 | 200 PTS | `AJCCBC{struts2_s2_016_d3cl4ss1f13d_0gnl_rce_v4ult_X6zk4CUjS9c2kt2q}` |
| 16 | **Iron Monolith rock band** | 10070 | 200 PTS | `AJCCBC{d3stroy_3v1l_c0rp_w1th_p4r1ty_zjG0LrJS5Pd32jI8}` |

- `writeups/naval-struts.html` — Royal Navy archival portal on Apache Struts 2. The officer portal
  leaks a temporary Basic-auth account, but the real bug is OGNL injection through the
  `Content-Type` header on `/archive/search.action`; a `ProcessBuilder` payload gives Tomcat RCE
  and `/app/flag.txt`.
- `writeups/iron-monsta-ftp.html` — Monsta FTP 1.8.8 accepts anonymous with any password. The
  session expires between requests, so `login=1` and `ftpAction=edit` are sent in one POST. The
  anonymous share leaks `elena_vance`'s password in `backup_passwords.txt`; the authenticated
  archive holds a 107-stem liner-notes PDF whose hex values, filtered to even-popcount (evil)
  indices, spell the flag.

The remaining eight web targets (10010, 10020, 10030, 10050, 10060, 10081, 10100, 10110) were not
solved before the target host became unreachable; partial recon is under `work/`.
