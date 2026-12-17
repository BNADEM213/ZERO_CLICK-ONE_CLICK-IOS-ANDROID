
#  Stability Testing and Fuzzing Framework for Android, iOS, and Networks FOR SALE CONTACT ME ON SimpleX https://smp11.simplex.im/a#M8Sd1t8Ubq-UeX3x0mzGgA0Oh5m8X_zBdJD64dah6zQ

# Repository Directory Structure

├── cvepack.py             # Main orchestrator, state machine runner, and report/archive assembler
├── core/                  # State machine logic, crash triage, PAC-stripped pointer leak detection, and ROP/syscall builders
├── payloads/              # Structure-aware generators for AMR, DNG/TIFF, MP4, RTP, MPEG-TS, HTML, plist, and 802.11 pcap
├── net/                   # TLS 1.2+ (ECDSA P-256 / SAN), HMAC-SHA256 signing, rate limiting, CIDR allowlists, and tunnels
├── modules/               # Target workflows for Android (12-16, Qualcomm/MediaExtractor/802.11), iOS (zc/oc/jailbreak), and network
├── chain/                 # Stage-chaining logic, offset/page-size profiles (4096 Android / 16384 iOS), and integrity helpers
├── stages/                # Freestanding arm64 second-stage source (stage2.c) and build automation (Makefile)
└── scripts/               # Shell helpers for build checks, isolated test runs, and SHA-256 / JSONL verification

# Languages and Technical Tooling

* **Python (`cvepack.py`):** Coordinates state-machine execution, manages `LAN` and `WAN` network channels and tunnels, generates structure-aware malformed inputs, monitors processes and logs, triages crashes, constructs `ROP` and syscall chains, and packages outputs.
* **C (`stage2.c`):** Compiled for `arm64` with freestanding flags (`-ffreestanding -nostdlib -fno-stack-protector -fno-builtin`) and direct syscalls (`svc #0`) for a lightweight second stage with `HMAC-SHA256` challenge-response authentication plus file and data operations.
* **Makefile and Shell:** Automate building the second stage (`make -C stages` with port and token parameters), running test workflows, and verifying structural consistency.
* **Capstone, Scapy, and Cryptography:** `Capstone` (`CS_ARCH_ARM64`, `CS_MODE_ARM`) scans code sections in `ELF` and `Mach-O` binaries for `ret`, `br`, or `svc #0` gadgets while tracking `SP` and `X30`; `Scapy` crafts `802.11` frames (`RadioTap`, `Dot11`, `Dot11Beacon`, `Dot11Elt`) in `pcap`; `Cryptography` handles key derivation and archive encryption.

# Architecture and Capabilities

**State Machine and Network Connectivity:** Advances through `REACH`, `CRASH`, `TRIAGE`, `CONTROLLED`, `PRIMITIVE`, `LEAK`, `EXEC`, and `POST`, linking local execution (`ADB`, `SSH`, `pymobiledevice3`) with `LAN` and `WAN` access via dedicated tunnels and control channels.

**Structure-Aware Fuzzing:** Generates malformed inputs for `AMR` (`TOC` headers, `q-bit`, frame lengths), `DNG`/`TIFF` (`IFD` entries, `StripOffsets`, `Tile`, `SubIFD`, boundary values), and `MP4` (`ftyp`, `moov`, `stco`/`co64`, `stsz`, `stsc`, `stts`, `esds`, nesting depth), alongside `RTP`, `MPEG-TS`, `HTML`, `plist`, and `802.11` `pcap` frames.

**Observability, Triage, and Binary Analysis:** Watches `logcat` (`crash`, `main`, `events`), process state, and counters to capture `SIGSEGV`, `SIGABRT`, `SIGBUS`, and `SIGILL`, correlates `tags` across logs, addresses, and memory, and detects pointer leaks after stripping `PAC` bits on `arm64`. Extracts `.text` and `__TEXT,__text` from `ELF` and `Mach-O` binaries and applies offset and page-size profiles (`4096` bytes for Android, `16384` bytes for `iOS`) to assemble `ROP` and `mprotect` chains and build the second-stage image.

**Zero-Click, One-Click, Jailbreak, and Scope Boundaries:** Supports zero-click (`zero-click` / `zc`) workflows (`ios-zc-imessage`, `ios-zc-airplay`) and one-click (`one-click` / `oc`) workflows (`ios-oc-quicklook`, `ios-oc-webcontent`), plus jailbroken `iOS` helpers over `SSH` (`uiopen`, `launchctl load -w` for `LaunchDaemon`, and path/log retrieval). It does not include Bluetooth attacks (`com.android.bluetooth` appears only as a candidate Android target/package) and provides no turnkey sandbox escape outside the execution context or prepared environment privileges.

# Target Systems, Qualcomm Coverage, and CVEs

**Android, Profiles, and Qualcomm:** Covers profiles and offsets for Android `12` through `16` plus generic Android profiles, targeting `media.swcodec`, `MediaExtractor`, `MediaProvider`, media packages, and `802.11` interfaces via `ADB` and `am start`, `RTSP`/`RTSPS` streams, or `pcap` replay, while incorporating Qualcomm processing paths and memory alignment/allocation behavior linked to `CVE-2026-21385`.

**`iOS`:** Covers media processing paths (`CoreMedia`), `WebContent` / `WKWebView`, `AirPlay` (`mDNS` and `/play`), `QuickLook`, and `LaunchDaemon` in supported and jailbroken environments.

**`CVE-2026-21385`:** Memory corruption behavior tied to memory allocation and alignment in Qualcomm components and associated processing paths, tested within the framework's low-level and processing workflows.

**`CVE-2025-21043`:** Android `AMR` audio processing tested with crafted `AMR` samples and `VIEW` delivery.
**`CVE-2025-31200`:** `iOS` `AMR` handling tested via paths such as `iMessage` or `AFC`.
**`CVE-2025-43300`:** Android `DNG`/`TIFF` parsing tested with boundary values across `IFD`, `StripOffsets`, and `Tile` fields.
**`CVE-2026-0073`:** Android `802.11` management frames tested via `pcap` generation, replay, and response analysis.
**`CVE-2026-58868` and `CVE-2026-59024`:** Android `RTSP`/`RTP` streaming tested via `RTSP`/`RTSPS`/`RTP` servers and streams.
**Additional Workflows:** `ios-zc-imessage`, `ios-zc-airplay`, `ios-oc-quicklook`, `ios-oc-webcontent`, and `ios-jb-launchd`.

# Safe Lab CLI Usage Examples

Execute commands strictly inside an isolated lab environment against owned hardware with explicit authorization, binding local listeners to `127.0.0.1` or a dedicated lab subnet.

# Build the freestanding arm64 second stage in an isolated lab environment
make -C stages STAGE_PORT=127.0.0.1:4444 STAGE_TOKEN="lab-isolated-token"

# Generate structure-aware test inputs locally without external network exposure
python3 cvepack.py generate --format mp4 --out-dir ./lab_artifacts/mp4 --seed 42

# Run an isolated local triage and log observation session on a lab device
python3 cvepack.py triage --target android-14 --transport adb --bind 127.0.0.1 --log-format jsonl --out-dir ./lab_artifacts/run01

# Verify artifact integrity with SHA-256 and seal the lab archive with scrypt + AES-256-GCM
python3 cvepack.py verify --dir ./lab_artifacts/run01 --hash sha256
python3 cvepack.py seal --dir ./lab_artifacts/run01 --out ./lab_artifacts/run01.sealed

# Engineering, Cryptography, and Safety Notice
 **Structure and Cryptography:** Clean separation across `core`, `payloads`, `net`, `modules`, and `chain`, structured `JSONL` logging, `SHA-256` integrity checks, `TLS 1.2+` transport encryption (`ECDSA P-256` certificates with `SAN` verification), `HMAC-SHA256` request signing with time windows and replay protection, rate limiting, `CIDR` allowlisting, and archive sealing via `--seal` using `scrypt` and `AES-256-GCM`.
* **Authorized Lab Use Only:** Running these tools outside a strictly isolated lab or against unauthorized systems, networks, or accounts poses severe risks including service disruption, data exposure, unintended `WAN` exposure, and serious legal liability. Restrict all runs to an isolated, legally authorized lab.
<img width="79" height="398" alt="2" src="https://github.com/user-attachments/assets/3e39433f-08f2-4a0b-995e-7127daca37ff" />
<img width="174" height="209" alt="1" src="https://github.com/user-attachments/assets/caccf5cd-87d6-4630-8240-9f4093aea7d5" />
<img width="495" height="455" alt="6" src="https://github.com/user-attachments/assets/e6383a77-9271-40f1-bf88-0b022774312f" />
<img width="484" height="440" alt="5" src="https://github.com/user-attachments/assets/8b675cc8-25d5-4daa-aeb9-d79dcdf945f0" />
<img width="110" height="211" alt="4" src="https://github.com/user-attachments/assets/6fe217f4-f878-4f35-9891-358b663dcdae" />
<img width="92" height="62" alt="3" src="https://github.com/user-attachments/assets/3f09b817-a5aa-4104-abdc-e2188138c46f" />
