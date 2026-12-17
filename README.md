 Stability Testing and Fuzzing Framework for Android, iOS, and Networks
A modular security research and low-level analysis framework built around a structured state machine (REACH -> CRASH -> TRIAGE -> CONTROLLED -> PRIMITIVE -> LEAK -> EXEC -> POST). It connects local execution (ADB, SSH, pymobiledevice3) with LAN and WAN workflows through dedicated tunnels and control channels, covering zero-click (zero-click / zc) vectors such as iMessage and AirPlay, one-click (one-click / oc) vectors such as QuickLook and WebContent, and dedicated modules for jailbroken iOS environments.
Repository Structure

├── cvepack.py             # Main CLI orchestrator, state machine runner, and report/archive assembler
├── core/                  # State machine logic, crash triage, PAC-stripped pointer leak checks, and ROP/syscall builders
├── payloads/              # Structure-aware generators for AMR, DNG/TIFF, MP4, RTP, MPEG-TS, HTML, plist, and 802.11 pcap
├── net/                   # TLS 1.2+ (ECDSA P-256 / SAN), HMAC-SHA256 signing, rate limiting, CIDR filters, and tunnels
├── modules/               # Target workflows for Android (12-16, Qualcomm/MediaExtractor/802.11), iOS (zc/oc/jailbreak), and network
├── chain/                 # Stage-chaining logic, offset/page-size profiles (4096 Android / 16384 iOS), and integrity helpers
├── stages/                # Freestanding arm64 second-stage source (stage2.c) and build automation (Makefile)
└── scripts/               # Shell helpers for build checks, isolated test runs, and SHA-256 / JSONL verification

Languages and Tooling
Python (cvepack.py): Coordinates execution and state transitions, manages network channels and tunnels, generates malformed test inputs, monitors processes and logs, triages crashes, constructs ROP / syscall chains, and packages results.
C (stage2.c): Compiled for arm64 using freestanding flags (-ffreestanding -nostdlib -fno-stack-protector -fno-builtin) and direct syscalls (svc #0) for a lightweight second stage featuring HMAC-SHA256 challenge-response authentication along with file and data operations.
Makefile and Shell: Automate building the second stage (make -C stages with port and token parameters), running test workflows, and verifying repository structure consistency.
Capstone, Scapy, and Cryptography:
Capstone (CS_ARCH_ARM64, CS_MODE_ARM) disassembles and scans code sections in ELF and Mach-O binaries for gadgets ending in ret, br, or svc #0 while tracking SP and X30.
Scapy crafts 802.11 frames (RadioTap, Dot11, Dot11Beacon, Dot11Elt) and writes pcap captures.
Cryptography handles key derivation and archive encryption workflows.
Capabilities and Architecture
Structure-Aware Fuzzing and Input Generation: Produces structured test inputs targeting AMR (TOC headers, q-bit, frame lengths), DNG/TIFF (IFD entries, StripOffsets, Tile, SubIFD, boundary values), and MP4 (ftyp, moov, stco/co64, stsz, stsc, stts, esds, nesting depth), alongside RTP, MPEG-TS, HTML, plist, and 802.11 pcap frames.
Runtime Observation and Triage: Monitors logcat (crash, main, events), process states, and counters to capture signals such as SIGSEGV, SIGABRT, SIGBUS, and SIGILL, correlates tags across logs, addresses, and memory, and detects pointer leaks after stripping PAC bits on arm64.
Binary Analysis and Stage Generation: Parses .text and __TEXT,__text sections in ELF and Mach-O binaries and applies offset and page-size profiles (4096 bytes for Android, 16384 bytes for iOS) to assemble ROP / mprotect chains and generate the second-stage image.
Zero-Click, One-Click, and Jailbreak Scope: Includes zero-click (ios-zc-imessage, ios-zc-airplay) and one-click (ios-oc-quicklook, ios-oc-webcontent) workflows, plus jailbroken iOS helpers over SSH (uiopen, launchctl load -w for LaunchDaemon management, and path/log retrieval). It does not implement Bluetooth attacks (com.android.bluetooth appears only as a candidate delivery/observation target on Android) and does not provide a turnkey sandbox escape outside the execution context or prepared environment privileges.
Target Platforms, Android/iOS Profiles, Qualcomm Coverage, and Referenced CVEs
Android, Version Profiles, and Qualcomm: Includes profiles and offsets for Android 12 through 16 as well as generic Android profiles, targeting media.swcodec, MediaExtractor, MediaProvider, media packages, and 802.11 interfaces via ADB and am start, RTSP/RTSPS streams, or pcap replay, while covering Qualcomm processing paths and memory alignment/allocation behavior associated with CVE-2026-21385.
iOS: Covers media processing paths (CoreMedia), WebContent / WKWebView, AirPlay (mDNS and /play), QuickLook, and LaunchDaemon workflows across supported and jailbroken environments.
Referenced Identifiers and Vectors:
CVE-2025-21043: Android AMR audio handling tested via crafted AMR samples and VIEW delivery.
CVE-2025-31200: iOS AMR handling tested via channels such as iMessage or AFC.
CVE-2025-43300: Android DNG/TIFF image parsing tested with boundary values across IFD, StripOffsets, and Tile fields.
CVE-2026-0073: Android 802.11 management frames tested via pcap generation, replay, and response analysis.
CVE-2026-21385: Memory allocation and alignment behavior in Qualcomm graphics/media processing paths and MP4 box parsing via MediaExtractor on Android.
CVE-2026-58868 and CVE-2026-59024: Android RTSP/RTP streaming paths tested through RTSP/RTSPS/RTP servers and streams.
Additional vector identifiers: ios-zc-imessage, ios-zc-airplay, ios-oc-quicklook, ios-oc-webcontent, and ios-jb-launchd.
Safe Lab Usage Examples
Run all commands inside a dedicated, air-gapped or strictly isolated lab network against owned test hardware with explicit authorization, bound to loopback (127.0.0.1) or an approved lab subnet.
# 1. Build the freestanding arm64 second stage in an isolated lab environment
make -C stages STAGE_PORT=127.0.0.1:4444 STAGE_TOKEN="lab-isolated-token"

# 2. Generate structure-aware test inputs locally without external network exposure
python3 cvepack.py generate --format mp4 --out-dir ./lab_artifacts/mp4 --seed 42

# 3. Run an isolated local triage and log observation session on a dedicated lab device
python3 cvepack.py triage --target android-14 --transport adb --bind 127.0.0.1 --log-format jsonl --out-dir ./lab_artifacts/run01

# 4. Verify artifact integrity and seal the lab archive with scrypt + AES-256-GCM
python3 cvepack.py verify --dir ./lab_artifacts/run01 --hash sha256
python3 cvepack.py seal --dir ./lab_artifacts/run01 --out ./lab_artifacts/run01.sealed
Engineering Structure and Transport Security
Modular Layout and Integrity: Organized across core, payloads, net, modules, and chain with structured JSONL logging and SHA-256 integrity verification.
Transport and Archive Protection: Supports TLS 1.2+ transport encryption (ECDSA P-256 certificates with SAN verification), HMAC-SHA256 request signing with time windows and replay protection, rate limiting, CIDR allowlisting, and archive sealing via --seal using scrypt and AES-256-GCM.
Authorized Lab Use Only
Running these tools outside a strictly isolated lab environment or against systems, networks, or accounts you do not own or have explicit legal authorization to test carries severe risks, including service disruption, data exposure, unintended WAN reachability, and serious legal liability. Use this project strictly in isolated, authorized research environments.
