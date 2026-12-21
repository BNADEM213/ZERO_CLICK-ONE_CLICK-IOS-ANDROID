<img width="205" height="200" alt="8" src="https://github.com/user-attachments/assets/b4158f5c-8147-4682-a5b6-3b8102b902fd" />
<img width="792" height="241" alt="6" src="https://github.com/user-attachments/assets/2b156c65-b09d-4090-89f4-068132e9eb06" />
<img width="681" height="514" alt="5" src="https://github.com/user-attachments/assets/e948abb3-4b90-4341-8914-5d069560409a" />
<img width="116" height="127" alt="4" src="https://github.com/user-attachments/assets/d835cfc6-e244-4d12-8a0c-48ea6279974c" />
<img width="128" height="233" alt="3" src="https://github.com/user-attachments/assets/abfcba93-3090-4f6d-9f20-c7d5ee50027e" />
<img width="153" height="464" alt="2" src="https://github.com/user-attachments/assets/20ba5821-cc27-4a62-9c70-e117c0936caf" />
<img width="123" height="329" alt="1" src="https://github.com/user-attachments/assets/233cf8d7-c106-411a-963c-53e953397119" />
<img width="714" height="248" alt="7" src="https://github.com/user-attachments/assets/41a51b3e-c811-4314-902b-ea4bf2cd9354" />


**A deterministic, cryptographically sealed attack-surface framework for iOS and Android.**
is not a wrapper around Frida and it is not a checklist of CVE names. It is a chain engine: a fixed nine-stage pipeline that takes a target from "can I see it on the wire" to "I have a shell and a signed record of how I got there." Every stage has a defined contract, every transition is logged, and the whole run is reproducible from a seed.


### Why another framework

Most mobile tooling assumes the app is already unpacked, the device is already rooted, and the network is already friendly. my frame starts earlier. It maps what is actually exposed, forces crashes to observe the recovery path, triages the resulting dumps, and only then climbs toward primitives. If a target dies at stage two, you know that in seconds and you know why.

Determinism is the core design constraint. Given the same seed and the same target fingerprint, xframe produces byte-identical payloads and an identical stage transcript. Findings reproduce or they do not count.

### Capabilities

**Network reach and discovery**
- mDNS browse across `_airplay`, `_raop`, `_apple-mobdev2`, `_companion-link`, `_googlecast`
- SSDP/UPnP IGD discovery with SOAP `AddPortMapping`, plus a verified `ssh -R` reverse tunnel and reach probe
- Raw `AF_PACKET` injection with hand-built radiotap headers: beacon, deauth, probe request, association flood
- CIDR allowlist enforcement on every outbound path, per-peer rate limiting, egress-IP self-probe
- and more than 50 other attacks and exploits 
**Wireless**
- Radiotap → 802.11 → LLC/SNAP → EAPOL dissection
- PMKID extraction from the RSN key-data element, ANonce lifted from M1
- hc22000` emission, type 01 and type 02, spec-shaped 99-byte header

**Crash and triage**
- Five-operator deterministic mutator with corpus writer
- Crash classification, register-state capture, ELF and Mach-O header parsing
- Fault isolation so a dead target does not stall the chain

**Primitives and execution**
- Capstone ARM64 gadget scanner with a pivot state machine
- ROP chain builder with page-aligned layout
- JBIG2 arithmetic-coded segment builder, VP8L Huffman tables, cross-linked DNG tile sets
- Nineteen payload generators, each a deep seed rather than a one-shot file

**Post**
- Freestanding `aarch64` stage2 payload — no libc, no dynamic linker
- HMAC gate before a single command is accepted, idle relock, fixed instruction budget

**Catalog**
- 44 entries, 2015–2026, mapped to Qualcomm SoC exposure via `ro.board.platform` and `ro.soc.model`

### Cryptographic design

| Layer | Primitive | Purpose |
|---|---|---|
| Key agreement | X25519 | Ephemeral per-session key exchange |
| Derivation | HKDF-SHA256 | Split ingress and egress keys from the shared secret |
| Transport | AES-256-GCM | Authenticated encryption of every ingress frame |
| Handshake | HMAC-SHA256 over m1/m2/m3 | Mutual authentication with nonce binding |
| At rest | scrypt (log₂N=15, r=8, p=1) + AES-256-GCM | Sealed case files, `XFV4` magic |
| Attestation | Ed25519 | Signed reproduction records |
| Journal | SHA-256 hash chain | Tamper-evident run log |
- Exact-length checks before any MAC comparison, so truncation cannot slip a short frame through
- 120-second clock window on the handshake, monotonic nonce counter, `u64::MAX` wrap rejection
- m3 prefix and both nonces validated, not just the tag
- Allowlisted CIDRs, token-bucket rate limit that always acknowledges

Journal verification **recomputes** every record digest with the `hash` field stripped. Editing a payload in place invalidates the chain. It is a real tamper check, not a pointer walk.

The stage2 payload gates on HMAC before it will accept input, relocks on idle, and runs inside a fixed instruction budget so a bad command cannot hang the device.

### Isolation
sbom runs a `chain/` allowlist gate. The Capstone dependency is permitted there and nowhere else, which keeps the core dependency graph small and auditable. `cargo clippy -D warnings` is clean across the tree, and the twelve integration test files cover handshake framing, journal tampering, EAPOL layout, and SBOM drift.

- The nineteen generators are **deep seeds**. They produce structurally correct files that reach parsers. They are not weaponized exploit chains.
- The catalog maps exposure; it does not ship a working PoC per CVE.
- SS7 is documented, not implemented — it needs an operator link you probably do not have.
- stage2 runs on jailbroken iOS and rooted Android. Stock devices will not execute it.

Anyone claiming more than this in a mobile framework is selling you a spreadsheet.

### Requirements

- Rust 1.78+ (`cargo build --release`)
- Linux for `AF_PACKET` work; Windows works via WSL for stage2
- An adapter that supports monitor mode and frame injection for the wireless stages

### Quick start

bash
git clone <repo> && cd xframe
cargo build --release
./target/release/xframe init --allow 192.168.1.0/24
./target/release/xframe reach --seed 42
./target/release/xframe chain --seed 42 --journal run.jsonl
./target/release/xframe journal verify run.jsonl


### Layout

src/
  chain/       stages, gadget scan, ELF/Mach-O, ROP
  ingress/     handshake, sealed transport
  observe/     crash, triage, fuzz
  deliver/     payload generators
  catalog/     CVE data, SoC mapping, runtime counts
  stage2.c     freestanding payload
tests/         twelve suites
