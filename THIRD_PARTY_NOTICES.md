# Third-Party Notices & Attributions

Aegis userspace components are licensed under **GPL-3.0-only** (see [LICENSE](LICENSE)), and its CO-RE eBPF sensor (`aegis/crates/aegisd/src/bpf/aegis.bpf.c`) is dual-licensed under **GPL-2.0-only OR MIT** (`SEC("license") = "Dual MIT/GPL"`).

Aegis relies on the following third-party open-source software and optional community threat-intelligence feeds. **No third-party threat-intelligence feed files are committed to or redistributed with this repository**; operators optionally fetch them locally on their own hosts via `aegis-update`.

---

## Core Libraries & Runtime Components

| Component | Upstream / Role | License |
| --- | --- | --- |
| **Linux Kernel BTF (`vmlinux.h`)** | Generated via `bpftool btf dump file /sys/kernel/btf/vmlinux format c` for CO-RE eBPF compilation | GPL-2.0-only |
| **`libbpf` / `libbpf-rs` / `libbpf-cargo`** | BPF ELF loading, CO-RE relocations, and ring-buffer polling | LGPL-2.1-only OR BSD-2-Clause |
| **`yara-x`** (VirusTotal) | Static YARA rule compilation and scanning inside the isolated `aegis-scand` worker | BSD-3-Clause |
| **`rusqlite` / SQLite** | Local embedded SQLite storage (`aegis.db`) | MIT (`rusqlite`) / Public Domain (SQLite) |
| **`tokio`, `serde`, `serde_json`, `serde_norway`, `anyhow`, `thiserror`, `chrono`, `uuid`, `hex`, `sha2`, `toml`, `tracing`, `walkdir`, `ipnet`, `libc`, `nix`, `reqwest`** | Rust workspace crates (pinned in `aegis/Cargo.toml`) | MIT / Apache-2.0 (dual or permissive) |
| **PySide6 / Qt 6** | Desktop GUI (`aegis/ui/aegis-ui`) dynamically linked as a separate unprivileged Python process | LGPL-3.0-only |
| **GLib / GIO (`libgio-2.0`, `libglib-2.0`, `libgobject-2.0`)** | Dynamically loaded via `ctypes` by `aegis-notify` for persistent session D-Bus notifications | LGPL-2.1-or-later |
| **ClamAV (`clamd` / `freshclam`)** | Optional local antivirus integration (`aegis-scand` / `aegis-update`, never linked into `aegisd`) | GPL-2.0-only |

---

## Optional External Audit Tools (Invoked Read-Only If Installed)

Aegis's read-only audit wrappers (`aegisd` Stage 8) optionally invoke host-installed Fedora packages via fixed `argv` with zero auto-remediation:

- **AIDE** (Advanced Intrusion Detection Environment) — GPL-2.0-or-later
- **Lynis** (CISOfy) — GPL-3.0-only
- **rkhunter** (Rootkit Hunter) — GPL-2.0-or-later
- **chkrootkit** — BSD-style / GPL-compatible (Fedora package)

---

## Optional Threat-Intelligence Feeds (Fetched Locally by `aegis-update`)

Feed URLs, validation rules, and hostnames contacted by `aegis-update fetch` are documented in [aegis/docs/FEEDS.md](aegis/docs/FEEDS.md). Users are responsible for complying with each upstream feed's terms of use:

- **Neo23x0 `signature-base`** — Curated community YARA rules (Detection Rule License / Apache-2.0 per upstream repository)
- **abuse.ch MalwareBazaar** — Recent malware SHA-256 hash list (CC0 / abuse.ch terms)
- **abuse.ch URLhaus** — Active malware distribution URLs (CC0 / abuse.ch terms)
- **abuse.ch Feodo Tracker** — Botnet C2 IPv4 blocklist (CC0 / abuse.ch terms)
- **Spamhaus DROP** — Hijacked netblocks CIDR list (Spamhaus free non-commercial / published DROP terms)
- **Emerging Threats (Proofpoint)** — Open firewall blocklist (`emerging-Block-IPs.txt`)
- **StevenBlack Unified Hosts** — Malware/adware DNS sinkhole hosts list (MIT)
- **ClamAV Signatures** — Virus definitions via `freshclam` (Cisco / ClamAV terms)
