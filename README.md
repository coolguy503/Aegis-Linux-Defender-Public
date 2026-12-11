<p align="center">
  <img src="assets/aegis-logo.svg" alt="Aegis Dynamic Defence Logo" width="128" />
</p>

# Aegis — Offline-First Dynamic Defence Daemon for Fedora

Aegis is a personal, offline-first Linux dynamic defence suite built for **Fedora Workstation** (SELinux Enforcing, systemd, Btrfs). It combines **CO-RE eBPF**, **`fanotify`**, **privilege-separated static scanning (`YARA-X` / SHA-256 / optional ClamAV)**, **behavior-chain scoring**, **network/DNS defence**, **anti-ransomware detection with Btrfs snapshots**, and **read-only security auditing** with zero cloud telemetry.

> **Safety defaults:** Aegis ships in `mode = "dry-run"` by default and fails open on internal errors so a bug never locks out your workstation.

---

## Architecture & Privilege Separation

```text
                       ┌───────────────────────────────────────────────┐
                       │         User Session (unprivileged)           │
                       │  aegisctl  │  aegis-ui (PySide6)  │ aegis-notify
                       └─────┬──────┴───────────┬──────────┴─────┬─────┘
                             │   /run/aegis/aegis.sock (JSONL)   │
                             │      SO_PEERCRED + Polkit         │
                             ▼                                   ▼
┌────────────────────────────┴───────────────────────────────────────────────┐
│ aegisd (/usr/local/sbin/aegisd) — Root Coordinator                         │
│ IPAddressDeny=any │ MemoryDenyWriteExecute=true │ Zero untrusted parsing   │
│ • CO-RE eBPF sensors (13 hooks) & process-tree tracker (RPM / Flatpak ID)  │
│ • fanotify exec hook + anti-ransomware canary & entropy burst engine       │
│ • Behavior rule engine, SQLite DB, Btrfs snapshots, read-only audit runner │
└───┬──────────────────────────────┬─────────────────────────────────────────┘
    │ /run/aegis-scand/scand.sock  │ /run/aegis-netd/netd.sock (0600 root)
    │ SOCK_SEQPACKET + SCM_RIGHTS  │ AF_UNIX (root-only SO_PEERCRED)
    ▼                              ▼
┌────────────────────────────┐ ┌─────────────────────────────────────────────┐
│ aegis-scand (unprivileged) │ │ aegis-netd (CAP_NET_ADMIN only)             │
│ PrivateNetwork=yes         │ │ IPAddressDeny=any │ MemoryDenyWriteExecute  │
│ 0 caps │ YARA-X + SHA-256  │ │ Dedicated `inet aegis` nftables timeout sets│
└────────────────────────────┘ └─────────────────────────────────────────────┘

┌──────────────────────────────────────────┐ ┌───────────────────────────────┐
│ aegis-dnsd (unprivileged, 0 caps)        │ │ aegis-update (3-stage timer)  │
│ Loopback 127.0.0.55:5354 -> upstream DNS │ │ 1. fetch (only network egress)│
│ Blocklists + DGA -> ReportDnsEvent IPC   │ │ 2. validate (offline YARA-X)  │
└──────────────────────────────────────────┘ │ 3. apply (atomic rename swap) │
                                             └───────────────────────────────┘
```

| Component | Install Path | User / Privileges | Network | W^X (`MDWE`) | Role |
| --- | --- | --- | --- | --- | --- |
| `aegisd` | `/usr/local/sbin/aegisd` | `root` (bounded caps) | `IPAddressDeny=any` | Enforced (`true`) | eBPF, `fanotify`, behavior engine, anti-ransomware, snapshots, audits, IPC/Polkit |
| `aegis-scand` | `/usr/local/sbin/aegis-scand` | `aegis-scand` (0 caps) | `PrivateNetwork=yes` | Exempt (`no`, YARA-X JIT) | Static scanner receiving FDs via `SCM_RIGHTS` (SHA-256, YARA-X, optional `clamd`) |
| `aegis-netd` | `/usr/local/sbin/aegis-netd` | `root` (`CAP_NET_ADMIN` only) | `IPAddressDeny=any` | Enforced (`true`) | Manages isolated `inet aegis` nftables IP block sets with hard TTLs & safety guards |
| `aegis-dnsd` | `/usr/local/sbin/aegis-dnsd` | `aegis-dnsd` (0 caps) | Loopback + upstream DNS | Enforced (`true`) | Opt-in loopback filtering resolver (`127.0.0.55:5354`, blocklists + DGA detection) |
| `aegis-update` | `/usr/local/sbin/aegis-update` | `aegis-update` -> `root` | Fetch step only | Enforced (`true`) | 3-stage offline-validated threat-intel feed updater (fetch -> validate -> atomic apply) |
| `aegisctl` | `/usr/local/bin/aegisctl` | Operator (`aegis` group) | `AF_UNIX` only | N/A (Python) | CLI for status, events, rules, trees, net blocks, snapshots, audits, DB, and `doctor` |
| `aegis-notify` | `/usr/local/bin/aegis-notify` | User session (`systemd --user`) | `IPAddressDeny=any` | N/A (Python) | Persistent GIO D-Bus KDE Plasma notifications with safe action buttons & `--alert-id` jump |
| `aegis-ui` | `/usr/local/bin/aegis-ui` | User session (PySide6) | `AF_UNIX` only | N/A (Python) | 8-tab desktop dashboard (live stream, explain, Network/DNS, Ransomware/Snapshots, Audits/Hygiene/DB) |

---

## Security Guarantees

- **Zero Telemetry:** `aegisd`, `aegis-scand`, `aegis-netd`, and `aegis-notify` have zero outbound network access (`IPAddressDeny=any`). Threat-intel updates run strictly on-demand/timer via `aegis-update fetch` (see [aegis/docs/FEEDS.md](aegis/docs/FEEDS.md)).
- **No `comm`-Based Trust:** Process trust is never granted by process name (`comm`). Identity uses resolved canonical `exe_path`, `(dev, ino)` match against the host filesystem, non-deleted status, RPM verification (`rpm -qf` / `rpm -Vf`), and kernel-cross-verified Flatpak instance identity (mount ns + cgroup v2 scope + host `/run/user/<uid>/.flatpak/<id>/info` inode).
- **Verified Containment:** Process tree signals (`SIGSTOP`/`SIGCONT`/`SIGKILL`) use `pidfd_open` with `start_time_ns` verification only and protect PID 1/2, Aegis daemons, and verified graphical desktop session ancestors.
- **3-Tier IPC Authorization:** Unix domain socket `/run/aegis/aegis.sock` uses `SO_PEERCRED` (`root` or `aegis` group), with interactive Polkit checks (`aegis/config/org.aegis.policy`) required for permissive/mutating operations from non-root operators.
- **Strict Plain-Text UI & Fixed `argv`:** Zero shell invocations (`shell=False`, fixed `argv` everywhere); `aegis-ui` enforces `Qt.TextFormat.PlainText` and read-only `QPlainTextEdit` across every pane.

---

## Feature Highlights (Stages 1–10)

1. **Execution Interception & Static Scanning:** Cross-mount-ns `fanotify` (`FAN_OPEN_EXEC_PERM`) with fail-open timeout protection, delegating file descriptors over `SCM_RIGHTS` to sandboxed `aegis-scand`.
2. **CO-RE eBPF Telemetry & Behavior Engine:** 13 eBPF hooks (`exec`, `fork`, `exit`, `open_sensitive`, `open_persistence`, `ptrace`, `memfd_create`, `mprotect_exec`, `mmap_exec`, `chmod_exec`, `net_connect`, `dup_stdio`) feeding YAML behavior rules with forensic lineage snapshots (`aegisctl rules explain <alert-id>`).
3. **Network & DNS Defence:** Local IP reputation feeds (Feodo Tracker, Spamhaus DROP, Emerging Threats), userspace C2 beaconing / port-scan / host-sweep / ARP-spoof detectors, temporary `nftables` blocking via `aegis-netd`, and opt-in loopback DNS filtering via `aegis-dnsd`.
4. **Anti-Ransomware & Btrfs Rollback:** Opt-in decoy canary files, bounded Shannon entropy mass-write and extension-mutating mass-rename burst detection (with scoped Flatpak/browser cache exclusions), read-only Btrfs snapshots, safe single-file restore, and manual full-subvolume rollback plans.
5. **Read-Only Audit Pipeline & Hygiene Checks:** Process-group-timeout-bounded read-only wrappers for `aide`, `lynis`, `rkhunter`, and `chkrootkit` (including Fedora `consolehelper` bypass), plus 6 host hygiene checks (SELinux, firewall, LUKS, feed freshness, audit recency, pending kernel reboot).
6. **Hardening, SELinux & Preflight:** Hardened systemd units, standalone SELinux policy module (`aegis.te` / `aegis.fc`), incremental SQLite maintenance (`aegisctl db status/vacuum`), and read-only `aegisctl doctor` enforce-readiness preflight.

---

## Building & Installing on Fedora

### Quick Install / Uninstall (Guided Scripts)

For a safe, idempotent Fedora install (keeping `mode = "dry-run"` untouched, preserving any existing `/etc/aegis/config.toml`, and installing the desktop launcher & icon), preview with `--dry-run` first and then run the guided scripts:

```bash
# Preview every action without touching the host
./scripts/install.sh --dry-run --skip-build

# Build release binaries and install daemons, CLI, GUI, launcher, Polkit, and systemd units
sudo ./scripts/install.sh

# Or install using already-built binaries in aegis/target/release
sudo ./scripts/install.sh --skip-build

# Preview or perform a clean uninstall (preserves /etc/aegis and /var/lib/aegis by default)
./scripts/uninstall.sh --dry-run
sudo ./scripts/uninstall.sh

# Full uninstall including /etc/aegis and /var/lib/aegis
sudo ./scripts/uninstall.sh --purge
```

After installing:
- **Enabled automatically by `install.sh`:** `aegis-scand.service`, `aegisd.service`, and `aegis-update.timer` (always in `mode = "dry-run"`). All 5 daemons, `aegisctl`, `aegis-ui`, `aegis-notify`, all 8 system systemd units, Polkit policy, icon/launcher, `/etc/aegis/{config.toml,rules.d/00-starter-rules.yaml,freshclam.conf,update-secrets.toml}` (preserving existing files), and plain `0700` `/home/.aegis-snapshots` on Btrfs are installed automatically.
- **Opt-in / manual follow-ups:**
  - User-session desktop notifications (`aegis-notify.service` — enable in your regular user session, not as root).
  - Network firewall blocking (`aegis-netd.service`) and loopback DNS filtering (`aegis-dnsd.service`).
  - Optional ClamAV (`clamd@scan.service`), standalone SELinux policy module ([aegis/selinux/README.md](aegis/selinux/README.md)), and adding a free `abuse.ch` Auth-Key to `/etc/aegis/update-secrets.toml` (see [aegis/docs/FEEDS.md](aegis/docs/FEEDS.md)).
  - Run `aegisctl doctor` to verify daemon health and preflight checks.

### Optional Components (ClamAV, Network Firewall, DNS Filter)

- **ClamAV (`clamd@scan`, optional):** `aegis-scand` automatically detects `/run/clamd.scan/clamd.sock` and uses it when running, or skips ClamAV cleanly (falling back to SHA-256 + YARA-X) when uninstalled. To opt in:
  ```bash
  sudo dnf install clamav clamd clamav-freshclam
  sudo systemctl enable --now clamd@scan.service
  ```
  `aegis-update` automatically uses `/etc/aegis/freshclam.conf` when `/usr/bin/freshclam` is present.
- **Network Firewall (`aegis-netd`, opt-in):** Manages isolated `inet aegis` nftables IP block sets (`aegisctl net block/unblock/list`). Enable when ready:
  ```bash
  sudo systemctl enable --now aegis-netd.service
  ```
- **DNS Filter (`aegis-dnsd`, opt-in):** Loopback filtering resolver (`127.0.0.55:5354`) with blocklists and DGA detection. Follow [aegis/docs/dns-routing.md](aegis/docs/dns-routing.md) to enable and route `systemd-resolved` reversibly.

### Manual Build & Install Prerequisites

```bash
sudo dnf install rust cargo clang llvm bpftool libbpf-devel elfutils-libelf-devel \
  zlib-devel sqlite-devel python3 python3-pyside6 polkit
```

### 1. Build Release Binaries

```bash
cd aegis
# Optional: regenerate vmlinux.h from your running kernel's BTF
bpftool btf dump file /sys/kernel/btf/vmlinux format c > crates/aegisd/src/bpf/vmlinux.h

cargo build --release
```

### 2. Create Service Accounts, Group & Directories

```bash
sudo groupadd --system aegis
sudo usermod -aG aegis "$USER"

sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid aegis aegis-scand
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid aegis aegis-update
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --groups aegis aegis-dnsd

sudo install -d -m 0750 -o root -g aegis /etc/aegis /etc/aegis/rules.d
sudo install -d -m 0755 -o root -g aegis /var/lib/aegis /var/lib/aegis/feeds /var/lib/aegis/staging/incoming
# On Btrfs /home, pre-create a plain root-owned 0700 snapshot dir (not a nested subvolume)
if [ "$(stat -f -c %T /home)" = "btrfs" ]; then
  sudo install -d -m 0700 -o root -g root /home/.aegis-snapshots
fi
```

### 3. Install Binaries, Config, Polkit Policy & Systemd Units

Daemons install to `/usr/local/sbin`; CLI, UI, and desktop notifier install to `/usr/local/bin` (matching `aegis/systemd/*.service` and `aegis/selinux/aegis.fc`):

```bash
# Daemons -> /usr/local/sbin
sudo install -m 0755 target/release/aegisd       /usr/local/sbin/aegisd
sudo install -m 0755 target/release/aegis-scand  /usr/local/sbin/aegis-scand
sudo install -m 0755 target/release/aegis-netd   /usr/local/sbin/aegis-netd
sudo install -m 0755 target/release/aegis-dnsd   /usr/local/sbin/aegis-dnsd
sudo install -m 0755 target/release/aegis-update /usr/local/sbin/aegis-update

# CLI, GUI, and desktop notifier -> /usr/local/bin (normalize Python package permissions)
sudo install -m 0755 cli/aegisctl        /usr/local/bin/aegisctl
sudo install -m 0755 ui/aegis-ui         /usr/local/bin/aegis-ui
sudo install -m 0755 notify/aegis-notify /usr/local/bin/aegis-notify
sudo rm -rf /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify
sudo cp -r ui/aegis_ui                   /usr/local/bin/aegis_ui
sudo cp -r notify/aegis_notify           /usr/local/bin/aegis_notify
sudo find /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify -type d -name __pycache__ -exec rm -rf {} +
sudo chown -R root:root /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify
sudo chmod -R u=rwX,go=rX /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify

# Default config (dry-run), starter rules, feed configs, Polkit policy, and desktop launcher
sudo install -m 0640 -o root -g aegis config/config.toml /etc/aegis/config.toml
sudo install -m 0644 -o root -g aegis config/rules.d/00-starter-rules.yaml /etc/aegis/rules.d/00-starter-rules.yaml
sudo install -m 0644 -o root -g aegis config/freshclam.conf /etc/aegis/freshclam.conf
sudo install -m 0600 -o root -g root  config/update-secrets.toml.example /etc/aegis/update-secrets.toml
sudo install -m 0644 config/org.aegis.policy /usr/share/polkit-1/actions/org.aegis.policy
sudo install -m 0644 ../assets/aegis-logo.svg /usr/share/icons/hicolor/scalable/apps/aegis.svg
sudo install -m 0644 ../assets/aegis-ui.desktop /usr/share/applications/aegis-ui.desktop

# Hardened systemd units
sudo install -m 0644 systemd/aegisd.service systemd/aegis-scand.service \
  systemd/aegis-netd.service systemd/aegis-dnsd.service \
  systemd/aegis-update.service systemd/aegis-update-validate.service \
  systemd/aegis-update-apply.service systemd/aegis-update.timer \
  /etc/systemd/system/

# Restore SELinux labels, reload systemd, and enable core services (netd/dnsd are opt-in)
sudo restorecon -Rv /usr/local/sbin/aegis* /usr/local/bin/aegis* /etc/aegis /var/lib/aegis \
  /usr/share/icons/hicolor/scalable/apps/aegis.svg /usr/share/applications/aegis-ui.desktop
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-scand.service aegisd.service aegis-update.timer

# Optional KDE Plasma / freedesktop user-session notifier (run as your normal user)
install -Dm 0644 notify/aegis-notify.service ~/.config/systemd/user/aegis-notify.service
systemctl --user daemon-reload && systemctl --user enable --now aegis-notify.service
```

---

## Dry-Run Soak, Preflight & Enforce Workflow

Always soak Aegis in its default `mode = "dry-run"` before enabling enforcement:

```bash
# 1. Inspect daemon health, rules, events, and host hygiene
aegisctl status
aegisctl doctor
aegisctl rules stats
aegisctl audit hygiene

# 2. Launch the desktop dashboard (or offline synthetic demo)
aegis-ui
aegis-ui --demo

# 3. Verify strict preflight passes with zero warnings/failures
aegisctl doctor --strict
```

When ready to transition from `dry-run` to `enforce`, follow [aegis/docs/enforce-checklist.md](aegis/docs/enforce-checklist.md) (including taking a pre-enforce read-only Btrfs snapshot).

**Instant 1-command rollback to `dry-run`:**

```bash
sudo sed -i 's/^mode = "enforce"/mode = "dry-run"/' /etc/aegis/config.toml && sudo systemctl restart aegisd.service
```

---

## Documentation & Guides

- **Public Roadmap (Cross-Distro, Simple UI Mode & Packaging):** [ROADMAP.md](ROADMAP.md)
- **SELinux Policy Module & Permissive Soak Guide:** [aegis/selinux/README.md](aegis/selinux/README.md)
- **Reversible `systemd-resolved` DNS Routing (`aegis-dnsd`):** [aegis/docs/dns-routing.md](aegis/docs/dns-routing.md)
- **Dry-Run to Enforce Checklist & Rollback:** [aegis/docs/enforce-checklist.md](aegis/docs/enforce-checklist.md)
- **Threat-Intelligence Feeds & Validation:** [aegis/docs/FEEDS.md](aegis/docs/FEEDS.md)
- **Third-Party Licenses & Attributions:** [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

---

## Support Aegis (100% Free, Zero Paywalls)

Aegis is **100% free and open-source (`GPL-3.0-only`) forever** — zero feature paywalls, zero "Pro" tiers, zero accounts, and zero telemetry. Every detection engine, audit runner, snapshot rollback tool, and GUI tab is unlocked for everyone.

If Aegis helps protect your workstation and you would like to voluntarily support ongoing development (including cross-distro support and native packaging), you can sponsor the project via [GitHub Sponsors](https://github.com/sponsors/coolguy503) (see [.github/FUNDING.yml](.github/FUNDING.yml)). Sponsorship is completely optional and never gates features or fixes.

---

## License

- Userspace Rust crates, CLI, UI, notifier, and systemd/SELinux artifacts: **GPL-3.0-only** (see [LICENSE](LICENSE)).
- CO-RE eBPF sensor (`aegis/crates/aegisd/src/bpf/aegis.bpf.c`): **GPL-2.0-only OR MIT** (`SEC("license") = "Dual MIT/GPL"`).
