# Aegis Public Roadmap

Aegis is built to stay **100% free, open-source (`GPL-3.0-only`), offline-first, and zero-telemetry forever** — with zero feature paywalls, zero "Pro" tiers, and zero cloud lock-in.

This roadmap outlines what comes next after the Fedora Workstation 1.0 baseline (Stages 1–10).

---

## 1. Cross-Distro Linux Support

- **Pluggable Package-Verifier Trait:** Abstract the current `rpm -qf` / `rpm -Vf` verification layer behind a `PackageVerifier` trait so Aegis can verify signed OS binary ownership natively on:
  - **Fedora / RHEL / openSUSE:** `rpm` (existing)
  - **Debian / Ubuntu / Mint / Pop!_OS:** `dpkg` / `debsums`
  - **Arch / CachyOS / EndeavourOS:** `pacman -Qo` / `pacman -Qkk`
- **LSM Posture Parity:** Add **AppArmor** enforcement checks and policy profiles alongside Fedora's **SELinux** hygiene checks and `.te`/`.fc` policy module.
- **Desktop Environment Parity:** Extend `aegis-notify` testing and hints across GNOME Shell, COSMIC, XFCE (`xfce4-notifyd`), and `mako`/`dunst` in addition to KDE Plasma 6.

---

## 2. Everyday-User Friendly UI Mode

- **Simple Home View:** Add an optional "Protected / Needs Attention" home screen tailored for non-technical Linux desktop users with clear green/amber/red status cards and plain-English alert explanations.
- **One-Click Deep Forensics:** Keep all existing power-user tabs (Live Events, Behavior Lineage / `rules_explain`, Network & DNS, Ransomware & Snapshots, Audits/Hygiene/DB) immediately accessible in one click without hiding technical detail.
- **Guided First-Run Tuning:** Interactive dry-run soak assistant inside `aegis-ui` that surfaces noisy rules and explains safe, verified package/path allowlisting (never by `comm`).

---

## 3. Native Distro Packaging (1-Click Installs)

- **Fedora COPR & RPM `.spec`:** Official signed RPM packages (`aegis`, `aegis-ui`, `aegis-notify`, `aegis-selinux`) with automatic `systemd` preset, Polkit policy, and SELinux module installation.
- **Debian / Ubuntu `.deb`:** Native APT repository / `.deb` packages once `dpkg` verification and AppArmor profiles land.
- **Arch AUR (`PKGBUILD`):** Clean community `aegis` / `aegis-git` PKGBUILDs once `pacman` verification lands.

---

## 4. 100% Free & Open-Source Ethos (Zero Paywalls)

- **License Guarantee:** Userspace remains `GPL-3.0-only` (eBPF sensor `Dual MIT/GPL`) forever. Every detection engine, audit wrapper, Btrfs rollback workflow, and GUI tab is free for everyone.
- **Zero Telemetry:** `aegisd`, `aegis-scand`, `aegis-netd`, and `aegis-notify` will never phone home, collect analytics, or require an account.
- **Community Funded (Optional):** Development is supported optionally via voluntary community sponsorship (see `.github/FUNDING.yml`) — never via locked features or commercial upsells.
