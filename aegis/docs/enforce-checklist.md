# Aegis Dry-Run to Enforce-Mode Preflight Checklist

Aegis ships in `mode = "dry-run"` by default and fails open on internal errors. Never enable `mode = "enforce"` until you have completed a clean dry-run soak on your target Fedora workstation.

---

## 1. Run Automated Preflight (`aegisctl doctor`)

Run the read-only preflight check (zero Polkit prompts, zero state changes):

```bash
aegisctl doctor
# Machine-readable or CI/strict gate (fails on warnings too):
aegisctl doctor --strict
aegisctl doctor --json
```

Confirm:
- **eBPF sensor**: attached with zero ring-buffer drops (`ebpf_attached == true`, `ebpf_events_dropped == 0`, `ebpf_degraded == false`).
- **Fanotify exec monitor**: active with zero timeouts (`fanotify_exec_timeouts == 0`).
- **Scanner worker (`aegis-scand`)**: reachable (`scand_connected == true`).
- **SELinux**: `Enforcing` (from `audit_hygiene`).
- **SQLite DB**: WAL size and database size within bounds; run `aegisctl db status` and optionally `aegisctl db vacuum` if `freelist_pages` is high.
- **Noisy rules**: zero behavior rules exceeding `--max-rule-hits` (default `10`) during dry-run soak.

---

## 2. Inspect Dry-Run Alerts & Tune False Positives Safely

Review recent alerts and per-rule hit counts:

```bash
aegisctl rules stats
aegisctl events --limit 50
aegisctl audit run hygiene
```

If a legitimate workstation application triggers a behavior alert during dry-run soak:

1. **Inspect the full explanation first**:
   ```bash
   aegisctl explain <event-id>
   ```
2. **Allowlist ONLY by verified identity**:
   - Prefer RPM-verified package ownership (`aegisctl allowlist add-rpm <pkg>`), or
   - Canonical, non-deleted executable path (`aegisctl allowlist add-path /usr/bin/...` or `/opt/...`).
3. **NEVER allowlist by `comm` / process name**, and **NEVER allowlist** `/tmp`, `/dev/shm`, `/memfd:`, or deleted binaries.
4. Re-run `aegisctl doctor` after tuning to verify noisy rule hits clear.

---

## 3. Take a Pre-Enforce Btrfs Read-Only Snapshot

Before enabling active enforcement, capture a read-only Btrfs snapshot of `/home` (or your configured snapshot target):

```bash
# If Btrfs snapshots are enabled in config.toml and in enforce mode, or manually via btrfs:
sudo btrfs subvolume snapshot -r /home /home/.aegis-snapshots/pre-enforce-$(date -u +%Y%m%dT%H%M%SZ)
```

Verify existing snapshots via:

```bash
aegisctl snapshot list
```

---

## 4. Enable `mode = "enforce"`

1. Edit `/etc/aegis/config.toml` and change:
   ```toml
   mode = "enforce"
   ```
2. Restart `aegisd` (and `aegis-dnsd` if used):
   ```bash
   sudo systemctl restart aegisd.service
   ```
3. Confirm status immediately:
   ```bash
   aegisctl status
   aegisctl doctor
   ```
4. Keep a root terminal open for the first few minutes while launching normal desktop apps (browser, terminal, IDE, `dnf`) and tailing logs:
   ```bash
   journalctl -u aegisd.service -f
   ```

---

## 5. Instant 1-Command Emergency Rollback to `dry-run`

If enforce mode ever interferes with a legitimate workload, immediately revert to `mode = "dry-run"`:

```bash
sudo sed -i 's/^mode = "enforce"/mode = "dry-run"/' /etc/aegis/config.toml && sudo systemctl restart aegisd.service
```

If any process tree was suspended by enforce mode and needs to be resumed immediately:

```bash
aegisctl tree list
aegisctl tree resume <tree-id>
```

If an IP was temporarily blocked in `aegis-netd` (`inet aegis` nftables set):

```bash
aegisctl net list
aegisctl net unblock <ip>
```
