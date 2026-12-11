# Aegis SELinux Policy Module (`aegis.te` / `aegis.fc`)

This directory contains a standalone, least-privilege SELinux policy module for Fedora (`targeted` policy in `Enforcing` mode) covering all four Aegis daemon domains:

| Domain | Binary | Key Constraints |
| --- | --- | --- |
| `aegisd_t` | `/usr/local/{sbin,bin}/aegisd` | Root defence daemon (eBPF, fanotify, proc_tree, IPC). **Zero `execmem`**, **zero `tcp_socket`/`udp_socket`**. |
| `aegis_scand_t` | `/usr/local/{sbin,bin}/aegis-scand` | Unprivileged scan worker (SCM_RIGHTS + YARA-X WASM JIT). **Sole domain granted `process:execmem`**, zero network sockets. |
| `aegis_netd_t` | `/usr/local/{sbin,bin}/aegis-netd` | Minimal `CAP_NET_ADMIN` nftables micro-daemon. Zero `execmem`, zero IP sockets (`AF_UNIX` + `AF_NETLINK` only). |
| `aegis_dnsd_t` | `/usr/local/{sbin,bin}/aegis-dnsd` | Unprivileged loopback DNS filter (`127.0.0.55:5354`). Zero `execmem`, zero capabilities. |

`aegisctl` and `aegis-notify` run in `unconfined_t` and are granted `unix_stream_socket connectto` to `aegis_var_run_t` / `aegisd_t`.

---

## Prerequisites (Fedora)

```bash
sudo dnf install policycoreutils-python-utils checkpolicy
```

---

## 1. Compile the Module (Non-Destructive)

`aegis.te` and `aegis.fc` use standalone `checkmodule` / `semodule_package` syntax (no refpolicy m4 macros required):

```bash
cd selinux
checkmodule -M -m -o aegis.mod aegis.te
semodule_package -o aegis.pp -m aegis.mod -f aegis.fc
```

---

## 2. Install & Soak in Per-Domain Permissive Mode FIRST (Recommended)

> **IMPORTANT:** Always soak each newly confined domain in **per-domain permissive mode** before enforcing it. This keeps the rest of Fedora in `Enforcing` mode while logging any host-specific AVC denials (for example, local audit tools, Btrfs snapshot mounts, or custom feed paths) without breaking Aegis.

```bash
# Install the compiled policy module
sudo semodule -i aegis.pp

# Put ONLY the Aegis domains into permissive soak mode (host stays Enforcing)
sudo semanage permissive -a aegisd_t
sudo semanage permissive -a aegis_scand_t
sudo semanage permissive -a aegis_netd_t
sudo semanage permissive -a aegis_dnsd_t

# Apply file contexts to installed binaries, config, state, logs, and sockets
sudo restorecon -Rv \
  /usr/local/sbin /usr/local/bin \
  /etc/aegis /var/lib/aegis /var/log/aegis \
  /run/aegis /run/aegis-scand /run/aegis-netd

# Restart Aegis services so systemd transitions them into their confined domains
sudo systemctl restart aegis-scand.service aegis-netd.service aegisd.service aegis-dnsd.service

# Confirm all running daemons transitioned to the expected SELinux domains
ps -eZ | grep -E 'aegisd_t|aegis_scand_t|aegis_netd_t|aegis_dnsd_t'
```

Exercise normal workflows during the soak period (at least 24 hours, including `aegisctl doctor`, `aegisctl audit run hygiene`, `aegisctl scan`, and a `btrfs` snapshot dry-run or create), then audit for any AVC denials:

```bash
sudo ausearch -m avc -ts recent | grep -E 'aegisd_t|aegis_scand_t|aegis_netd_t|aegis_dnsd_t'
```

If any legitimate host-specific denials appear, inspect them with `audit2allow -i -` and review carefully before adding narrow rules to `aegis.te` and rebuilding. Never grant `execmem` or `tcp_socket`/`udp_socket` to `aegisd_t`.

---

## 3. Switch Aegis Domains to Enforcing

Once `ausearch -m avc -ts recent` returns **zero** denials for all four domains:

```bash
sudo semanage permissive -d aegisd_t
sudo semanage permissive -d aegis_scand_t
sudo semanage permissive -d aegis_netd_t
sudo semanage permissive -d aegis_dnsd_t

# Verify Aegis remains healthy under strict SELinux enforcement
aegisctl doctor
```

---

## 4. Instant 1-Command Rollback

To immediately remove the Aegis SELinux module and restore default Fedora file labels:

```bash
sudo semodule -r aegis && sudo restorecon -Rv /usr/local/sbin /usr/local/bin /etc/aegis /var/lib/aegis /var/log/aegis /run/aegis /run/aegis-scand /run/aegis-netd
```

Then restart the services:

```bash
sudo systemctl restart aegis-scand.service aegis-netd.service aegisd.service aegis-dnsd.service
```
