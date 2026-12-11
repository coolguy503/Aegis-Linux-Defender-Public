# Reversible Host DNS Routing with `aegis-dnsd` & `systemd-resolved`

`aegis-dnsd` is an unprivileged loopback-only filtering DNS resolver (`127.0.0.55:5354`, plain UDP/TCP) that evaluates queries against local threat-intel blocklists and DGA heuristics, reporting alerts to `aegisd` over `/run/aegis/aegis.sock`.

Routing host DNS through `aegis-dnsd` is **strictly opt-in** and **reversible in one command**.

---

## 1. Mandatory Loop-Prevention Check

By default, `[dns].upstream_addr` in `config.toml` is `127.0.0.53:53` (safe when `systemd-resolved` is **not** forwarding to `aegis-dnsd`).

**Before** routing `systemd-resolved` to `127.0.0.55:5354`, you **must** point `[dns].upstream_addr` away from `127.0.0.53:53`, otherwise `systemd-resolved -> aegis-dnsd -> systemd-resolved` will form an infinite loop.

Choose one of the two upstream topologies below:

### Option A — Direct Upstream Resolver (Simplest)

Edit `/etc/aegis/config.toml`:

```toml
[dns]
enabled = true
listen_addr = "127.0.0.55:5354"
upstream_addr = "1.1.1.1:53"   # or "9.9.9.9:53" or your LAN router IP:53
```

### Option B — Encrypted Upstream DNS-over-TLS via Local Stub (Recommended for Privacy)

Because `aegis-dnsd` speaks plain UDP/TCP on loopback and does **not** terminate DoT itself, place a dedicated local DoT forwarder (`stubby` or `unbound`) behind `aegis-dnsd`:

```
host apps -> systemd-resolved (127.0.0.53:53)
          -> aegis-dnsd (127.0.0.55:5354, plain UDP/TCP loopback)
          -> stubby / unbound (127.0.0.56:5355, plain UDP/TCP loopback)
          -> 1.1.1.1:853 / 9.9.9.9:853 (DNS-over-TLS)
```

1. Configure `stubby` (or `unbound`) to listen on `127.0.0.56@5355` and forward via TLS (`port 853`) to `1.1.1.1` / `9.9.9.9` with strict SPKI/hostname authentication.
2. In `/etc/aegis/config.toml`, set:

```toml
[dns]
enabled = true
listen_addr = "127.0.0.55:5354"
upstream_addr = "127.0.0.56:5355"
```

---

## 2. Create Service Account, Start `aegis-dnsd`, and Smoke-Test First

```bash
# Create unprivileged service user (once)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --groups aegis aegis-dnsd

# Install and start the hardened systemd unit
sudo install -m 0644 systemd/aegis-dnsd.service /etc/systemd/system/aegis-dnsd.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-dnsd.service

# Smoke-test loopback resolution directly BEFORE touching systemd-resolved
dig +time=3 +tries=1 @127.0.0.55 -p 5354 fedoraproject.org
```

Confirm `dig` returns `NOERROR` with valid `A`/`AAAA` answers and `journalctl -u aegis-dnsd.service -n 20` shows no upstream errors.

---

## 3. Enable the Reversible `systemd-resolved` Drop-In

> **Note:** Keep `DNSOverTLS=opportunistic` in the drop-in — **never** set `DNSOverTLS=yes` against `127.0.0.55:5354`, as `aegis-dnsd` speaks plain UDP/TCP on loopback.

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo install -m 0644 config/resolved-aegis.conf.example /etc/systemd/resolved.conf.d/50-aegis-dns.conf
# After confirming everything works, optionally uncomment `Domains=~.` in
# /etc/systemd/resolved.conf.d/50-aegis-dns.conf to route all non-VPN queries globally.
sudo systemctl restart systemd-resolved
```

Verify active routing and Aegis event reporting:

```bash
resolvectl status
resolvectl query fedoraproject.org
aegisctl events --limit 10
```

---

## 4. Instant 1-Command Rollback

If resolution ever fails or you want to revert immediately to Fedora's default `systemd-resolved` settings:

```bash
sudo rm -f /etc/systemd/resolved.conf.d/50-aegis-dns.conf && sudo systemctl restart systemd-resolved
```

Optionally stop the resolver daemon as well:

```bash
sudo systemctl disable --now aegis-dnsd.service
```
