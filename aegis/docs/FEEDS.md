# Threat-Intelligence Feeds & Offline Validation

Aegis never allows `aegisd`, `aegis-scand`, or `aegis-netd` to make outbound network requests. All threat-intelligence updates run through a **3-stage privilege-separated systemd pipeline** triggered daily by `aegis-update.timer` (or manually via `sudo systemctl start aegis-update.service`):

1. **Fetch (`aegis-update.service`, `User=aegis-update`):** The **only** component with network egress. Downloads raw feeds with a neutral fixed User-Agent (`aegis-update/1`) and strict per-feed byte caps into `/var/lib/aegis/staging/incoming/`.
2. **Validate (`aegis-update-validate.service`, `User=aegis-scand`, `PrivateNetwork=yes`):** Parses and validates every staged file completely offline (including compiling YARA rules with `yara_x::Compiler` and building `hashes.db`), then writes an unprivileged `VALIDATED.manifest` with SHA-256 digests.
3. **Apply (`aegis-update-apply.service`, `User=root`, `PrivateNetwork=yes`, `MemoryDenyWriteExecute=true`):** Verifies `VALIDATED.manifest` ownership (`aegis-scand`) and SHA-256 digests, atomically swaps files into `/var/lib/aegis/feeds/` (and `/var/lib/clamav/` when present), and signals `aegisd` to reload rules over IPC. If any feed fails fetch or validation, the previous live data is preserved untouched.

---

## Configured Feeds

| Feed Name | Purpose | Host Contacted | URL / Mechanism | Offline Validation (`aegis-scand --validate-staging`) |
| --- | --- | --- | --- | --- |
| `clamav` | Optional ClamAV `.cvd`/`.cld` virus definitions | `database.clamav.net` | `/usr/bin/freshclam` with `/etc/aegis/freshclam.conf` (skipped cleanly if `freshclam` is absent) | `freshclam` signature check + `ClamAV-VDB:` magic header and size `>= 32 KiB` |
| `yara_signature_base` | Webshell YARA signatures (`Neo23x0/signature-base`) | `raw.githubusercontent.com` | <https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells_ext_vars.yar> | Size `256 B..=16 MiB`, full `yara_x::Compiler` build (with pre-defined `filepath`, `filename`, `extension`, `filetype` globals), and `rule_count > 0` |
| `malwarebazaar_sha256` | Recent malware SHA-256 hashes (imported into `hashes.db`) | `bazaar.abuse.ch` | <https://bazaar.abuse.ch/export/txt/sha256/recent/> | Size `512 B..=64 MiB`, every non-comment line verified as 64-character ASCII hex (lowercased on SQLite import), `count > 0` |
| `urlhaus` | Active malware distribution URLs (used by `aegis-dnsd`) | `urlhaus.abuse.ch` | <https://urlhaus.abuse.ch/downloads/text_online/> | Size `128 B..=64 MiB`, every non-comment line starts with `http://` or `https://`, `count > 0` |
| `feodo_tracker` | Botnet C2 IPv4 blocklist | `feodotracker.abuse.ch` | <https://feodotracker.abuse.ch/downloads/ipblocklist.txt> | Size `64 B..=16 MiB`, every non-comment line parses as a valid IPv4 address, `count > 0` *(see note below)* |
| `spamhaus_drop` | Hijacked netblocks (CIDR) | `www.spamhaus.org` | <https://www.spamhaus.org/drop/drop.txt> | Size `512 B..=16 MiB`, valid IPv4 or IPv4 CIDR (`x.x.x.x/0..=32`) before `;` comments, `count > 0` |
| `emerging_threats` | Emerging Threats firewall IP/CIDR blocklist | `rules.emergingthreats.net` | <https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt> | Size `256 B..=16 MiB`, valid IPv4 or IPv4 CIDR entries, `count > 0` |
| `stevenblack_hosts` | Adware/malware DNS sinkhole hosts (`aegis-dnsd`) | `raw.githubusercontent.com` | <https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts> | Size `1 KiB..=64 MiB`, `>= 100` valid `0.0.0.0 <host>` or `127.0.0.1 <host>` entries |

---

## `abuse.ch` Auth-Key Configuration (`/etc/aegis/update-secrets.toml`)

`aegis-update.service` loads `/etc/aegis/update-secrets.toml` via systemd `LoadCredential=update_secrets:/etc/aegis/update-secrets.toml` (permissions `0600 root:root`). `scripts/install.sh` installs a safe empty template from `aegis/config/update-secrets.toml.example` so the service starts cleanly out of the box.

- **MalwareBazaar & URLhaus:** `abuse.ch` requires a free personal Auth-Key (sent as the `Auth-Key` HTTP header) for API/export downloads. Register for a free key at <https://auth.abuse.ch/> and set it in `/etc/aegis/update-secrets.toml`:

  ```toml
  abuse_ch_auth_key = "your-free-abuse-ch-auth-key"
  ```

- **Feodo Tracker note:** Following Operation Endgame takedowns, Feodo Tracker's live IP blocklist frequently contains zero active IPs. When the upstream file has 0 entries or falls below the 64-byte sanity floor, `aegis-update` logs a warning and preserves previous state without failing other feeds.

---

## Custom YARA Rules (`/etc/aegis/yara.d/`)

The built-in remote YARA feed fetches `gen_webshells_ext_vars.yar` (webshell signatures). To add Linux ELF, rootkit, or crimeware YARA rules, drop any `.yar` or `.yara` files into `/etc/aegis/yara.d/` (readable by group `aegis`) and reload:

```bash
sudo install -d -m 0750 -o root -g aegis /etc/aegis/yara.d
sudo install -m 0640 -o root -g aegis my-linux-rules.yar /etc/aegis/yara.d/
aegisctl rules reload
```

`aegis-scand` loads rules from both `/var/lib/aegis/feeds/yara/` and `/etc/aegis/yara.d/` (up to depth 3) and pre-defines the standard `filepath`, `filename`, `extension`, and `filetype` string globals for `signature-base` compatibility.

---

## Optional ClamAV Configuration (`/etc/aegis/freshclam.conf`)

If you install ClamAV (`sudo dnf install clamav clamd clamav-freshclam`), `aegis-update fetch` invokes `/usr/bin/freshclam` using `/etc/aegis/freshclam.conf` (installed automatically by `scripts/install.sh` from `aegis/config/freshclam.conf`) to stage `.cvd`/`.cld` databases into `/var/lib/aegis/staging/incoming/clamav/`. If `freshclam` is not installed, `aegis-update` logs a warning and skips ClamAV cleanly without affecting any other feed.
