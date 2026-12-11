//! Privilege-separated threat feed fetcher and atomic root swapper.
//!
//! Subcommands:
//!   - `fetch`: runs as `aegis-update` user with network access; writes to `/var/lib/aegis/staging/incoming`.
//!   - `apply`: runs as `root` with `PrivateNetwork=yes` and `MemoryDenyWriteExecute=yes`;
//!              verifies the `VALIDATED.manifest` marker owned by `aegis-scand` and atomically
//!              renames verified files into `/var/lib/aegis/feeds`.

use aegis_common::config::AegisConfig;
use aegis_common::ipc::{IpcRequest, IpcResponse};
use aegis_common::scand_ipc::ValidatedManifest;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use nix::unistd::User;
use reqwest::blocking::Client;
use rusqlite::{params, Connection};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG_PATH: &str = "/etc/aegis/config.toml";
const FRESHCLAM_CONF_PATH: &str = "/etc/aegis/freshclam.conf";
const DEFAULT_SECRETS_PATH: &str = "/etc/aegis/update-secrets.toml";
/// Neutral fixed User-Agent that leaks zero host/OS/CPU information.
const FIXED_USER_AGENT: &str = "aegis-update/1";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UpdateSecrets {
    abuse_ch_auth_key: String,
}

struct DownloadSpec {
    name: &'static str,
    url: &'static str,
    incoming_rel: &'static str,
    min_bytes: u64,
    max_bytes: u64,
    uses_abuse_ch_key: bool,
}

const DOWNLOAD_SPECS: &[DownloadSpec] = &[
    DownloadSpec {
        name: "yara_signature_base",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells_ext_vars.yar",
        incoming_rel: "yara/neo23x0_signature_base.yar",
        min_bytes: 256,
        max_bytes: 16 * 1024 * 1024,
        uses_abuse_ch_key: false,
    },
DownloadSpec {
    name: "malwarebazaar_sha256",
    url: "https://bazaar.abuse.ch/export/txt/sha256/recent/",
    incoming_rel: "hashes/malwarebazaar_recent.txt",
    min_bytes: 512,
    max_bytes: 64 * 1024 * 1024,
    uses_abuse_ch_key: true,
},
DownloadSpec {
    name: "urlhaus",
    url: "https://urlhaus.abuse.ch/downloads/text_online/",
    incoming_rel: "network/urlhaus_online.txt",
    min_bytes: 128,
    max_bytes: 64 * 1024 * 1024,
    uses_abuse_ch_key: true,
},
DownloadSpec {
    name: "feodo_tracker",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    incoming_rel: "network/feodo_ipblocklist.txt",
    min_bytes: 64,
    max_bytes: 16 * 1024 * 1024,
    uses_abuse_ch_key: true,
},
DownloadSpec {
    name: "spamhaus_drop",
    url: "https://www.spamhaus.org/drop/drop.txt",
    incoming_rel: "network/spamhaus_drop.txt",
    min_bytes: 512,
    max_bytes: 16 * 1024 * 1024,
    uses_abuse_ch_key: false,
},
DownloadSpec {
    name: "emerging_threats",
    url: "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
    incoming_rel: "network/emerging_block_ips.txt",
    min_bytes: 256,
    max_bytes: 16 * 1024 * 1024,
    uses_abuse_ch_key: false,
},
DownloadSpec {
    name: "stevenblack_hosts",
    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    incoming_rel: "network/stevenblack_hosts.txt",
    min_bytes: 1024,
    max_bytes: 64 * 1024 * 1024,
    uses_abuse_ch_key: false,
},
];

fn main() -> Result<()> {
    tracing_subscriber::fmt()
    .with_env_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    )
    .with_writer(std::io::stderr)
    .init();

    let args: Vec<String> = env::args().collect();
    let subcommand = args.get(1).map(|s| s.as_str()).unwrap_or("fetch");

    let config_path = Path::new(DEFAULT_CONFIG_PATH);
    let config = if config_path.exists() {
        AegisConfig::load_from_path(config_path)?
    } else {
        AegisConfig::default()
    };

    match subcommand {
        "fetch" => run_fetch(&config),
        "apply" => run_apply(&config),
        other => bail!("unknown subcommand '{}'; expected 'fetch' or 'apply'", other),
    }
}

fn load_secrets() -> UpdateSecrets {
    // 1. Check systemd LoadCredential directory first
    if let Ok(cred_dir) = env::var("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&cred_dir).join("update_secrets");
        if let Ok(raw) = fs::read_to_string(&cred_path) {
            if let Ok(s) = toml::from_str::<UpdateSecrets>(&raw) {
                return s;
            }
        }
    }
    // 2. Fallback to /etc/aegis/update-secrets.toml if readable
    let fallback = Path::new(DEFAULT_SECRETS_PATH);
    if let Ok(raw) = fs::read_to_string(fallback) {
        if let Ok(s) = toml::from_str::<UpdateSecrets>(&raw) {
            return s;
        }
    }
    UpdateSecrets::default()
}

/// Phase 1 (`User=aegis-update`): Downloads raw feeds into `/var/lib/aegis/staging/incoming`.
fn run_fetch(config: &AegisConfig) -> Result<()> {
    let incoming_dir = config.scanner.staging_dir.join("incoming");
    fs::create_dir_all(&incoming_dir)
    .with_context(|| format!("failed to create {}", incoming_dir.display()))?;
    fs::set_permissions(&incoming_dir, fs::Permissions::from_mode(0o750))?;

    let secrets = load_secrets();
    let client = Client::builder()
    .user_agent(FIXED_USER_AGENT)
    .timeout(Duration::from_secs(45))
    .connect_timeout(Duration::from_secs(15))
    .build()
    .context("failed to build HTTP client")?;

    let clam_incoming = incoming_dir.join("clamav");
    fs::create_dir_all(&clam_incoming)?;
    fetch_clamav(&clam_incoming);

    for spec in DOWNLOAD_SPECS {
        let dest = incoming_dir.join(spec.incoming_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_dest = dest.with_extension("part");
        let _ = fs::remove_file(&dest);

        let auth_key = if spec.uses_abuse_ch_key && !secrets.abuse_ch_auth_key.trim().is_empty() {
            Some(secrets.abuse_ch_auth_key.trim())
        } else {
            None
        };

        info!(
            feed = spec.name,
            url = spec.url,
            user_agent = FIXED_USER_AGENT,
            has_auth_key = auth_key.is_some(),
              "downloading threat feed"
        );

        match download_bounded(&client, spec.url, auth_key, &tmp_dest, spec.max_bytes) {
            Ok(bytes_written) => {
                if bytes_written < spec.min_bytes {
                    warn!(
                        feed = spec.name,
                        bytes_written,
                        min_bytes = spec.min_bytes,
                        "downloaded feed smaller than sanity threshold; discarding"
                    );
                    let _ = fs::remove_file(&tmp_dest);
                    continue;
                }
                fs::rename(&tmp_dest, &dest)?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o640))?;
                info!(feed = spec.name, bytes = bytes_written, "staged incoming feed");
            }
            Err(err) => {
                warn!(
                    feed = spec.name,
                    error = %err,
                    "feed download failed with User-Agent 'aegis-update/1' (if abuse.ch returned 403/401, set abuse_ch_auth_key in /etc/aegis/update-secrets.toml); keeping previous data"
                );
                let _ = fs::remove_file(&tmp_dest);
            }
        }
    }

    Ok(())
}

fn fetch_clamav(clam_incoming: &Path) {
    let freshclam_bin = Path::new("/usr/bin/freshclam");
    if !freshclam_bin.exists() {
        warn!("freshclam binary not found at /usr/bin/freshclam");
        return;
    }

    let mut cmd = Command::new(freshclam_bin);
    cmd.arg(format!("--datadir={}", clam_incoming.display()))
    .arg("--stdout")
    .arg("--quiet");

    if Path::new(FRESHCLAM_CONF_PATH).exists() {
        cmd.arg(format!("--config-file={}", FRESHCLAM_CONF_PATH));
    }

    match cmd.status() {
        Ok(st) if st.success() => info!("freshclam staged ClamAV databases into incoming/clamav"),
        Ok(st) => warn!(code = ?st.code(), "freshclam exited with non-zero code"),
        Err(err) => warn!(error = %err, "failed to spawn freshclam"),
    }
}

fn download_bounded(
    client: &Client,
    url: &str,
    auth_key: Option<&str>,
    dest: &Path,
    max_bytes: u64,
) -> Result<u64> {
    let mut req = client.get(url);
    if let Some(key) = auth_key {
        req = req.header("Auth-Key", key);
    }

    let resp = req
    .send()
    .with_context(|| format!("HTTP GET failed for {}", url))?
    .error_for_status()
    .with_context(|| format!("non-200 HTTP status from {}", url))?;

    let mut reader = resp.take(max_bytes + 1);
    let mut out = File::create(dest)?;
    let bytes = std::io::copy(&mut reader, &mut out)?;
    out.flush()?;

    if bytes > max_bytes {
        bail!("response exceeded max size limit of {} bytes", max_bytes);
    }
    Ok(bytes)
}

/// Phase 3 (`User=root`, `PrivateNetwork=yes`, `MemoryDenyWriteExecute=yes`):
/// Verifies that `VALIDATED.manifest` is owned by `aegis-scand`, verifies file SHA256 digests,
/// and performs only the atomic `rename(2)` into `/var/lib/aegis/feeds`.
fn run_apply(config: &AegisConfig) -> Result<()> {
    let verified_dir = config.scanner.staging_dir.join("verified");
    let manifest_path = verified_dir.join("VALIDATED.manifest");
    let feeds_dir = &config.scanner.feeds_dir;

    let expected_validator_uid = User::from_name("aegis-scand")
    .context("failed to lookup user 'aegis-scand'")?
    .ok_or_else(|| anyhow::anyhow!("user 'aegis-scand' does not exist in /etc/passwd"))?
    .uid
    .as_raw();

    let manifest_meta = fs::symlink_metadata(&manifest_path).with_context(|| {
        format!(
            "missing unprivileged validation marker at {}",
            manifest_path.display()
        )
    })?;

    if !manifest_meta.is_file() {
        bail!("VALIDATED.manifest is not a regular file");
    }
    if manifest_meta.uid() != expected_validator_uid {
        bail!(
            "VALIDATED.manifest owner UID {} does not match expected validator UID {}",
            manifest_meta.uid(),
              expected_validator_uid
        );
    }

    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let manifest: ValidatedManifest =
    serde_json::from_str(&raw_manifest).context("failed to parse VALIDATED.manifest")?;

    if manifest.validator_uid != expected_validator_uid {
        bail!("manifest internal validator_uid mismatch");
    }

    fs::create_dir_all(feeds_dir)?;
    fs::set_permissions(feeds_dir, fs::Permissions::from_mode(0o755))?;

    let conn = Connection::open(&config.database.db_path)?;
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS feed_status (
            feed_name TEXT PRIMARY KEY,
            last_updated TEXT NOT NULL,
            item_count INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL
    );",
    )?;

    let mut clam_swapped = 0u64;
    let mut clam_hasher = Sha256::new();

    for item in &manifest.entries {
        if item.verified_rel_path.contains("..") || item.live_rel_path.contains("..") {
            bail!("path traversal rejected in VALIDATED.manifest");
        }
        let verified_file = verified_dir.join(&item.verified_rel_path);
        let live_file = feeds_dir.join(&item.live_rel_path);

        let fmeta = fs::symlink_metadata(&verified_file)?;
        if !fmeta.is_file() || fmeta.uid() != expected_validator_uid {
            bail!(
                "verified file {} is not a regular file owned by aegis-scand",
                verified_file.display()
            );
        }

        let actual_sha = compute_file_sha256(&verified_file)?;
        if actual_sha != item.sha256 {
            bail!(
                "SHA256 mismatch on verified file {}: expected {}, got {}",
                verified_file.display(),
                  item.sha256,
                  actual_sha
            );
        }

        if let Some(parent) = live_file.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
        }

        // Root's job: chown root:root, chmod 0644, and atomic rename(2) into /var/lib/aegis/feeds
        nix::unistd::chown(
            &verified_file,
            Some(nix::unistd::Uid::from_raw(0)),
                           Some(nix::unistd::Gid::from_raw(0)),
        )?;
        fs::set_permissions(&verified_file, fs::Permissions::from_mode(0o644))?;
        fs::rename(&verified_file, &live_file)?;

        if item.copy_to_system_clamav {
            clam_swapped += 1;
            clam_hasher.update(actual_sha.as_bytes());
            if let Some(fname) = live_file.file_name() {
                let sys_clam = Path::new("/var/lib/clamav");
                if sys_clam.exists() {
                    let sys_tmp = sys_clam.join(fname).with_extension("tmp");
                    let sys_final = sys_clam.join(fname);
                    if fs::copy(&live_file, &sys_tmp).is_ok() {
                        let _ = fs::rename(&sys_tmp, &sys_final);
                    }
                }
            }
        } else if item.feed_name != "hashes_sqlite_db" {
            upsert_feed_status(&conn, &item.feed_name, item.item_count, &item.sha256, "ok")?;
        }
    }

    if clam_swapped > 0 {
        let clam_sha = hex::encode(clam_hasher.finalize());
        upsert_feed_status(&conn, "clamav", clam_swapped, &clam_sha, "ok")?;
    }

    for (feed_name, note) in &manifest.preserved_notes {
        record_feed_preservation(&conn, feed_name, note)?;
    }

    // Remove the consumed manifest
    let _ = fs::remove_file(&manifest_path);

    notify_daemon_reload(&config.ipc.socket_path);
    info!("atomic feed swap completed by root");
    Ok(())
}

fn upsert_feed_status(
    conn: &Connection,
    feed_name: &str,
    item_count: u64,
    sha256: &str,
    status: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO feed_status (feed_name, last_updated, item_count, sha256, status)
    VALUES (?1, ?2, ?3, ?4, ?5)
    ON CONFLICT(feed_name) DO UPDATE SET
    last_updated = excluded.last_updated,
    item_count = excluded.item_count,
    sha256 = excluded.sha256,
    status = excluded.status",
    params![
        feed_name,
        Utc::now().to_rfc3339(),
                 item_count as i64,
                 sha256,
                 status
    ],
    )?;
    Ok(())
}

fn record_feed_preservation(conn: &Connection, feed_name: &str, note: &str) -> Result<()> {
    let updated = conn.execute(
        "UPDATE feed_status SET status = ?2 WHERE feed_name = ?1",
        params![feed_name, format!("kept_old ({})", note)],
    )?;
    if updated == 0 {
        conn.execute(
            "INSERT INTO feed_status (feed_name, last_updated, item_count, sha256, status)
        VALUES (?1, ?2, 0, '-', ?3)",
                     params![feed_name, Utc::now().to_rfc3339(), note],
        )?;
    }
    Ok(())
}

fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn notify_daemon_reload(socket_path: &Path) {
    if !socket_path.exists() {
        return;
    }
    if let Ok(mut stream) = UnixStream::connect(socket_path) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if let Ok(mut line) = serde_json::to_string(&IpcRequest::RulesReload) {
            line.push('\n');
            if stream.write_all(line.as_bytes()).is_ok() {
                let mut reader = BufReader::new(stream);
                let mut resp_line = String::new();
                if reader.read_line(&mut resp_line).is_ok() {
                    if let Ok(IpcResponse::Ok { message, .. }) =
                        serde_json::from_str::<IpcResponse>(&resp_line)
                        {
                            info!(%message, "notified aegisd to reload feeds and rules");
                        }
                }
            }
        }
    }
}
