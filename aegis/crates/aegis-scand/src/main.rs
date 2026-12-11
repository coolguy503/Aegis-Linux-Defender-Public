//! `aegis-scand`: Unprivileged static scanning worker and staging feed validator.
//!
//! This is the ONLY binary in the Aegis suite that links `yara-x` (WASM JIT).
//! It runs without capabilities, without network access (`PrivateNetwork=yes`),
//! with `ProtectHome=yes`, and reads scan targets exclusively from file descriptors
//! passed by `aegisd` over `SOCK_SEQPACKET` using `SCM_RIGHTS`.

use aegis_common::config::AegisConfig;
use aegis_common::scand_ipc::{
    accept_seqpacket, bind_seqpacket_listener, recv_seqpacket, send_seqpacket, ScandOp,
    ScandRequest, ScandResponse, ScandVerdict, ValidatedFeedEntry, ValidatedManifest,
    MAX_SEQPACKET_BYTES,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{debug, error, info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use walkdir::WalkDir;
use yara_x::{Compiler, Rules, Scanner as YaraScanner};

const DEFAULT_CONFIG_PATH: &str = "/etc/aegis/config.toml";
const EICAR_SHA256_68: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const EICAR_SHA256_69: &str = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267";

struct WorkerEngine {
    feeds_dir: PathBuf,
    yara_rules_dir: PathBuf,
    custom_yara_dir: PathBuf,
    clamd_socket: PathBuf,
    yara_rules: RwLock<Option<Arc<Rules>>>,
    yara_files_loaded: RwLock<usize>,
}

impl WorkerEngine {
    fn new(config: &AegisConfig) -> Self {
        let engine = Self {
            feeds_dir: config.scanner.feeds_dir.clone(),
            yara_rules_dir: config.scanner.yara_rules_dir.clone(),
            custom_yara_dir: config.scanner.custom_yara_dir.clone(),
            clamd_socket: config.scanner.clamd_socket.clone(),
            yara_rules: RwLock::new(None),
            yara_files_loaded: RwLock::new(0),
        };
        if let Err(err) = engine.reload_yara() {
            warn!(error = %err, "initial YARA rule compilation encountered an error");
        }
        engine
    }

    fn reload_yara(&self) -> Result<usize> {
        let mut compiler = new_yara_compiler();
        let mut count = 0usize;

        for dir in [&self.yara_rules_dir, &self.custom_yara_dir] {
            if !dir.exists() {
                continue;
            }
            for entry in WalkDir::new(dir)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .flatten()
                {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                    if ext != "yar" && ext != "yara" {
                        continue;
                    }
                    match fs::read_to_string(path) {
                        Ok(src) => {
                            if let Err(err) = compiler.add_source(src.as_str()) {
                                warn!(path = %path.display(), error = %err, "skipping invalid YARA file");
                            } else {
                                count += 1;
                            }
                        }
                        Err(err) => {
                            warn!(path = %path.display(), error = %err, "failed to read YARA file");
                        }
                    }
                }
        }

        let built = if count > 0 {
            Some(Arc::new(compiler.build()))
        } else {
            None
        };

        if let Ok(mut g) = self.yara_rules.write() {
            *g = built;
        }
        if let Ok(mut c) = self.yara_files_loaded.write() {
            *c = count;
        }
        info!(yara_files_loaded = count, "aegis-scand compiled YARA rules");
        Ok(count)
    }

    fn yara_count(&self) -> usize {
        self.yara_rules_loaded()
    }

    fn yara_rules_loaded(&self) -> usize {
        self.yara_files_loaded.read().map(|g| *g).unwrap_or(0)
    }

    fn hashes_db_path(&self) -> PathBuf {
        self.feeds_dir.join("hashes.db")
    }

    fn lookup_hash(&self, sha256_hex: &str) -> Option<String> {
        if sha256_hex == EICAR_SHA256_68 || sha256_hex == EICAR_SHA256_69 {
            return Some("EICAR-Test-Signature".to_string());
        }
        let db_path = self.hashes_db_path();
        if !db_path.exists() {
            return None;
        }
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let _ = conn.execute_batch("PRAGMA temp_store = MEMORY;");

        conn.query_row(
            "SELECT source FROM threat_hashes WHERE sha256 = ?1",
            params![sha256_hex],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
    }

    fn threat_hashes_count(&self) -> u64 {
        let db_path = self.hashes_db_path();
        if !db_path.exists() {
            return 2; // Built-in EICAR hashes
        }
        let conn = match Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => {
                let _ = c.execute_batch("PRAGMA temp_store = MEMORY;");
                c
            }
            Err(_) => return 2,
        };
        let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM threat_hashes", [], |r| r.get(0))
        .unwrap_or(2);
        count.max(2) as u64
    }

    fn is_clamd_available(&self) -> bool {
        if !self.clamd_socket.exists() {
            return false;
        }
        if let Ok(mut stream) = UnixStream::connect(&self.clamd_socket) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
            if stream.write_all(b"zPING\0").is_ok() {
                let mut buf = [0u8; 16];
                if let Ok(n) = stream.read(&mut buf) {
                    return buf[..n].starts_with(b"PONG");
                }
            }
        }
        false
    }

    /// Evaluates an open file descriptor received via `SCM_RIGHTS`.
    fn evaluate_fd(
        &self,
        owned_fd: OwnedFd,
        max_file_size_bytes: u64,
        filename_hint: &str,
    ) -> ScandVerdict {
        let file = File::from(owned_fd);
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => {
                return ScandVerdict::Skipped {
                    reason: format!("skipped: fstat failed ({})", err),
                }
            }
        };

        if !meta.is_file() {
            return ScandVerdict::Skipped {
                reason: "skipped: not a regular file".to_string(),
            };
        }

        let size = meta.len();
        if size == 0 {
            return ScandVerdict::Skipped {
                reason: "skipped: empty file".to_string(),
            };
        }

        if size > max_file_size_bytes {
            info!(
                filename = filename_hint,
                size_bytes = size,
                limit_bytes = max_file_size_bytes,
                "skipped: too large"
            );
            return ScandVerdict::Skipped {
                reason: format!(
                    "skipped: too large ({} bytes exceeds limit of {} bytes)",
                                size, max_file_size_bytes
                ),
            };
        }

        let mut data = Vec::with_capacity(size as usize);
        let mut bounded_reader = file.take(max_file_size_bytes + 1);
        if let Err(err) = bounded_reader.read_to_end(&mut data) {
            return ScandVerdict::Skipped {
                reason: format!("skipped: fd read error ({})", err),
            };
        }

        if data.len() as u64 > max_file_size_bytes {
            info!(
                filename = filename_hint,
                size_bytes = data.len(),
                  limit_bytes = max_file_size_bytes,
                  "skipped: too large"
            );
            return ScandVerdict::Skipped {
                reason: "skipped: too large".to_string(),
            };
        }

        let mut hasher = Sha256::new();
        hasher.update(&data);
        let sha256_hex = hex::encode(hasher.finalize());

        // 1. Check read-only SHA256 feed database
        if let Some(feed_sig) = self.lookup_hash(&sha256_hex) {
            return ScandVerdict::Malicious {
                sha256: sha256_hex,
                engine: "sha256_feed".to_string(),
                signature: feed_sig,
            };
        }

        // 2. Check compiled YARA-X rules in memory
        let rules_opt = self.yara_rules.read().ok().and_then(|g| g.clone());
        if let Some(rules) = rules_opt {
            let mut scanner = YaraScanner::new(&rules);
            scanner.set_timeout(Duration::from_millis(1200));
            let _ = scanner.set_global("filename", filename_hint);
            let _ = scanner.set_global("filepath", filename_hint);
            if let Ok(results) = scanner.scan(&data) {
                if let Some(matched) = results.matching_rules().next() {
                    return ScandVerdict::Malicious {
                        sha256: sha256_hex,
                        engine: "yara-x".to_string(),
                        signature: matched.identifier().to_string(),
                    };
                }
            }
        }

        // 3. Check ClamAV over clamd Unix socket (zINSTREAM)
        if self.clamd_socket.exists() {
            if let Some(clam_sig) = scan_bytes_with_clamd(&self.clamd_socket, &data) {
                return ScandVerdict::Malicious {
                    sha256: sha256_hex,
                    engine: "clamav".to_string(),
                    signature: clam_sig,
                };
            }
        }

        ScandVerdict::Clean { sha256: sha256_hex }
    }
}

fn new_yara_compiler() -> Compiler<'static> {
    let mut compiler = Compiler::new();
    let _ = compiler.define_global("filepath", "");
    let _ = compiler.define_global("filename", "");
    let _ = compiler.define_global("extension", "");
    let _ = compiler.define_global("filetype", "");
    compiler
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let validate_mode = args.iter().any(|a| a == "--validate-staging");
    let config_path = parse_config_path(&args);
    let config = if config_path.exists() {
        AegisConfig::load_from_path(&config_path)?
    } else {
        AegisConfig::default()
    };

    init_logging(&config.general.log_level);

    if validate_mode {
        return run_staging_validator(&config);
    }

    run_scand_daemon(config)
}

/// Runs the unprivileged `SOCK_SEQPACKET` worker daemon.
fn run_scand_daemon(config: AegisConfig) -> Result<()> {
    // Hard resource limits: disable core dumps.
    apply_rlimit(libc::RLIMIT_CORE, 0);

    let socket_path = &config.scanner.scand_socket;
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }

    let listener = bind_seqpacket_listener(socket_path, 64)
    .with_context(|| format!("failed to bind SOCK_SEQPACKET at {}", socket_path.display()))?;

    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).with_context(|| {
        format!("failed to chmod 0660 on {}", socket_path.display())
    })?;

    // Now that the socket file is created, set RLIMIT_FSIZE = 0 so this process
    // can never create or write any regular file on the filesystem!
    apply_rlimit(libc::RLIMIT_FSIZE, 0);

    let engine = Arc::new(WorkerEngine::new(&config));
    info!(
        socket = %socket_path.display(),
          pid = std::process::id(),
          yara_files = engine.yara_count(),
          "aegis-scand privilege-separated worker listening"
    );

    loop {
        match accept_seqpacket(listener.as_raw_fd(), Duration::from_secs(0)) {
            Ok(client_fd) => {
                if !verify_peer_is_root(client_fd.as_raw_fd()) {
                    warn!("rejected non-root connection on aegis-scand socket");
                    continue;
                }
                let eng = Arc::clone(&engine);
                std::thread::spawn(move || {
                    handle_seqpacket_client(client_fd, eng);
                });
            }
            Err(err) => {
                if err.kind() != std::io::ErrorKind::WouldBlock
                    && err.kind() != std::io::ErrorKind::Interrupted
                    {
                        error!(error = %err, "accept_seqpacket failed");
                        std::thread::sleep(Duration::from_millis(100));
                    }
            }
        }
    }
}

/// Verifies via `SO_PEERCRED` that the connecting peer is `uid == 0` (`aegisd`).
fn verify_peer_is_root(sock_fd: RawFd) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    rc == 0 && cred.uid == 0
}

fn handle_seqpacket_client(client_fd: OwnedFd, engine: Arc<WorkerEngine>) {
    let raw_fd = client_fd.as_raw_fd();
    let mut buf = vec![0u8; MAX_SEQPACKET_BYTES];

    loop {
        let (n, attached_fd) = match recv_seqpacket(raw_fd, &mut buf) {
            Ok(res) => res,
            Err(_) => break,
        };

        let req: ScandRequest = match serde_json::from_slice(&buf[..n]) {
            Ok(r) => r,
            Err(err) => {
                let resp = ScandResponse {
                    req_id: 0,
                    verdict: ScandVerdict::Error {
                        message: format!("invalid ScandRequest JSON: {}", err),
                    },
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = send_seqpacket(raw_fd, &bytes, None);
                }
                continue;
            }
        };

        let verdict = match req.op {
            ScandOp::ScanFd {
                max_file_size_bytes,
                filename_hint,
            } => match attached_fd {
                Some(fd) => engine.evaluate_fd(fd, max_file_size_bytes, &filename_hint),
                None => ScandVerdict::Error {
                    message: "ScanFd request missing SCM_RIGHTS file descriptor".to_string(),
                },
            },
            ScandOp::Ping => ScandVerdict::Pong {
                pid: std::process::id(),
                yara_files_loaded: engine.yara_count(),
                threat_hashes_count: engine.threat_hashes_count(),
                clamd_available: engine.is_clamd_available(),
            },
            ScandOp::Reload => match engine.reload_yara() {
                Ok(loaded) => ScandVerdict::Reloaded {
                    yara_files_loaded: loaded,
                    threat_hashes_count: engine.threat_hashes_count(),
                },
                Err(err) => ScandVerdict::Error {
                    message: format!("failed to reload YARA rules: {}", err),
                },
            },
        };

        let resp = ScandResponse {
            req_id: req.req_id,
            verdict,
        };

        if let Ok(bytes) = serde_json::to_vec(&resp) {
            if send_seqpacket(raw_fd, &bytes, None).is_err() {
                break;
            }
        }
    }
}

fn apply_rlimit(resource: libc::__rlimit_resource_t, limit: u64) {
    let rlim = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    unsafe {
        libc::setrlimit(resource, &rlim);
    }
}

fn scan_bytes_with_clamd(socket_path: &Path, data: &[u8]) -> Option<String> {
    let mut stream = UnixStream::connect(socket_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));

    stream.write_all(b"zINSTREAM\0").ok()?;
    for chunk in data.chunks(32 * 1024) {
        let len_be = (chunk.len() as u32).to_be_bytes();
        stream.write_all(&len_be).ok()?;
        stream.write_all(chunk).ok()?;
    }
    stream.write_all(&0u32.to_be_bytes()).ok()?;
    stream.flush().ok()?;

    let mut resp = Vec::with_capacity(128);
    stream.read_to_end(&mut resp).ok()?;
    let text = String::from_utf8_lossy(&resp);
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());

    if let Some(without_suffix) = trimmed.strip_suffix("FOUND") {
        let sig = without_suffix
        .trim()
        .strip_prefix("stream:")
        .unwrap_or(without_suffix)
        .trim();
        return Some(sig.to_string());
    }

    debug!(response = trimmed, "clamd INSTREAM scan clean");
    None
}

// ============================================================================
// Unprivileged Feed Staging Validator (`aegis-scand --validate-staging`)
// ============================================================================

struct FeedValidationSpec {
    name: &'static str,
    incoming_rel: &'static str,
    verified_rel: &'static str,
    live_rel: &'static str,
    min_bytes: u64,
    max_bytes: u64,
    kind: ValidationKind,
}

#[derive(Clone, Copy)]
enum ValidationKind {
    YaraRule,
    Sha256List,
    UrlList,
    Ipv4List,
    CidrOrIpv4List,
    HostsFile,
}

const VALIDATION_SPECS: &[FeedValidationSpec] = &[
    FeedValidationSpec {
        name: "yara_signature_base",
        incoming_rel: "yara/neo23x0_signature_base.yar",
        verified_rel: "yara/neo23x0_signature_base.yar",
        live_rel: "yara/neo23x0_signature_base.yar",
        min_bytes: 256,
        max_bytes: 16 * 1024 * 1024,
        kind: ValidationKind::YaraRule,
    },
FeedValidationSpec {
    name: "malwarebazaar_sha256",
    incoming_rel: "hashes/malwarebazaar_recent.txt",
    verified_rel: "hashes/malwarebazaar_recent.txt",
    live_rel: "hashes/malwarebazaar_recent.txt",
    min_bytes: 512,
    max_bytes: 64 * 1024 * 1024,
    kind: ValidationKind::Sha256List,
},
FeedValidationSpec {
    name: "urlhaus",
    incoming_rel: "network/urlhaus_online.txt",
    verified_rel: "network/urlhaus_online.txt",
    live_rel: "network/urlhaus_online.txt",
    min_bytes: 128,
    max_bytes: 64 * 1024 * 1024,
    kind: ValidationKind::UrlList,
},
FeedValidationSpec {
    name: "feodo_tracker",
    incoming_rel: "network/feodo_ipblocklist.txt",
    verified_rel: "network/feodo_ipblocklist.txt",
    live_rel: "network/feodo_ipblocklist.txt",
    min_bytes: 64,
    max_bytes: 16 * 1024 * 1024,
    kind: ValidationKind::Ipv4List,
},
FeedValidationSpec {
    name: "spamhaus_drop",
    incoming_rel: "network/spamhaus_drop.txt",
    verified_rel: "network/spamhaus_drop.txt",
    live_rel: "network/spamhaus_drop.txt",
    min_bytes: 512,
    max_bytes: 16 * 1024 * 1024,
    kind: ValidationKind::CidrOrIpv4List,
},
FeedValidationSpec {
    name: "emerging_threats",
    incoming_rel: "network/emerging_block_ips.txt",
    verified_rel: "network/emerging_block_ips.txt",
    live_rel: "network/emerging_block_ips.txt",
    min_bytes: 256,
    max_bytes: 16 * 1024 * 1024,
    kind: ValidationKind::CidrOrIpv4List,
},
FeedValidationSpec {
    name: "stevenblack_hosts",
    incoming_rel: "network/stevenblack_hosts.txt",
    verified_rel: "network/stevenblack_hosts.txt",
    live_rel: "network/stevenblack_hosts.txt",
    min_bytes: 1024,
    max_bytes: 64 * 1024 * 1024,
    kind: ValidationKind::HostsFile,
},
];

/// Runs unprivileged inside `aegis-update-validate.service` (`User=aegis-scand`, `PrivateNetwork=yes`).
/// Validates incoming files, builds `hashes.db`, and writes `VALIDATED.manifest`.
fn run_staging_validator(config: &AegisConfig) -> Result<()> {
    apply_rlimit(libc::RLIMIT_CORE, 0);

    let incoming_dir = config.scanner.staging_dir.join("incoming");
    let verified_dir = config.scanner.staging_dir.join("verified");

    if verified_dir.exists() {
        fs::remove_dir_all(&verified_dir)?;
    }
    fs::create_dir_all(&verified_dir)?;
    fs::set_permissions(&verified_dir, fs::Permissions::from_mode(0o750))?;

    let mut entries = Vec::new();
    let mut preserved_notes = Vec::new();

    // 1. Validate ClamAV CVD/CLD files in incoming/clamav
    let clam_in = incoming_dir.join("clamav");
    let clam_ver = verified_dir.join("clamav");
    fs::create_dir_all(&clam_ver)?;
    let mut clam_count = 0u64;

    if clam_in.exists() {
        for entry in fs::read_dir(&clam_in)?.flatten() {
            let p = entry.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if (ext == "cvd" || ext == "cld") && validate_clamav_header(&p)? {
                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                    let v_rel = format!("clamav/{}", fname);
                    let v_dest = verified_dir.join(&v_rel);
                    fs::copy(&p, &v_dest)?;
                    let sha = compute_file_sha256(&v_dest)?;
                    entries.push(ValidatedFeedEntry {
                        feed_name: "clamav".to_string(),
                                 verified_rel_path: v_rel.clone(),
                                 live_rel_path: v_rel,
                                 item_count: 1,
                                 sha256: sha,
                                 copy_to_system_clamav: true,
                    });
                    clam_count += 1;
                }
            }
        }
    }
    if clam_count == 0 {
        preserved_notes.push((
            "clamav".to_string(),
                              "no new CVD/CLD files staged; kept previous data".to_string(),
        ));
    }

    // 2. Always build a verified read-only SQLite database `hashes.db` (seeded with EICAR + any valid hash feed)
    let verified_hashes_db = verified_dir.join("hashes.db");
    let mut hash_conn = Connection::open(&verified_hashes_db)?;
    hash_conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
        PRAGMA journal_mode = DELETE;
        PRAGMA synchronous = FULL;
        CREATE TABLE threat_hashes (
            sha256 TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            added_at TEXT NOT NULL
    );",
    )?;
    let now = Utc::now().to_rfc3339();
    hash_conn.execute(
        "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, 'EICAR-Test-Signature', ?2)",
                      params![EICAR_SHA256_68, &now],
    )?;
    hash_conn.execute(
        "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, 'EICAR-Test-Signature', ?2)",
                      params![EICAR_SHA256_69, &now],
    )?;

    // If an existing live hashes.db exists, copy existing MalwareBazaar hashes first so a failed fetch preserves them
    let live_hashes_db = config.scanner.feeds_dir.join("hashes.db");
    if live_hashes_db.exists() {
        let _ = copy_existing_hashes(&live_hashes_db, &mut hash_conn);
    }

    // 3. Validate each remote feed
    for spec in VALIDATION_SPECS {
        let src_path = incoming_dir.join(spec.incoming_rel);
        if !src_path.exists() {
            preserved_notes.push((
                spec.name.to_string(),
                                  "staged file missing (see fetch logs / Auth-Key); kept previous data".to_string(),
            ));
            continue;
        }

        match validate_single_feed(&src_path, spec) {
            Ok((item_count, sha256)) => {
                let dst_path = verified_dir.join(spec.verified_rel);
                if let Some(parent) = dst_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&src_path, &dst_path)?;
                let dst_sha = compute_file_sha256(&dst_path)?;
                if dst_sha != sha256 {
                    bail!("SHA256 mismatch while copying {} to verified dir", spec.name);
                }

                if matches!(spec.kind, ValidationKind::Sha256List) {
                    import_hashes_into_db(&mut hash_conn, &dst_path, spec.name)?;
                }

                entries.push(ValidatedFeedEntry {
                    feed_name: spec.name.to_string(),
                             verified_rel_path: spec.verified_rel.to_string(),
                             live_rel_path: spec.live_rel.to_string(),
                             item_count: item_count as u64,
                             sha256: dst_sha,
                             copy_to_system_clamav: false,
                });
                info!(feed = spec.name, items = item_count, "unprivileged validator approved feed");
            }
            Err(err) => {
                warn!(feed = spec.name, error = %err, "feed failed unprivileged validation; preserving old data");
                preserved_notes.push((
                    spec.name.to_string(),
                                      format!("validation failed: {}", err),
                ));
            }
        }
    }

    drop(hash_conn);
    let hashes_db_sha = compute_file_sha256(&verified_hashes_db)?;
    entries.push(ValidatedFeedEntry {
        feed_name: "hashes_sqlite_db".to_string(),
                 verified_rel_path: "hashes.db".to_string(),
                 live_rel_path: "hashes.db".to_string(),
                 item_count: 1,
                 sha256: hashes_db_sha,
                 copy_to_system_clamav: false,
    });

    // Write signed-off marker file owned by the unprivileged validator user
    let uid = unsafe { libc::geteuid() };
    let manifest = ValidatedManifest {
        validator_uid: uid,
        validated_at_rfc3339: Utc::now().to_rfc3339(),
        entries,
        preserved_notes,
    };

    let manifest_path = verified_dir.join("VALIDATED.manifest");
    let json_bytes = serde_json::to_vec_pretty(&manifest)?;
    fs::write(&manifest_path, &json_bytes)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o640))?;

    info!(
        manifest = %manifest_path.display(),
          validator_uid = uid,
          "wrote unprivileged VALIDATED.manifest marker"
    );
    Ok(())
}

fn copy_existing_hashes(live_db: &Path, target_conn: &mut Connection) -> Result<()> {
    let src_conn = Connection::open_with_flags(live_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    src_conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
    let mut stmt = src_conn.prepare("SELECT sha256, source, added_at FROM threat_hashes")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;

    let tx = target_conn.transaction()?;
    {
        let mut ins = tx.prepare(
            "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, ?2, ?3)",
        )?;
        for row in rows.flatten() {
            ins.execute(params![row.0, row.1, row.2])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn import_hashes_into_db(conn: &mut Connection, path: &Path, source_name: &str) -> Result<()> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let now = Utc::now().to_rfc3339();
    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM threat_hashes WHERE source = ?1",
        params![source_name],
    )?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, ?2, ?3)",
        )?;
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim().to_ascii_lowercase();
            if is_valid_sha256_hex(&trimmed) {
                stmt.execute(params![trimmed, source_name, &now])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn validate_clamav_header(path: &Path) -> Result<bool> {
    let meta = fs::metadata(path)?;
    if meta.len() < 32 * 1024 {
        return Ok(false);
    }
    let mut f = File::open(path)?;
    let mut header = [0u8; 11];
    f.read_exact(&mut header)?;
    Ok(&header == b"ClamAV-VDB:")
}

fn validate_single_feed(path: &Path, spec: &FeedValidationSpec) -> Result<(usize, String)> {
    let meta = fs::metadata(path)?;
    if meta.len() < spec.min_bytes || meta.len() > spec.max_bytes {
        bail!(
            "file size {} outside bounds [{}..={}]",
            meta.len(),
              spec.min_bytes,
              spec.max_bytes
        );
    }

    let file_sha256 = compute_file_sha256(path)?;

    match spec.kind {
        ValidationKind::YaraRule => {
            let source = fs::read_to_string(path)?;
            let mut compiler = new_yara_compiler();
            compiler
            .add_source(source.as_str())
            .map_err(|e| anyhow::anyhow!("YARA compilation check failed: {}", e))?;
            let _rules = compiler.build();
            let rule_count = source
            .lines()
            .filter(|l| l.trim_start().starts_with("rule "))
            .count();
            if rule_count == 0 {
                bail!("YARA file contained 0 rules");
            }
            Ok((rule_count, file_sha256))
        }
        ValidationKind::Sha256List => {
            let reader = BufReader::new(File::open(path)?);
            let mut count = 0usize;
            for line_res in reader.lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if !is_valid_sha256_hex(trimmed) {
                    bail!("invalid SHA256 line encountered: '{}'", trimmed);
                }
                count += 1;
            }
            if count == 0 {
                bail!("SHA256 feed contained 0 valid hashes");
            }
            Ok((count, file_sha256))
        }
        ValidationKind::UrlList => {
            let reader = BufReader::new(File::open(path)?);
            let mut count = 0usize;
            for line_res in reader.lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
                    bail!("invalid URL line in feed: '{}'", trimmed);
                }
                count += 1;
            }
            if count == 0 {
                bail!("URL feed contained 0 valid URLs");
            }
            Ok((count, file_sha256))
        }
        ValidationKind::Ipv4List => {
            let reader = BufReader::new(File::open(path)?);
            let mut count = 0usize;
            for line_res in reader.lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.parse::<Ipv4Addr>().is_err() {
                    bail!("invalid IPv4 address in feed: '{}'", trimmed);
                }
                count += 1;
            }
            if count == 0 {
                bail!("IPv4 feed contained 0 valid addresses");
            }
            Ok((count, file_sha256))
        }
        ValidationKind::CidrOrIpv4List => {
            let reader = BufReader::new(File::open(path)?);
            let mut count = 0usize;
            for line_res in reader.lines() {
                let line = line_res?;
                let before_comment = line.split(';').next().unwrap_or("").trim();
                if before_comment.is_empty() || before_comment.starts_with('#') {
                    continue;
                }
                if !is_valid_ipv4_or_cidr(before_comment) {
                    bail!("invalid IPv4/CIDR entry in feed: '{}'", before_comment);
                }
                count += 1;
            }
            if count == 0 {
                bail!("CIDR/IPv4 feed contained 0 valid entries");
            }
            Ok((count, file_sha256))
        }
        ValidationKind::HostsFile => {
            let reader = BufReader::new(File::open(path)?);
            let mut count = 0usize;
            for line_res in reader.lines() {
                let line = line_res?;
                let before_comment = line.split('#').next().unwrap_or("").trim();
                if before_comment.is_empty() {
                    continue;
                }
                let mut parts = before_comment.split_whitespace();
                let ip = parts.next().unwrap_or("");
                let host = parts.next().unwrap_or("");
                if (ip == "0.0.0.0" || ip == "127.0.0.1") && !host.is_empty() {
                    count += 1;
                }
            }
            if count < 100 {
                bail!("hosts file contained fewer than 100 host entries ({})", count);
            }
            Ok((count, file_sha256))
        }
    }
}

fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_ipv4_or_cidr(s: &str) -> bool {
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        if ip_part.parse::<Ipv4Addr>().is_err() {
            return false;
        }
        matches!(prefix_part.parse::<u8>(), Ok(0..=32))
    } else {
        s.parse::<Ipv4Addr>().is_ok()
    }
}

fn parse_config_path(args: &[String]) -> PathBuf {
    for window in args.windows(2) {
        if window[0] == "--config" {
            return PathBuf::from(&window[1]);
        }
    }
    if let Ok(env_path) = env::var("AEGIS_CONFIG") {
        return PathBuf::from(env_path);
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

fn init_logging(default_level: &str) {
    let filter =
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    match tracing_journald::layer() {
        Ok(journald_layer) => {
            tracing_subscriber::registry()
            .with(filter)
            .with(journald_layer)
            .with(
                tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_writer(std::io::stderr),
            )
            .init();
        }
        Err(_) => {
            tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_writer(std::io::stderr),
            )
            .init();
        }
    }
}
