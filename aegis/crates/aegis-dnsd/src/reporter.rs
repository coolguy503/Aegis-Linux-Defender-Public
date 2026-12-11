//! Non-blocking, deduplicated Unix socket event reporter from `aegis-dnsd` to `aegisd`.
//!
//! Enforces strict fail-open semantics: reporting uses a bounded channel (`try_send`) and a 1 s
//! per-write socket timeout so DNS forwarding NEVER stalls if `aegisd` is busy or unavailable.

use aegis_common::ipc::{DnsReportAction, IpcRequest};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tracing::{debug, warn};

const REPORT_CHANNEL_CAPACITY: usize = 256;
const REPORT_DEDUP_WINDOW: Duration = Duration::from_secs(60);
const REPORT_DEDUP_MAX_ENTRIES: usize = 4_096;
const REPORT_SOCKET_TIMEOUT: Duration = Duration::from_secs(1);
const REPORT_MAX_RESPONSE_BYTES: u64 = 4_096;

#[derive(Debug, Clone)]
pub struct DnsEventReport {
    pub domain: String,
    pub qtype: String,
    pub action: DnsReportAction,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub dry_run: bool,
    pub client_ip: Option<String>,
}

/// Asynchronous fire-and-forget handle used by DNS query tasks to report alerts to `aegisd`.
#[derive(Clone)]
pub struct DnsReporter {
    tx: mpsc::Sender<DnsEventReport>,
    dedup: Arc<Mutex<HashMap<(String, &'static str), Instant>>>,
}

impl DnsReporter {
    /// Spawns a background task delivering queued `ReportDnsEvent` lines to `socket_path`.
    pub fn spawn(socket_path: PathBuf) -> Self {
        let (tx, mut rx) = mpsc::channel::<DnsEventReport>(REPORT_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            while let Some(report) = rx.recv().await {
                if let Err(err) = send_one_report(&socket_path, &report).await {
                    debug!(
                        socket = %socket_path.display(),
                        domain = %report.domain,
                        error = %err,
                        "failed to deliver DNS alert to aegisd (failing open)"
                    );
                }
            }
        });

        Self {
            tx,
            dedup: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Enqueues a report non-blockingly if `(domain, action)` has not already been reported within 60 s.
    /// Returns `true` if queued, `false` if deduplicated or dropped due to channel backpressure.
    pub fn try_report(&self, report: DnsEventReport) -> bool {
        let now = Instant::now();
        {
            let mut map = match self.dedup.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if map.len() > REPORT_DEDUP_MAX_ENTRIES {
                map.retain(|_, ts| now.duration_since(*ts) < REPORT_DEDUP_WINDOW);
                if map.len() > REPORT_DEDUP_MAX_ENTRIES {
                    map.clear();
                }
            }
            let key = (report.domain.clone(), report.action.as_str());
            if map
                .get(&key)
                .is_some_and(|&ts| now.duration_since(ts) < REPORT_DEDUP_WINDOW)
            {
                return false;
            }
            map.insert(key, now);
        }

        match self.tx.try_send(report) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!("aegis-dnsd reporter queue full; dropping DNS report to preserve DNS latency");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

async fn send_one_report(socket_path: &PathBuf, report: &DnsEventReport) -> anyhow::Result<()> {
    let req = IpcRequest::ReportDnsEvent {
        domain: report.domain.clone(),
        qtype: report.qtype.clone(),
        action: report.action,
        reason: report.reason.clone(),
        matched_rule: report.matched_rule.clone(),
        dry_run: report.dry_run,
        client_ip: report.client_ip.clone(),
    };
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');

    tokio::time::timeout(REPORT_SOCKET_TIMEOUT, async {
        let mut stream = UnixStream::connect(socket_path).await?;
        stream.write_all(payload.as_bytes()).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream.take(REPORT_MAX_RESPONSE_BYTES));
        let mut resp = String::new();
        let _ = reader.read_line(&mut resp).await;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out writing DNS report to aegisd"))??;

    Ok(())
}
