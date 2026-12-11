//! Structured security event and alert schema used across Aegis modules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Subsystem that emitted the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Core,
    StaticScanner,
    EbpfSensor,
    BehaviorEngine,
    NetworkDefense,
    AntiRansomware,
    SystemAudit,
    Quarantine,
}

impl EventSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::StaticScanner => "static_scanner",
            Self::EbpfSensor => "ebpf_sensor",
            Self::BehaviorEngine => "behavior_engine",
            Self::NetworkDefense => "network_defense",
            Self::AntiRansomware => "anti_ransomware",
            Self::SystemAudit => "system_audit",
            Self::Quarantine => "quarantine",
        }
    }

    pub fn from_str_lossy(value: &str) -> Self {
        match value {
            "static_scanner" => Self::StaticScanner,
            "ebpf_sensor" => Self::EbpfSensor,
            "behavior_engine" => Self::BehaviorEngine,
            "network_defense" => Self::NetworkDefense,
            "anti_ransomware" => Self::AntiRansomware,
            "system_audit" => Self::SystemAudit,
            "quarantine" => Self::Quarantine,
            _ => Self::Core,
        }
    }
}

/// Event severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn from_str_lossy(value: &str) -> Self {
        match value {
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => Self::Info,
        }
    }
}

/// Canonical telemetry and alert structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AegisEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub source: EventSource,
    pub severity: Severity,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub summary: String,
    pub details: serde_json::Value,
}

impl AegisEvent {
    pub fn new(
        source: EventSource,
        severity: Severity,
        pid: Option<u32>,
        process_name: Option<String>,
        summary: String,
        details: serde_json::Value,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            source,
            severity,
            pid,
            process_name,
            summary,
            details,
        }
    }

    /// Returns true if this event should be persisted in the SQLite `events` table (`aegis.db`).
    /// Raw eBPF sensor telemetry (`EventSource::EbpfSensor`) is never written to SQLite;
    /// it remains in bounded RAM, rotated `events.jsonl`, and aggregated counters.
    /// SQLite persists behavior-rule alerts, scanner detections, findings (`SystemAudit`),
    /// quarantine events (any severity), anti-ransomware alerts, and high/critical network alerts.
    pub fn is_alert(&self) -> bool {
        match self.source {
            EventSource::EbpfSensor => false,
            EventSource::BehaviorEngine
            | EventSource::SystemAudit
            | EventSource::Quarantine
            | EventSource::AntiRansomware => true,
            EventSource::StaticScanner | EventSource::NetworkDefense => {
                matches!(self.severity, Severity::High | Severity::Critical)
            }
            EventSource::Core => false,
        }
    }
}
