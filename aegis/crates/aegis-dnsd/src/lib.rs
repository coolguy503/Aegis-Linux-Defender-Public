//! `aegis-dnsd`: Offline-first local filtering DNS resolver for Aegis.
//!
//! Binds strictly to loopback, parses/encodes RFC 1035 DNS packets without panicking,
//! evaluates queries against bounded offline blocklists and a lightweight DGA heuristic,
//! and enforces a strict dry-run contract (always forwarding in `dry-run`).

pub mod blocklist;
pub mod dga;
pub mod reporter;
pub mod server;
pub mod wire;
