//! Minimal, panic-free RFC 1035 DNS wire-format parser and response synthesizer.
//!
//! Security properties:
//! - Zero `unwrap()`, `expect()`, or unchecked slice indexing on untrusted wire bytes.
//! - Incoming packets `< 12` bytes or with `QR == 1` are rejected for silent drop (zero amplification).
//! - Malformed packets `>= 12` bytes yield a minimal 12-byte header-only `FORMERR`.
//! - Synthesized `NXDOMAIN` and `ZeroIp` answers copy ONLY the exact question bytes and zero `NSCOUNT`/`ARCOUNT`.

use std::borrow::Cow;
use thiserror::Error;

/// DNS header size in bytes (RFC 1035 Section 4.1.1).
pub const DNS_HEADER_LEN: usize = 12;
/// Maximum UDP payload size accepted/forwarded (RFC 9715 safe EDNS0 ceiling).
pub const MAX_UDP_DNS_BYTES: usize = 1232;
/// Maximum TCP DNS message length accepted/forwarded.
pub const MAX_TCP_DNS_BYTES: usize = 4096;
/// Maximum compression pointer jumps permitted while decoding a QNAME.
const MAX_POINTER_HOPS: usize = 16;
/// Maximum RFC 1035 label length (63 octets).
const MAX_LABEL_LEN: usize = 63;
/// Maximum RFC 1035 uncompressed wire QNAME length (255 octets, 253 presentation chars).
const MAX_WIRE_NAME_LEN: usize = 255;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_ANY: u16 = 255;

pub const QCLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

/// Errors returned while validating or parsing an incoming DNS packet.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    /// Packet shorter than 12-byte DNS header — MUST be dropped silently (zero amplification).
    #[error("packet shorter than 12-byte DNS header ({0} bytes)")]
    TooShort(usize),
    /// Packet has `QR=1` (it is a response, not a query) — MUST be dropped silently.
    #[error("packet has QR=1 (response, not a query)")]
    NotAQuery,
    /// Packet exceeds configured size ceiling.
    #[error("packet exceeds maximum allowed size ({len} > {max})")]
    TooLarge {
        id: u16,
        flags: u16,
        len: usize,
        max: usize,
    },
    /// Malformed header/question in a packet `>= 12` bytes — reply with minimal 12-byte `FORMERR`.
    #[error("malformed DNS query: {reason}")]
    Malformed {
        id: u16,
        flags: u16,
        reason: &'static str,
    },
    /// Unsupported opcode or `QDCOUNT != 1` — reply with minimal 12-byte `NOTIMP`.
    #[error("unsupported DNS query: {reason}")]
    NotImplemented {
        id: u16,
        flags: u16,
        reason: &'static str,
    },
}

impl WireError {
    /// Returns an optional minimal 12-byte error response if replying is safe (never amplifies `< 12` B or `QR=1`).
    pub fn to_error_response(&self) -> Option<[u8; DNS_HEADER_LEN]> {
        match *self {
            Self::TooShort(_) | Self::NotAQuery => None,
            Self::TooLarge { id, flags, .. } | Self::Malformed { id, flags, .. } => {
                Some(build_header_error(id, flags, RCODE_FORMERR))
            }
            Self::NotImplemented { id, flags, .. } => {
                Some(build_header_error(id, flags, RCODE_NOTIMP))
            }
        }
    }
}

/// Parsed single-question RFC 1035 DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedQuery {
    pub id: u16,
    pub flags: u16,
    /// Normalized lowercase ASCII domain name without trailing dot (`""` for root `.`).
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Exact wire-format question section bytes (`raw[12..question_end]`).
    pub question_bytes: Vec<u8>,
}

impl ParsedQuery {
    pub fn qtype_name(&self) -> Cow<'static, str> {
        qtype_name(self.qtype)
    }
}

pub fn qtype_name(qtype: u16) -> Cow<'static, str> {
    match qtype {
        QTYPE_A => Cow::Borrowed("A"),
        QTYPE_NS => Cow::Borrowed("NS"),
        QTYPE_CNAME => Cow::Borrowed("CNAME"),
        QTYPE_SOA => Cow::Borrowed("SOA"),
        QTYPE_PTR => Cow::Borrowed("PTR"),
        QTYPE_MX => Cow::Borrowed("MX"),
        QTYPE_TXT => Cow::Borrowed("TXT"),
        QTYPE_AAAA => Cow::Borrowed("AAAA"),
        QTYPE_SRV => Cow::Borrowed("SRV"),
        QTYPE_SVCB => Cow::Borrowed("SVCB"),
        QTYPE_HTTPS => Cow::Borrowed("HTTPS"),
        QTYPE_ANY => Cow::Borrowed("ANY"),
        other => Cow::Owned(format!("TYPE{}", other)),
    }
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let hi = *buf.get(offset)?;
    let lo = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

/// Parses an incoming RFC 1035 DNS query packet with strict size, header, and QNAME validation.
pub fn parse_query(packet: &[u8], max_bytes: usize) -> Result<ParsedQuery, WireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(WireError::TooShort(packet.len()));
    }

    let id = read_u16_be(packet, 0).ok_or(WireError::TooShort(packet.len()))?;
    let flags = read_u16_be(packet, 2).ok_or(WireError::TooShort(packet.len()))?;

    // Drop responses (`QR == 1`) silently to prevent reflection loops.
    if (flags & FLAG_QR) != 0 {
        return Err(WireError::NotAQuery);
    }

    if packet.len() > max_bytes {
        return Err(WireError::TooLarge {
            id,
            flags,
            len: packet.len(),
            max: max_bytes,
        });
    }

    let opcode = (flags & FLAG_OPCODE_MASK) >> 11;
    if opcode != 0 {
        return Err(WireError::NotImplemented {
            id,
            flags,
            reason: "non-standard opcode",
        });
    }

    let qdcount = read_u16_be(packet, 4).ok_or(WireError::TooShort(packet.len()))?;
    if qdcount == 0 {
        return Err(WireError::Malformed {
            id,
            flags,
            reason: "QDCOUNT is 0",
        });
    }
    if qdcount != 1 {
        return Err(WireError::NotImplemented {
            id,
            flags,
            reason: "QDCOUNT > 1 not supported",
        });
    }

    let (domain, next_offset) = decode_qname(packet, DNS_HEADER_LEN).map_err(|reason| {
        WireError::Malformed {
            id,
            flags,
            reason,
        }
    })?;

    let qtype = read_u16_be(packet, next_offset).ok_or(WireError::Malformed {
        id,
        flags,
        reason: "truncated QTYPE",
    })?;
    let qclass = read_u16_be(packet, next_offset.saturating_add(2)).ok_or(WireError::Malformed {
        id,
        flags,
        reason: "truncated QCLASS",
    })?;

    let question_end = next_offset
        .checked_add(4)
        .filter(|&end| end <= packet.len())
        .ok_or(WireError::Malformed {
            id,
            flags,
            reason: "truncated question section",
        })?;

    let question_bytes = packet
        .get(DNS_HEADER_LEN..question_end)
        .ok_or(WireError::Malformed {
            id,
            flags,
            reason: "question slice out of bounds",
        })?
        .to_vec();

    Ok(ParsedQuery {
        id,
        flags,
        domain,
        qtype,
        qclass,
        question_bytes,
    })
}

/// Decodes a DNS QNAME starting at `start_offset`, returning `(normalized_domain, offset_after_qname)`.
///
/// Rejects cyclic pointers, out-of-bounds jumps, reserved label types, control characters,
/// labels `> 63` bytes, and wire names `> 255` bytes.
fn decode_qname(packet: &[u8], start_offset: usize) -> Result<(String, usize), &'static str> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = start_offset;
    let mut end_offset: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 0usize;
    let mut visited_offsets: Vec<usize> = Vec::new();

    loop {
        let len_byte = *packet.get(cursor).ok_or("unexpected EOF in QNAME")?;
        let tag = len_byte & 0xC0;

        if tag == 0xC0 {
            // Compression pointer: 2 bytes encoding a 14-bit offset.
            let second = *packet
                .get(cursor.checked_add(1).ok_or("offset overflow")?)
                .ok_or("truncated compression pointer")?;
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (second as usize);

            if ptr < DNS_HEADER_LEN || ptr >= packet.len() {
                return Err("compression pointer out of bounds");
            }
            if ptr == cursor || visited_offsets.contains(&ptr) {
                return Err("cyclic compression pointer");
            }
            hops = hops.saturating_add(1);
            if hops > MAX_POINTER_HOPS {
                return Err("compression pointer hop limit exceeded");
            }
            visited_offsets.push(cursor);

            if end_offset.is_none() {
                end_offset = Some(cursor.checked_add(2).ok_or("offset overflow")?);
            }
            cursor = ptr;
            continue;
        }

        if tag != 0x00 {
            return Err("reserved DNS label type bits set");
        }

        let label_len = len_byte as usize;
        if label_len == 0 {
            wire_len = wire_len.saturating_add(1);
            if wire_len > MAX_WIRE_NAME_LEN {
                return Err("QNAME exceeds 255 wire bytes");
            }
            let after = end_offset.unwrap_or_else(|| cursor.saturating_add(1));
            return Ok((labels.join("."), after));
        }

        if label_len > MAX_LABEL_LEN {
            return Err("DNS label exceeds 63 bytes");
        }

        wire_len = wire_len.saturating_add(1 + label_len);
        if wire_len > MAX_WIRE_NAME_LEN {
            return Err("QNAME exceeds 255 wire bytes");
        }

        let label_start = cursor.checked_add(1).ok_or("offset overflow")?;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or("offset overflow")?;
        let raw_label = packet
            .get(label_start..label_end)
            .ok_or("truncated DNS label")?;

        let mut clean = String::with_capacity(label_len);
        for &b in raw_label {
            if b < 0x21 || b >= 0x7F {
                return Err("invalid non-printable byte in DNS label");
            }
            clean.push((b as char).to_ascii_lowercase());
        }
        labels.push(clean);
        cursor = label_end;
    }
}

/// Builds a minimal 12-byte header-only DNS error response (`FORMERR`, `SERVFAIL`, `NOTIMP`).
/// Zero question/answer/authority/additional sections — guaranteed <= request size (zero amplification).
pub fn build_header_error(id: u16, req_flags: u16, rcode: u8) -> [u8; DNS_HEADER_LEN] {
    let resp_flags =
        FLAG_QR | (req_flags & (FLAG_OPCODE_MASK | FLAG_RD)) | FLAG_RA | ((rcode & 0x0F) as u16);
    let mut out = [0u8; DNS_HEADER_LEN];
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT=0, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    out
}

/// Synthesizes an RFC 1035 `NXDOMAIN` response copying ONLY the exact question bytes and zeroing `NSCOUNT`/`ARCOUNT`.
pub fn build_nxdomain(query: &ParsedQuery) -> Vec<u8> {
    let resp_flags =
        FLAG_QR | (query.flags & (FLAG_OPCODE_MASK | FLAG_RD)) | FLAG_RA | (RCODE_NXDOMAIN as u16);
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + query.question_bytes.len());
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query.question_bytes);
    out
}

/// Synthesizes a `0.0.0.0` (A) / `::` (AAAA) / `NODATA` (other QTYPEs) response copying ONLY the exact
/// question bytes and zeroing `NSCOUNT`/`ARCOUNT`.
pub fn build_zero_ip(query: &ParsedQuery) -> Vec<u8> {
    let resp_flags =
        FLAG_QR | (query.flags & (FLAG_OPCODE_MASK | FLAG_RD)) | FLAG_RA | (RCODE_NOERROR as u16);
    let rdata: Option<&[u8]> = if query.qclass == QCLASS_IN {
        match query.qtype {
            QTYPE_A => Some(&[0u8; 4]),
            QTYPE_AAAA => Some(&[0u8; 16]),
            _ => None,
        }
    } else {
        None
    };

    let ancount: u16 = if rdata.is_some() { 1 } else { 0 };
    let extra = rdata.map(|d| 12 + d.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + query.question_bytes.len() + extra);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query.question_bytes);

    if let Some(bytes) = rdata {
        out.extend_from_slice(&[0xC0, 0x0C]); // Pointer to QNAME at offset 12
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60s
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

/// Validates an upstream DNS response packet: `len >= 12`, matching `TXID`, and `QR == 1`.
pub fn validate_upstream_response(resp: &[u8], expected_txid: u16) -> bool {
    if resp.len() < DNS_HEADER_LEN {
        return false;
    }
    let Some(txid) = read_u16_be(resp, 0) else {
        return false;
    };
    let Some(flags) = read_u16_be(resp, 2) else {
        return false;
    };
    txid == expected_txid && (flags & FLAG_QR) != 0
}

/// Returns `true` if the DNS header has the truncation (`TC`) flag set.
pub fn response_is_truncated(resp: &[u8]) -> bool {
    read_u16_be(resp, 2).is_some_and(|flags| (flags & FLAG_TC) != 0)
}

/// Extracts the 4-bit `RCODE` from a DNS response packet.
pub fn response_rcode(resp: &[u8]) -> Option<u8> {
    read_u16_be(resp, 2).map(|flags| (flags & 0x000F) as u8)
}

/// Encodes a standard single-question RFC 1035 DNS query packet (used by offline tests and tools).
pub fn encode_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    let trimmed = domain.trim_end_matches('.');
    let mut wire_len = 0usize;
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err("invalid label length");
            }
            if !label.bytes().all(|b| (0x21..0x7F).contains(&b)) {
                return Err("non-ASCII or control byte in label");
            }
            wire_len += 1 + label.len();
            if wire_len >= MAX_WIRE_NAME_LEN {
                return Err("domain exceeds 255 wire bytes");
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0); // Root terminator
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_queries_and_case_normalization() {
        for (domain, expected, qtype, expected_qtype_str) in [
            ("Example.COM", "example.com", QTYPE_A, "A"),
            ("Sub.Domain.Org.", "sub.domain.org", QTYPE_AAAA, "AAAA"),
            ("_dmarc.Example.Net", "_dmarc.example.net", QTYPE_TXT, "TXT"),
            ("mail.Example.IO", "mail.example.io", QTYPE_MX, "MX"),
            ("", "", QTYPE_NS, "NS"),
        ] {
            let pkt = encode_query(0xBEEF, domain, qtype).expect("encode valid query");
            let parsed = parse_query(&pkt, MAX_UDP_DNS_BYTES).expect("parse valid query");
            assert_eq!(parsed.id, 0xBEEF);
            assert_eq!(parsed.domain, expected);
            assert_eq!(parsed.qtype, qtype);
            assert_eq!(parsed.qclass, QCLASS_IN);
            assert_eq!(parsed.qtype_name(), expected_qtype_str);
            assert_eq!(parsed.question_bytes, &pkt[12..]);
        }
    }

    #[test]
    fn test_parse_with_trailing_edns0_opt_strips_additional_on_synthesis() {
        let mut pkt = encode_query(0x1234, "evil.example", QTYPE_A).expect("encode");
        let question_end = pkt.len();
        // Set ARCOUNT = 1 and append a synthetic EDNS0 OPT record (11 bytes).
        pkt[10] = 0;
        pkt[11] = 1;
        pkt.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        let parsed = parse_query(&pkt, MAX_UDP_DNS_BYTES).expect("parse query with OPT");
        assert_eq!(parsed.domain, "evil.example");
        assert_eq!(parsed.question_bytes.len(), question_end - DNS_HEADER_LEN);

        // Synthesized NXDOMAIN copies ONLY the exact question bytes and zeroes NSCOUNT & ARCOUNT.
        let nx = build_nxdomain(&parsed);
        assert_eq!(nx.len(), DNS_HEADER_LEN + parsed.question_bytes.len());
        assert_eq!(u16::from_be_bytes([nx[0], nx[1]]), 0x1234);
        assert_eq!(response_rcode(&nx), Some(RCODE_NXDOMAIN));
        assert!(validate_upstream_response(&nx, 0x1234));
        assert_eq!(u16::from_be_bytes([nx[4], nx[5]]), 1); // QDCOUNT
        assert_eq!(u16::from_be_bytes([nx[6], nx[7]]), 0); // ANCOUNT
        assert_eq!(u16::from_be_bytes([nx[8], nx[9]]), 0); // NSCOUNT
        assert_eq!(u16::from_be_bytes([nx[10], nx[11]]), 0); // ARCOUNT
        assert_eq!(&nx[12..], parsed.question_bytes.as_slice());
    }

    #[test]
    fn test_synthesize_zero_ip_a_aaaa_and_nodata() {
        // A -> 0.0.0.0
        let qa = parse_query(
            &encode_query(0x0042, "blocked.example", QTYPE_A).unwrap(),
            MAX_UDP_DNS_BYTES,
        )
        .unwrap();
        let resp_a = build_zero_ip(&qa);
        assert_eq!(response_rcode(&resp_a), Some(RCODE_NOERROR));
        assert_eq!(u16::from_be_bytes([resp_a[6], resp_a[7]]), 1); // ANCOUNT=1
        assert_eq!(u16::from_be_bytes([resp_a[8], resp_a[9]]), 0); // NSCOUNT=0
        assert_eq!(u16::from_be_bytes([resp_a[10], resp_a[11]]), 0); // ARCOUNT=0
        assert_eq!(&resp_a[resp_a.len() - 4..], &[0, 0, 0, 0]);

        // AAAA -> ::
        let qaaaa = parse_query(
            &encode_query(0x0043, "blocked.example", QTYPE_AAAA).unwrap(),
            MAX_UDP_DNS_BYTES,
        )
        .unwrap();
        let resp_aaaa = build_zero_ip(&qaaaa);
        assert_eq!(response_rcode(&resp_aaaa), Some(RCODE_NOERROR));
        assert_eq!(u16::from_be_bytes([resp_aaaa[6], resp_aaaa[7]]), 1);
        assert_eq!(&resp_aaaa[resp_aaaa.len() - 16..], &[0u8; 16]);

        // TXT -> NODATA (RCODE=0, ANCOUNT=0)
        let qtxt = parse_query(
            &encode_query(0x0044, "blocked.example", QTYPE_TXT).unwrap(),
            MAX_UDP_DNS_BYTES,
        )
        .unwrap();
        let resp_txt = build_zero_ip(&qtxt);
        assert_eq!(response_rcode(&resp_txt), Some(RCODE_NOERROR));
        assert_eq!(u16::from_be_bytes([resp_txt[6], resp_txt[7]]), 0);
        assert_eq!(resp_txt.len(), DNS_HEADER_LEN + qtxt.question_bytes.len());
    }

    #[test]
    fn test_malformed_truncated_looping_pointer_and_fuzz_zero_panics() {
        // 1. Short packets (< 12 bytes) -> TooShort, to_error_response() == None (silent drop!).
        for len in 0..DNS_HEADER_LEN {
            let short = vec![0u8; len];
            let err = parse_query(&short, MAX_UDP_DNS_BYTES).expect_err("short must fail");
            assert_eq!(err, WireError::TooShort(len));
            assert!(err.to_error_response().is_none());
        }

        // 2. Response packet (QR=1) -> NotAQuery, silent drop!
        let mut qr1 = encode_query(0x5555, "example.com", QTYPE_A).unwrap();
        qr1[2] |= 0x80;
        let err = parse_query(&qr1, MAX_UDP_DNS_BYTES).expect_err("QR=1 must drop");
        assert_eq!(err, WireError::NotAQuery);
        assert!(err.to_error_response().is_none());

        // 3. QDCOUNT=0 -> minimal 12-byte FORMERR.
        let qd0 = [0x11, 0x22, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let err = parse_query(&qd0, MAX_UDP_DNS_BYTES).expect_err("QDCOUNT=0 must fail");
        let resp = err.to_error_response().expect("12-byte FORMERR");
        assert_eq!(resp.len(), DNS_HEADER_LEN);
        assert_eq!(response_rcode(&resp), Some(RCODE_FORMERR));
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1122);

        // 4. Self-pointing compression loop at offset 12 (0xC0 0x0C) -> FORMERR, zero hang/panic.
        let mut self_loop = vec![0xAA, 0xBB, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        self_loop.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let err = parse_query(&self_loop, MAX_UDP_DNS_BYTES).expect_err("loop must fail");
        assert_eq!(
            err.to_error_response().and_then(|r| response_rcode(&r)),
            Some(RCODE_FORMERR)
        );

        // 5. Two-node mutual compression cycle (offset 12 -> 14 -> 12).
        let mut cycle = vec![0xCC, 0xDD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        cycle.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(parse_query(&cycle, MAX_UDP_DNS_BYTES).is_err());

        // 6. Pointer into DNS header (offset 0) and pointer past EOF.
        let mut ptr_hdr = vec![0x01, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        ptr_hdr.extend_from_slice(&[0xC0, 0x00, 0, 1, 0, 1]);
        assert!(parse_query(&ptr_hdr, MAX_UDP_DNS_BYTES).is_err());

        let mut ptr_eof = vec![0x01, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        ptr_eof.extend_from_slice(&[0xC0, 0xFF, 0, 1, 0, 1]);
        assert!(parse_query(&ptr_eof, MAX_UDP_DNS_BYTES).is_err());

        // 7. Reserved label bits (0x40 / 0x80) and label > 63.
        for bad_tag in [0x41u8, 0x81u8] {
            let mut bad = vec![0x01, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            bad.extend_from_slice(&[bad_tag, b'a', 0, 0, 1, 0, 1]);
            assert!(parse_query(&bad, MAX_UDP_DNS_BYTES).is_err());
        }

        // 8. Control byte inside label (NUL/LF).
        let mut ctrl = vec![0x01, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        ctrl.extend_from_slice(&[3, b'a', b'\n', b'b', 0, 0, 1, 0, 1]);
        assert!(parse_query(&ctrl, MAX_UDP_DNS_BYTES).is_err());

        // 9. Oversized packet (> MAX_UDP_DNS_BYTES) -> TooLarge -> 12-byte FORMERR.
        let mut oversized = encode_query(0x7777, "ok.example", QTYPE_A).unwrap();
        oversized.resize(MAX_UDP_DNS_BYTES + 1, 0);
        let err = parse_query(&oversized, MAX_UDP_DNS_BYTES).expect_err("oversized must fail");
        assert!(matches!(err, WireError::TooLarge { .. }));
        assert_eq!(
            err.to_error_response().and_then(|r| response_rcode(&r)),
            Some(RCODE_FORMERR)
        );

        // 10. Upstream response validation checks TXID + QR==1 + len>=12.
        let valid_query = encode_query(0x4321, "ok.example", QTYPE_A).unwrap();
        assert!(!validate_upstream_response(&valid_query, 0x4321)); // QR=0 rejected
        let mut valid_resp = valid_query.clone();
        valid_resp[2] |= 0x80;
        assert!(validate_upstream_response(&valid_resp, 0x4321));
        assert!(!validate_upstream_response(&valid_resp, 0x9999)); // wrong TXID rejected
        assert!(!validate_upstream_response(&valid_resp[..11], 0x4321)); // truncated rejected

        // 11. Deterministic byte-mutation fuzz loop: zero panics across malformed inputs.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..500 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (seed as usize) % 96;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                buf.push((seed >> 32) as u8);
            }
            let _ = parse_query(&buf, MAX_UDP_DNS_BYTES);
        }
    }
}
