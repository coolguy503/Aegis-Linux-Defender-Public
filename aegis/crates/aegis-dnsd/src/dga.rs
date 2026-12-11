//! Lightweight offline DGA (Domain Generation Algorithm) detector with false-positive guards.
//!
//! Combines multi-signal lexical features (Shannon entropy, vowel ratio, consecutive consonant
//! run length, digit mixing/transitions, and label length) while explicitly excluding protected
//! domains, Punycode (`xn--*`), UUID/hex CDN labels, underscore service records, and known
//! benign CDN / infrastructure / Fedora suffixes.

use crate::blocklist::is_protected_domain;

/// Built-in benign CDN / cloud / Fedora / developer infrastructure suffixes exempt from DGA alerts.
const BENIGN_DGA_SUFFIXES: &[&str] = &[
    "fedoraproject.org",
    "redhat.com",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "cloudfront.net",
    "akamaihd.net",
    "akamaiedge.net",
    "akamai.net",
    "akamaized.net",
    "fastly.net",
    "fastlylb.net",
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "googleusercontent.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "amazonaws.com",
    "azureedge.net",
    "msedge.net",
    "fbcdn.net",
    "jsdelivr.net",
    "mozilla.org",
    "mozilla.net",
    "docker.io",
    "crates.io",
];

/// Common two-label public suffixes so we inspect the registrable SLD label (not `"co"` in `evil.co.uk`).
const TWO_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.br", "net.br",
    "co.jp", "ne.jp", "or.jp", "co.nz", "co.za", "com.mx", "com.cn", "co.in", "com.tr",
];

const MIN_DGA_LABEL_LEN: usize = 12;
const DGA_SCORE_THRESHOLD: f64 = 65.0;

/// Diagnostic details for a DGA detection.
#[derive(Debug, Clone, PartialEq)]
pub struct DgaHit {
    pub label: String,
    pub entropy: f64,
    pub vowel_ratio: f64,
    pub digit_ratio: f64,
    pub max_consonant_run: usize,
    pub score: f64,
}

/// Evaluates `domain` for algorithmic DGA patterns; returns `None` for benign/guarded names.
pub fn detect_dga(domain: &str) -> Option<DgaHit> {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_protected_domain(&norm) || is_benign_dga_suffix(&norm) {
        return None;
    }

    let label = extract_primary_label(&norm)?;
    evaluate_label(label)
}

fn is_benign_dga_suffix(domain: &str) -> bool {
    for &suffix in BENIGN_DGA_SUFFIXES {
        if domain == suffix
            || (domain.len() > suffix.len()
                && domain.ends_with(suffix)
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

/// Extracts the registrable second-level domain label (accounting for common 2-label public suffixes).
fn extract_primary_label(domain: &str) -> Option<&str> {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }

    if labels.len() >= 3 {
        let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if TWO_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
            return Some(labels[labels.len() - 3]);
        }
    }
    Some(labels[labels.len() - 2])
}

fn is_hex_or_uuid_label(label: &str) -> bool {
    // Standard 36-char UUID (`8-4-4-4-12`)
    if label.len() == 36 {
        let bytes = label.as_bytes();
        if bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && label
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return true;
        }
    }
    // Long pure-hex hash / CDN token (`>= 16` chars, e.g. MD5/SHA/container/CDN edge ID)
    let hex_chars = label.bytes().filter(|b| b.is_ascii_hexdigit()).count();
    let non_hyphen = label.bytes().filter(|&b| b != b'-').count();
    non_hyphen >= 16 && hex_chars == non_hyphen
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')
}

fn evaluate_label(label: &str) -> Option<DgaHit> {
    if label.len() < MIN_DGA_LABEL_LEN {
        return None;
    }
    // False-positive guards: Punycode, underscore DNS-SD/SRV/DKIM labels, UUID/hex tokens.
    if label.starts_with("xn--") || label.starts_with('_') || is_hex_or_uuid_label(label) {
        return None;
    }
    // Hyphenated multi-word slugs (e.g. `my-cool-service-prod`) are typical human/cloud hostnames.
    if label.bytes().filter(|&b| b == b'-').count() >= 2 {
        return None;
    }

    let bytes = label.as_bytes();
    let len = bytes.len();
    let entropy = shannon_entropy(bytes);

    let mut alpha = 0usize;
    let mut vowels = 0usize;
    let mut digits = 0usize;
    let mut cur_consonant_run = 0usize;
    let mut max_consonant_run = 0usize;
    let mut transitions = 0usize;
    let mut prev_kind: u8 = 0; // 1 = alpha, 2 = digit

    for &b in bytes {
        if b.is_ascii_lowercase() {
            alpha += 1;
            if is_vowel(b) {
                vowels += 1;
                cur_consonant_run = 0;
            } else {
                cur_consonant_run += 1;
                if cur_consonant_run > max_consonant_run {
                    max_consonant_run = cur_consonant_run;
                }
            }
            if prev_kind == 2 {
                transitions += 1;
            }
            prev_kind = 1;
        } else if b.is_ascii_digit() {
            digits += 1;
            cur_consonant_run = 0;
            if prev_kind == 1 {
                transitions += 1;
            }
            prev_kind = 2;
        } else {
            cur_consonant_run = 0;
            prev_kind = 0;
        }
    }

    // Require minimum Shannon entropy first.
    let min_entropy = if len >= 16 { 3.30 } else { 3.45 };
    if entropy < min_entropy {
        return None;
    }

    let vowel_ratio = if alpha > 0 {
        (vowels as f64) / (alpha as f64)
    } else {
        0.0
    };
    let digit_ratio = (digits as f64) / (len as f64);

    let low_vowel = alpha >= 8 && vowel_ratio < 0.18;
    let long_consonant_run = max_consonant_run >= 5;
    let digit_mixing = digit_ratio >= 0.25 || transitions >= 3;

    // Multi-signal gate: high entropy alone is insufficient without lexical/structural anomaly.
    if !(low_vowel || long_consonant_run || digit_mixing) {
        return None;
    }

    let mut score = 0.0f64;
    // Entropy contribution (up to 40 pts)
    score += ((entropy - 3.0).max(0.0) * 35.0).min(40.0);
    // Low vowel ratio contribution (up to 25 pts)
    if alpha >= 8 && vowel_ratio < 0.22 {
        score += ((0.22 - vowel_ratio) / 0.22) * 25.0;
    }
    // Consecutive consonant run contribution (up to 20 pts)
    if max_consonant_run >= 5 {
        score += (((max_consonant_run - 4) as f64) * 5.0).min(20.0);
    }
    // Digit mixing / transitions contribution (up to 20 pts)
    if digit_mixing {
        score += ((digit_ratio * 30.0) + ((transitions as f64) * 2.5)).min(20.0);
    }
    // Extra length bonus (up to 10 pts)
    if len >= 14 {
        score += (((len - 13) as f64) * 1.5).min(10.0);
    }

    score = score.min(100.0);
    if score < DGA_SCORE_THRESHOLD {
        return None;
    }

    Some(DgaHit {
        label: label.to_string(),
        entropy,
        vowel_ratio,
        digit_ratio,
        max_consonant_run,
        score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dga_positive_samples_detected() {
        for dga_domain in [
            "xk9q2m7vz4p1rt.com",
            "qwrtypsdfghjklzx.net",
            "z7k4m9p2x8v3q1w6.org",
            "vbxzkmqplwtrnghf.co.uk",
        ] {
            let hit = detect_dga(dga_domain)
                .unwrap_or_else(|| panic!("expected DGA hit for '{}'", dga_domain));
            assert!(hit.score >= DGA_SCORE_THRESHOLD);
            assert!(hit.entropy >= 3.30);
        }
    }

    #[test]
    fn test_dga_benign_cdn_uuid_punycode_and_local_false_positive_resistance() {
        for benign in [
            "mirrors.fedoraproject.org",
            "d1a2b3c4d5e6f7.cloudfront.net",
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.example.com",
            "a1b2c3d4e5f6a7b8c9d0.net",
            "550e8400-e29b-41d4-a716-446655440000.example.com",
            "550e8400-e29b-41d4-a716-446655440000.com",
            "xn--bcher-kva.example",
            "xn--xk9q2m7vz4p1rt.com",
            "_dmarc.example.com",
            "authentication-service-prod.example.com",
            "documentation.example.org",
            "internationalization.example.com",
            "xk9q2m7vz4p1rt.local",
            "xk9q2m7vz4p1rt.in-addr.arpa",
            "xk9q2m7vz4p1rt.googleapis.com",
            "short.com",
        ] {
            assert!(
                detect_dga(benign).is_none(),
                "false positive DGA alert on benign/guarded domain '{}': {:?}",
                benign,
                detect_dga(benign)
            );
        }
    }
}
