//! Multi-line PEM / OpenSSH / PGP blocks, found line by line.
//!
//! Private keys are critical; certificates are low. A private-key block
//! without an END line (truncated paste) extends over the following lines
//! that look like base64, so partial keys are still redacted.

use super::Candidate;
use crate::types::{Category, Confidence, Layer, Severity};

const BEGIN: &[u8] = b"-----BEGIN ";
const DASHES: &[u8] = b"-----";

/// Detector ids (usable in `disable = [...]`).
pub const PRIVATE_KEY_ID: &str = "pem.private-key";
pub const CERTIFICATE_ID: &str = "pem.certificate";

/// Iterates `(start, end_without_newline)` of each line.
fn lines(input: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= input.len() {
            return None;
        }
        let start = pos;
        let end = memchr::memchr(b'\n', &input[pos..]).map_or(input.len(), |i| pos + i);
        pos = end + 1;
        let trimmed_end = if end > start && input[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        Some((start, trimmed_end))
    })
}

/// Returns the label inside `-----BEGIN <label>-----` found on the line.
fn begin_label(line: &[u8]) -> Option<(usize, &[u8])> {
    let at = memchr::memmem::find(line, BEGIN)?;
    let rest = &line[at + BEGIN.len()..];
    let end = memchr::memmem::find(rest, DASHES)?;
    Some((at, &rest[..end]))
}

fn is_base64_line(line: &[u8]) -> bool {
    let t = line.trim_ascii();
    !t.is_empty()
        && t.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        || t.starts_with(b"Proc-Type:")
        || t.starts_with(b"DEK-Info:")
        || t.starts_with(b"Version:")
        || t.starts_with(b"Comment:")
}

/// Spans of all complete `-----BEGIN X----- … -----END X-----` blocks, of any
/// kind (public keys too). Used to keep the entropy layer out of them.
pub fn blocks(input: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(b) = memchr::memmem::find(&input[pos..], BEGIN) {
        let start = pos + b;
        let Some((_, label)) = begin_label(&input[start..]) else {
            break;
        };
        let mut end_marker = b"-----END ".to_vec();
        end_marker.extend_from_slice(label);
        end_marker.extend_from_slice(DASHES);
        match memchr::memmem::find(&input[start..], &end_marker) {
            Some(e) => {
                let end = start + e + end_marker.len();
                out.push(start..end);
                pos = end;
            }
            None => pos = start + BEGIN.len(),
        }
    }
    out
}

pub fn detect(input: &[u8], out: &mut Vec<Candidate>) {
    if memchr::memmem::find(input, BEGIN).is_none() {
        return;
    }
    let all: Vec<(usize, usize)> = lines(input).collect();
    let mut i = 0;
    while i < all.len() {
        let (ls, le) = all[i];
        let Some((col, label)) = begin_label(&input[ls..le]) else {
            i += 1;
            continue;
        };
        let private = memchr::memmem::find(label, b"PRIVATE KEY").is_some();
        let cert = label.ends_with(b"CERTIFICATE");
        if !private && !cert {
            i += 1;
            continue;
        }
        let start = ls + col;
        let mut end_marker = b"-----END ".to_vec();
        end_marker.extend_from_slice(label);
        end_marker.extend_from_slice(DASHES);
        // Look for the END line; stop early on a line that is clearly not
        // part of the block.
        let mut j = i + 1;
        let mut end = None;
        let mut last_body = le;
        while j < all.len() {
            let (s, e) = all[j];
            let line = &input[s..e];
            if let Some(p) = memchr::memmem::find(line, &end_marker) {
                end = Some(s + p + end_marker.len());
                break;
            }
            // Blank lines occur inside blocks (PGP armor headers); keep going.
            if line.trim_ascii().is_empty() {
                j += 1;
                continue;
            }
            if !is_base64_line(line) {
                break;
            }
            last_body = e;
            j += 1;
        }
        let (span_end, next) = match end {
            Some(e) => (e, j + 1),
            // Truncated: certificates are only reported when complete;
            // private keys cover the base64 lines that follow.
            None if private => (last_body, j),
            None => {
                i += 1;
                continue;
            }
        };
        let (id, category, severity, label_name) = if private {
            (
                PRIVATE_KEY_ID,
                Category::PrivateKey,
                Severity::Critical,
                "PRIVATE_KEY",
            )
        } else {
            (
                CERTIFICATE_ID,
                Category::Certificate,
                Severity::Low,
                "CERTIFICATE",
            )
        };
        out.push(Candidate {
            detector: id,
            category,
            severity,
            confidence: Confidence::High,
            layer: Layer::MultiLine,
            span: start..span_end,
            label: label_name.into(),
        });
        i = next.max(i + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        detect(s.as_bytes(), &mut out);
        out.into_iter()
            .map(|c| (c.detector.to_string(), s[c.span].to_string()))
            .collect()
    }

    #[test]
    fn complete_private_key() {
        let s = "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\nAAAA\n-----END RSA PRIVATE KEY-----\nafter";
        let r = run(s);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, PRIVATE_KEY_ID);
        assert!(r[0].1.starts_with("-----BEGIN RSA") && r[0].1.ends_with("KEY-----"));
    }

    #[test]
    fn crlf_and_openssh() {
        let s = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3Blbn\r\n-----END OPENSSH PRIVATE KEY-----\r\n";
        assert_eq!(run(s).len(), 1);
    }

    #[test]
    fn truncated_private_key_covers_body_lines() {
        let s = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF\n\nThanks!";
        let r = run(s);
        assert_eq!(r.len(), 1);
        assert!(r[0].1.ends_with("kqhkiG9w0BAQEF"), "{:?}", r[0].1);
    }

    #[test]
    fn certificates_are_low_and_public_keys_ignored() {
        let s = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----";
        let r = run(s);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, CERTIFICATE_ID);
    }

    #[test]
    fn pgp_private_key_block_with_headers() {
        let s = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBF\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----";
        let r = run(s);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, PRIVATE_KEY_ID);
        assert!(
            r[0].1.ends_with("END PGP PRIVATE KEY BLOCK-----"),
            "{:?}",
            r[0].1
        );
    }

    #[test]
    fn indented_key_in_yaml() {
        let s = "tls:\n  key: |\n    -----BEGIN EC PRIVATE KEY-----\n    MHcCAQEE\n    -----END EC PRIVATE KEY-----\n";
        let r = run(s);
        assert_eq!(r.len(), 1);
        assert!(r[0].1.starts_with("-----BEGIN EC"));
    }
}
