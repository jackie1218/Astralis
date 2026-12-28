//! SHA-256 manifest parsing, streaming hashing, and constant-time verification.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Result, UpdaterError};

/// Standard checksum manifest filename published with every Astralis GitHub release.
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";

const HASH_BUFFER_SIZE: usize = 64 * 1024;
const SHA256_BYTE_LEN: usize = 32;
const SHA256_HEX_LEN: usize = 64;

/// Parses a `SHA256SUMS.txt` manifest into a map of `filename -> lowercase_sha256_hex`.
///
/// Supports standard GNU `sha256sum` / `shasum -a 256` formats:
/// - `<64-hex>  <filename>` (text mode, two spaces)
/// - `<64-hex> *<filename>` (binary mode, space + asterisk)
/// - `<64-hex> <filename>` or `<64-hex>\t<filename>`
///
/// Blank lines and `#` comment lines are ignored. Leading `./` prefixes on filenames
/// are normalized away so entries match release asset names directly.
pub fn parse_sha256sums(contents: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();

    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Split the leading 64-character hex digest from the separator + filename.
        let Some(ws_idx) = trimmed.find(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let hash_part = &trimmed[..ws_idx];
        if hash_part.len() != SHA256_HEX_LEN || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }

        let rest = &trimmed[ws_idx..];
        let filename_part = if let Some(after_two_spaces) = rest.strip_prefix("  ") {
            after_two_spaces
        } else if let Some(after_bin_marker) = rest.strip_prefix(" *") {
            after_bin_marker
        } else if let Some(after_tab_bin) = rest.strip_prefix("\t*") {
            after_tab_bin
        } else {
            let s = rest.trim_start_matches([' ', '\t']);
            s.strip_prefix('*').unwrap_or(s)
        };

        let filename = filename_part.trim_end();
        let normalized_name = filename.strip_prefix("./").unwrap_or(filename);
        if normalized_name.is_empty() {
            continue;
        }

        map.insert(
            normalized_name.to_string(),
            hash_part.to_ascii_lowercase(),
        );
    }

    map
}

/// Computes the lowercase hex-encoded SHA-256 digest of an in-memory byte slice.
pub fn compute_sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Computes the lowercase hex-encoded SHA-256 digest of a file using streaming I/O.
pub fn compute_sha256_file(path: &Path) -> Result<String> {
    let digest = compute_sha256_file_bytes(path)?;
    Ok(hex::encode(digest))
}

fn compute_sha256_file_bytes(path: &Path) -> Result<[u8; SHA256_BYTE_LEN]> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(HASH_BUFFER_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUFFER_SIZE];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    let finalize = hasher.finalize();
    let mut out = [0u8; SHA256_BYTE_LEN];
    out.copy_from_slice(&finalize);
    Ok(out)
}

/// Verifies that the file at `path` matches `expected_hex` using constant-time byte comparison.
///
/// Returns [`UpdaterError::InvalidChecksumFormat`] if `expected_hex` is not a valid 64-character
/// hex digest, or [`UpdaterError::ChecksumMismatch`] if the computed digest differs.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let normalized = expected_hex.trim();
    if normalized.len() != SHA256_HEX_LEN {
        return Err(UpdaterError::InvalidChecksumFormat {
            digest: expected_hex.to_string(),
            reason: format!("expected {SHA256_HEX_LEN} hex characters, got {}", normalized.len()),
        });
    }

    let expected_bytes =
        hex::decode(normalized).map_err(|e| UpdaterError::InvalidChecksumFormat {
            digest: expected_hex.to_string(),
            reason: e.to_string(),
        })?;

    if expected_bytes.len() != SHA256_BYTE_LEN {
        return Err(UpdaterError::InvalidChecksumFormat {
            digest: expected_hex.to_string(),
            reason: format!("expected {SHA256_BYTE_LEN} decoded bytes"),
        });
    }

    let actual_bytes = compute_sha256_file_bytes(path)?;

    if constant_time_eq(&actual_bytes, &expected_bytes) {
        Ok(())
    } else {
        Err(UpdaterError::ChecksumMismatch {
            path: path.display().to_string(),
            expected: normalized.to_ascii_lowercase(),
            actual: hex::encode(actual_bytes),
        })
    }
}

/// Constant-time slice equality check for fixed-length digests.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn parses_standard_text_and_binary_sha256sums() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let h3 = "0123456789abcdef".repeat(4);
        let manifest = format!(
            "# Astralis release checksums\n\
             \n\
             {h1}  astralis-v0.2.0-linux-x86_64.tar.gz\n\
             {h2} *astralis-v0.2.0-windows-x86_64.zip\r\n\
             {h3}  ./astralis-v0.2.0-macos-aarch64.tar.gz\n\
             not-a-valid-line\n\
             deadbeef  too-short.tar.gz\n"
        );

        let parsed = parse_sha256sums(&manifest);
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed.get("astralis-v0.2.0-linux-x86_64.tar.gz"),
            Some(&h1)
        );
        assert_eq!(
            parsed.get("astralis-v0.2.0-windows-x86_64.zip"),
            Some(&"b".repeat(64))
        );
        assert_eq!(
            parsed.get("astralis-v0.2.0-macos-aarch64.tar.gz"),
            Some(&h3)
        );
    }

    #[test]
    fn streaming_sha256_and_verification_valid_and_tampered() {
        let mut tmp = NamedTempFile::new().unwrap();
        // Write > 64 KiB so multiple streaming read chunks are exercised.
        let payload = vec![0x5Au8; 200_000];
        tmp.write_all(&payload).unwrap();
        tmp.flush().unwrap();

        let expected = compute_sha256_bytes(&payload);
        let actual = compute_sha256_file(tmp.path()).unwrap();
        assert_eq!(actual, expected);

        // Case-insensitive valid digest passes.
        verify_file_sha256(tmp.path(), &expected.to_ascii_uppercase()).unwrap();

        // Tamper a single byte in the file and verify rejection.
        let mut tampered = payload.clone();
        tampered[123_456] ^= 0x01;
        let mut bad_tmp = NamedTempFile::new().unwrap();
        bad_tmp.write_all(&tampered).unwrap();
        bad_tmp.flush().unwrap();

        let err = verify_file_sha256(bad_tmp.path(), &expected).unwrap_err();
        match err {
            UpdaterError::ChecksumMismatch {
                expected: exp,
                actual: act,
                ..
            } => {
                assert_eq!(exp, expected);
                assert_ne!(act, expected);
            }
            other => panic!("expected ChecksumMismatch, got {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_checksum_format() {
        let tmp = NamedTempFile::new().unwrap();
        assert!(matches!(
            verify_file_sha256(tmp.path(), "short"),
            Err(UpdaterError::InvalidChecksumFormat { .. })
        ));
        assert!(matches!(
            verify_file_sha256(tmp.path(), &"z".repeat(64)),
            Err(UpdaterError::InvalidChecksumFormat { .. })
        ));
    }
}
