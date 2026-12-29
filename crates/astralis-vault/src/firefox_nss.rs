//! Pure-Rust Mozilla Firefox / Gecko NSS `key4.db` + `logins.json` decryptor.
//!
//! Supports:
//! - WAL-safe snapshotting of live `key4.db` databases via [`crate::importer::SecureSqliteTempCopy`]
//! - Both modern `key4.db` PBES2 (`1.2.840.113549.1.5.13`: PBKDF2-HMAC-SHA256 + AES-256-CBC,
//!   including NSS's 14-byte IV `0x04,0x0e` prefix quirk AND standard 16-byte IVs) and legacy
//!   3DES PBE (`1.2.840.113549.1.12.5.1.3`)
//! - Strict `password-check` verification with [`VaultError::KeyringLocked`] on Primary Password
//!   mismatch
//! - Both pre-Firefox-144 3DES-EDE-CBC (`1.2.840.113549.3.7`, 24-byte key) and Firefox 144+
//!   AES-256-CBC (`2.16.840.1.101.3.4.1.42`, 32-byte key; Mozilla Bug 1974184) `logins.json`
//!   credential decryption, including profiles holding multiple keys under the same `a102` ID.

use std::collections::HashMap;
use std::path::Path;

use aes::{Aes128, Aes256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use pbkdf2::pbkdf2_hmac;
use rusqlite::types::ValueRef;
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::importer::SecureSqliteTempCopy;

/// Default well-known NSS SDR key ID (`F8 00 00 ... 01`) stored in `nssPrivate.a102`.
pub const DEFAULT_NSS_SDR_KEY_ID: [u8; 16] = [
    0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

const PRIMARY_PASSWORD_LOCKED_MSG: &str = "Firefox profile is protected by a Primary Password — unlock/export CSV or enter your Primary Password";

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

// Raw DER value bytes for relevant ASN.1 Object Identifiers:
/// `1.2.840.113549.1.5.13` (id-PBES2)
const OID_PBES2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D];
/// `1.2.840.113549.1.5.12` (id-PBKDF2)
const OID_PBKDF2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C];
/// `1.2.840.113549.2.7` (id-hmacWithSHA1)
const OID_HMAC_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07];
/// `1.2.840.113549.2.9` (id-hmacWithSHA256)
const OID_HMAC_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09];
/// `1.2.840.113549.2.11` (id-hmacWithSHA512)
const OID_HMAC_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0B];
/// `1.2.840.113549.3.7` (des-EDE3-CBC)
const OID_DES_EDE3_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07];
/// `1.2.840.113549.1.12.5.1.3` (NSS legacy pbeWithSha1AndTripleDES-CBC)
const OID_NSS_PBE_SHA1_3DES_CBC: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x05, 0x01, 0x03,
];
/// `2.16.840.1.101.3.4.1.2` (id-aes128-CBC)
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
/// `2.16.840.1.101.3.4.1.42` (id-aes256-CBC)
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A];

const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

// -----------------------------------------------------------------------------
// Minimal Zero-Dependency ASN.1 DER TLV Reader & Writer
// -----------------------------------------------------------------------------

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(VaultError::InvalidFormat(
            "truncated ASN.1 DER TLV header".into(),
        ));
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len < 0x80 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return Err(VaultError::InvalidFormat(
                "unsupported ASN.1 DER length encoding".into(),
            ));
        }
        if input.len() < 2 + num_bytes {
            return Err(VaultError::InvalidFormat(
                "truncated ASN.1 DER long length".into(),
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| VaultError::InvalidFormat("ASN.1 DER length overflow".into()))?;
    if end > input.len() {
        return Err(VaultError::InvalidFormat(
            "ASN.1 DER value exceeds input buffer".into(),
        ));
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn expect_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    let (tag, value, rest) = read_tlv(input)?;
    if tag != expected_tag {
        return Err(VaultError::InvalidFormat(format!(
            "unexpected ASN.1 DER tag: expected 0x{expected_tag:02x}, got 0x{tag:02x}"
        )));
    }
    Ok((value, rest))
}

fn parse_der_u32(bytes: &[u8]) -> Result<u32> {
    if bytes.is_empty() {
        return Err(VaultError::InvalidFormat(
            "empty ASN.1 DER INTEGER".into(),
        ));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(VaultError::InvalidFormat(
            "negative ASN.1 DER INTEGER".into(),
        ));
    }
    let trimmed = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 4 {
        return Err(VaultError::InvalidFormat(
            "ASN.1 DER INTEGER exceeds u32".into(),
        ));
    }
    let mut val = 0u32;
    for &b in trimmed {
        val = (val << 8) | u32::from(b);
    }
    Ok(val)
}

fn write_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

fn write_der_u32(val: u32) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(3);
    let slice = &bytes[first_nonzero..];
    let mut content = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(slice);
    write_tlv(TAG_INTEGER, &content)
}

// -----------------------------------------------------------------------------
// Pure-Rust HMAC-SHA1 (RFC 2104)
// -----------------------------------------------------------------------------

/// Computes HMAC-SHA1 using the workspace `sha1` crate without extra external dependencies.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut block_key = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Sha1::digest(key);
        block_key[..20].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5Cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha1::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let out_digest = outer.finalize();

    let mut mac = [0u8; 20];
    mac.copy_from_slice(&out_digest);
    mac
}

// -----------------------------------------------------------------------------
// Pure-Rust FIPS 46-3 DES & 3DES-EDE-CBC
// -----------------------------------------------------------------------------

#[rustfmt::skip]
const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6,
    64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7,
];

#[rustfmt::skip]
const DES_FP: [u8; 64] = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25,
];

#[rustfmt::skip]
const DES_E: [u8; 48] = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
];

#[rustfmt::skip]
const DES_P: [u8; 32] = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
];

#[rustfmt::skip]
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
];

#[rustfmt::skip]
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24,  1,  5,  3, 28,
    15,  6, 21, 10, 23, 19, 12,  4,
    26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56,
    34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

#[rustfmt::skip]
const DES_S_BOXES: [[u8; 64]; 8] = [
    // S1
    [
        14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
         0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
         4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
        15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13,
    ],
    // S2
    [
        15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
         3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
         0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
        13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9,
    ],
    // S3
    [
        10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
        13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
        13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
         1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12,
    ],
    // S4
    [
         7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
        13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
        10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
         3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14,
    ],
    // S5
    [
         2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
        14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
         4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
        11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3,
    ],
    // S6
    [
        12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
        10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
         9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
         4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13,
    ],
    // S7
    [
         4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
        13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
         1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
         6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12,
    ],
    // S8
    [
        13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
         1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
         7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
         2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11,
    ],
];

#[inline]
fn permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    let out_bits = table.len() as u32;
    let mut out = 0u64;
    for (i, &pos) in table.iter().enumerate() {
        let bit = (input >> (in_bits - u32::from(pos))) & 1;
        out |= bit << (out_bits - 1 - i as u32);
    }
    out
}

fn des_key_schedule(key: [u8; 8]) -> Zeroizing<[u64; 16]> {
    let k64 = u64::from_be_bytes(key);
    let k56 = permute(k64, 64, &DES_PC1);
    let mut c = ((k56 >> 28) & 0x0FFF_FFFF) as u32;
    let mut d = (k56 & 0x0FFF_FFFF) as u32;

    let mut subkeys = Zeroizing::new([0u64; 16]);
    for (round, &shift) in DES_SHIFTS.iter().enumerate() {
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFF_FFFF;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFF_FFFF;
        let cd = (u64::from(c) << 28) | u64::from(d);
        subkeys[round] = permute(cd, 56, &DES_PC2);
    }
    subkeys
}

#[inline]
fn des_feistel(r: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(r), 32, &DES_E) ^ subkey;
    let mut s_out = 0u32;
    for (i, sbox) in DES_S_BOXES.iter().enumerate() {
        let chunk = ((expanded >> (42 - i * 6)) & 0x3F) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
        let col = (chunk >> 1) & 0x0F;
        let nibble = u32::from(sbox[row * 16 + col]);
        s_out = (s_out << 4) | nibble;
    }
    permute(u64::from(s_out), 32, &DES_P) as u32
}

fn des_process_block(block: u64, subkeys: &[u64; 16], decrypt: bool) -> u64 {
    let ip = permute(block, 64, &DES_IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;

    for round in 0..16 {
        let k = if decrypt {
            subkeys[15 - round]
        } else {
            subkeys[round]
        };
        let next_r = l ^ des_feistel(r, k);
        l = r;
        r = next_r;
    }

    let pre_output = (u64::from(r) << 32) | u64::from(l);
    permute(pre_output, 64, &DES_FP)
}

/// Encrypts a single 8-byte block using FIPS 46-3 3-key Triple-DES EDE (`E_K3(D_K2(E_K1(block)))`).
pub fn des3_ede_encrypt_block(key: &[u8; 24], block: [u8; 8]) -> [u8; 8] {
    let k1 = des_key_schedule(key[0..8].try_into().expect("8-byte K1"));
    let k2 = des_key_schedule(key[8..16].try_into().expect("8-byte K2"));
    let k3 = des_key_schedule(key[16..24].try_into().expect("8-byte K3"));
    let x = u64::from_be_bytes(block);
    let x = des_process_block(x, &k1, false);
    let x = des_process_block(x, &k2, true);
    let x = des_process_block(x, &k3, false);
    x.to_be_bytes()
}

/// Decrypts a single 8-byte block using FIPS 46-3 3-key Triple-DES EDE (`D_K1(E_K2(D_K3(block)))`).
pub fn des3_ede_decrypt_block(key: &[u8; 24], block: [u8; 8]) -> [u8; 8] {
    let k1 = des_key_schedule(key[0..8].try_into().expect("8-byte K1"));
    let k2 = des_key_schedule(key[8..16].try_into().expect("8-byte K2"));
    let k3 = des_key_schedule(key[16..24].try_into().expect("8-byte K3"));
    let x = u64::from_be_bytes(block);
    let x = des_process_block(x, &k3, true);
    let x = des_process_block(x, &k2, false);
    let x = des_process_block(x, &k1, true);
    x.to_be_bytes()
}

/// Encrypts `plaintext` with 3DES-EDE-CBC and PKCS#7 padding (8-byte blocks).
pub fn des3_ede_cbc_encrypt(key: &[u8; 24], iv: &[u8; 8], plaintext: &[u8]) -> Vec<u8> {
    let k1 = des_key_schedule(key[0..8].try_into().expect("8-byte K1"));
    let k2 = des_key_schedule(key[8..16].try_into().expect("8-byte K2"));
    let k3 = des_key_schedule(key[16..24].try_into().expect("8-byte K3"));

    let pad_len = 8 - (plaintext.len() % 8);
    let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad_len));
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad_len, pad_len as u8);

    let mut out = Vec::with_capacity(padded.len());
    let mut prev = u64::from_be_bytes(*iv);
    for &chunk in padded.as_chunks::<8>().0 {
        let block = u64::from_be_bytes(chunk) ^ prev;
        let c = des_process_block(block, &k1, false);
        let c = des_process_block(c, &k2, true);
        let c = des_process_block(c, &k3, false);
        out.extend_from_slice(&c.to_be_bytes());
        prev = c;
    }
    out
}

/// Decrypts `ciphertext` with 3DES-EDE-CBC and strips PKCS#7 padding (8-byte blocks).
pub fn des3_ede_cbc_decrypt(
    key: &[u8; 24],
    iv: &[u8; 8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err(VaultError::Crypto(
            "invalid 3DES-CBC ciphertext length".into(),
        ));
    }

    let k1 = des_key_schedule(key[0..8].try_into().expect("8-byte K1"));
    let k2 = des_key_schedule(key[8..16].try_into().expect("8-byte K2"));
    let k3 = des_key_schedule(key[16..24].try_into().expect("8-byte K3"));

    let mut plain = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = u64::from_be_bytes(*iv);
    for &chunk in ciphertext.as_chunks::<8>().0 {
        let c = u64::from_be_bytes(chunk);
        let p = des_process_block(c, &k3, true);
        let p = des_process_block(p, &k2, false);
        let p = des_process_block(p, &k1, true) ^ prev;
        plain.extend_from_slice(&p.to_be_bytes());
        prev = c;
    }

    let pad = usize::from(*plain.last().expect("non-empty plaintext"));
    if pad == 0 || pad > 8 || pad > plain.len() {
        return Err(VaultError::Crypto("invalid 3DES-CBC PKCS#7 padding".into()));
    }
    let mut diff = 0u8;
    for &b in &plain[plain.len() - pad..] {
        diff |= b ^ (pad as u8);
    }
    if diff != 0 {
        return Err(VaultError::Crypto("invalid 3DES-CBC PKCS#7 padding".into()));
    }
    let new_len = plain.len() - pad;
    plain.truncate(new_len);
    Ok(plain)
}

// -----------------------------------------------------------------------------
// NSS `key4.db` PBE Unwrapping & `logins.json` SDR Decryption
// -----------------------------------------------------------------------------

fn resolve_nss_aes_iv(raw_iv: &[u8]) -> Result<[u8; 16]> {
    match raw_iv.len() {
        16 => {
            let mut iv = [0u8; 16];
            iv.copy_from_slice(raw_iv);
            Ok(iv)
        },
        // NSS historically stored AES-256-CBC IVs as a 14-byte OCTET STRING value and used
        // the full 16-byte DER TLV (`0x04, 0x0e, iv[0..14]`) as the AES IV.
        14 => {
            let mut iv = [0u8; 16];
            iv[0] = TAG_OCTET_STRING;
            iv[1] = 0x0E;
            iv[2..16].copy_from_slice(raw_iv);
            Ok(iv)
        },
        other => Err(VaultError::Crypto(format!(
            "unsupported NSS AES-CBC IV length: {other} bytes (expected 14 or 16)"
        ))),
    }
}

enum PbePrf {
    HmacSha1,
    HmacSha256,
    HmacSha512,
}

enum ParsedKey4Pbe<'a> {
    Pbes2Aes {
        entry_salt: &'a [u8],
        iterations: u32,
        key_len: usize,
        prf: PbePrf,
        iv: [u8; 16],
        ciphertext: &'a [u8],
    },
    LegacySha1TripleDes {
        entry_salt: &'a [u8],
        ciphertext: &'a [u8],
    },
}

fn parse_key4_pbe_blob(der: &[u8]) -> Result<ParsedKey4Pbe<'_>> {
    let (seq, trailing) = expect_tlv(der, TAG_SEQUENCE)?;
    if !trailing.is_empty() {
        return Err(VaultError::InvalidFormat(
            "unexpected trailing bytes in NSS PBE blob".into(),
        ));
    }
    let (alg_seq, rest) = expect_tlv(seq, TAG_SEQUENCE)?;
    let (ciphertext, rest) = expect_tlv(rest, TAG_OCTET_STRING)?;
    if !rest.is_empty() {
        return Err(VaultError::InvalidFormat(
            "unexpected trailing fields in NSS PBE SEQUENCE".into(),
        ));
    }

    let (alg_oid, alg_rest) = expect_tlv(alg_seq, TAG_OID)?;
    if alg_oid == OID_PBES2 {
        let (pbes2_params, _) = expect_tlv(alg_rest, TAG_SEQUENCE)?;
        let (kdf_seq, enc_rest) = expect_tlv(pbes2_params, TAG_SEQUENCE)?;
        let (enc_seq, _) = expect_tlv(enc_rest, TAG_SEQUENCE)?;

        // KeyDerivationFunc ::= SEQUENCE { algorithm OID(PBKDF2), parameters PBKDF2-params }
        let (kdf_oid, kdf_rest) = expect_tlv(kdf_seq, TAG_OID)?;
        if kdf_oid != OID_PBKDF2 {
            return Err(VaultError::UnsupportedAlgorithm(
                "unsupported PBES2 KDF OID in Firefox key4.db".into(),
            ));
        }
        let (pbkdf2_params, _) = expect_tlv(kdf_rest, TAG_SEQUENCE)?;
        let (entry_salt, mut p_rest) = expect_tlv(pbkdf2_params, TAG_OCTET_STRING)?;
        let (iter_bytes, next_rest) = expect_tlv(p_rest, TAG_INTEGER)?;
        p_rest = next_rest;
        let iterations = parse_der_u32(iter_bytes)?;
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(VaultError::InvalidFormat(format!(
                "invalid PBKDF2 iteration count in Firefox key4.db: {iterations}"
            )));
        }

        let mut parsed_key_len: Option<usize> = None;
        if !p_rest.is_empty() && p_rest[0] == TAG_INTEGER {
            let (kl_bytes, next) = expect_tlv(p_rest, TAG_INTEGER)?;
            parsed_key_len = Some(parse_der_u32(kl_bytes)? as usize);
            p_rest = next;
        }

        // RFC 8018 default PRF is hmacWithSHA1 when omitted.
        let mut prf = PbePrf::HmacSha1;
        if !p_rest.is_empty() && p_rest[0] == TAG_SEQUENCE {
            let (prf_seq, _) = expect_tlv(p_rest, TAG_SEQUENCE)?;
            let (prf_oid, prf_tail) = expect_tlv(prf_seq, TAG_OID)?;
            // Optional NULL parameter is permitted by RFC 8018.
            if !prf_tail.is_empty() && prf_tail[0] == TAG_NULL {
                let _ = expect_tlv(prf_tail, TAG_NULL)?;
            }
            prf = if prf_oid == OID_HMAC_SHA256 {
                PbePrf::HmacSha256
            } else if prf_oid == OID_HMAC_SHA1 {
                PbePrf::HmacSha1
            } else if prf_oid == OID_HMAC_SHA512 {
                PbePrf::HmacSha512
            } else {
                return Err(VaultError::UnsupportedAlgorithm(
                    "unsupported PBES2 PRF OID in Firefox key4.db".into(),
                ));
            };
        }

        // EncryptionScheme ::= SEQUENCE { algorithm OID(aes256-CBC|aes128-CBC), iv OCTET STRING }
        let (enc_oid, enc_tail) = expect_tlv(enc_seq, TAG_OID)?;
        let expected_key_len = if enc_oid == OID_AES256_CBC {
            32usize
        } else if enc_oid == OID_AES128_CBC {
            16usize
        } else {
            return Err(VaultError::UnsupportedAlgorithm(
                "unsupported PBES2 encryption scheme OID in Firefox key4.db".into(),
            ));
        };
        let key_len = parsed_key_len.unwrap_or(expected_key_len);
        if key_len != expected_key_len {
            return Err(VaultError::InvalidFormat(format!(
                "mismatched PBES2 key length {key_len} (expected {expected_key_len})"
            )));
        }
        let (iv_raw, _) = expect_tlv(enc_tail, TAG_OCTET_STRING)?;
        let iv = resolve_nss_aes_iv(iv_raw)?;

        Ok(ParsedKey4Pbe::Pbes2Aes {
            entry_salt,
            iterations,
            key_len,
            prf,
            iv,
            ciphertext,
        })
    } else if alg_oid == OID_NSS_PBE_SHA1_3DES_CBC {
        let (pbe_params, _) = expect_tlv(alg_rest, TAG_SEQUENCE)?;
        let (entry_salt, _opt_iter) = expect_tlv(pbe_params, TAG_OCTET_STRING)?;
        Ok(ParsedKey4Pbe::LegacySha1TripleDes {
            entry_salt,
            ciphertext,
        })
    } else {
        Err(VaultError::UnsupportedAlgorithm(
            "unsupported PBE algorithm OID in Firefox key4.db".into(),
        ))
    }
}

fn derive_nss_password_hash(global_salt: &[u8], primary_password: &str) -> Zeroizing<[u8; 20]> {
    let mut sha1 = Sha1::new();
    sha1.update(global_salt);
    sha1.update(primary_password.as_bytes());
    let digest = sha1.finalize();
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(&digest);
    out
}

fn decrypt_key4_pbe(
    parsed: &ParsedKey4Pbe<'_>,
    global_salt: &[u8],
    primary_password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let hp = derive_nss_password_hash(global_salt, primary_password);
    match parsed {
        ParsedKey4Pbe::Pbes2Aes {
            entry_salt,
            iterations,
            key_len,
            prf,
            iv,
            ciphertext,
        } => {
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
                return Err(VaultError::Crypto(
                    "invalid PBES2 AES-CBC ciphertext length".into(),
                ));
            }
            let mut dk = Zeroizing::new(vec![0u8; *key_len]);
            match prf {
                PbePrf::HmacSha256 => pbkdf2_hmac::<Sha256>(&*hp, entry_salt, *iterations, &mut dk),
                PbePrf::HmacSha1 => pbkdf2_hmac::<Sha1>(&*hp, entry_salt, *iterations, &mut dk),
                PbePrf::HmacSha512 => pbkdf2_hmac::<Sha512>(&*hp, entry_salt, *iterations, &mut dk),
            }
            let plain = match *key_len {
                32 => {
                    let mut key = Zeroizing::new([0u8; 32]);
                    key.copy_from_slice(&dk);
                    Decryptor::<Aes256>::new(&(*key).into(), &(*iv).into())
                        .decrypt_padded_vec::<Pkcs7>(ciphertext)
                        .map_err(|_| {
                            VaultError::Crypto("PBES2 AES-256-CBC decryption/padding failed".into())
                        })?
                },
                16 => {
                    let mut key = Zeroizing::new([0u8; 16]);
                    key.copy_from_slice(&dk);
                    Decryptor::<Aes128>::new(&(*key).into(), &(*iv).into())
                        .decrypt_padded_vec::<Pkcs7>(ciphertext)
                        .map_err(|_| {
                            VaultError::Crypto("PBES2 AES-128-CBC decryption/padding failed".into())
                        })?
                },
                other => {
                    return Err(VaultError::UnsupportedAlgorithm(format!(
                        "unsupported PBES2 AES key length: {other}"
                    )));
                },
            };
            Ok(Zeroizing::new(plain))
        },
        ParsedKey4Pbe::LegacySha1TripleDes {
            entry_salt,
            ciphertext,
        } => {
            let mut chp_hasher = Sha1::new();
            chp_hasher.update(*hp);
            chp_hasher.update(entry_salt);
            let chp_digest = chp_hasher.finalize();
            let mut chp = Zeroizing::new([0u8; 20]);
            chp.copy_from_slice(&chp_digest);

            let mut pes = [0u8; 20];
            let copy_len = entry_salt.len().min(20);
            pes[..copy_len].copy_from_slice(&entry_salt[..copy_len]);

            let mut pes_plus_salt = Vec::with_capacity(20 + entry_salt.len());
            pes_plus_salt.extend_from_slice(&pes);
            pes_plus_salt.extend_from_slice(entry_salt);
            let k1 = Zeroizing::new(hmac_sha1(&*chp, &pes_plus_salt));

            let tk = Zeroizing::new(hmac_sha1(&*chp, &pes));
            let mut tk_plus_salt = Vec::with_capacity(20 + entry_salt.len());
            tk_plus_salt.extend_from_slice(&*tk);
            tk_plus_salt.extend_from_slice(entry_salt);
            let k2 = Zeroizing::new(hmac_sha1(&*chp, &tk_plus_salt));

            let mut key = Zeroizing::new([0u8; 24]);
            key[0..20].copy_from_slice(&*k1);
            key[20..24].copy_from_slice(&k2[0..4]);

            let mut iv = [0u8; 8];
            iv.copy_from_slice(&k2[12..20]);

            des3_ede_cbc_decrypt(&key, &iv, ciphertext)
        },
    }
}

/// Unwrapped symmetric keys loaded from a Firefox / Gecko NSS `key4.db` database.
pub struct FirefoxKeyStore {
    keys_by_id: HashMap<Vec<u8>, Vec<Zeroizing<Vec<u8>>>>,
    all_keys: Vec<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for FirefoxKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirefoxKeyStore")
            .field("key_count", &self.all_keys.len())
            .finish()
    }
}

impl FirefoxKeyStore {
    /// Opens `key4.db` via a WAL-safe, zero-wiped temporary snapshot, verifies `password-check`,
    /// and unwraps all symmetric keys from `nssPrivate`.
    ///
    /// Returns [`VaultError::KeyringLocked`] if `primary_password` does not unlock `key4.db`.
    pub fn open(key4_db_path: &Path, primary_password: &str) -> Result<Self> {
        let temp_copy = SecureSqliteTempCopy::from_path_in(key4_db_path, None)?;
        let conn = temp_copy.open_connection()?;
        let store = Self::load_from_connection(&conn, primary_password);
        drop(conn);
        store
    }

    fn load_from_connection(conn: &rusqlite::Connection, primary_password: &str) -> Result<Self> {
        let (global_salt, item2): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT item1, item2 FROM metaData WHERE id = 'password'",
                [],
                |row| Ok((value_ref_to_bytes(row.get_ref(0)?), value_ref_to_bytes(row.get_ref(1)?))),
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => VaultError::InvalidFormat(
                    "Firefox key4.db is missing metaData row with id = 'password'".into(),
                ),
                other => VaultError::Sqlite(other),
            })?;

        let parsed_check = parse_key4_pbe_blob(&item2)?;
        let check_plain = match decrypt_key4_pbe(&parsed_check, &global_salt, primary_password) {
            Ok(plain) => plain,
            Err(VaultError::Crypto(_)) => {
                return Err(VaultError::KeyringLocked(
                    PRIMARY_PASSWORD_LOCKED_MSG.to_string(),
                ));
            },
            Err(other) => return Err(other),
        };

        if check_plain.as_slice() != b"password-check" {
            return Err(VaultError::KeyringLocked(
                PRIMARY_PASSWORD_LOCKED_MSG.to_string(),
            ));
        }

        let mut keys_by_id: HashMap<Vec<u8>, Vec<Zeroizing<Vec<u8>>>> = HashMap::new();
        let mut all_keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();

        let mut stmt = conn.prepare("SELECT a102, a11 FROM nssPrivate WHERE a11 IS NOT NULL")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                value_ref_to_bytes(row.get_ref(0)?),
                value_ref_to_bytes(row.get_ref(1)?),
            ))
        })?;

        for row_res in rows {
            let (key_id, a11) = match row_res {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            if a11.is_empty() {
                continue;
            }
            let Ok(parsed_a11) = parse_key4_pbe_blob(&a11) else {
                continue;
            };
            let Ok(unwrapped) = decrypt_key4_pbe(&parsed_a11, &global_salt, primary_password)
            else {
                continue;
            };
            if unwrapped.is_empty() {
                continue;
            }
            if !all_keys
                .iter()
                .any(|existing| existing.as_slice() == unwrapped.as_slice())
            {
                all_keys.push(unwrapped.clone());
            }
            if !key_id.is_empty() {
                let bucket = keys_by_id.entry(key_id).or_default();
                if !bucket
                    .iter()
                    .any(|existing| existing.as_slice() == unwrapped.as_slice())
                {
                    bucket.push(unwrapped);
                }
            }
        }

        if all_keys.is_empty() {
            return Err(VaultError::NotFound(
                "Firefox key4.db contains no usable symmetric keys in nssPrivate".into(),
            ));
        }

        Ok(Self {
            keys_by_id,
            all_keys,
        })
    }

    /// Number of unique unwrapped keys loaded from `nssPrivate`.
    pub fn key_count(&self) -> usize {
        self.all_keys.len()
    }

    /// Decrypts a Base64-encoded NSS SDR blob (`encryptedUsername` or `encryptedPassword`
    /// from Firefox `logins.json`) into a UTF-8 string.
    pub fn decrypt_sdr_blob(&self, b64_blob: &str) -> Result<Zeroizing<String>> {
        let trimmed = b64_blob.trim();
        if trimmed.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        let der = BASE64_STANDARD
            .decode(trimmed)
            .map_err(|e| VaultError::Base64(format!("invalid Firefox logins.json base64: {e}")))?;
        self.decrypt_sdr_der_utf8(&der)
    }

    /// Decrypts a raw DER-encoded NSS SDR blob into raw plaintext bytes.
    pub fn decrypt_sdr_der(&self, der: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.decrypt_sdr_der_inner(der, false)
    }

    fn decrypt_sdr_der_utf8(&self, der: &[u8]) -> Result<Zeroizing<String>> {
        let bytes = self.decrypt_sdr_der_inner(der, true)?;
        String::from_utf8(bytes.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| {
                VaultError::Crypto("decrypted Firefox credential is not valid UTF-8".into())
            })
    }

    fn decrypt_sdr_der_inner(&self, der: &[u8], require_utf8: bool) -> Result<Zeroizing<Vec<u8>>> {
        let (seq, trailing) = expect_tlv(der, TAG_SEQUENCE)?;
        if !trailing.is_empty() {
            return Err(VaultError::InvalidFormat(
                "unexpected trailing bytes in Firefox SDR ASN.1 payload".into(),
            ));
        }
        let (key_id, rest) = expect_tlv(seq, TAG_OCTET_STRING)?;
        let (alg_seq, rest) = expect_tlv(rest, TAG_SEQUENCE)?;
        let (ciphertext, rest) = expect_tlv(rest, TAG_OCTET_STRING)?;
        if !rest.is_empty() {
            return Err(VaultError::InvalidFormat(
                "unexpected trailing fields in Firefox SDR SEQUENCE".into(),
            ));
        }

        let (alg_oid, alg_tail) = expect_tlv(alg_seq, TAG_OID)?;
        let (iv_raw, _) = expect_tlv(alg_tail, TAG_OCTET_STRING)?;

        if alg_oid == OID_DES_EDE3_CBC {
            if iv_raw.len() != 8 {
                return Err(VaultError::Crypto(format!(
                    "invalid 3DES-CBC IV length in Firefox logins.json: {} bytes",
                    iv_raw.len()
                )));
            }
            let iv: [u8; 8] = iv_raw.try_into().expect("8-byte IV");
            for key in self.candidate_keys(key_id, &[24]) {
                let key_arr: [u8; 24] = key.as_slice().try_into().expect("24-byte 3DES key");
                if let Ok(plain) = des3_ede_cbc_decrypt(&key_arr, &iv, ciphertext)
                    && (!require_utf8 || std::str::from_utf8(&plain).is_ok())
                {
                    return Ok(plain);
                }
            }
            Err(VaultError::Crypto(
                "failed to decrypt Firefox 3DES-CBC credential with key4.db keys".into(),
            ))
        } else if alg_oid == OID_AES256_CBC || alg_oid == OID_AES128_CBC {
            let iv = resolve_nss_aes_iv(iv_raw)?;
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
                return Err(VaultError::Crypto(
                    "invalid AES-CBC ciphertext length in Firefox logins.json".into(),
                ));
            }
            // NSS's `PK11_AlgtagToMechanism` maps all AES-CBC OIDs to `CKM_AES_CBC` and selects
            // key size from the stored key itself. Prioritize the OID-indicated length first,
            // then allow the alternate AES length as fallback.
            let lengths: &[usize] = if alg_oid == OID_AES256_CBC {
                &[32, 16]
            } else {
                &[16, 32]
            };
            for key in self.candidate_keys(key_id, lengths) {
                let decrypted = match key.len() {
                    32 => {
                        let key_arr: [u8; 32] = key.as_slice().try_into().expect("32-byte AES key");
                        Decryptor::<Aes256>::new(&key_arr.into(), &iv.into())
                            .decrypt_padded_vec::<Pkcs7>(ciphertext)
                            .ok()
                    },
                    16 => {
                        let key_arr: [u8; 16] = key.as_slice().try_into().expect("16-byte AES key");
                        Decryptor::<Aes128>::new(&key_arr.into(), &iv.into())
                            .decrypt_padded_vec::<Pkcs7>(ciphertext)
                            .ok()
                    },
                    _ => None,
                };
                if let Some(plain_vec) = decrypted {
                    let plain = Zeroizing::new(plain_vec);
                    if !require_utf8 || std::str::from_utf8(&plain).is_ok() {
                        return Ok(plain);
                    }
                }
            }
            Err(VaultError::Crypto(
                "failed to decrypt Firefox AES-CBC credential with key4.db keys".into(),
            ))
        } else {
            Err(VaultError::UnsupportedAlgorithm(
                "unsupported cipher OID in Firefox logins.json entry".into(),
            ))
        }
    }

    fn candidate_keys<'a>(
        &'a self,
        key_id: &[u8],
        allowed_lens: &[usize],
    ) -> Vec<&'a Zeroizing<Vec<u8>>> {
        let mut out: Vec<&'a Zeroizing<Vec<u8>>> = Vec::new();
        for &target_len in allowed_lens {
            if let Some(id_keys) = self.keys_by_id.get(key_id) {
                for k in id_keys {
                    if k.len() == target_len
                        && !out.iter().any(|e| e.as_slice() == k.as_slice())
                    {
                        out.push(k);
                    }
                }
            }
            for k in &self.all_keys {
                if k.len() == target_len && !out.iter().any(|e| e.as_slice() == k.as_slice()) {
                    out.push(k);
                }
            }
        }
        out
    }
}

fn value_ref_to_bytes(val: ValueRef<'_>) -> Vec<u8> {
    match val {
        ValueRef::Blob(b) => b.to_vec(),
        ValueRef::Text(t) => t.to_vec(),
        ValueRef::Null => Vec::new(),
        ValueRef::Integer(i) => i.to_string().into_bytes(),
        ValueRef::Real(f) => f.to_string().into_bytes(),
    }
}

// -----------------------------------------------------------------------------
// NSS DER / Key4 Encoding Helpers (for Roundtrip & Integration Tests)
// -----------------------------------------------------------------------------

/// Encodes an NSS `key4.db` PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) blob.
///
/// Accepts either a 14-byte IV (reproducing NSS's `0x04,0x0e` IV quirk) or a standard 16-byte IV.
pub fn encode_nss_pbes2_aes256_cbc(
    global_salt: &[u8],
    primary_password: &str,
    entry_salt: &[u8],
    iterations: u32,
    iv_raw: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let iv = resolve_nss_aes_iv(iv_raw)?;
    let hp = derive_nss_password_hash(global_salt, primary_password);
    let mut dk = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(&*hp, entry_salt, iterations, dk.as_mut());

    let ct = Encryptor::<Aes256>::new(&(*dk).into(), &iv.into())
        .encrypt_padded_vec::<Pkcs7>(plaintext);

    // PBKDF2-params ::= SEQUENCE { salt, iter, keyLen(32), prf(hmacWithSHA256) }
    let mut prf_inner = write_tlv(TAG_OID, OID_HMAC_SHA256);
    prf_inner.extend_from_slice(&write_tlv(TAG_NULL, &[]));
    let prf_seq = write_tlv(TAG_SEQUENCE, &prf_inner);

    let mut pbkdf2_inner = write_tlv(TAG_OCTET_STRING, entry_salt);
    pbkdf2_inner.extend_from_slice(&write_der_u32(iterations));
    pbkdf2_inner.extend_from_slice(&write_der_u32(32));
    pbkdf2_inner.extend_from_slice(&prf_seq);
    let pbkdf2_params = write_tlv(TAG_SEQUENCE, &pbkdf2_inner);

    let mut kdf_inner = write_tlv(TAG_OID, OID_PBKDF2);
    kdf_inner.extend_from_slice(&pbkdf2_params);
    let kdf_seq = write_tlv(TAG_SEQUENCE, &kdf_inner);

    let mut enc_inner = write_tlv(TAG_OID, OID_AES256_CBC);
    enc_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, iv_raw));
    let enc_seq = write_tlv(TAG_SEQUENCE, &enc_inner);

    let mut pbes2_params_inner = kdf_seq;
    pbes2_params_inner.extend_from_slice(&enc_seq);
    let pbes2_params = write_tlv(TAG_SEQUENCE, &pbes2_params_inner);

    let mut alg_inner = write_tlv(TAG_OID, OID_PBES2);
    alg_inner.extend_from_slice(&pbes2_params);
    let alg_seq = write_tlv(TAG_SEQUENCE, &alg_inner);

    let mut outer_inner = alg_seq;
    outer_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, &ct));
    Ok(write_tlv(TAG_SEQUENCE, &outer_inner))
}

/// Encodes an NSS `key4.db` legacy 3DES PBE (`1.2.840.113549.1.12.5.1.3`) blob.
pub fn encode_nss_legacy_3des_pbe(
    global_salt: &[u8],
    primary_password: &str,
    entry_salt: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let hp = derive_nss_password_hash(global_salt, primary_password);
    let mut chp_hasher = Sha1::new();
    chp_hasher.update(*hp);
    chp_hasher.update(entry_salt);
    let chp_digest = chp_hasher.finalize();
    let mut chp = Zeroizing::new([0u8; 20]);
    chp.copy_from_slice(&chp_digest);

    let mut pes = [0u8; 20];
    let copy_len = entry_salt.len().min(20);
    pes[..copy_len].copy_from_slice(&entry_salt[..copy_len]);

    let mut pes_plus_salt = Vec::with_capacity(20 + entry_salt.len());
    pes_plus_salt.extend_from_slice(&pes);
    pes_plus_salt.extend_from_slice(entry_salt);
    let k1 = Zeroizing::new(hmac_sha1(&*chp, &pes_plus_salt));

    let tk = Zeroizing::new(hmac_sha1(&*chp, &pes));
    let mut tk_plus_salt = Vec::with_capacity(20 + entry_salt.len());
    tk_plus_salt.extend_from_slice(&*tk);
    tk_plus_salt.extend_from_slice(entry_salt);
    let k2 = Zeroizing::new(hmac_sha1(&*chp, &tk_plus_salt));

    let mut key = Zeroizing::new([0u8; 24]);
    key[0..20].copy_from_slice(&*k1);
    key[20..24].copy_from_slice(&k2[0..4]);

    let mut iv = [0u8; 8];
    iv.copy_from_slice(&k2[12..20]);

    let ct = des3_ede_cbc_encrypt(&key, &iv, plaintext);

    let mut pbe_params_inner = write_tlv(TAG_OCTET_STRING, entry_salt);
    pbe_params_inner.extend_from_slice(&write_der_u32(1));
    let pbe_params = write_tlv(TAG_SEQUENCE, &pbe_params_inner);

    let mut alg_inner = write_tlv(TAG_OID, OID_NSS_PBE_SHA1_3DES_CBC);
    alg_inner.extend_from_slice(&pbe_params);
    let alg_seq = write_tlv(TAG_SEQUENCE, &alg_inner);

    let mut outer_inner = alg_seq;
    outer_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, &ct));
    write_tlv(TAG_SEQUENCE, &outer_inner)
}

/// Encrypts a credential string as a Base64-encoded pre-Firefox-144 3DES-EDE-CBC `logins.json` SDR blob.
pub fn encrypt_firefox_sdr_3des(
    key_id: &[u8],
    key: &[u8; 24],
    iv: &[u8; 8],
    plaintext: &[u8],
) -> String {
    let ct = des3_ede_cbc_encrypt(key, iv, plaintext);
    let mut alg_inner = write_tlv(TAG_OID, OID_DES_EDE3_CBC);
    alg_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, iv));
    let alg_seq = write_tlv(TAG_SEQUENCE, &alg_inner);

    let mut outer_inner = write_tlv(TAG_OCTET_STRING, key_id);
    outer_inner.extend_from_slice(&alg_seq);
    outer_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, &ct));
    BASE64_STANDARD.encode(write_tlv(TAG_SEQUENCE, &outer_inner))
}

/// Encrypts a credential string as a Base64-encoded Firefox 144+ AES-256-CBC `logins.json` SDR blob.
///
/// Accepts either a standard 16-byte IV or a 14-byte NSS quirk IV.
pub fn encrypt_firefox_sdr_aes256(
    key_id: &[u8],
    key: &[u8; 32],
    iv_raw: &[u8],
    plaintext: &[u8],
) -> Result<String> {
    let iv = resolve_nss_aes_iv(iv_raw)?;
    let ct = Encryptor::<Aes256>::new(&(*key).into(), &iv.into())
        .encrypt_padded_vec::<Pkcs7>(plaintext);

    let mut alg_inner = write_tlv(TAG_OID, OID_AES256_CBC);
    alg_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, iv_raw));
    let alg_seq = write_tlv(TAG_SEQUENCE, &alg_inner);

    let mut outer_inner = write_tlv(TAG_OCTET_STRING, key_id);
    outer_inner.extend_from_slice(&alg_seq);
    outer_inner.extend_from_slice(&write_tlv(TAG_OCTET_STRING, &ct));
    Ok(BASE64_STANDARD.encode(write_tlv(TAG_SEQUENCE, &outer_inner)))
}
