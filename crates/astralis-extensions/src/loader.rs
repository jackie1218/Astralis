//! Extension package loader supporting unpacked directories, `.zip` / `.xpi` archives,
//! and Chrome `.crx` (CRX2 and CRX3) packages.
//!
//! Enforces strict path-traversal rejection, validates `manifest.json` and static
//! `declarativeNetRequest` ruleset files, and derives deterministic 32-character `a`–`p`
//! Chrome-compatible extension IDs using SHA-256.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::dnr::{DnrEngine, DnrRule};
use crate::error::{ExtensionError, Result};
use crate::manifest::{BackgroundSpec, ExtensionManifest};
use crate::match_pattern::normalize_extension_path;

/// Magic 4-byte header prefix for Chrome CRX2 and CRX3 packages (`"Cr24"`).
pub const CRX_MAGIC: &[u8; 4] = b"Cr24";

/// Maximum total uncompressed size accepted when loading an extension package (64 MiB).
pub const MAX_PACKAGE_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of files accepted inside a single extension package.
pub const MAX_PACKAGE_FILES: usize = 10_000;

/// Origin of a loaded extension package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "path", rename_all = "snake_case")]
pub enum ExtensionSource {
    /// Loaded from an unpacked directory on disk.
    Unpacked(PathBuf),
    /// Loaded from a `.zip` or `.xpi` archive on disk.
    ZipArchive(PathBuf),
    /// Loaded from a `.crx` (CRX2 or CRX3) package on disk.
    CrxArchive(PathBuf),
    /// Loaded from in-memory bytes (archive or synthetic package).
    InMemory,
}

/// Parsed CRX header metadata extracted prior to unpacking the embedded ZIP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrxHeaderInfo {
    /// CRX format version (`2` or `3`).
    pub version: u32,
    /// Optional 16-byte raw CRX3 `crx_id` extracted from `SignedData`.
    pub crx_id: Option<[u8; 16]>,
    /// Optional DER-encoded publisher public key bytes.
    pub public_key: Option<Vec<u8>>,
    /// Byte offset where the embedded ZIP archive begins.
    pub zip_offset: usize,
}

/// A validated, loaded extension package ready for installation into [`crate::ExtensionRegistry`].
#[derive(Debug, Clone)]
pub struct LoadedExtensionPackage {
    /// Deterministic 32-character `a`–`p` Chrome-style extension ID.
    pub id: String,
    /// Parsed and validated Manifest v2 or v3.
    pub manifest: ExtensionManifest,
    /// Package source metadata.
    pub source: ExtensionSource,
    /// Normalized relative POSIX path -> raw file bytes for every file in the extension.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Parsed & validated static DNR rulesets indexed by ruleset ID from `manifest.json`.
    pub static_rulesets: BTreeMap<String, Vec<DnrRule>>,
}

/// Derives a deterministic 32-character `a`–`p` Chrome-style extension ID from `seed`.
///
/// Mirrors Chromium's `extensions::id_util::GenerateId`:
/// computes SHA-256 of `seed`, takes the first 16 bytes, and maps each 4-bit nibble `0..=15`
/// to ASCII `'a'..='p'`.
pub fn derive_extension_id(seed: &[u8]) -> String {
    let digest = Sha256::digest(seed);
    let mut first_16 = [0u8; 16];
    first_16.copy_from_slice(&digest[..16]);
    extension_id_from_16_bytes(&first_16)
}

/// Encodes 16 raw ID bytes (e.g. first 16 bytes of SHA-256 or CRX3 `crx_id`) into the
/// 32-character `a`–`p` Chromium extension ID alphabet.
pub fn extension_id_from_16_bytes(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for &b in bytes {
        let hi = b >> 4;
        let lo = b & 0x0f;
        out.push((b'a' + hi) as char);
        out.push((b'a' + lo) as char);
    }
    out
}

/// Returns `true` if `id` is a valid 32-character Chrome-style extension ID (`[a-p]{32}`).
pub fn is_valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Automatically detects whether `path` is an unpacked directory, `.zip`/`.xpi`, or `.crx`,
/// and loads it into a [`LoadedExtensionPackage`].
pub fn load_from_path(path: &Path) -> Result<LoadedExtensionPackage> {
    if path.is_dir() {
        return load_unpacked_dir(path);
    }
    if !path.exists() {
        return Err(ExtensionError::InvalidPackage(format!(
            "path does not exist: '{}'",
            path.display()
        )));
    }

    let bytes = fs::read(path)?;
    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    if bytes.starts_with(CRX_MAGIC) || ext_lower.as_deref() == Some("crx") {
        return load_crx_bytes(&bytes, ExtensionSource::CrxArchive(path.to_path_buf()));
    }

    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || matches!(ext_lower.as_deref(), Some("zip" | "xpi"))
    {
        return load_zip_bytes(&bytes, ExtensionSource::ZipArchive(path.to_path_buf()));
    }

    Err(ExtensionError::InvalidPackage(format!(
        "unrecognized extension format for '{}': expected directory, .zip/.xpi, or .crx",
        path.display()
    )))
}

/// Loads an unpacked extension from a directory on disk.
///
/// Rejects path traversal (`..`) and symlinks whose targets escape the extension root directory.
pub fn load_unpacked_dir(dir: &Path) -> Result<LoadedExtensionPackage> {
    if !dir.is_dir() {
        return Err(ExtensionError::InvalidPackage(format!(
            "'{}' is not a directory",
            dir.display()
        )));
    }

    let canonical_root = fs::canonicalize(dir)?;
    let mut files = BTreeMap::new();
    let mut total_bytes = 0usize;

    collect_dir_files(
        &canonical_root,
        &canonical_root,
        &mut files,
        &mut total_bytes,
    )?;

    let manifest = parse_manifest_from_files(&files)?;

    // Determine deterministic ID: manifest `key` if provided, otherwise canonical path.
    let id = match manifest.key.as_deref() {
        Some(key_b64) => {
            let decoded = decode_base64_key(key_b64)?;
            derive_extension_id(&decoded)
        }
        None => derive_extension_id(canonical_root.to_string_lossy().as_bytes()),
    };

    finalize_package(
        id,
        manifest,
        ExtensionSource::Unpacked(canonical_root),
        files,
    )
}

fn collect_dir_files(
    root: &Path,
    current: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut usize,
) -> Result<()> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(current)?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)?;

        // Resolve symlink targets and ensure they remain strictly inside `root`.
        let canonical = fs::canonicalize(&entry_path).map_err(|e| {
            ExtensionError::InvalidPackage(format!(
                "failed to resolve '{}': {e}",
                entry_path.display()
            ))
        })?;
        if !canonical.starts_with(root) {
            return Err(ExtensionError::PathTraversal(
                entry_path.display().to_string(),
            ));
        }

        if meta.file_type().is_dir() || canonical.is_dir() {
            collect_dir_files(root, &entry_path, files, total_bytes)?;
        } else if meta.file_type().is_file() || canonical.is_file() {
            if files.len() >= MAX_PACKAGE_FILES {
                return Err(ExtensionError::InvalidPackage(format!(
                    "extension exceeds maximum file count ({MAX_PACKAGE_FILES})"
                )));
            }
            let rel = entry_path.strip_prefix(root).map_err(|_| {
                ExtensionError::PathTraversal(entry_path.display().to_string())
            })?;
            let normalized = path_to_normalized_string(rel)?;
            let data = fs::read(&canonical)?;
            *total_bytes = total_bytes.saturating_add(data.len());
            if *total_bytes > MAX_PACKAGE_UNCOMPRESSED_BYTES {
                return Err(ExtensionError::InvalidPackage(format!(
                    "extension exceeds maximum uncompressed size ({MAX_PACKAGE_UNCOMPRESSED_BYTES} bytes)"
                )));
            }
            files.insert(normalized, data);
        }
    }

    Ok(())
}

fn path_to_normalized_string(rel: &Path) -> Result<String> {
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    ExtensionError::InvalidPackage("non-UTF-8 filename in extension".into())
                })?;
                segments.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExtensionError::PathTraversal(rel.display().to_string()));
            }
        }
    }
    let joined = segments.join("/");
    normalize_extension_path(&joined)
}

/// Loads an extension from a `.zip` or `.xpi` file on disk.
pub fn load_zip_file(path: &Path) -> Result<LoadedExtensionPackage> {
    let bytes = fs::read(path)?;
    load_zip_bytes(&bytes, ExtensionSource::ZipArchive(path.to_path_buf()))
}

/// Loads an extension from raw `.zip` / `.xpi` archive bytes.
pub fn load_zip_bytes(bytes: &[u8], source: ExtensionSource) -> Result<LoadedExtensionPackage> {
    let files = extract_zip_entries(bytes)?;
    let manifest = parse_manifest_from_files(&files)?;

    let id = match manifest.key.as_deref() {
        Some(key_b64) => {
            let decoded = decode_base64_key(key_b64)?;
            derive_extension_id(&decoded)
        }
        None => derive_extension_id(bytes),
    };

    finalize_package(id, manifest, source, files)
}

/// Loads an extension from a Chrome `.crx` (CRX2 or CRX3) file on disk.
pub fn load_crx_file(path: &Path) -> Result<LoadedExtensionPackage> {
    let bytes = fs::read(path)?;
    load_crx_bytes(&bytes, ExtensionSource::CrxArchive(path.to_path_buf()))
}

/// Loads an extension from raw Chrome `.crx` (CRX2 or CRX3) bytes.
pub fn load_crx_bytes(bytes: &[u8], source: ExtensionSource) -> Result<LoadedExtensionPackage> {
    let header = parse_crx_header(bytes)?;
    let zip_payload = &bytes[header.zip_offset..];
    let files = extract_zip_entries(zip_payload)?;
    let manifest = parse_manifest_from_files(&files)?;

    let id = if let Some(crx_id) = header.crx_id {
        extension_id_from_16_bytes(&crx_id)
    } else if let Some(ref pubkey) = header.public_key {
        derive_extension_id(pubkey)
    } else if let Some(key_b64) = manifest.key.as_deref() {
        let decoded = decode_base64_key(key_b64)?;
        derive_extension_id(&decoded)
    } else {
        derive_extension_id(zip_payload)
    };

    finalize_package(id, manifest, source, files)
}

/// Parses a CRX2 or CRX3 header (`"Cr24"` magic) and returns metadata + ZIP payload offset.
pub fn parse_crx_header(bytes: &[u8]) -> Result<CrxHeaderInfo> {
    if bytes.len() < 12 {
        return Err(ExtensionError::InvalidPackage(
            "CRX package is too short to contain a valid header".into(),
        ));
    }
    if &bytes[0..4] != CRX_MAGIC {
        return Err(ExtensionError::InvalidPackage(
            "invalid CRX magic header (expected 'Cr24')".into(),
        ));
    }

    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    match version {
        2 => {
            if bytes.len() < 16 {
                return Err(ExtensionError::InvalidPackage(
                    "CRX2 header is truncated (expected at least 16 bytes)".into(),
                ));
            }
            let pubkey_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let sig_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            let zip_offset = 16usize
                .checked_add(pubkey_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage("CRX2 header length overflow".into())
                })?;
            if zip_offset > bytes.len() {
                return Err(ExtensionError::InvalidPackage(
                    "CRX2 public key / signature extends past end of file".into(),
                ));
            }
            let public_key = if pubkey_len > 0 {
                Some(bytes[16..16 + pubkey_len].to_vec())
            } else {
                None
            };
            Ok(CrxHeaderInfo {
                version: 2,
                crx_id: None,
                public_key,
                zip_offset,
            })
        }
        3 => {
            let header_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let zip_offset = 12usize.checked_add(header_size).ok_or_else(|| {
                ExtensionError::InvalidPackage("CRX3 header size overflow".into())
            })?;
            if zip_offset > bytes.len() {
                return Err(ExtensionError::InvalidPackage(
                    "CRX3 protobuf header extends past end of file".into(),
                ));
            }
            let header_proto = &bytes[12..zip_offset];
            let ids = parse_crx3_header_proto(header_proto)?;
            Ok(CrxHeaderInfo {
                version: 3,
                crx_id: ids.crx_id,
                public_key: ids.public_key,
                zip_offset,
            })
        }
        other => Err(ExtensionError::InvalidPackage(format!(
            "unsupported CRX version {other} (expected 2 or 3)"
        ))),
    }
}

/// Builds a valid CRX2 binary package from `zip_bytes`, `public_key`, and `signature`.
pub fn build_crx2(zip_bytes: &[u8], public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + public_key.len() + signature.len() + zip_bytes.len());
    out.extend_from_slice(CRX_MAGIC);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(signature.len() as u32).to_le_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(signature);
    out.extend_from_slice(zip_bytes);
    out
}

/// Builds a valid CRX3 binary package from `zip_bytes` and an optional publisher `public_key`.
///
/// Encodes a spec-compliant `CrxFileHeader` protobuf containing `SignedData.crx_id` (first
/// 16 bytes of SHA-256 of `public_key`) and `sha256_with_rsa.public_key` when `public_key`
/// is supplied.
pub fn build_crx3(zip_bytes: &[u8], public_key: Option<&[u8]>) -> Vec<u8> {
    let mut header_proto = Vec::new();

    if let Some(pk) = public_key {
        // Field 2 (sha256_with_rsa: AsymmetricKeyProof { field 1: public_key })
        let mut proof = Vec::new();
        encode_proto_bytes(&mut proof, 1, pk);
        encode_proto_bytes(&mut header_proto, 2, &proof);

        // Field 10000 (signed_header_data: SignedData { field 1: crx_id (16 bytes) })
        let digest = Sha256::digest(pk);
        let mut signed_data = Vec::new();
        encode_proto_bytes(&mut signed_data, 1, &digest[..16]);
        encode_proto_bytes(&mut header_proto, 10000, &signed_data);
    }

    let mut out = Vec::with_capacity(12 + header_proto.len() + zip_bytes.len());
    out.extend_from_slice(CRX_MAGIC);
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(header_proto.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_proto);
    out.extend_from_slice(zip_bytes);
    out
}

fn encode_proto_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn encode_proto_bytes(buf: &mut Vec<u8>, field_number: u64, data: &[u8]) {
    let tag = (field_number << 3) | 2; // wire type 2 = length-delimited
    encode_proto_varint(buf, tag);
    encode_proto_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn read_proto_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift >= 64 {
            return Err(ExtensionError::InvalidPackage(
                "malformed protobuf varint in CRX3 header".into(),
            ));
        }
        let byte = data[*pos];
        *pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn skip_proto_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            let _ = read_proto_varint(data, pos)?;
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage("truncated 64-bit field in CRX3 header".into())
                })?;
        }
        2 => {
            let len = read_proto_varint(data, pos)? as usize;
            *pos = pos
                .checked_add(len)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage(
                        "truncated length-delimited field in CRX3 header".into(),
                    )
                })?;
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage("truncated 32-bit field in CRX3 header".into())
                })?;
        }
        other => {
            return Err(ExtensionError::InvalidPackage(format!(
                "unsupported protobuf wire type {other} in CRX3 header"
            )));
        }
    }
    Ok(())
}

struct Crx3ProtoIds {
    crx_id: Option<[u8; 16]>,
    public_key: Option<Vec<u8>>,
}

/// Parses `CrxFileHeader` protobuf fields to extract `crx_id` and/or publisher `public_key`.
fn parse_crx3_header_proto(proto: &[u8]) -> Result<Crx3ProtoIds> {
    let mut pos = 0usize;
    let mut crx_id: Option<[u8; 16]> = None;
    let mut public_key: Option<Vec<u8>> = None;

    while pos < proto.len() {
        let tag = read_proto_varint(proto, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if wire_type == 2 {
            let len = read_proto_varint(proto, &mut pos)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= proto.len())
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage("truncated bytes field in CRX3 header".into())
                })?;
            let slice = &proto[pos..end];
            pos = end;

            match field_number {
                // `signed_header_data` (SignedData { field 1: bytes crx_id })
                10000 => {
                    if let Some(id_bytes) = parse_single_bytes_field(slice, 1)?
                        && id_bytes.len() == 16
                    {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(id_bytes);
                        crx_id = Some(arr);
                    }
                }
                // `sha256_with_rsa` (2) or `sha256_with_ecdsa` (3) -> AsymmetricKeyProof { field 1: bytes public_key }
                2 | 3 if public_key.is_none() => {
                    if let Some(pk) = parse_single_bytes_field(slice, 1)?
                        && !pk.is_empty()
                    {
                        public_key = Some(pk.to_vec());
                    }
                }
                _ => {}
            }
        } else {
            skip_proto_field(proto, &mut pos, wire_type)?;
        }
    }

    Ok(Crx3ProtoIds { crx_id, public_key })
}

fn parse_single_bytes_field(proto: &[u8], target_field: u64) -> Result<Option<&[u8]>> {
    let mut pos = 0usize;
    while pos < proto.len() {
        let tag = read_proto_varint(proto, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if wire_type == 2 {
            let len = read_proto_varint(proto, &mut pos)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= proto.len())
                .ok_or_else(|| {
                    ExtensionError::InvalidPackage("truncated nested protobuf field in CRX3".into())
                })?;
            let slice = &proto[pos..end];
            pos = end;
            if field_number == target_field {
                return Ok(Some(slice));
            }
        } else {
            skip_proto_field(proto, &mut pos, wire_type)?;
        }
    }
    Ok(None)
}

fn extract_zip_entries(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;
    let entry_count = archive.len();
    if entry_count > MAX_PACKAGE_FILES {
        return Err(ExtensionError::InvalidPackage(format!(
            "archive exceeds maximum file count ({MAX_PACKAGE_FILES})"
        )));
    }

    let mut files = BTreeMap::new();
    let mut total_bytes = 0usize;

    for i in 0..entry_count {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name().to_string();

        if entry.is_dir() || raw_name.ends_with('/') {
            // Still validate directory names for traversal attacks.
            let trimmed = raw_name.trim_end_matches('/');
            if !trimmed.is_empty() {
                normalize_extension_path(trimmed)?;
            }
            continue;
        }

        let normalized = normalize_extension_path(&raw_name)?;

        let remaining = MAX_PACKAGE_UNCOMPRESSED_BYTES.saturating_sub(total_bytes);
        let mut buf = Vec::new();
        let read_limit = (remaining as u64).saturating_add(1);
        entry.by_ref().take(read_limit).read_to_end(&mut buf)?;
        if buf.len() > remaining {
            return Err(ExtensionError::InvalidPackage(format!(
                "archive exceeds maximum uncompressed size ({MAX_PACKAGE_UNCOMPRESSED_BYTES} bytes)"
            )));
        }

        total_bytes += buf.len();
        files.insert(normalized, buf);
    }

    Ok(files)
}

fn parse_manifest_from_files(files: &BTreeMap<String, Vec<u8>>) -> Result<ExtensionManifest> {
    let manifest_bytes = files.get("manifest.json").ok_or_else(|| {
        ExtensionError::InvalidPackage("extension package is missing root 'manifest.json'".into())
    })?;
    ExtensionManifest::parse_bytes(manifest_bytes)
}

fn finalize_package(
    id: String,
    manifest: ExtensionManifest,
    source: ExtensionSource,
    files: BTreeMap<String, Vec<u8>>,
) -> Result<LoadedExtensionPackage> {
    // Verify referenced content script JS/CSS files exist in package.
    for cs in &manifest.content_scripts {
        for js_path in &cs.js {
            if !files.contains_key(js_path) {
                return Err(ExtensionError::InvalidPackage(format!(
                    "manifest references missing content script JS file '{js_path}'"
                )));
            }
        }
        for css_path in &cs.css {
            if !files.contains_key(css_path) {
                return Err(ExtensionError::InvalidPackage(format!(
                    "manifest references missing content script CSS file '{css_path}'"
                )));
            }
        }
    }

    // Verify referenced background files exist in package.
    if let Some(ref bg) = manifest.background {
        match bg {
            BackgroundSpec::Mv2 { scripts, page, .. } => {
                for script in scripts {
                    if !files.contains_key(script) {
                        return Err(ExtensionError::InvalidPackage(format!(
                            "manifest references missing MV2 background script '{script}'"
                        )));
                    }
                }
                if let Some(p) = page
                    && !files.contains_key(p)
                {
                    return Err(ExtensionError::InvalidPackage(format!(
                        "manifest references missing MV2 background page '{p}'"
                    )));
                }
            }
            BackgroundSpec::ServiceWorker { service_worker, .. } => {
                if !files.contains_key(service_worker) {
                    return Err(ExtensionError::InvalidPackage(format!(
                        "manifest references missing MV3 service worker '{service_worker}'"
                    )));
                }
            }
        }
    }

    // Load & validate declared declarative_net_request static rulesets.
    let mut static_rulesets = BTreeMap::new();
    if let Some(ref dnr) = manifest.declarative_net_request {
        for res in &dnr.rule_resources {
            let raw = files.get(&res.path).ok_or_else(|| {
                ExtensionError::InvalidPackage(format!(
                    "manifest references missing DNR ruleset file '{}' (id '{}')",
                    res.path, res.id
                ))
            })?;
            let json_str = std::str::from_utf8(raw).map_err(|e| {
                ExtensionError::InvalidRule(format!(
                    "DNR ruleset '{}' is not valid UTF-8: {e}",
                    res.path
                ))
            })?;
            let rules = DnrEngine::parse_rules_json(json_str)?;
            static_rulesets.insert(res.id.clone(), rules);
        }
    }

    Ok(LoadedExtensionPackage {
        id,
        manifest,
        source,
        files,
        static_rulesets,
    })
}

/// Decodes a standard base64-encoded manifest `"key"` string (ignoring ASCII whitespace).
fn decode_base64_key(input: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return Err(ExtensionError::InvalidManifest(
            "manifest 'key' is not valid base64".into(),
        ));
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return Err(ExtensionError::InvalidManifest(
                        "invalid base64 padding in manifest 'key'".into(),
                    ));
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err(ExtensionError::InvalidManifest(
                        "invalid base64 padding in manifest 'key'".into(),
                    ));
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => {
                        return Err(ExtensionError::InvalidManifest(
                            "invalid base64 character in manifest 'key'".into(),
                        ));
                    }
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}
