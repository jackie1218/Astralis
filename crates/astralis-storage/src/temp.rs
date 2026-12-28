//! Chunked AEAD-encrypted temporary storage with per-file random subkeys and secure wipe on drop.
//!
//! File layout (`.atmp`):
//! - Header (22 bytes): `[magic: "ATMP" (4)][version: 1 (1)][file_id: 16 bytes][flags: 0 (1)]`
//! - 1 or more chunk records (up to 64 KiB plaintext each):
//!   `[chunk_index: u64 LE][is_final: u8 (0|1)][blob_len: u32 LE][aead_blob: blob_len bytes]`
//!
//! Each chunk's AAD binds `(domain, file_id, chunk_index, is_final)`, preventing chunk
//! reordering, duplication, deletion, truncation, extension, or cross-file substitution.
//! Every [`EncryptedTempFile`] generates an ephemeral random 256-bit [`SubKey`] in memory and
//! securely zero-overwrites and unlinks its backing file on [`Drop`].

use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    AEAD_MIN_BLOB_LEN, AeadCipher, SubKey, create_file_restricted, ensure_dir_restricted,
    secure_delete_file,
};
use crate::error::{Result, StorageError};

/// Plaintext chunk size for encrypted temporary files (64 KiB).
pub const TEMP_CHUNK_SIZE: usize = 64 * 1024;

const TEMP_MAGIC: [u8; 4] = *b"ATMP";
const TEMP_VERSION: u8 = 1;
const TEMP_HEADER_LEN: usize = 4 + 1 + 16 + 1;
const CHUNK_RECORD_HEADER_LEN: usize = 8 + 1 + 4;
const TEMP_EXTENSION: &str = "atmp";
const CHUNK_AAD_DOMAIN: &[u8] = b"astralis.temp.chunk.v1";

/// Maximum permitted encrypted chunk blob length (`64 KiB + AEAD overhead`).
const MAX_CHUNK_BLOB_LEN: usize = TEMP_CHUNK_SIZE + AEAD_MIN_BLOB_LEN;

/// Manager for chunked AEAD-encrypted temporary files.
#[derive(Debug, Clone)]
pub struct EncryptedTempStore {
    dir: Option<PathBuf>,
}

impl EncryptedTempStore {
    /// Open (or create with `0700` permissions on Unix) a disk-backed encrypted temp store.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        ensure_dir_restricted(&dir)?;
        Ok(Self { dir: Some(dir) })
    }

    /// Create an ephemeral in-memory encrypted temp store for incognito/private sessions.
    #[must_use]
    pub const fn ephemeral() -> Self {
        Self { dir: None }
    }

    /// Returns the backing directory path if disk-backed, or `None` if ephemeral.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Returns `true` if this store is ephemeral in-memory only.
    #[must_use]
    pub const fn is_ephemeral(&self) -> bool {
        self.dir.is_none()
    }

    /// Create a new [`EncryptedTempFile`] with a fresh random per-file [`SubKey`].
    pub fn create_file(&self) -> Result<EncryptedTempFile> {
        let id = Uuid::new_v4();
        let subkey = SubKey::try_generate()?;
        let cipher = subkey.cipher();

        let header = encode_header(id);
        let empty_aad = chunk_aad(id, 0, true);
        let empty_blob = cipher.encrypt(&empty_aad, &[])?;

        match &self.dir {
            Some(dir) => {
                ensure_dir_restricted(dir)?;
                let path = dir.join(format!("{}.{TEMP_EXTENSION}", id.simple()));
                let mut file = create_file_restricted(&path)?;
                let write_res = (|| -> Result<()> {
                    file.write_all(&header)?;
                    write_chunk_record(&mut file, 0, true, &empty_blob)?;
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    drop(file);
                    let _ = secure_delete_file(&path);
                    return Err(err);
                }

                Ok(EncryptedTempFile {
                    id,
                    cipher,
                    backend: TempFileBackend::Disk {
                        path,
                        file: Some(file),
                    },
                    full_chunks: 0,
                    tail_offset: TEMP_HEADER_LEN as u64,
                    plaintext_len: 0,
                })
            }
            None => {
                let mut buf = Zeroizing::new(Vec::with_capacity(
                    TEMP_HEADER_LEN + CHUNK_RECORD_HEADER_LEN + empty_blob.len(),
                ));
                buf.extend_from_slice(&header);
                write_chunk_record(&mut *buf, 0, true, &empty_blob)?;

                Ok(EncryptedTempFile {
                    id,
                    cipher,
                    backend: TempFileBackend::Ephemeral { buf },
                    full_chunks: 0,
                    tail_offset: TEMP_HEADER_LEN as u64,
                    plaintext_len: 0,
                })
            }
        }
    }

    /// Securely zero-overwrite and delete all temporary files in the backing directory.
    ///
    /// Intended for browser startup crash-recovery and graceful shutdown cleanup.
    /// Returns the number of files securely wiped and removed.
    pub fn purge_all(&self) -> Result<usize> {
        let Some(dir) = &self.dir else {
            return Ok(0);
        };
        if !dir.exists() {
            return Ok(0);
        }

        let mut purged = 0usize;
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if !path.is_file() {
                continue;
            }
            let is_temp = path.extension().and_then(|e| e.to_str()) == Some(TEMP_EXTENSION)
                || path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".astralis.tmp."));
            if is_temp {
                secure_delete_file(&path)?;
                purged += 1;
            }
        }
        Ok(purged)
    }
}

enum TempFileBackend {
    Disk { path: PathBuf, file: Option<File> },
    Ephemeral { buf: Zeroizing<Vec<u8>> },
}

/// A chunked AEAD-encrypted temporary file that securely wipes and unlinks itself on [`Drop`].
pub struct EncryptedTempFile {
    id: Uuid,
    cipher: AeadCipher,
    backend: TempFileBackend,
    /// Number of immutable full 64 KiB (`is_final = false`) chunks written prior to `tail_offset`.
    full_chunks: u64,
    /// Byte offset where the current final chunk (`chunk_index == full_chunks`, `is_final = true`) begins.
    tail_offset: u64,
    /// Total plaintext byte length currently stored.
    plaintext_len: u64,
}

impl EncryptedTempFile {
    /// Unique identifier for this temporary file (bound into every chunk's AAD).
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }

    /// Path to the encrypted backing file on disk, or `None` in ephemeral mode.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.backend {
            TempFileBackend::Disk { path, .. } => Some(path.as_path()),
            TempFileBackend::Ephemeral { .. } => None,
        }
    }

    /// Total plaintext length in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.plaintext_len
    }

    /// Returns `true` if zero plaintext bytes have been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.plaintext_len == 0
    }

    /// Append `data` to the encrypted temporary file using 64 KiB AEAD-authenticated chunks.
    ///
    /// After this call succeeds, the backing file is completely encrypted, finalized with an
    /// authenticated `is_final = true` tail chunk, and synced to disk.
    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        // Decrypt the current final tail chunk (<= 64 KiB) so appending preserves exact 64 KiB
        // chunking without leaving unencrypted plaintext resident in RAM between calls.
        let mut working = self.read_tail_chunk()?;
        self.truncate_to_tail()?;

        let mut remaining = data;
        while working.len() + remaining.len() > TEMP_CHUNK_SIZE {
            let need = TEMP_CHUNK_SIZE - working.len();
            working.extend_from_slice(&remaining[..need]);
            remaining = &remaining[need..];

            let aad = chunk_aad(self.id, self.full_chunks, false);
            let blob = self.cipher.encrypt(&aad, &working)?;
            self.append_chunk_record(self.full_chunks, false, &blob)?;

            self.full_chunks = self
                .full_chunks
                .checked_add(1)
                .ok_or_else(|| StorageError::InvalidFormat("chunk index overflow".to_string()))?;
            working.clear();
        }

        working.extend_from_slice(remaining);
        let new_tail_offset = self.current_storage_len()?;
        let final_aad = chunk_aad(self.id, self.full_chunks, true);
        let final_blob = self.cipher.encrypt(&final_aad, &working)?;
        self.append_chunk_record(self.full_chunks, true, &final_blob)?;
        self.sync_backend()?;

        self.tail_offset = new_tail_offset;
        self.plaintext_len = self
            .plaintext_len
            .checked_add(data.len() as u64)
            .ok_or_else(|| StorageError::InvalidFormat("temp file length overflow".to_string()))?;
        Ok(())
    }

    /// Authenticate and decrypt the entire temporary file, verifying header, chunk ordering,
    /// `is_final` flag, and absence of truncation or trailing bytes.
    pub fn read_all(&self) -> Result<Vec<u8>> {
        let plaintext = self.read_all_zeroizing()?;
        Ok(plaintext.to_vec())
    }

    /// Same as [`EncryptedTempFile::read_all`], returning the plaintext wrapped in [`Zeroizing`].
    pub fn read_all_zeroizing(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.backend {
            TempFileBackend::Disk { path, .. } => {
                // Open a fresh read handle so `&self` does not mutate the writer's cursor.
                let mut reader = File::open(path)?;
                let total_len = reader.metadata()?.len();
                decrypt_stream(&mut reader, total_len, self.id, &self.cipher)
            }
            TempFileBackend::Ephemeral { buf } => {
                let total_len = buf.len() as u64;
                let mut cursor = Cursor::new(buf.as_slice());
                decrypt_stream(&mut cursor, total_len, self.id, &self.cipher)
            }
        }
    }

    fn read_tail_chunk(&self) -> Result<Zeroizing<Vec<u8>>> {
        let read_tail = |reader: &mut dyn Read| -> Result<Zeroizing<Vec<u8>>> {
            let (chunk_index, is_final, blob) = read_chunk_record(reader)?;
            if chunk_index != self.full_chunks || !is_final {
                return Err(StorageError::InvalidFormat(
                    "corrupted or tampered tail chunk header".to_string(),
                ));
            }
            let aad = chunk_aad(self.id, chunk_index, true);
            self.cipher.decrypt(&aad, &blob)
        };

        match &self.backend {
            TempFileBackend::Disk { path, .. } => {
                let mut reader = File::open(path)?;
                reader.seek(SeekFrom::Start(self.tail_offset))?;
                read_tail(&mut reader)
            }
            TempFileBackend::Ephemeral { buf } => {
                let offset = usize::try_from(self.tail_offset).map_err(|_| {
                    StorageError::InvalidFormat("invalid ephemeral tail offset".to_string())
                })?;
                if offset > buf.len() {
                    return Err(StorageError::InvalidFormat(
                        "ephemeral buffer shorter than tail offset".to_string(),
                    ));
                }
                let mut cursor = Cursor::new(&buf[offset..]);
                read_tail(&mut cursor)
            }
        }
    }

    fn truncate_to_tail(&mut self) -> Result<()> {
        match &mut self.backend {
            TempFileBackend::Disk { file, .. } => {
                let f = file.as_mut().ok_or_else(|| {
                    StorageError::InvalidFormat("temp file handle closed".to_string())
                })?;
                f.set_len(self.tail_offset)?;
                f.seek(SeekFrom::Start(self.tail_offset))?;
                Ok(())
            }
            TempFileBackend::Ephemeral { buf } => {
                let offset = usize::try_from(self.tail_offset).map_err(|_| {
                    StorageError::InvalidFormat("invalid ephemeral tail offset".to_string())
                })?;
                buf.truncate(offset);
                Ok(())
            }
        }
    }

    fn append_chunk_record(&mut self, chunk_index: u64, is_final: bool, blob: &[u8]) -> Result<()> {
        match &mut self.backend {
            TempFileBackend::Disk { file, .. } => {
                let f = file.as_mut().ok_or_else(|| {
                    StorageError::InvalidFormat("temp file handle closed".to_string())
                })?;
                f.seek(SeekFrom::End(0))?;
                write_chunk_record(f, chunk_index, is_final, blob)
            }
            TempFileBackend::Ephemeral { buf } => {
                write_chunk_record(&mut **buf, chunk_index, is_final, blob)
            }
        }
    }

    fn current_storage_len(&mut self) -> Result<u64> {
        match &mut self.backend {
            TempFileBackend::Disk { file, .. } => {
                let f = file.as_mut().ok_or_else(|| {
                    StorageError::InvalidFormat("temp file handle closed".to_string())
                })?;
                Ok(f.seek(SeekFrom::End(0))?)
            }
            TempFileBackend::Ephemeral { buf } => Ok(buf.len() as u64),
        }
    }

    fn sync_backend(&mut self) -> Result<()> {
        if let TempFileBackend::Disk { file: Some(f), .. } = &mut self.backend {
            f.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for EncryptedTempFile {
    fn drop(&mut self) {
        if let TempFileBackend::Disk { path, file } = &mut self.backend {
            // Release open handle first, then securely overwrite with zeros, sync, and unlink.
            drop(file.take());
            let _ = secure_delete_file(path);
        }
    }
}

fn encode_header(id: Uuid) -> [u8; TEMP_HEADER_LEN] {
    let mut header = [0u8; TEMP_HEADER_LEN];
    header[0..4].copy_from_slice(&TEMP_MAGIC);
    header[4] = TEMP_VERSION;
    header[5..21].copy_from_slice(id.as_bytes());
    header[21] = 0; // reserved flags
    header
}

fn chunk_aad(file_id: Uuid, chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + 16 + 8 + 1);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(file_id.as_bytes());
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

fn write_chunk_record(
    writer: &mut impl Write,
    chunk_index: u64,
    is_final: bool,
    blob: &[u8],
) -> Result<()> {
    let blob_len = u32::try_from(blob.len())
        .map_err(|_| StorageError::InvalidFormat("encrypted chunk exceeds u32 length".to_string()))?;
    writer.write_all(&chunk_index.to_le_bytes())?;
    writer.write_all(&[u8::from(is_final)])?;
    writer.write_all(&blob_len.to_le_bytes())?;
    writer.write_all(blob)?;
    Ok(())
}

fn read_chunk_record(reader: &mut dyn Read) -> Result<(u64, bool, Vec<u8>)> {
    let mut hdr = [0u8; CHUNK_RECORD_HEADER_LEN];
    reader.read_exact(&mut hdr).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            StorageError::InvalidFormat("truncated chunk record header".to_string())
        } else {
            StorageError::Io(e)
        }
    })?;

    let chunk_index = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let is_final = match hdr[8] {
        0 => false,
        1 => true,
        other => {
            return Err(StorageError::InvalidFormat(format!(
                "invalid is_final flag in chunk header: {other}"
            )));
        }
    };
    let blob_len = u32::from_le_bytes(hdr[9..13].try_into().unwrap()) as usize;
    if !(AEAD_MIN_BLOB_LEN..=MAX_CHUNK_BLOB_LEN).contains(&blob_len) {
        return Err(StorageError::InvalidFormat(format!(
            "invalid encrypted chunk length: {blob_len}"
        )));
    }

    let mut blob = vec![0u8; blob_len];
    reader.read_exact(&mut blob).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            StorageError::InvalidFormat("truncated encrypted chunk body".to_string())
        } else {
            StorageError::Io(e)
        }
    })?;
    Ok((chunk_index, is_final, blob))
}

fn decrypt_stream<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
    expected_id: Uuid,
    cipher: &AeadCipher,
) -> Result<Zeroizing<Vec<u8>>> {
    if total_len < TEMP_HEADER_LEN as u64 {
        return Err(StorageError::InvalidFormat(
            "encrypted temp file shorter than header".to_string(),
        ));
    }

    let mut header = [0u8; TEMP_HEADER_LEN];
    reader.read_exact(&mut header)?;
    if header[0..4] != TEMP_MAGIC {
        return Err(StorageError::InvalidFormat(
            "invalid encrypted temp file magic".to_string(),
        ));
    }
    if header[4] != TEMP_VERSION {
        return Err(StorageError::InvalidFormat(format!(
            "unsupported encrypted temp file version: {}",
            header[4]
        )));
    }
    let file_id = Uuid::from_slice(&header[5..21])
        .map_err(|e| StorageError::InvalidFormat(format!("invalid file_id in header: {e}")))?;
    if file_id != expected_id {
        return Err(StorageError::InvalidFormat(
            "temp file_id mismatch (possible file swap)".to_string(),
        ));
    }
    if header[21] != 0 {
        return Err(StorageError::InvalidFormat(format!(
            "unsupported temp file header flags: {}",
            header[21]
        )));
    }

    let mut output = Zeroizing::new(Vec::new());
    let mut expected_index = 0u64;
    let mut saw_final = false;

    loop {
        let pos = reader.stream_position()?;
        if pos == total_len {
            break;
        }

        let (chunk_index, is_final, blob) = read_chunk_record(reader)?;
        if chunk_index != expected_index {
            return Err(StorageError::InvalidFormat(format!(
                "chunk reordering or gap detected: expected index {expected_index}, got {chunk_index}"
            )));
        }

        let aad = chunk_aad(file_id, chunk_index, is_final);
        let chunk_plain = cipher.decrypt(&aad, &blob)?;
        if chunk_plain.len() > TEMP_CHUNK_SIZE {
            return Err(StorageError::InvalidFormat(format!(
                "decrypted chunk exceeds maximum size ({} > {TEMP_CHUNK_SIZE})",
                chunk_plain.len()
            )));
        }
        output.extend_from_slice(&chunk_plain);

        expected_index = expected_index
            .checked_add(1)
            .ok_or_else(|| StorageError::InvalidFormat("chunk index overflow".to_string()))?;

        if is_final {
            let end_pos = reader.stream_position()?;
            if end_pos != total_len {
                return Err(StorageError::InvalidFormat(format!(
                    "unexpected trailing data after final chunk ({} extra bytes)",
                    total_len - end_pos
                )));
            }
            saw_final = true;
            break;
        }
    }

    if !saw_final {
        return Err(StorageError::InvalidFormat(
            "truncated encrypted temp file: missing final chunk".to_string(),
        ));
    }

    Ok(output)
}

impl std::fmt::Debug for EncryptedTempFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedTempFile")
            .field("id", &self.id)
            .field("path", &self.path())
            .field("plaintext_len", &self.plaintext_len)
            .field("full_chunks", &self.full_chunks)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn temp_file_empty_single_and_multichunk_roundtrip() {
        let dir = tempdir().unwrap();
        let store = EncryptedTempStore::open(dir.path()).unwrap();
        assert!(!store.is_ephemeral());
        assert_eq!(store.dir(), Some(dir.path()));

        // 1. Empty file
        let empty = store.create_file().unwrap();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(empty.read_all().unwrap().is_empty());

        // 2. Multi-chunk (> 3 chunks = 200 KiB)
        let mut large = store.create_file().unwrap();
        let payload: Vec<u8> = (0..(200 * 1024 + 77)).map(|i| (i % 251) as u8).collect();
        large.write_all(&payload).unwrap();
        assert_eq!(large.len(), payload.len() as u64);
        assert_eq!(large.read_all().unwrap(), payload);

        // Verify disk file has 0600 perms and does not contain plaintext
        let disk_path = large.path().unwrap();
        let raw = fs::read(disk_path).unwrap();
        assert!(!raw.windows(32).any(|w| w == &payload[..32]));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(disk_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. Exact 64 KiB boundary + incremental streaming appends across chunk boundaries
        let mut streamed = store.create_file().unwrap();
        let mut expected = Vec::new();
        for step in 0..80u8 {
            let chunk = vec![step; 2000];
            streamed.write_all(&chunk).unwrap();
            expected.extend_from_slice(&chunk);
            assert_eq!(streamed.len(), expected.len() as u64);
        }
        assert_eq!(streamed.read_all().unwrap(), expected);

        // Exact 128 KiB (2 full chunks)
        let mut exact = store.create_file().unwrap();
        let exact_data = vec![0x7Au8; TEMP_CHUNK_SIZE * 2];
        exact.write_all(&exact_data).unwrap();
        assert_eq!(exact.read_all().unwrap(), exact_data);
    }

    /// Helper to parse raw chunk record byte ranges `(start, end)` from an encrypted `.atmp` file.
    fn parse_chunk_ranges(raw: &[u8]) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let mut pos = TEMP_HEADER_LEN;
        while pos < raw.len() {
            let blob_len = u32::from_le_bytes(raw[pos + 9..pos + 13].try_into().unwrap()) as usize;
            let end = pos + CHUNK_RECORD_HEADER_LEN + blob_len;
            ranges.push((pos, end));
            pos = end;
        }
        ranges
    }

    #[test]
    fn temp_file_detects_chunk_tamper_reordering_truncation_and_extension() {
        let dir = tempdir().unwrap();
        let store = EncryptedTempStore::open(dir.path()).unwrap();
        let mut file = store.create_file().unwrap();

        // Write 3 chunks (64 KiB + 64 KiB + 10 KiB)
        let data: Vec<u8> = (0..(TEMP_CHUNK_SIZE * 2 + 10_000))
            .map(|i| ((i * 7) % 256) as u8)
            .collect();
        file.write_all(&data).unwrap();

        let path = file.path().unwrap().to_path_buf();
        let original = fs::read(&path).unwrap();
        let chunks = parse_chunk_ranges(&original);
        assert_eq!(chunks.len(), 3);

        // 1. Bit flip inside chunk 1 ciphertext
        let mut bitflip = original.clone();
        bitflip[chunks[1].0 + CHUNK_RECORD_HEADER_LEN + 10] ^= 0x01;
        fs::write(&path, &bitflip).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::Crypto(_))));

        // 2. Chunk reordering verbatim (swap chunk 0 and chunk 1)
        let mut reordered = Vec::new();
        reordered.extend_from_slice(&original[..TEMP_HEADER_LEN]);
        reordered.extend_from_slice(&original[chunks[1].0..chunks[1].1]);
        reordered.extend_from_slice(&original[chunks[0].0..chunks[0].1]);
        reordered.extend_from_slice(&original[chunks[2].0..chunks[2].1]);
        fs::write(&path, &reordered).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::InvalidFormat(_))));

        // 3. Chunk reordering with forged sequential chunk_index headers -> caught by AAD!
        let mut forged_order = reordered;
        let c0_start = TEMP_HEADER_LEN;
        let c1_start = c0_start + (chunks[1].1 - chunks[1].0);
        forged_order[c0_start..c0_start + 8].copy_from_slice(&0u64.to_le_bytes());
        forged_order[c1_start..c1_start + 8].copy_from_slice(&1u64.to_le_bytes());
        fs::write(&path, &forged_order).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::Crypto(_))));

        // 4. Truncation (drop chunk 2, leaving chunk 1 with is_final = 0)
        let truncated = original[..chunks[2].0].to_vec();
        fs::write(&path, &truncated).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::InvalidFormat(_))));

        // 5. Truncation + forging chunk 1's is_final byte from 0 -> 1 -> caught by AAD!
        let mut forged_trunc = truncated;
        forged_trunc[chunks[1].0 + 8] = 1;
        fs::write(&path, &forged_trunc).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::Crypto(_))));

        // 6. Extension (append garbage after final chunk)
        let mut extended = original.clone();
        extended.extend_from_slice(b"extra");
        fs::write(&path, &extended).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::InvalidFormat(_))));

        // 7. Header file_id tampering
        let mut bad_id = original.clone();
        bad_id[6] ^= 0xFF;
        fs::write(&path, &bad_id).unwrap();
        assert!(matches!(file.read_all(), Err(StorageError::InvalidFormat(_))));

        // Restore valid file -> reads back cleanly
        fs::write(&path, &original).unwrap();
        assert_eq!(file.read_all().unwrap(), data);
    }

    #[test]
    fn temp_file_zero_overwrites_and_unlinks_on_drop() {
        let dir = tempdir().unwrap();
        let store = EncryptedTempStore::open(dir.path()).unwrap();

        let file_path: PathBuf;
        let encrypted_len: usize;
        #[cfg(unix)]
        let witness_path = dir.path().join("witness_hardlink");

        {
            let mut file = store.create_file().unwrap();
            file.write_all(b"sensitive upload buffer that must be wiped on drop")
                .unwrap();
            file_path = file.path().unwrap().to_path_buf();
            assert!(file_path.exists());
            encrypted_len = fs::read(&file_path).unwrap().len();
            assert!(encrypted_len > 0);

            #[cfg(unix)]
            fs::hard_link(&file_path, &witness_path).unwrap();
        }

        // After Drop: original path is unlinked
        assert!(!file_path.exists());

        // On Unix: hardlink witness to the exact same inode proves every byte was zero-overwritten
        #[cfg(unix)]
        {
            let after_wipe = fs::read(&witness_path).unwrap();
            assert_eq!(after_wipe.len(), encrypted_len);
            assert!(
                after_wipe.iter().all(|&b| b == 0),
                "expected all bytes of temp inode to be zero-overwritten before unlink"
            );
        }
    }

    #[test]
    fn temp_store_purge_all_cleans_leftover_files() {
        let dir = tempdir().unwrap();
        let store = EncryptedTempStore::open(dir.path()).unwrap();

        // Simulate crashed/leaked temp files left on disk
        let stale1 = dir.path().join("deadbeef.atmp");
        let stale2 = dir.path().join("cafebabe.atmp");
        let unrelated = dir.path().join("keep.txt");
        fs::write(&stale1, b"leaked encrypted bytes 1").unwrap();
        fs::write(&stale2, b"leaked encrypted bytes 2").unwrap();
        fs::write(&unrelated, b"unrelated file").unwrap();

        let purged = store.purge_all().unwrap();
        assert_eq!(purged, 2);
        assert!(!stale1.exists());
        assert!(!stale2.exists());
        assert!(unrelated.exists());
    }

    #[test]
    fn temp_store_ephemeral_incognito_mode() {
        let store = EncryptedTempStore::ephemeral();
        assert!(store.is_ephemeral());
        assert_eq!(store.dir(), None);
        assert_eq!(store.purge_all().unwrap(), 0);

        let mut file = store.create_file().unwrap();
        assert_eq!(file.path(), None);

        let data = vec![0x42u8; TEMP_CHUNK_SIZE + 512];
        file.write_all(&data).unwrap();
        assert_eq!(file.len(), data.len() as u64);
        assert_eq!(file.read_all().unwrap(), data);
    }
}
