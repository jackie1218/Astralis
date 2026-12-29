//! Pure-Rust RFC 5280 X.509 DER certificate parser and TLS connection metadata.
//!
//! Designed for zero-panic parsing of untrusted peer certificate chains captured
//! during TLS handshakes (via Servo's `rustls` connector or fallback inspection),
//! using only workspace-bundled cryptographic and time primitives.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

// ASN.1 DER universal tag bytes.
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_TELETEX_STRING: u8 = 0x14;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_UNIVERSAL_STRING: u8 = 0x1C;
const TAG_BMP_STRING: u8 = 0x1E;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

// Context-specific tags used in TBSCertificate and GeneralName.
const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
const TAG_CTX_CONSTRUCTED_3: u8 = 0xA3;
const TAG_CTX_PRIMITIVE_1: u8 = 0x81;
const TAG_CTX_PRIMITIVE_2: u8 = 0x82;
const TAG_CTX_CONSTRUCTED_1: u8 = 0xA1;
const TAG_CTX_CONSTRUCTED_2: u8 = 0xA2;
const TAG_CTX_PRIMITIVE_6: u8 = 0x86;
const TAG_CTX_PRIMITIVE_7: u8 = 0x87;

/// Parsed X.509 Distinguished Name (`Subject` or `Issuer`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertDistinguishedName {
    /// Common Name (`CN`, OID `2.5.4.3`).
    pub common_name: Option<String>,
    /// Organization (`O`, OID `2.5.4.10`).
    pub organization: Option<String>,
    /// Organizational Unit (`OU`, OID `2.5.4.11`).
    pub organizational_unit: Option<String>,
    /// Country (`C`, OID `2.5.4.6`).
    pub country: Option<String>,
    /// Locality (`L`, OID `2.5.4.7`).
    pub locality: Option<String>,
    /// State or Province (`ST`, OID `2.5.4.8`).
    pub state: Option<String>,
    /// Full comma-separated Distinguished Name string (e.g. `"CN=example.com, O=Example Inc., C=US"`).
    pub full_dn: String,
}

/// Parsed metadata for a single X.509 certificate in a TLS peer chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCertificate {
    /// X.509 version number (`1`, `2`, or `3`).
    pub version: u8,
    /// Uppercase colon-separated hexadecimal serial number.
    pub serial_hex: String,
    /// Human-readable signature algorithm name (or dotted OID if unknown).
    pub signature_algorithm: String,
    /// Certificate subject Distinguished Name.
    pub subject: CertDistinguishedName,
    /// Certificate issuer Distinguished Name.
    pub issuer: CertDistinguishedName,
    /// Subject Alternative Names formatted with type prefixes (`"DNS:..."`, `"IP:..."`, `"URI:..."`, `"Email:..."`).
    pub sans: Vec<String>,
    /// Start of validity period in UTC (`"YYYY-MM-DD HH:MM:SS UTC"`).
    pub not_before: String,
    /// End of validity period in UTC (`"YYYY-MM-DD HH:MM:SS UTC"`).
    pub not_after: String,
    /// Whether the current UTC time is past `not_after`.
    pub is_expired: bool,
    /// Whether the current UTC time is before `not_before`.
    pub not_yet_valid: bool,
    /// Human-readable public key algorithm (e.g. `"RSA"`, `"ECDSA (P-256)"`, `"Ed25519"`).
    pub public_key_algorithm: String,
    /// Public key bit length when determinable (e.g. `2048` for RSA, `256` for P-256/Ed25519).
    pub public_key_bits: Option<u32>,
    /// Whether the Basic Constraints extension asserts `cA = TRUE`.
    pub is_ca: bool,
    /// Key Usage flags from extension `2.5.29.15`.
    pub key_usage: Vec<String>,
    /// Extended Key Usage purposes from extension `2.5.29.37`.
    pub ext_key_usage: Vec<String>,
    /// Whether the certificate embeds a Certificate Transparency SCT list (`1.3.6.1.4.1.11129.2.4.2`).
    pub has_embedded_sct: bool,
    /// Uppercase colon-separated SHA-256 fingerprint of the raw DER certificate.
    pub sha256_fingerprint: String,
    /// Uppercase colon-separated SHA-1 fingerprint of the raw DER certificate.
    pub sha1_fingerprint: String,
    /// Original DER-encoded certificate bytes.
    pub raw_der: Vec<u8>,
}

impl ParsedCertificate {
    /// Encodes the certificate in standard RFC 7468 PEM format with 64-character base64 lines.
    pub fn to_pem(&self) -> String {
        let encoded = BASE64_STANDARD.encode(&self.raw_der);
        let mut pem = String::with_capacity(encoded.len() + encoded.len() / 64 + 64);
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    /// Returns a concise human-readable display label for certificate chain UIs.
    ///
    /// Falls back through Subject CN -> Subject O -> first SAN (without type prefix) ->
    /// full Subject DN -> `"Unknown Certificate"`.
    pub fn display_name(&self) -> String {
        if let Some(cn) = self.subject.common_name.as_deref()
            && !cn.is_empty()
        {
            return cn.to_string();
        }
        if let Some(org) = self.subject.organization.as_deref()
            && !org.is_empty()
        {
            return org.to_string();
        }
        if let Some(first_san) = self.sans.first() {
            let trimmed = first_san
                .strip_prefix("DNS:")
                .or_else(|| first_san.strip_prefix("IP:"))
                .or_else(|| first_san.strip_prefix("URI:"))
                .or_else(|| first_san.strip_prefix("Email:"))
                .unwrap_or(first_san);
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if !self.subject.full_dn.is_empty() {
            return self.subject.full_dn.clone();
        }
        "Unknown Certificate".to_string()
    }
}

/// Complete TLS connection summary and parsed certificate chain for a loaded origin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConnectionInfo {
    /// Negotiated TLS protocol version (e.g. `"TLS 1.3"`).
    pub protocol_version: Option<String>,
    /// Negotiated cipher suite identifier (e.g. `"TLS13_AES_128_GCM_SHA256"`).
    pub cipher_suite: Option<String>,
    /// Negotiated key exchange group (e.g. `"X25519"`).
    pub kea_group: Option<String>,
    /// Negotiated ALPN protocol (e.g. `"h2"`, `"http/1.1"`).
    pub alpn: Option<String>,
    /// Whether HTTP Strict Transport Security (HSTS) is active for the host.
    pub hsts: bool,
    /// Whether Encrypted Client Hello (ECH) was accepted.
    pub used_ech: bool,
    /// Whether the TLS connection and certificate chain were verified as secure.
    pub verified: bool,
    /// Parsed certificate chain, ordered leaf-first.
    pub chain: Vec<ParsedCertificate>,
}

impl TlsConnectionInfo {
    /// Returns the leaf (end-entity) certificate, if present.
    pub fn leaf(&self) -> Option<&ParsedCertificate> {
        self.chain.first()
    }
}

/// Parses a single DER-encoded X.509 certificate into [`ParsedCertificate`].
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedCertificate, String> {
    parse_x509_der_at(der, OffsetDateTime::now_utc())
}

/// Parses a leaf-first sequence of DER-encoded X.509 certificates, skipping any malformed entries.
pub fn parse_x509_chain(chain_der: &[Vec<u8>]) -> Vec<ParsedCertificate> {
    let now = OffsetDateTime::now_utc();
    chain_der
        .iter()
        .filter_map(|der| parse_x509_der_at(der, now).ok())
        .collect()
}

fn parse_x509_der_at(der: &[u8], now: OffsetDateTime) -> Result<ParsedCertificate, String> {
    if der.is_empty() {
        return Err("empty DER certificate".to_string());
    }

    let mut top = DerReader::new(der);
    let cert_seq = top.read_expected(TAG_SEQUENCE, "Certificate")?;
    let mut cert_reader = DerReader::new(cert_seq.value);

    let tbs_seq = cert_reader.read_expected(TAG_SEQUENCE, "TBSCertificate")?;
    let outer_sig_alg_seq = cert_reader.read_expected(TAG_SEQUENCE, "signatureAlgorithm")?;
    // Verify signatureValue BIT STRING is structurally present.
    let _sig_val = cert_reader.read_expected(TAG_BIT_STRING, "signatureValue")?;

    let mut tbs = DerReader::new(tbs_seq.value);

    // 1. Optional version [0] EXPLICIT INTEGER DEFAULT v1 (0 => v1, 1 => v2, 2 => v3).
    let version = if tbs.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
        let ver_ctx = tbs.read_element()?;
        let mut ver_reader = DerReader::new(ver_ctx.value);
        let ver_int = ver_reader.read_expected(TAG_INTEGER, "version")?;
        if ver_int.value.len() != 1 {
            return Err("invalid X.509 version integer".to_string());
        }
        ver_int.value[0]
            .checked_add(1)
            .ok_or_else(|| "X.509 version overflow".to_string())?
    } else {
        1
    };

    // 2. serialNumber INTEGER.
    let serial_elem = tbs.read_expected(TAG_INTEGER, "serialNumber")?;
    let serial_bytes = strip_single_leading_zero(serial_elem.value);
    let serial_hex = format_colon_hex(serial_bytes);

    // 3. signature AlgorithmIdentifier.
    let tbs_sig_alg_seq = tbs.read_expected(TAG_SEQUENCE, "tbs.signature")?;
    let signature_algorithm = parse_algorithm_oid(tbs_sig_alg_seq.value)
        .or_else(|_| parse_algorithm_oid(outer_sig_alg_seq.value))
        .map(|oid| signature_algorithm_name(&oid))?;

    // 4. issuer Name.
    let issuer_seq = tbs.read_expected(TAG_SEQUENCE, "issuer")?;
    let issuer = parse_distinguished_name(issuer_seq.value)?;

    // 5. validity Validity.
    let validity_seq = tbs.read_expected(TAG_SEQUENCE, "validity")?;
    let (not_before_dt, not_after_dt) = parse_validity(validity_seq.value)?;
    let not_before = format_utc_datetime(not_before_dt);
    let not_after = format_utc_datetime(not_after_dt);
    let is_expired = now > not_after_dt;
    let not_yet_valid = now < not_before_dt;

    // 6. subject Name.
    let subject_seq = tbs.read_expected(TAG_SEQUENCE, "subject")?;
    let subject = parse_distinguished_name(subject_seq.value)?;

    // 7. subjectPublicKeyInfo SubjectPublicKeyInfo.
    let spki_seq = tbs.read_expected(TAG_SEQUENCE, "subjectPublicKeyInfo")?;
    let (public_key_algorithm, public_key_bits) = parse_spki(spki_seq.value)?;

    // 8. Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    let mut sans = Vec::new();
    let mut is_ca = false;
    let mut key_usage = Vec::new();
    let mut ext_key_usage = Vec::new();
    let mut has_embedded_sct = false;

    while !tbs.is_empty() {
        let elem = tbs.read_element()?;
        match elem.tag {
            TAG_CTX_PRIMITIVE_1
            | TAG_CTX_CONSTRUCTED_1
            | TAG_CTX_PRIMITIVE_2
            | TAG_CTX_CONSTRUCTED_2 => {
                // Skip issuerUniqueID / subjectUniqueID.
            }
            TAG_CTX_CONSTRUCTED_3 => {
                parse_extensions(
                    elem.value,
                    &mut sans,
                    &mut is_ca,
                    &mut key_usage,
                    &mut ext_key_usage,
                    &mut has_embedded_sct,
                )?;
            }
            _ => {
                // Ignore unknown trailing optional fields gracefully.
            }
        }
    }

    let sha256_digest = Sha256::digest(der);
    let sha1_digest = Sha1::digest(der);

    Ok(ParsedCertificate {
        version,
        serial_hex,
        signature_algorithm,
        subject,
        issuer,
        sans,
        not_before,
        not_after,
        is_expired,
        not_yet_valid,
        public_key_algorithm,
        public_key_bits,
        is_ca,
        key_usage,
        ext_key_usage,
        has_embedded_sct,
        sha256_fingerprint: format_colon_hex(&sha256_digest),
        sha1_fingerprint: format_colon_hex(&sha1_digest),
        raw_der: der.to_vec(),
    })
}

/// Minimal bounds-checked ASN.1 DER element slice.
#[derive(Clone, Copy, Debug)]
struct DerElement<'a> {
    tag: u8,
    value: &'a [u8],
}

/// Cursor over a DER-encoded byte slice with strict bounds checking.
#[derive(Clone, Copy, Debug)]
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "unexpected end of DER input".to_string())?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_element(&mut self) -> Result<DerElement<'a>, String> {
        let tag = self.read_byte()?;

        // Support high-tag-number form so skipping unknown tags does not desynchronize.
        if (tag & 0x1F) == 0x1F {
            let mut count = 0usize;
            loop {
                let next = self.read_byte()?;
                count += 1;
                if count > 4 {
                    return Err("DER high-tag-number exceeds limit".to_string());
                }
                if (next & 0x80) == 0 {
                    break;
                }
            }
        }

        let len_byte = self.read_byte()?;
        let length = if (len_byte & 0x80) == 0 {
            len_byte as usize
        } else {
            let num_bytes = (len_byte & 0x7F) as usize;
            if num_bytes == 0 {
                return Err("indefinite DER length is not supported".to_string());
            }
            if num_bytes > 4 {
                return Err("DER length field too large".to_string());
            }
            let mut len: usize = 0;
            for _ in 0..num_bytes {
                let b = self.read_byte()? as usize;
                len = (len << 8) | b;
            }
            len
        };

        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| "DER length overflow".to_string())?;
        if end > self.data.len() {
            return Err("DER element truncated".to_string());
        }
        let value = &self.data[self.pos..end];
        self.pos = end;

        Ok(DerElement { tag, value })
    }

    fn read_expected(&mut self, expected_tag: u8, field: &str) -> Result<DerElement<'a>, String> {
        let elem = self.read_element()?;
        if elem.tag != expected_tag {
            return Err(format!(
                "expected tag 0x{expected_tag:02X} for {field}, got 0x{:02X}",
                elem.tag
            ));
        }
        Ok(elem)
    }
}

fn format_colon_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let upper = hex::encode_upper(bytes);
    let mut out = String::with_capacity(upper.len() + bytes.len().saturating_sub(1));
    for (i, pair) in upper.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(pair[0] as char);
        out.push(pair[1] as char);
    }
    out
}

fn strip_single_leading_zero(bytes: &[u8]) -> &[u8] {
    if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    }
}

fn decode_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty OID".to_string());
    }

    let mut idx = 0usize;
    let first_val = read_oid_subidentifier(bytes, &mut idx)?;
    let (arc0, arc1) = if first_val < 40 {
        (0u64, first_val)
    } else if first_val < 80 {
        (1u64, first_val - 40)
    } else {
        (2u64, first_val - 80)
    };

    let mut out = String::new();
    let _ = write!(out, "{arc0}.{arc1}");
    while idx < bytes.len() {
        let arc = read_oid_subidentifier(bytes, &mut idx)?;
        let _ = write!(out, ".{arc}");
    }
    Ok(out)
}

fn read_oid_subidentifier(bytes: &[u8], idx: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut saw_byte = false;
    while *idx < bytes.len() {
        let b = bytes[*idx];
        *idx += 1;
        saw_byte = true;
        value = value
            .checked_shl(7)
            .ok_or_else(|| "OID subidentifier overflow".to_string())?
            | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(value);
        }
    }
    if !saw_byte {
        Err("unexpected end of OID".to_string())
    } else {
        Err("truncated OID subidentifier".to_string())
    }
}

fn parse_algorithm_oid(alg_seq_bytes: &[u8]) -> Result<String, String> {
    let mut reader = DerReader::new(alg_seq_bytes);
    let oid_elem = reader.read_expected(TAG_OID, "AlgorithmIdentifier.algorithm")?;
    decode_oid(oid_elem.value)
}

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA".to_string(),
        "1.2.840.10045.4.1" => "ECDSA with SHA-1".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        "1.2.840.10040.4.3" => "DSA with SHA-1".to_string(),
        "2.16.840.1.101.3.4.3.2" => "DSA with SHA-256".to_string(),
        other => other.to_string(),
    }
}

fn decode_asn1_string(elem: DerElement<'_>) -> String {
    match elem.tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING => {
            String::from_utf8_lossy(elem.value).into_owned()
        }
        TAG_TELETEX_STRING => elem.value.iter().map(|&b| b as char).collect(),
        TAG_BMP_STRING => {
            let units: Vec<u16> = elem
                .value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        TAG_UNIVERSAL_STRING => elem
            .value
            .as_chunks::<4>()
            .0
            .iter()
            .filter_map(|c| char::from_u32(u32::from_be_bytes(*c)))
            .collect(),
        _ => String::from_utf8_lossy(elem.value).into_owned(),
    }
}

fn parse_distinguished_name(name_seq_bytes: &[u8]) -> Result<CertDistinguishedName, String> {
    let mut dn = CertDistinguishedName::default();
    let mut parts = Vec::new();
    let mut rdns = DerReader::new(name_seq_bytes);

    while !rdns.is_empty() {
        let rdn_set = rdns.read_expected(TAG_SET, "RelativeDistinguishedName")?;
        let mut atvs = DerReader::new(rdn_set.value);
        while !atvs.is_empty() {
            let atv_seq = atvs.read_expected(TAG_SEQUENCE, "AttributeTypeAndValue")?;
            let mut pair = DerReader::new(atv_seq.value);
            let oid_elem = pair.read_expected(TAG_OID, "AttributeType")?;
            let val_elem = pair.read_element()?;
            let oid = decode_oid(oid_elem.value)?;
            let val = decode_asn1_string(val_elem);

            let label = match oid.as_str() {
                "2.5.4.3" => {
                    if dn.common_name.is_none() {
                        dn.common_name = Some(val.clone());
                    }
                    "CN"
                }
                "2.5.4.10" => {
                    if dn.organization.is_none() {
                        dn.organization = Some(val.clone());
                    }
                    "O"
                }
                "2.5.4.11" => {
                    if dn.organizational_unit.is_none() {
                        dn.organizational_unit = Some(val.clone());
                    }
                    "OU"
                }
                "2.5.4.6" => {
                    if dn.country.is_none() {
                        dn.country = Some(val.clone());
                    }
                    "C"
                }
                "2.5.4.7" => {
                    if dn.locality.is_none() {
                        dn.locality = Some(val.clone());
                    }
                    "L"
                }
                "2.5.4.8" => {
                    if dn.state.is_none() {
                        dn.state = Some(val.clone());
                    }
                    "ST"
                }
                "2.5.4.5" => "serialNumber",
                "2.5.4.9" => "STREET",
                "1.2.840.113549.1.9.1" => "emailAddress",
                "0.9.2342.19200300.100.1.25" => "DC",
                _ => oid.as_str(),
            };
            parts.push(format!("{label}={val}"));
        }
    }

    dn.full_dn = parts.join(", ");
    Ok(dn)
}

fn parse_validity(validity_bytes: &[u8]) -> Result<(OffsetDateTime, OffsetDateTime), String> {
    let mut reader = DerReader::new(validity_bytes);
    let not_before_elem = reader.read_element()?;
    let not_after_elem = reader.read_element()?;
    let not_before = parse_asn1_time(not_before_elem)?;
    let not_after = parse_asn1_time(not_after_elem)?;
    Ok((not_before, not_after))
}

fn parse_asn1_time(elem: DerElement<'_>) -> Result<OffsetDateTime, String> {
    let text = std::str::from_utf8(elem.value)
        .map_err(|_| "invalid UTF-8 in ASN.1 time".to_string())?;
    match elem.tag {
        TAG_UTC_TIME => parse_utc_time(text),
        TAG_GENERALIZED_TIME => parse_generalized_time(text),
        other => Err(format!("unexpected ASN.1 time tag 0x{other:02X}")),
    }
}

fn parse_digits_i32(s: &str) -> Result<i32, String> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("non-digit ASN.1 time field '{s}'"));
    }
    s.parse::<i32>()
        .map_err(|_| format!("invalid integer in ASN.1 time '{s}'"))
}

fn parse_digits_u8(s: &str) -> Result<u8, String> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("non-digit ASN.1 time field '{s}'"));
    }
    s.parse::<u8>()
        .map_err(|_| format!("invalid byte in ASN.1 time '{s}'"))
}

fn parse_tz_suffix(tz: &str) -> Result<UtcOffset, String> {
    if tz == "Z" || tz.is_empty() {
        return Ok(UtcOffset::UTC);
    }
    if tz.len() == 5 {
        let sign = match tz.as_bytes()[0] {
            b'+' => 1i8,
            b'-' => -1i8,
            _ => return Err(format!("invalid timezone suffix '{tz}'")),
        };
        let hours = parse_digits_u8(&tz[1..3])? as i8;
        let minutes = parse_digits_u8(&tz[3..5])? as i8;
        return UtcOffset::from_hms(sign * hours, sign * minutes, 0)
            .map_err(|e| format!("invalid timezone offset '{tz}': {e}"));
    }
    Err(format!("unsupported timezone suffix '{tz}'"))
}

fn build_utc_datetime(
    year: i32,
    month_num: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    offset: UtcOffset,
) -> Result<OffsetDateTime, String> {
    let month = Month::try_from(month_num)
        .map_err(|_| format!("invalid month {month_num} in ASN.1 time"))?;
    let date = Date::from_calendar_date(year, month, day)
        .map_err(|e| format!("invalid date {year:04}-{month_num:02}-{day:02}: {e}"))?;
    let time = Time::from_hms(hour, minute, second)
        .map_err(|e| format!("invalid time {hour:02}:{minute:02}:{second:02}: {e}"))?;
    Ok(PrimitiveDateTime::new(date, time)
        .assume_offset(offset)
        .to_offset(UtcOffset::UTC))
}

fn parse_utc_time(s: &str) -> Result<OffsetDateTime, String> {
    // Formats: YYMMDDHHMMZ, YYMMDDHHMMSSZ, YYMMDDHHMM±HHMM, YYMMDDHHMMSS±HHMM.
    if s.len() < 11 {
        return Err(format!("UTCTime too short: '{s}'"));
    }
    let yy = parse_digits_i32(&s[0..2])?;
    // RFC 5280 Section 4.1.2.5.1: 50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049.
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month = parse_digits_u8(&s[2..4])?;
    let day = parse_digits_u8(&s[4..6])?;
    let hour = parse_digits_u8(&s[6..8])?;
    let minute = parse_digits_u8(&s[8..10])?;

    let rest = &s[10..];
    let (second, tz_str) = if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_digit() {
        (parse_digits_u8(&rest[0..2])?, &rest[2..])
    } else {
        (0u8, rest)
    };
    let offset = parse_tz_suffix(tz_str)?;
    build_utc_datetime(year, month, day, hour, minute, second, offset)
}

fn parse_generalized_time(s: &str) -> Result<OffsetDateTime, String> {
    // Format: YYYYMMDDHHMMSS[.frac](Z|±HHMM)
    if s.len() < 14 {
        return Err(format!("GeneralizedTime too short: '{s}'"));
    }
    let year = parse_digits_i32(&s[0..4])?;
    let month = parse_digits_u8(&s[4..6])?;
    let day = parse_digits_u8(&s[6..8])?;
    let hour = parse_digits_u8(&s[8..10])?;
    let minute = parse_digits_u8(&s[10..12])?;
    let second = parse_digits_u8(&s[12..14])?;

    let mut rest = &s[14..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        rest = &after_dot[frac_len..];
    }
    let offset = parse_tz_suffix(rest)?;
    build_utc_datetime(year, month, day, hour, minute, second, offset)
}

fn format_utc_datetime(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

fn parse_spki(spki_bytes: &[u8]) -> Result<(String, Option<u32>), String> {
    let mut reader = DerReader::new(spki_bytes);
    let alg_seq = reader.read_expected(TAG_SEQUENCE, "SubjectPublicKeyInfo.algorithm")?;
    let key_bits_elem =
        reader.read_expected(TAG_BIT_STRING, "SubjectPublicKeyInfo.subjectPublicKey")?;
    if key_bits_elem.value.is_empty() || key_bits_elem.value[0] > 7 {
        return Err("invalid SubjectPublicKey BIT STRING".to_string());
    }
    let key_bytes = &key_bits_elem.value[1..];

    let mut alg_reader = DerReader::new(alg_seq.value);
    let alg_oid_elem = alg_reader.read_expected(TAG_OID, "SPKI.algorithm.oid")?;
    let alg_oid = decode_oid(alg_oid_elem.value)?;

    match alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            // rsaEncryption: BIT STRING contains DER RSAPublicKey SEQUENCE { modulus, exponent }.
            let bits = parse_rsa_modulus_bits(key_bytes);
            Ok(("RSA".to_string(), bits))
        }
        "1.2.840.10045.2.1" => {
            // id-ecPublicKey: algorithm parameter is namedCurve OID.
            if !alg_reader.is_empty()
                && let Ok(param) = alg_reader.read_element()
                && param.tag == TAG_OID
                && let Ok(curve_oid) = decode_oid(param.value)
            {
                return Ok(match curve_oid.as_str() {
                    "1.2.840.10045.3.1.7" => ("ECDSA (P-256)".to_string(), Some(256)),
                    "1.3.132.0.34" => ("ECDSA (P-384)".to_string(), Some(384)),
                    "1.3.132.0.35" => ("ECDSA (P-521)".to_string(), Some(521)),
                    "1.3.132.0.10" => ("ECDSA (secp256k1)".to_string(), Some(256)),
                    other => (format!("ECDSA ({other})"), None),
                });
            }
            Ok(("ECDSA".to_string(), None))
        }
        "1.3.101.112" => Ok(("Ed25519".to_string(), Some(256))),
        "1.3.101.113" => Ok(("Ed448".to_string(), Some(448))),
        "1.3.101.110" => Ok(("X25519".to_string(), Some(256))),
        "1.3.101.111" => Ok(("X448".to_string(), Some(448))),
        "1.2.840.10040.4.1" => Ok(("DSA".to_string(), None)),
        other => Ok((other.to_string(), None)),
    }
}

fn parse_rsa_modulus_bits(rsa_pub_key_der: &[u8]) -> Option<u32> {
    let mut reader = DerReader::new(rsa_pub_key_der);
    let seq = reader.read_expected(TAG_SEQUENCE, "RSAPublicKey").ok()?;
    let mut seq_reader = DerReader::new(seq.value);
    let modulus = seq_reader
        .read_expected(TAG_INTEGER, "RSAPublicKey.modulus")
        .ok()?;
    let trimmed = modulus
        .value
        .iter()
        .position(|&b| b != 0)
        .map(|idx| &modulus.value[idx..])?;
    let first = *trimmed.first()?;
    let bits = (trimmed.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
    u32::try_from(bits).ok()
}

fn parse_extensions(
    explicit_bytes: &[u8],
    sans: &mut Vec<String>,
    is_ca: &mut bool,
    key_usage: &mut Vec<String>,
    ext_key_usage: &mut Vec<String>,
    has_embedded_sct: &mut bool,
) -> Result<(), String> {
    let mut outer = DerReader::new(explicit_bytes);
    let exts_seq = outer.read_expected(TAG_SEQUENCE, "Extensions")?;
    let mut exts = DerReader::new(exts_seq.value);

    while !exts.is_empty() {
        let ext_seq = exts.read_expected(TAG_SEQUENCE, "Extension")?;
        let mut ext_reader = DerReader::new(ext_seq.value);
        let oid_elem = ext_reader.read_expected(TAG_OID, "Extension.extnID")?;
        let oid = decode_oid(oid_elem.value)?;

        // Optional critical BOOLEAN DEFAULT FALSE.
        if ext_reader.peek_tag() == Some(TAG_BOOLEAN) {
            let _ = ext_reader.read_element()?;
        }
        let val_elem = ext_reader.read_expected(TAG_OCTET_STRING, "Extension.extnValue")?;
        let ext_val = val_elem.value;

        match oid.as_str() {
            "2.5.29.17" => {
                // Subject Alternative Name (SAN).
                parse_san_extension(ext_val, sans);
            }
            "2.5.29.19" => {
                // Basic Constraints.
                if let Some(ca_flag) = parse_basic_constraints(ext_val) {
                    *is_ca = ca_flag;
                }
            }
            "2.5.29.15" => {
                // Key Usage.
                parse_key_usage(ext_val, key_usage);
            }
            "2.5.29.37" => {
                // Extended Key Usage.
                parse_ext_key_usage(ext_val, ext_key_usage);
            }
            "1.3.6.1.4.1.11129.2.4.2" => {
                // Embedded Signed Certificate Timestamp (SCT) List (RFC 6962).
                if !ext_val.is_empty() {
                    *has_embedded_sct = true;
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn parse_san_extension(ext_val: &[u8], sans: &mut Vec<String>) {
    let mut outer = DerReader::new(ext_val);
    let Ok(seq) = outer.read_expected(TAG_SEQUENCE, "GeneralNames") else {
        return;
    };
    let mut names = DerReader::new(seq.value);
    while !names.is_empty() {
        let Ok(gn) = names.read_element() else {
            break;
        };
        match gn.tag {
            TAG_CTX_PRIMITIVE_1 => {
                sans.push(format!("Email:{}", String::from_utf8_lossy(gn.value)));
            }
            TAG_CTX_PRIMITIVE_2 => {
                sans.push(format!("DNS:{}", String::from_utf8_lossy(gn.value)));
            }
            TAG_CTX_PRIMITIVE_6 => {
                sans.push(format!("URI:{}", String::from_utf8_lossy(gn.value)));
            }
            TAG_CTX_PRIMITIVE_7 => {
                if let Ok(octets) = <[u8; 4]>::try_from(gn.value) {
                    sans.push(format!("IP:{}", Ipv4Addr::from(octets)));
                } else if let Ok(octets) = <[u8; 16]>::try_from(gn.value) {
                    sans.push(format!("IP:{}", Ipv6Addr::from(octets)));
                }
            }
            _ => {}
        }
    }
}

fn parse_basic_constraints(ext_val: &[u8]) -> Option<bool> {
    let mut outer = DerReader::new(ext_val);
    let seq = outer.read_expected(TAG_SEQUENCE, "BasicConstraints").ok()?;
    let mut inner = DerReader::new(seq.value);
    if inner.peek_tag() == Some(TAG_BOOLEAN) {
        let ca_elem = inner.read_element().ok()?;
        return Some(ca_elem.value.first().is_some_and(|&b| b != 0));
    }
    Some(false)
}

fn parse_key_usage(ext_val: &[u8], out: &mut Vec<String>) {
    const USAGE_NAMES: [&str; 9] = [
        "Digital Signature",
        "Content Commitment",
        "Key Encipherment",
        "Data Encipherment",
        "Key Agreement",
        "Certificate Sign",
        "CRL Sign",
        "Encipher Only",
        "Decipher Only",
    ];

    let mut reader = DerReader::new(ext_val);
    let Ok(bits_elem) = reader.read_expected(TAG_BIT_STRING, "KeyUsage") else {
        return;
    };
    if bits_elem.value.is_empty() || bits_elem.value[0] > 7 {
        return;
    }
    let unused_bits = bits_elem.value[0] as usize;
    let payload = &bits_elem.value[1..];
    let total_bits = (payload.len() * 8).saturating_sub(unused_bits);

    for (bit_idx, name) in USAGE_NAMES.iter().enumerate() {
        if bit_idx >= total_bits {
            break;
        }
        let byte = payload[bit_idx / 8];
        let mask = 0x80u8 >> (bit_idx % 8);
        if (byte & mask) != 0 {
            out.push((*name).to_string());
        }
    }
}

fn parse_ext_key_usage(ext_val: &[u8], out: &mut Vec<String>) {
    let mut outer = DerReader::new(ext_val);
    let Ok(seq) = outer.read_expected(TAG_SEQUENCE, "ExtKeyUsageSyntax") else {
        return;
    };
    let mut reader = DerReader::new(seq.value);
    while !reader.is_empty() {
        let Ok(oid_elem) = reader.read_expected(TAG_OID, "KeyPurposeId") else {
            break;
        };
        if let Ok(oid) = decode_oid(oid_elem.value) {
            let label = match oid.as_str() {
                "1.3.6.1.5.5.7.3.1" => "Server Authentication".to_string(),
                "1.3.6.1.5.5.7.3.2" => "Client Authentication".to_string(),
                "1.3.6.1.5.5.7.3.3" => "Code Signing".to_string(),
                "1.3.6.1.5.5.7.3.4" => "Email Protection".to_string(),
                "1.3.6.1.5.5.7.3.8" => "Time Stamping".to_string(),
                "1.3.6.1.5.5.7.3.9" => "OCSP Signing".to_string(),
                other => other.to_string(),
            };
            out.push(label);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Synthetic DER builder helpers for deterministic X.509 tests ----

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 6);
        out.push(tag);
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        } else {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        der_tlv(TAG_SEQUENCE, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        der_tlv(TAG_SET, &body)
    }

    fn der_oid(arcs: &[u64]) -> Vec<u8> {
        let mut val = Vec::new();
        let first = arcs[0] * 40 + arcs[1];
        encode_oid_arc(first, &mut val);
        for &arc in &arcs[2..] {
            encode_oid_arc(arc, &mut val);
        }
        der_tlv(TAG_OID, &val)
    }

    fn encode_oid_arc(mut arc: u64, out: &mut Vec<u8>) {
        let mut buf = [0u8; 10];
        let mut i = 0;
        buf[i] = (arc & 0x7F) as u8;
        i += 1;
        arc >>= 7;
        while arc > 0 {
            buf[i] = ((arc & 0x7F) as u8) | 0x80;
            i += 1;
            arc >>= 7;
        }
        for b in buf[..i].iter().rev() {
            out.push(*b);
        }
    }

    fn der_bit_string(unused_bits: u8, payload: &[u8]) -> Vec<u8> {
        let mut val = Vec::with_capacity(payload.len() + 1);
        val.push(unused_bits);
        val.extend_from_slice(payload);
        der_tlv(TAG_BIT_STRING, &val)
    }

    fn der_dn(attrs: &[(&[u64], u8, &str)]) -> Vec<u8> {
        let rdns: Vec<Vec<u8>> = attrs
            .iter()
            .map(|(oid, tag, text)| {
                der_set(&[der_seq(&[der_oid(oid), der_tlv(*tag, text.as_bytes())])])
            })
            .collect();
        der_seq(&rdns)
    }

    fn der_extension(oid: &[u64], critical: Option<bool>, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![der_oid(oid)];
        if let Some(c) = critical {
            parts.push(der_tlv(TAG_BOOLEAN, &[if c { 0xFF } else { 0x00 }]));
        }
        parts.push(der_tlv(TAG_OCTET_STRING, value));
        der_seq(&parts)
    }

    fn der_rsa_spki(modulus_bits: usize) -> Vec<u8> {
        let mod_bytes = modulus_bits / 8;
        // High bit set (0x81) preceded by leading 0x00 sign byte so ASN.1 INTEGER is positive.
        let mut modulus = Vec::with_capacity(mod_bytes + 1);
        modulus.push(0x00);
        modulus.push(0x81);
        modulus.resize(mod_bytes + 1, 0xAB);

        let rsa_pub = der_seq(&[
            der_tlv(TAG_INTEGER, &modulus),
            der_tlv(TAG_INTEGER, &[0x01, 0x00, 0x01]),
        ]);
        let alg = der_seq(&[
            der_oid(&[1, 2, 840, 113549, 1, 1, 1]),
            der_tlv(0x05, &[]), // NULL
        ]);
        der_seq(&[alg, der_bit_string(0, &rsa_pub)])
    }

    fn der_ec_spki(curve_oid: &[u64]) -> Vec<u8> {
        let alg = der_seq(&[der_oid(&[1, 2, 840, 10045, 2, 1]), der_oid(curve_oid)]);
        let fake_point = vec![0x04; 65];
        der_seq(&[alg, der_bit_string(0, &fake_point)])
    }

    fn der_ed25519_spki() -> Vec<u8> {
        let alg = der_seq(&[der_oid(&[1, 3, 101, 112])]);
        der_seq(&[alg, der_bit_string(0, &[0x42; 32])])
    }

    #[allow(clippy::too_many_arguments)]
    fn build_synthetic_cert(
        version_opt: Option<u8>,
        serial: &[u8],
        sig_alg_oid: &[u64],
        issuer: Vec<u8>,
        not_before: Vec<u8>,
        not_after: Vec<u8>,
        subject: Vec<u8>,
        spki: Vec<u8>,
        extensions: Option<Vec<Vec<u8>>>,
    ) -> Vec<u8> {
        let sig_alg = der_seq(&[der_oid(sig_alg_oid), der_tlv(0x05, &[])]);
        let mut tbs_parts = Vec::new();
        if let Some(v) = version_opt {
            tbs_parts.push(der_tlv(TAG_CTX_CONSTRUCTED_0, &der_tlv(TAG_INTEGER, &[v])));
        }
        tbs_parts.push(der_tlv(TAG_INTEGER, serial));
        tbs_parts.push(sig_alg.clone());
        tbs_parts.push(issuer);
        tbs_parts.push(der_seq(&[not_before, not_after]));
        tbs_parts.push(subject);
        tbs_parts.push(spki);
        if let Some(exts) = extensions {
            tbs_parts.push(der_tlv(TAG_CTX_CONSTRUCTED_3, &der_seq(&exts)));
        }
        let tbs = der_seq(&tbs_parts);
        der_seq(&[tbs, sig_alg, der_bit_string(0, &[0xDE, 0xAD, 0xBE, 0xEF])])
    }

    #[test]
    fn parses_v3_rsa_leaf_certificate_with_all_extensions_and_pem() {
        let issuer = der_dn(&[
            (&[2, 5, 4, 6], TAG_PRINTABLE_STRING, "US"),
            (&[2, 5, 4, 10], TAG_UTF8_STRING, "Astralis Test CA"),
            (&[2, 5, 4, 3], TAG_UTF8_STRING, "Astralis Intermediate R3"),
        ]);
        let subject = der_dn(&[
            (&[2, 5, 4, 6], TAG_PRINTABLE_STRING, "US"),
            (&[2, 5, 4, 8], TAG_UTF8_STRING, "California"),
            (&[2, 5, 4, 7], TAG_UTF8_STRING, "Cupertino"),
            (&[2, 5, 4, 10], TAG_UTF8_STRING, "BrowserBench Org"),
            (&[2, 5, 4, 11], TAG_UTF8_STRING, "WebPerf"),
            (&[2, 5, 4, 3], TAG_UTF8_STRING, "browserbench.org"),
        ]);

        let san_seq = der_seq(&[
            der_tlv(TAG_CTX_PRIMITIVE_2, b"browserbench.org"),
            der_tlv(TAG_CTX_PRIMITIVE_2, b"*.browserbench.org"),
            der_tlv(TAG_CTX_PRIMITIVE_7, &[192, 0, 2, 1]),
            der_tlv(
                TAG_CTX_PRIMITIVE_7,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            der_tlv(TAG_CTX_PRIMITIVE_6, b"https://browserbench.org"),
            der_tlv(TAG_CTX_PRIMITIVE_1, b"ops@browserbench.org"),
        ]);
        let bc_seq = der_seq(&[der_tlv(TAG_BOOLEAN, &[0x00])]);
        // Digital Signature (bit 0 = 0x80) + Key Encipherment (bit 2 = 0x20) => 0xA0, 5 unused bits.
        let ku_val = der_bit_string(5, &[0xA0]);
        let eku_seq = der_seq(&[
            der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1]),
            der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 2]),
        ]);
        let sct_payload = der_tlv(TAG_OCTET_STRING, &[0x00, 0x04, 0x01, 0x02, 0x03, 0x04]);

        let der = build_synthetic_cert(
            Some(2), // v3
            &[0x00, 0x8A, 0x1B, 0x2C, 0x3D],
            &[1, 2, 840, 113549, 1, 1, 11], // SHA-256 with RSA
            issuer,
            der_tlv(TAG_UTC_TIME, b"260101000000Z"),
            der_tlv(TAG_GENERALIZED_TIME, b"20500101123045Z"),
            subject,
            der_rsa_spki(2048),
            Some(vec![
                der_extension(&[2, 5, 29, 17], Some(false), &san_seq),
                der_extension(&[2, 5, 29, 19], Some(true), &bc_seq),
                der_extension(&[2, 5, 29, 15], Some(true), &ku_val),
                der_extension(&[2, 5, 29, 37], None, &eku_seq),
                der_extension(&[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], None, &sct_payload),
            ]),
        );

        let now = build_utc_datetime(2026, 12, 29, 4, 0, 0, UtcOffset::UTC).unwrap();
        let cert = parse_x509_der_at(&der, now).expect("valid synthetic v3 cert");

        assert_eq!(cert.version, 3);
        assert_eq!(cert.serial_hex, "8A:1B:2C:3D");
        assert_eq!(cert.signature_algorithm, "SHA-256 with RSA");

        assert_eq!(cert.subject.common_name.as_deref(), Some("browserbench.org"));
        assert_eq!(cert.subject.organization.as_deref(), Some("BrowserBench Org"));
        assert_eq!(cert.subject.organizational_unit.as_deref(), Some("WebPerf"));
        assert_eq!(cert.subject.locality.as_deref(), Some("Cupertino"));
        assert_eq!(cert.subject.state.as_deref(), Some("California"));
        assert_eq!(cert.subject.country.as_deref(), Some("US"));
        assert!(cert.subject.full_dn.contains("CN=browserbench.org"));
        assert!(cert.subject.full_dn.contains("O=BrowserBench Org"));

        assert_eq!(
            cert.issuer.common_name.as_deref(),
            Some("Astralis Intermediate R3")
        );
        assert_eq!(cert.issuer.organization.as_deref(), Some("Astralis Test CA"));

        assert_eq!(
            cert.sans,
            vec![
                "DNS:browserbench.org",
                "DNS:*.browserbench.org",
                "IP:192.0.2.1",
                "IP:2001:db8::1",
                "URI:https://browserbench.org",
                "Email:ops@browserbench.org",
            ]
        );
        assert_eq!(cert.not_before, "2026-01-01 00:00:00 UTC");
        assert_eq!(cert.not_after, "2050-01-01 12:30:45 UTC");
        assert!(!cert.is_expired);
        assert!(!cert.not_yet_valid);

        assert_eq!(cert.public_key_algorithm, "RSA");
        assert_eq!(cert.public_key_bits, Some(2048));
        assert!(!cert.is_ca);
        assert_eq!(
            cert.key_usage,
            vec!["Digital Signature", "Key Encipherment"]
        );
        assert_eq!(
            cert.ext_key_usage,
            vec!["Server Authentication", "Client Authentication"]
        );
        assert!(cert.has_embedded_sct);

        // Verify SHA-256 & SHA-1 fingerprints directly against digests.
        let expected_sha256 = format_colon_hex(&Sha256::digest(&der));
        let expected_sha1 = format_colon_hex(&Sha1::digest(&der));
        assert_eq!(cert.sha256_fingerprint, expected_sha256);
        assert_eq!(cert.sha1_fingerprint, expected_sha1);
        assert_eq!(cert.sha256_fingerprint.len(), 32 * 3 - 1);
        assert_eq!(cert.sha1_fingerprint.len(), 20 * 3 - 1);

        // Verify PEM round-trip and display_name.
        assert_eq!(cert.display_name(), "browserbench.org");
        let pem = cert.to_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        let b64_lines: Vec<&str> = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        for line in &b64_lines[..b64_lines.len() - 1] {
            assert_eq!(line.len(), 64);
        }
        let decoded = BASE64_STANDARD
            .decode(b64_lines.concat())
            .expect("valid PEM base64");
        assert_eq!(decoded, der);
    }

    #[test]
    fn parses_ecdsa_p256_ca_certificate_and_chain() {
        let ca_dn = der_dn(&[
            (&[2, 5, 4, 10], TAG_UTF8_STRING, "Example Root Authority"),
            (&[2, 5, 4, 3], TAG_UTF8_STRING, "Example ECC Root CA"),
        ]);
        let bc_ca = der_seq(&[
            der_tlv(TAG_BOOLEAN, &[0xFF]),
            der_tlv(TAG_INTEGER, &[0x01]),
        ]);
        // Certificate Sign (bit 5 = 0x04) + CRL Sign (bit 6 = 0x02) => 0x06, 1 unused bit.
        let ku_ca = der_bit_string(1, &[0x06]);

        let ca_der = build_synthetic_cert(
            Some(2),
            &[0x01],
            &[1, 2, 840, 10045, 4, 3, 2], // ECDSA with SHA-256
            ca_dn.clone(),
            der_tlv(TAG_UTC_TIME, b"200101000000Z"),
            der_tlv(TAG_UTC_TIME, b"401231235959Z"),
            ca_dn,
            der_ec_spki(&[1, 2, 840, 10045, 3, 1, 7]), // prime256v1 / P-256
            Some(vec![
                der_extension(&[2, 5, 29, 19], Some(true), &bc_ca),
                der_extension(&[2, 5, 29, 15], Some(true), &ku_ca),
            ]),
        );

        let ca = parse_x509_der(&ca_der).expect("valid ECDSA CA cert");
        assert_eq!(ca.signature_algorithm, "ECDSA with SHA-256");
        assert_eq!(ca.public_key_algorithm, "ECDSA (P-256)");
        assert_eq!(ca.public_key_bits, Some(256));
        assert!(ca.is_ca);
        assert_eq!(ca.key_usage, vec!["Certificate Sign", "CRL Sign"]);
        assert!(!ca.has_embedded_sct);

        // parse_x509_chain preserves valid entries and skips malformed ones.
        let chain = parse_x509_chain(&[ca_der.clone(), vec![0xFF, 0x00, 0x01], ca_der]);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].display_name(), "Example ECC Root CA");
    }

    #[test]
    fn parses_v1_ed25519_and_validity_flags_and_display_name_fallbacks() {
        // v1 cert (no [0] version tag), Ed25519 SPKI, UTCTime in 1999 -> expired.
        let dn_no_cn = der_dn(&[(&[2, 5, 4, 10], TAG_UTF8_STRING, "Org Only Co")]);
        let v1_der = build_synthetic_cert(
            None,
            &[0x00],
            &[1, 3, 101, 112], // Ed25519
            dn_no_cn.clone(),
            der_tlv(TAG_UTC_TIME, b"990101000000Z"),
            der_tlv(TAG_UTC_TIME, b"250101000000Z"),
            dn_no_cn,
            der_ed25519_spki(),
            None,
        );

        let now = build_utc_datetime(2026, 6, 1, 0, 0, 0, UtcOffset::UTC).unwrap();
        let expired_cert = parse_x509_der_at(&v1_der, now).expect("valid v1 cert");
        assert_eq!(expired_cert.version, 1);
        assert_eq!(expired_cert.serial_hex, "00");
        assert_eq!(expired_cert.not_before, "1999-01-01 00:00:00 UTC");
        assert_eq!(expired_cert.not_after, "2025-01-01 00:00:00 UTC");
        assert!(expired_cert.is_expired);
        assert!(!expired_cert.not_yet_valid);
        assert_eq!(expired_cert.public_key_algorithm, "Ed25519");
        assert_eq!(expired_cert.public_key_bits, Some(256));
        assert_eq!(expired_cert.display_name(), "Org Only Co");

        // Future cert -> not_yet_valid = true, SAN fallback for display_name when subject DN is empty.
        let san_only = der_seq(&[der_tlv(TAG_CTX_PRIMITIVE_2, b"san-only.example")]);
        let future_der = build_synthetic_cert(
            Some(2),
            &[0x42],
            &[1, 2, 840, 10045, 4, 3, 3], // ECDSA with SHA-384
            der_dn(&[(&[2, 5, 4, 3], TAG_UTF8_STRING, "Test Issuer")]),
            der_tlv(TAG_GENERALIZED_TIME, b"20300101000000.500Z"),
            der_tlv(TAG_GENERALIZED_TIME, b"20350101000000Z"),
            der_seq(&[]),
            der_ec_spki(&[1, 3, 132, 0, 34]), // P-384
            Some(vec![der_extension(&[2, 5, 29, 17], None, &san_only)]),
        );
        let future_cert = parse_x509_der_at(&future_der, now).expect("valid future cert");
        assert!(!future_cert.is_expired);
        assert!(future_cert.not_yet_valid);
        assert_eq!(future_cert.public_key_algorithm, "ECDSA (P-384)");
        assert_eq!(future_cert.public_key_bits, Some(384));
        assert_eq!(future_cert.display_name(), "san-only.example");

        let info = TlsConnectionInfo {
            protocol_version: Some("TLS 1.3".to_string()),
            cipher_suite: Some("TLS13_AES_128_GCM_SHA256".to_string()),
            kea_group: Some("X25519".to_string()),
            alpn: Some("h2".to_string()),
            hsts: true,
            used_ech: false,
            verified: true,
            chain: vec![future_cert],
        };
        assert_eq!(info.leaf().map(ParsedCertificate::display_name).as_deref(), Some("san-only.example"));
        let json = serde_json::to_string(&info).expect("serialize TlsConnectionInfo");
        let roundtrip: TlsConnectionInfo =
            serde_json::from_str(&json).expect("deserialize TlsConnectionInfo");
        assert_eq!(roundtrip, info);
    }

    #[test]
    fn rejects_malformed_der_without_panicking() {
        let cases: &[&[u8]] = &[
            &[],
            &[0x30],
            &[0x30, 0x80, 0x00, 0x00], // indefinite length
            &[0x30, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05], // length > 4 bytes
            &[0x30, 0x7F, 0x01], // truncated
            &[0x02, 0x01, 0x00], // not a SEQUENCE
            &[0x30, 0x03, 0x30, 0x01, 0x00], // missing outer fields
        ];
        for (idx, bad) in cases.iter().enumerate() {
            assert!(
                parse_x509_der(bad).is_err(),
                "malformed case {idx} should fail cleanly"
            );
        }
    }
}
