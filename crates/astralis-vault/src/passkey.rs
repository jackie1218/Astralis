use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64URL_NO_PAD,
};
use ciborium::Value as CborValue;
use ed25519_dalek::pkcs8::KeypairBytes;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::format::{PasskeyAlgorithm, PasskeyEntry, now_rfc3339};

/// Fixed 16-byte AAGUID identifying the Astralis Vault FIDO2 software authenticator.
///
/// UUID string representation: `61737472-616c-4973-8661-756c74000001`.
pub const ASTRALIS_AAGUID: [u8; 16] = [
    0x61, 0x73, 0x74, 0x72, 0x61, 0x6c, 0x49, 0x73, 0x86, 0x61, 0x75, 0x6c, 0x74, 0x00, 0x00, 0x01,
];

/// Authenticator Data Flag: User Present (bit 0).
pub const AUTH_DATA_FLAG_UP: u8 = 0x01;
/// Authenticator Data Flag: User Verified (bit 2).
pub const AUTH_DATA_FLAG_UV: u8 = 0x04;
/// Authenticator Data Flag: Backup Eligibility (bit 3).
pub const AUTH_DATA_FLAG_BE: u8 = 0x08;
/// Authenticator Data Flag: Backup State (bit 4).
pub const AUTH_DATA_FLAG_BS: u8 = 0x10;
/// Authenticator Data Flag: Attested Credential Data included (bit 6).
pub const AUTH_DATA_FLAG_AT: u8 = 0x40;

/// Combined registration flags when `backup_eligible == true`: `UP | UV | BE | BS | AT = 0x5D`.
pub const AUTH_DATA_FLAGS_CREATE_BACKUP_ELIGIBLE: u8 =
    AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE | AUTH_DATA_FLAG_BS | AUTH_DATA_FLAG_AT;

/// Combined registration flags when `backup_eligible == false`: `UP | UV | AT = 0x45`.
pub const AUTH_DATA_FLAGS_CREATE_NON_BACKUP: u8 =
    AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT;

/// Combined assertion flags when `backup_eligible == true`: `UP | UV | BE | BS = 0x1D`.
pub const AUTH_DATA_FLAGS_ASSERT_BACKUP_ELIGIBLE: u8 =
    AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE | AUTH_DATA_FLAG_BS;

/// Combined assertion flags when `backup_eligible == false`: `UP | UV = 0x05`.
pub const AUTH_DATA_FLAGS_ASSERT_NON_BACKUP: u8 = AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV;

/// Default credential ID length in bytes (256 bits of CSPRNG entropy).
pub const CREDENTIAL_ID_LEN: usize = 32;

/// Request to create a new WebAuthn / FIDO2 passkey credential (`navigator.credentials.create`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePasskeyRequest {
    pub rp_id: String,
    pub rp_name: String,
    pub origin: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// Raw relying party challenge bytes (base64url-encoded inside `clientDataJSON`).
    pub challenge: Vec<u8>,
    pub algorithm: PasskeyAlgorithm,
    pub discoverable: bool,
    pub backup_eligible: bool,
    #[serde(default)]
    pub cross_origin: bool,
}

/// WebAuthn `PublicKeyCredential` creation response with base64url-encoded fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatePasskeyResponse {
    pub id: String,
    pub raw_id_b64url: String,
    pub r#type: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
    pub authenticator_data_b64url: String,
    pub public_key_spki_b64url: String,
    pub public_key_algorithm: i64,
    pub transports: Vec<String>,
}

/// Request to produce a WebAuthn / FIDO2 passkey assertion (`navigator.credentials.get`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertPasskeyRequest {
    pub rp_id: String,
    pub origin: String,
    /// Raw relying party challenge bytes (base64url-encoded inside `clientDataJSON`).
    pub challenge: Vec<u8>,
    #[serde(default)]
    pub cross_origin: bool,
}

/// WebAuthn `PublicKeyCredential` assertion response with base64url-encoded fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssertPasskeyResponse {
    pub id: String,
    pub raw_id_b64url: String,
    pub r#type: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: String,
}

/// WebAuthn `CollectedClientData` JSON object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

/// Returns the Astralis authenticator AAGUID formatted as a canonical lowercase hyphenated UUID.
pub fn astralis_aaguid_string() -> String {
    let h = hex::encode(ASTRALIS_AAGUID);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Common multi-label public suffixes that must not be treated as a single registrable domain
/// or shared across subdomains as a WebAuthn Relying Party ID.
pub(crate) const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "plc.uk",
    "ltd.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "asn.au",
    "id.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "go.jp",
    "ac.jp",
    "ed.jp",
    "gr.jp",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.nz",
    "net.nz",
    "org.nz",
    "govt.nz",
    "co.kr",
    "or.kr",
    "go.kr",
    "ac.kr",
    "com.tw",
    "org.tw",
    "gov.tw",
    "edu.tw",
    "com.sg",
    "org.sg",
    "gov.sg",
    "edu.sg",
    "com.hk",
    "org.hk",
    "gov.hk",
    "edu.hk",
    "co.in",
    "net.in",
    "org.in",
    "gov.in",
    "ac.in",
    "co.za",
    "org.za",
    "gov.za",
    "com.mx",
    "org.mx",
    "gob.mx",
    "com.ar",
    "com.tr",
    "co.il",
    "com.pl",
    "com.ua",
    "com.co",
    "co.id",
    "com.vn",
    "com.my",
    "com.ph",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "fly.dev",
    "onrender.com",
    "workers.dev",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "myshopify.com",
    "blogspot.com",
    "wordpress.com",
];

pub(crate) fn is_multi_part_public_suffix(domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    MULTI_PART_PUBLIC_SUFFIXES.contains(&lower.as_str())
}

/// Validates that a WebAuthn `origin` is a potentially trustworthy origin authorized for `rp_id`.
///
/// Rules enforced per W3C WebAuthn Level 2/3:
/// - `origin` must parse as a valid origin (`https://...`, or `http://localhost` / `http://*.localhost`).
/// - `origin` must not carry userinfo, query, fragment, or non-root path.
/// - `rp_id` must be a valid non-empty domain string (never an IP address or bare public suffix).
/// - The origin's host must equal `rp_id` or be a strict subdomain of `rp_id` (`*.rp_id`).
pub fn validate_origin_for_rp_id(origin: &str, rp_id: &str) -> Result<()> {
    let rp_id_norm = rp_id.trim().to_ascii_lowercase();
    if rp_id_norm.is_empty()
        || rp_id_norm.starts_with('.')
        || rp_id_norm.ends_with('.')
        || rp_id_norm.contains('/')
        || rp_id_norm.contains(':')
        || rp_id_norm.chars().any(char::is_whitespace)
    {
        return Err(VaultError::InvalidInput(format!("invalid rp_id '{rp_id}'")));
    }

    if rp_id_norm.parse::<IpAddr>().is_ok() {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    }

    let parsed = Url::parse(origin).map_err(|_| VaultError::OriginMismatch {
        expected_rp_id: rp_id.to_string(),
        origin: origin.to_string(),
    })?;

    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    }

    let Some(host_raw) = parsed.host_str() else {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    };
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();

    let is_localhost = host == "localhost" || host.ends_with(".localhost");
    let scheme_ok = match parsed.scheme() {
        "https" => true,
        "http" => is_localhost,
        _ => false,
    };
    if !scheme_ok {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    }

    if host == rp_id_norm {
        // Reject bare public suffixes even if someone tries to pass a multi-part suffix directly.
        if is_multi_part_public_suffix(&rp_id_norm) {
            return Err(VaultError::OriginMismatch {
                expected_rp_id: rp_id.to_string(),
                origin: origin.to_string(),
            });
        }
        return Ok(());
    }

    // Subdomain matching: host must end with `.{rp_id}` and rp_id cannot be a bare TLD or public suffix.
    if !rp_id_norm.contains('.') && rp_id_norm != "localhost" {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    }
    if is_multi_part_public_suffix(&rp_id_norm) {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        });
    }

    let suffix = format!(".{rp_id_norm}");
    if host.ends_with(&suffix) {
        Ok(())
    } else {
        Err(VaultError::OriginMismatch {
            expected_rp_id: rp_id.to_string(),
            origin: origin.to_string(),
        })
    }
}

/// Creates a new WebAuthn / FIDO2 passkey credential (ES256 or Ed25519).
///
/// Generates a real asymmetric keypair, encodes PKCS#8 private key and SPKI public key,
/// builds FIDO2 `authenticatorData` (`SHA256(rpId) || flags || signCount || AAGUID ||
/// credIdLen || credId || COSE_Key`), wraps it in a CBOR `attestationObject`
/// (`{ "fmt": "none", "attStmt": {}, "authData": ... }`), constructs `clientDataJSON`,
/// and returns both the storable [`PasskeyEntry`] and the base64url [`CreatePasskeyResponse`].
pub fn create_credential(
    req: CreatePasskeyRequest,
) -> Result<(PasskeyEntry, CreatePasskeyResponse)> {
    validate_origin_for_rp_id(&req.origin, &req.rp_id)?;
    if req.challenge.is_empty() {
        return Err(VaultError::InvalidInput(
            "WebAuthn challenge must not be empty".into(),
        ));
    }
    if req.user_id.is_empty() || req.user_id.len() > 64 {
        return Err(VaultError::InvalidInput(
            "WebAuthn user_id must be between 1 and 64 bytes".into(),
        ));
    }

    let rp_id = req.rp_id.trim().to_ascii_lowercase();
    let mut rng = rand::rng();

    // Generate 32-byte random credential ID
    let mut credential_id = [0u8; CREDENTIAL_ID_LEN];
    rng.fill_bytes(&mut credential_id);

    // Generate real keypair, PKCS#8 private key, SPKI public key, and COSE_Key CBOR
    let (pkcs8_der, spki_der, cose_key_cbor) = match req.algorithm {
        PasskeyAlgorithm::Es256 => {
            let secret = P256SecretKey::generate_from_rng(&mut rng);
            let public = secret.public_key();

            let pkcs8_doc = secret.to_pkcs8_der().map_err(|e| {
                VaultError::Crypto(format!("failed to encode P-256 PKCS#8 private key: {e}"))
            })?;
            let spki_doc = public.to_public_key_der().map_err(|e| {
                VaultError::Crypto(format!("failed to encode P-256 SPKI public key: {e}"))
            })?;

            let point = public.to_sec1_point(false);
            let sec1 = point.as_bytes();
            if sec1.len() != 65 || sec1[0] != 0x04 {
                return Err(VaultError::Crypto(
                    "unexpected P-256 uncompressed SEC1 point encoding".into(),
                ));
            }
            let cose_bytes = encode_cose_key_es256(&sec1[1..33], &sec1[33..65])?;
            (
                Zeroizing::new(pkcs8_doc.as_bytes().to_vec()),
                spki_doc.as_bytes().to_vec(),
                cose_bytes,
            )
        },
        PasskeyAlgorithm::Ed25519 => {
            let signing_key = Ed25519SigningKey::generate(&mut rng);
            let verifying_key = signing_key.verifying_key();

            let mut keypair_bytes = KeypairBytes::from(&signing_key);
            keypair_bytes.public_key = None;
            let pkcs8_doc = keypair_bytes.to_pkcs8_der().map_err(|e| {
                VaultError::Crypto(format!("failed to encode Ed25519 PKCS#8 private key: {e}"))
            })?;
            keypair_bytes.secret_key.zeroize();

            let spki_doc = verifying_key.to_public_key_der().map_err(|e| {
                VaultError::Crypto(format!("failed to encode Ed25519 SPKI public key: {e}"))
            })?;

            let cose_bytes = encode_cose_key_ed25519(verifying_key.as_bytes())?;
            (
                Zeroizing::new(pkcs8_doc.as_bytes().to_vec()),
                spki_doc.as_bytes().to_vec(),
                cose_bytes,
            )
        },
    };

    // Build FIDO2 authenticatorData:
    // rpIdHash (32) || flags (1) || signCount (4) || AAGUID (16) || credIdLen (2) || credId || COSE_Key
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let flags = if req.backup_eligible {
        AUTH_DATA_FLAGS_CREATE_BACKUP_ELIGIBLE // 0x5D = UP|UV|BE|BS|AT
    } else {
        AUTH_DATA_FLAGS_CREATE_NON_BACKUP // 0x45 = UP|UV|AT
    };
    let sign_count: u32 = 0;

    let mut auth_data = Vec::with_capacity(37 + 16 + 2 + credential_id.len() + cose_key_cbor.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&ASTRALIS_AAGUID);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose_key_cbor);

    // Wrap in CBOR attestationObject { "fmt": "none", "attStmt": {}, "authData": <bytes> }
    let attestation_object = encode_attestation_object_none(&auth_data)?;

    // Build clientDataJSON
    let client_data = CollectedClientData {
        kind: "webauthn.create".to_string(),
        challenge: BASE64URL_NO_PAD.encode(&req.challenge),
        origin: req.origin,
        cross_origin: req.cross_origin,
    };
    let client_data_json = serde_json::to_vec(&client_data)?;

    let credential_id_b64url = BASE64URL_NO_PAD.encode(credential_id);
    let user_id_b64url = BASE64URL_NO_PAD.encode(&req.user_id);
    let transports = vec!["internal".to_string(), "hybrid".to_string()];

    let entry = PasskeyEntry {
        id: Uuid::new_v4().to_string(),
        rp_id,
        rp_name: req.rp_name,
        user_id_b64: user_id_b64url,
        user_name: req.user_name,
        user_display_name: req.user_display_name,
        credential_id_b64: credential_id_b64url.clone(),
        algorithm: req.algorithm,
        private_key_pkcs8_b64: BASE64_STANDARD.encode(pkcs8_der.as_slice()),
        public_key_spki_b64: BASE64_STANDARD.encode(&spki_der),
        sign_count,
        transports: transports.clone(),
        discoverable: req.discoverable,
        backup_eligible: req.backup_eligible,
        created_at: now_rfc3339(),
        last_used_at: None,
    };

    let response = CreatePasskeyResponse {
        id: credential_id_b64url.clone(),
        raw_id_b64url: credential_id_b64url,
        r#type: "public-key".to_string(),
        client_data_json_b64url: BASE64URL_NO_PAD.encode(&client_data_json),
        attestation_object_b64url: BASE64URL_NO_PAD.encode(&attestation_object),
        authenticator_data_b64url: BASE64URL_NO_PAD.encode(&auth_data),
        public_key_spki_b64url: BASE64URL_NO_PAD.encode(&spki_der),
        public_key_algorithm: req.algorithm.cose_alg_id(),
        transports,
    };

    Ok((entry, response))
}

/// Produces a cryptographically signed WebAuthn / FIDO2 assertion for an existing [`PasskeyEntry`].
///
/// Validates that `req.rp_id` matches `entry.rp_id` and that `req.origin` is authorized for `rp_id`,
/// increments `entry.sign_count`, updates `entry.last_used_at`, and signs
/// `authData || SHA256(clientDataJSON)` using P-256 ECDSA (ASN.1 DER) or Ed25519.
pub fn get_assertion(
    entry: &mut PasskeyEntry,
    req: AssertPasskeyRequest,
) -> Result<AssertPasskeyResponse> {
    if req.challenge.is_empty() {
        return Err(VaultError::InvalidInput(
            "WebAuthn challenge must not be empty".into(),
        ));
    }
    let req_rp_id = req.rp_id.trim().to_ascii_lowercase();
    let entry_rp_id = entry.rp_id.trim().to_ascii_lowercase();
    if req_rp_id != entry_rp_id {
        return Err(VaultError::OriginMismatch {
            expected_rp_id: entry.rp_id.clone(),
            origin: req.origin,
        });
    }
    validate_origin_for_rp_id(&req.origin, &entry_rp_id)?;

    let next_sign_count = entry
        .sign_count
        .checked_add(1)
        .ok_or_else(|| VaultError::Crypto("passkey sign_count overflow".into()))?;

    let client_data = CollectedClientData {
        kind: "webauthn.get".to_string(),
        challenge: BASE64URL_NO_PAD.encode(&req.challenge),
        origin: req.origin,
        cross_origin: req.cross_origin,
    };
    let client_data_json = serde_json::to_vec(&client_data)?;
    let client_data_hash = Sha256::digest(&client_data_json);

    let rp_id_hash = Sha256::digest(entry_rp_id.as_bytes());
    let flags = if entry.backup_eligible {
        AUTH_DATA_FLAGS_ASSERT_BACKUP_ELIGIBLE // 0x1D = UP|UV|BE|BS
    } else {
        AUTH_DATA_FLAGS_ASSERT_NON_BACKUP // 0x05 = UP|UV
    };

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&next_sign_count.to_be_bytes());

    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let pkcs8_der = Zeroizing::new(
        BASE64_STANDARD
            .decode(&entry.private_key_pkcs8_b64)
            .map_err(|e| VaultError::Base64(format!("invalid private_key_pkcs8_b64: {e}")))?,
    );

    let signature_bytes = match entry.algorithm {
        PasskeyAlgorithm::Es256 => {
            let secret = P256SecretKey::from_pkcs8_der(&pkcs8_der).map_err(|e| {
                VaultError::Crypto(format!("failed to decode P-256 PKCS#8 private key: {e}"))
            })?;
            let signing_key = P256SigningKey::from(&secret);
            let digest = Sha256::digest(&signed_data);
            let sig: P256Signature = signing_key
                .sign_prehash(&digest)
                .map_err(|e| VaultError::Crypto(format!("ES256 signing failed: {e}")))?;
            sig.to_der().as_bytes().to_vec()
        },
        PasskeyAlgorithm::Ed25519 => {
            let signing_key = Ed25519SigningKey::from_pkcs8_der(&pkcs8_der).map_err(|e| {
                VaultError::Crypto(format!("failed to decode Ed25519 PKCS#8 private key: {e}"))
            })?;
            let sig = signing_key
                .try_sign(&signed_data)
                .map_err(|e| VaultError::Crypto(format!("Ed25519 signing failed: {e}")))?;
            sig.to_bytes().to_vec()
        },
    };

    // Only commit state updates after signing succeeds.
    entry.sign_count = next_sign_count;
    entry.last_used_at = Some(now_rfc3339());

    Ok(AssertPasskeyResponse {
        id: entry.credential_id_b64.clone(),
        raw_id_b64url: entry.credential_id_b64.clone(),
        r#type: "public-key".to_string(),
        client_data_json_b64url: BASE64URL_NO_PAD.encode(&client_data_json),
        authenticator_data_b64url: BASE64URL_NO_PAD.encode(&auth_data),
        signature_b64url: BASE64URL_NO_PAD.encode(&signature_bytes),
        user_handle_b64url: entry.user_id_b64.clone(),
    })
}

/// Cryptographically verifies a WebAuthn [`AssertPasskeyResponse`] against the stored public key
/// in [`PasskeyEntry`] and the original [`AssertPasskeyRequest`].
///
/// Returns `Ok(true)` if all WebAuthn checks (credential ID, `clientDataJSON` type/challenge/origin,
/// `rpIdHash`, UP flag, and cryptographic signature) pass; returns `Ok(false)` if any assertion
/// verification check fails.
pub fn verify_assertion(
    entry: &PasskeyEntry,
    req: &AssertPasskeyRequest,
    resp: &AssertPasskeyResponse,
) -> Result<bool> {
    if resp.r#type != "public-key"
        || resp.id != entry.credential_id_b64
        || resp.raw_id_b64url != entry.credential_id_b64
        || (!resp.user_handle_b64url.is_empty() && resp.user_handle_b64url != entry.user_id_b64)
    {
        return Ok(false);
    }

    let req_rp_id = req.rp_id.trim().to_ascii_lowercase();
    let entry_rp_id = entry.rp_id.trim().to_ascii_lowercase();
    if req_rp_id != entry_rp_id {
        return Ok(false);
    }
    if validate_origin_for_rp_id(&req.origin, &entry_rp_id).is_err() {
        return Ok(false);
    }

    // Parse and verify clientDataJSON
    let Ok(client_data_bytes) = BASE64URL_NO_PAD.decode(&resp.client_data_json_b64url) else {
        return Ok(false);
    };
    let Ok(client_data) = serde_json::from_slice::<CollectedClientData>(&client_data_bytes) else {
        return Ok(false);
    };
    if client_data.kind != "webauthn.get"
        || client_data.challenge != BASE64URL_NO_PAD.encode(&req.challenge)
        || client_data.origin != req.origin
        || client_data.cross_origin != req.cross_origin
    {
        return Ok(false);
    }

    // Parse and verify authenticatorData
    let Ok(auth_data) = BASE64URL_NO_PAD.decode(&resp.authenticator_data_b64url) else {
        return Ok(false);
    };
    if auth_data.len() < 37 {
        return Ok(false);
    }
    let expected_rp_id_hash = Sha256::digest(entry_rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_id_hash[..] {
        return Ok(false);
    }
    // User Present (UP) bit MUST be set
    if (auth_data[32] & AUTH_DATA_FLAG_UP) == 0 {
        return Ok(false);
    }

    // Reconstruct signed payload: authData || SHA-256(clientDataJSON)
    let client_data_hash = Sha256::digest(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let Ok(signature_bytes) = BASE64URL_NO_PAD.decode(&resp.signature_b64url) else {
        return Ok(false);
    };

    // Load SPKI public key from entry
    let spki_der = BASE64_STANDARD
        .decode(&entry.public_key_spki_b64)
        .map_err(|e| VaultError::Base64(format!("invalid public_key_spki_b64: {e}")))?;

    match entry.algorithm {
        PasskeyAlgorithm::Es256 => {
            let public = P256PublicKey::from_public_key_der(&spki_der).map_err(|e| {
                VaultError::Crypto(format!("failed to decode P-256 SPKI public key: {e}"))
            })?;
            let verifying_key = P256VerifyingKey::from(&public);
            let Ok(signature) = P256Signature::from_der(&signature_bytes) else {
                return Ok(false);
            };
            let digest = Sha256::digest(&signed_data);
            Ok(verifying_key.verify_prehash(&digest, &signature).is_ok())
        },
        PasskeyAlgorithm::Ed25519 => {
            let verifying_key = Ed25519VerifyingKey::from_public_key_der(&spki_der).map_err(|e| {
                VaultError::Crypto(format!("failed to decode Ed25519 SPKI public key: {e}"))
            })?;
            let Ok(signature) = Ed25519Signature::from_slice(&signature_bytes) else {
                return Ok(false);
            };
            Ok(verifying_key
                .verify_strict(&signed_data, &signature)
                .is_ok())
        },
    }
}

/// Encodes an EC2 P-256 public key into CTAP2 canonical CBOR COSE_Key format.
///
/// Map keys (CTAP2 canonical order):
/// - `1` (kty): `2` (EC2)
/// - `3` (alg): `-7` (ES256)
/// - `-1` (crv): `1` (P-256)
/// - `-2` (x): 32-byte coordinate
/// - `-3` (y): 32-byte coordinate
fn encode_cose_key_es256(x: &[u8], y: &[u8]) -> Result<Vec<u8>> {
    let map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
        (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
        (CborValue::Integer((-2).into()), CborValue::Bytes(x.to_vec())),
        (CborValue::Integer((-3).into()), CborValue::Bytes(y.to_vec())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out)
        .map_err(|e| VaultError::Crypto(format!("failed to encode ES256 COSE_Key CBOR: {e}")))?;
    Ok(out)
}

/// Encodes an OKP Ed25519 public key into CTAP2 canonical CBOR COSE_Key format.
///
/// Map keys (CTAP2 canonical order):
/// - `1` (kty): `1` (OKP)
/// - `3` (alg): `-8` (EdDSA)
/// - `-1` (crv): `6` (Ed25519)
/// - `-2` (x): 32-byte public key
fn encode_cose_key_ed25519(public_key_bytes: &[u8]) -> Result<Vec<u8>> {
    let map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
        (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
        (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(public_key_bytes.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out)
        .map_err(|e| VaultError::Crypto(format!("failed to encode Ed25519 COSE_Key CBOR: {e}")))?;
    Ok(out)
}

/// Encodes a WebAuthn `attestationObject` CBOR map with `"none"` attestation statement.
fn encode_attestation_object_none(auth_data: &[u8]) -> Result<Vec<u8>> {
    // Keys ordered by CTAP2 canonical CBOR order (byte length, then lexicographical):
    // "fmt" (3), "attStmt" (7), "authData" (8).
    let map = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_string()),
            CborValue::Text("none".to_string()),
        ),
        (
            CborValue::Text("attStmt".to_string()),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text("authData".to_string()),
            CborValue::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).map_err(|e| {
        VaultError::Crypto(format!("failed to encode attestationObject CBOR: {e}"))
    })?;
    Ok(out)
}
