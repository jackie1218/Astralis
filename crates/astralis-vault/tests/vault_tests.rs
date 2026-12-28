use std::collections::HashMap;

use astralis_vault::{
    ASTRALIS_AAGUID, ASTRALIS_KEYRING_SERVICE, AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_BE,
    AUTH_DATA_FLAG_BS, AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV, AVAULT_MAGIC, AVAULT_VERSION,
    AssertPasskeyRequest, AutoKeyring, CIPHER_XCHACHA20POLY1305, CreatePasskeyRequest,
    EncryptedFileKeyring, ImportConflictPolicy, ImportFormat, ImportOptions,
    KDF_ALGORITHM_ARGON2ID, KdfParams, MemoryKeyring, OsKeyring, PasskeyAlgorithm, PasswordEntry,
    PasswordGenOptions, SystemKeyring, Vault, VaultEnvelope, VaultError, VaultKeyringHelper,
    astralis_aaguid_string, create_credential, detect_format, encrypt_chromium_v10_linux,
    encrypt_chromium_v11_linux, get_assertion, import_bytes, import_file, normalize_origin,
    open_envelope, registrable_domain, validate_origin_for_rp_id, verify_assertion,
};
use base64::Engine;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64URL_NO_PAD,
};
use ciborium::Value as CborValue;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use url::Url;
use zeroize::Zeroizing;

fn sample_password(url: &str, username: &str, password: &str) -> PasswordEntry {
    PasswordEntry {
        id: String::new(),
        title: String::new(),
        origin: String::new(),
        url: url.to_string(),
        username: username.to_string(),
        password: password.to_string(),
        totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
        notes: "Primary account".to_string(),
        tags: vec!["personal".to_string()],
        created_at: String::new(),
        updated_at: String::new(),
    }
}

// =============================================================================
// 1. .avault v1 Format & Vault Persistence Tests
// =============================================================================

#[test]
fn avault_save_and_open_roundtrip_with_passwords_and_passkeys() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("profile.avault");

    let mut vault = Vault::new();
    let pw_id = vault.add_password(sample_password(
        "https://github.com/login",
        "octocat",
        "Correct-Horse-Battery-Staple-99!",
    ));

    let (es256_entry, _) = vault
        .create_passkey(CreatePasskeyRequest {
            rp_id: "github.com".to_string(),
            rp_name: "GitHub".to_string(),
            origin: "https://github.com".to_string(),
            user_id: b"user-es256-42".to_vec(),
            user_name: "octocat".to_string(),
            user_display_name: "The Octocat".to_string(),
            challenge: b"reg-challenge-es256".to_vec(),
            algorithm: PasskeyAlgorithm::Es256,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();

    let (ed25519_entry, _) = vault
        .create_passkey(CreatePasskeyRequest {
            rp_id: "example.org".to_string(),
            rp_name: "Example Org".to_string(),
            origin: "https://auth.example.org".to_string(),
            user_id: b"user-ed25519-7".to_vec(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            challenge: b"reg-challenge-ed25519".to_vec(),
            algorithm: PasskeyAlgorithm::Ed25519,
            discoverable: true,
            backup_eligible: false,
            cross_origin: false,
        })
        .unwrap();

    let passphrase = "astralis-master-passphrase!";
    vault
        .save_with_params(&vault_path, passphrase, KdfParams::for_tests())
        .unwrap();

    // Verify restricted permissions on Unix (0600)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Inspect human-readable JSON outer envelope and verify zero plaintext leakage
    let raw_text = std::fs::read_to_string(&vault_path).unwrap();
    assert!(!raw_text.contains("Correct-Horse-Battery-Staple-99!"));
    assert!(!raw_text.contains("octocat"));
    assert!(!raw_text.contains("JBSWY3DPEHPK3PXP"));
    assert!(!raw_text.contains(&es256_entry.private_key_pkcs8_b64));
    assert!(!raw_text.contains(&ed25519_entry.private_key_pkcs8_b64));

    let envelope = VaultEnvelope::from_json_str(&raw_text).unwrap();
    assert_eq!(envelope.magic, AVAULT_MAGIC);
    assert_eq!(envelope.version, AVAULT_VERSION);
    assert_eq!(envelope.kdf.algorithm, KDF_ALGORITHM_ARGON2ID);
    assert_eq!(envelope.cipher, CIPHER_XCHACHA20POLY1305);
    assert_eq!(BASE64_STANDARD.decode(&envelope.kdf.salt_b64).unwrap().len(), 16);
    assert_eq!(BASE64_STANDARD.decode(&envelope.nonce_b64).unwrap().len(), 24);
    assert!(!envelope.aad_b64.is_empty());
    assert!(!envelope.ciphertext_b64.is_empty());

    // Reopen and verify exact payload integrity
    let reopened = Vault::open(&vault_path, passphrase).unwrap();
    assert_eq!(reopened.passwords().len(), 1);
    assert_eq!(reopened.passkeys().len(), 2);
    let reopened_pw = reopened.get_password(&pw_id).unwrap();
    assert_eq!(reopened_pw.username, "octocat");
    assert_eq!(reopened_pw.password, "Correct-Horse-Battery-Staple-99!");
    assert_eq!(reopened_pw.origin, "https://github.com");
    assert_eq!(reopened_pw.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        reopened.get_passkey(&es256_entry.id).unwrap(),
        &es256_entry
    );
    assert_eq!(
        reopened.get_passkey(&ed25519_entry.id).unwrap(),
        &ed25519_entry
    );
}

#[test]
fn avault_wrong_passphrase_and_tamper_detection() {
    let mut vault = Vault::new();
    vault.add_password(sample_password(
        "https://bank.example.com",
        "alice",
        "s3cr3t-bank-pw",
    ));

    let envelope = vault.seal("correct-passphrase", KdfParams::for_tests()).unwrap();

    // Wrong passphrase must fail
    let err = open_envelope(&envelope, b"wrong-passphrase").unwrap_err();
    assert!(matches!(err, VaultError::DecryptionFailed));

    // Tampered ciphertext must fail
    let mut ct_tampered = envelope.clone();
    let mut ct_bytes = BASE64_STANDARD.decode(&ct_tampered.ciphertext_b64).unwrap();
    ct_bytes[0] ^= 0x01;
    ct_tampered.ciphertext_b64 = BASE64_STANDARD.encode(&ct_bytes);
    assert!(matches!(
        open_envelope(&ct_tampered, b"correct-passphrase"),
        Err(VaultError::DecryptionFailed)
    ));

    // Tampered nonce must fail
    let mut nonce_tampered = envelope.clone();
    let mut nonce_bytes = BASE64_STANDARD.decode(&nonce_tampered.nonce_b64).unwrap();
    nonce_bytes[5] ^= 0x80;
    nonce_tampered.nonce_b64 = BASE64_STANDARD.encode(&nonce_bytes);
    assert!(matches!(
        open_envelope(&nonce_tampered, b"correct-passphrase"),
        Err(VaultError::DecryptionFailed)
    ));

    // Tampered aad_b64 must fail
    let mut aad_tampered = envelope.clone();
    let mut aad_bytes = BASE64_STANDARD.decode(&aad_tampered.aad_b64).unwrap();
    aad_bytes[0] ^= 0x01;
    aad_tampered.aad_b64 = BASE64_STANDARD.encode(&aad_bytes);
    assert!(matches!(
        open_envelope(&aad_tampered, b"correct-passphrase"),
        Err(VaultError::DecryptionFailed)
    ));

    // Tampered KDF header field (even if attacker recomputes aad_b64!) must fail AEAD auth
    let mut kdf_tampered = envelope.clone();
    kdf_tampered.kdf.iterations += 1;
    let fake_aad = astralis_vault::compute_canonical_aad(
        &kdf_tampered.magic,
        kdf_tampered.version,
        &kdf_tampered.kdf,
        &kdf_tampered.cipher,
    )
    .unwrap();
    kdf_tampered.aad_b64 = BASE64_STANDARD.encode(&fake_aad);
    assert!(matches!(
        open_envelope(&kdf_tampered, b"correct-passphrase"),
        Err(VaultError::DecryptionFailed)
    ));

    // Tampered magic or version is rejected cleanly
    let mut bad_magic = envelope.clone();
    bad_magic.magic = "FAKE1".to_string();
    assert!(matches!(
        open_envelope(&bad_magic, b"correct-passphrase"),
        Err(VaultError::InvalidFormat(_))
    ));

    let mut bad_version = envelope;
    bad_version.version = 99;
    assert!(matches!(
        open_envelope(&bad_version, b"correct-passphrase"),
        Err(VaultError::UnsupportedVersion(99))
    ));
}

#[test]
fn avault_unique_salt_and_nonce_per_seal() {
    let mut vault = Vault::new();
    vault.add_password(sample_password("https://example.com", "u", "p"));
    let e1 = vault.seal("pass", KdfParams::for_tests()).unwrap();
    let e2 = vault.seal("pass", KdfParams::for_tests()).unwrap();
    assert_ne!(e1.kdf.salt_b64, e2.kdf.salt_b64);
    assert_ne!(e1.nonce_b64, e2.nonce_b64);
    assert_ne!(e1.ciphertext_b64, e2.ciphertext_b64);
}

#[test]
fn sensitive_fields_are_redacted_in_debug() {
    let pw = sample_password("https://example.com", "alice", "ultra-secret-password");
    let dbg_pw = format!("{pw:?}");
    assert!(dbg_pw.contains("[REDACTED]"));
    assert!(!dbg_pw.contains("ultra-secret-password"));
    assert!(!dbg_pw.contains("JBSWY3DPEHPK3PXP"));

    let (pk, _) = create_credential(CreatePasskeyRequest {
        rp_id: "example.com".into(),
        rp_name: "Example".into(),
        origin: "https://example.com".into(),
        user_id: b"u1".to_vec(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        challenge: b"chal".to_vec(),
        algorithm: PasskeyAlgorithm::Es256,
        discoverable: true,
        backup_eligible: true,
        cross_origin: false,
    })
    .unwrap();
    let dbg_pk = format!("{pk:?}");
    assert!(dbg_pk.contains("[REDACTED]"));
    assert!(!dbg_pk.contains(&pk.private_key_pkcs8_b64));
}

#[test]
fn vault_canonical_json_and_crud_operations() {
    let mut vault = Vault::new();
    let id1 = vault.add_password(sample_password("https://b.example.com", "bob", "pw1"));
    let id2 = vault.add_password(sample_password("https://a.example.com", "alice", "pw2"));

    // Search
    assert_eq!(vault.search_passwords("ALICE").len(), 1);
    assert_eq!(vault.search_passwords("personal").len(), 2);

    // Update
    let mut updated = vault.get_password(&id1).unwrap().clone();
    updated.password = "pw1-rotated".to_string();
    vault.update_password(updated).unwrap();
    assert_eq!(vault.get_password(&id1).unwrap().password, "pw1-rotated");

    // Canonical export & import
    let json = vault.export_canonical_json().unwrap();
    let imported = Vault::import_canonical_json(&json).unwrap();
    assert_eq!(imported.passwords().len(), 2);
    // Canonical ordering sorts by origin ascending (`a.example.com` before `b.example.com`)
    assert_eq!(imported.passwords()[0].origin, "https://a.example.com");
    assert_eq!(imported.passwords()[1].origin, "https://b.example.com");

    // Delete
    assert!(vault.delete_password(&id2));
    assert!(!vault.delete_password(&id2));
    assert_eq!(vault.passwords().len(), 1);
}

#[test]
fn vault_find_passwords_for_url_origin_and_registrable_domain() {
    let mut vault = Vault::new();
    vault.add_password(sample_password(
        "https://app.example.com/dashboard",
        "app-user",
        "pw-app",
    ));
    vault.add_password(sample_password(
        "https://login.example.com/signin",
        "login-user",
        "pw-login",
    ));
    vault.add_password(sample_password(
        "https://shop.acme.co.uk/",
        "uk-user",
        "pw-uk",
    ));
    vault.add_password(sample_password(
        "https://other.co.uk/",
        "other-uk",
        "pw-other-uk",
    ));
    vault.add_password(sample_password(
        "http://localhost:8080/admin",
        "local-admin",
        "pw-local",
    ));

    // Exact origin ranks first, registrable-domain sibling second
    let target = Url::parse("https://login.example.com/oauth").unwrap();
    let matches = vault.find_passwords_for_url(&target);
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].username, "login-user");
    assert_eq!(matches[1].username, "app-user");

    // Multi-part public suffix `.co.uk`: sibling matches `acme.co.uk`, NOT `other.co.uk`
    let uk_target = Url::parse("https://billing.acme.co.uk/pay").unwrap();
    let uk_matches = vault.find_passwords_for_url(&uk_target);
    assert_eq!(uk_matches.len(), 1);
    assert_eq!(uk_matches[0].username, "uk-user");

    // HTTPS credentials MUST NOT downgrade to insecure non-localhost HTTP
    let insecure_target = Url::parse("http://login.example.com/signin").unwrap();
    assert!(vault.find_passwords_for_url(&insecure_target).is_empty());

    // Loopback HTTP matches exact localhost entry
    let local_target = Url::parse("http://localhost:8080/").unwrap();
    let local_matches = vault.find_passwords_for_url(&local_target);
    assert_eq!(local_matches.len(), 1);
    assert_eq!(local_matches[0].username, "local-admin");

    assert_eq!(
        normalize_origin(&Url::parse("HTTPS://Example.COM:443/path").unwrap()),
        "https://example.com"
    );
    assert_eq!(
        registrable_domain("sub.billing.acme.co.uk").as_deref(),
        Some("acme.co.uk")
    );
    assert_eq!(registrable_domain("192.168.1.1"), None);
}

#[test]
fn vault_password_generator_respects_options() {
    let pw = Vault::generate_password(PasswordGenOptions::default()).unwrap();
    assert_eq!(pw.len(), 20);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));

    let no_ambig = Vault::generate_password(PasswordGenOptions {
        length: 64,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: false,
        exclude_ambiguous: true,
    })
    .unwrap();
    assert_eq!(no_ambig.len(), 64);
    for forbidden in ['0', 'O', '1', 'l', 'I'] {
        assert!(!no_ambig.contains(forbidden));
    }

    assert!(Vault::generate_password(PasswordGenOptions {
        length: 0,
        ..Default::default()
    })
    .is_err());

    assert!(Vault::generate_password(PasswordGenOptions {
        length: 16,
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
        exclude_ambiguous: false,
    })
    .is_err());
}

// =============================================================================
// 2. Real WebAuthn / FIDO2 Passkey Authenticator Tests
// =============================================================================

fn cbor_map_to_text_keys(val: &CborValue) -> HashMap<String, CborValue> {
    let CborValue::Map(entries) = val else {
        panic!("expected CBOR map");
    };
    entries
        .iter()
        .filter_map(|(k, v)| match k {
            CborValue::Text(s) => Some((s.clone(), v.clone())),
            _ => None,
        })
        .collect()
}

fn cbor_map_to_int_keys(val: &CborValue) -> HashMap<i128, CborValue> {
    let CborValue::Map(entries) = val else {
        panic!("expected CBOR map");
    };
    entries
        .iter()
        .filter_map(|(k, v)| match k {
            CborValue::Integer(i) => Some((i128::from(*i), v.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn passkey_es256_create_assert_verify_and_cbor_layout() {
    let create_req = CreatePasskeyRequest {
        rp_id: "example.com".to_string(),
        rp_name: "Example Corp".to_string(),
        origin: "https://login.example.com".to_string(),
        user_id: b"user-id-es256".to_vec(),
        user_name: "alice@example.com".to_string(),
        user_display_name: "Alice Example".to_string(),
        challenge: b"create-challenge-bytes-es256".to_vec(),
        algorithm: PasskeyAlgorithm::Es256,
        discoverable: true,
        backup_eligible: true,
        cross_origin: false,
    };

    let (mut entry, create_resp) = create_credential(create_req).unwrap();
    assert_eq!(create_resp.r#type, "public-key");
    assert_eq!(create_resp.public_key_algorithm, -7);
    assert_eq!(create_resp.id, entry.credential_id_b64);
    assert_eq!(entry.sign_count, 0);
    assert!(entry.last_used_at.is_none());
    assert_eq!(
        astralis_aaguid_string(),
        "61737472-616c-4973-8661-756c74000001"
    );

    // Inspect clientDataJSON
    let client_data_bytes = BASE64URL_NO_PAD
        .decode(&create_resp.client_data_json_b64url)
        .unwrap();
    let client_data: serde_json::Value = serde_json::from_slice(&client_data_bytes).unwrap();
    assert_eq!(client_data["type"], "webauthn.create");
    assert_eq!(client_data["origin"], "https://login.example.com");
    assert_eq!(
        client_data["challenge"],
        BASE64URL_NO_PAD.encode(b"create-challenge-bytes-es256")
    );
    assert_eq!(client_data["crossOrigin"], false);

    // Decode CBOR attestationObject and verify FIDO2 authenticatorData + COSE_Key
    let att_bytes = BASE64URL_NO_PAD
        .decode(&create_resp.attestation_object_b64url)
        .unwrap();
    let att_cbor: CborValue = ciborium::from_reader(att_bytes.as_slice()).unwrap();
    let att_map = cbor_map_to_text_keys(&att_cbor);
    assert_eq!(att_map["fmt"], CborValue::Text("none".to_string()));
    assert_eq!(att_map["attStmt"], CborValue::Map(Vec::new()));
    let CborValue::Bytes(auth_data) = &att_map["authData"] else {
        panic!("authData must be CBOR bytes");
    };
    assert_eq!(
        BASE64URL_NO_PAD.encode(auth_data),
        create_resp.authenticator_data_b64url
    );

    // Check rpIdHash (32), flags (1), signCount (4), AAGUID (16), credIdLen (2), credId (32)
    let expected_rp_hash = Sha256::digest(b"example.com");
    assert_eq!(&auth_data[0..32], &expected_rp_hash[..]);
    let expected_flags =
        AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE | AUTH_DATA_FLAG_BS | AUTH_DATA_FLAG_AT;
    assert_eq!(auth_data[32], 0x5D);
    assert_eq!(auth_data[32], expected_flags);
    assert_eq!(&auth_data[33..37], &0u32.to_be_bytes());
    assert_eq!(&auth_data[37..53], &ASTRALIS_AAGUID);
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    assert_eq!(cred_id_len, 32);
    let cred_id = &auth_data[55..55 + cred_id_len];
    assert_eq!(BASE64URL_NO_PAD.encode(cred_id), entry.credential_id_b64);

    // Decode COSE_Key CBOR for ES256 (kty=2, alg=-7, crv=1, x=32B, y=32B)
    let cose_cbor: CborValue = ciborium::from_reader(&auth_data[55 + cred_id_len..]).unwrap();
    let cose = cbor_map_to_int_keys(&cose_cbor);
    assert_eq!(cose[&1], CborValue::Integer(2.into()));
    assert_eq!(cose[&3], CborValue::Integer((-7).into()));
    assert_eq!(cose[&-1], CborValue::Integer(1.into()));
    let CborValue::Bytes(x) = &cose[&-2] else {
        panic!("expected x coordinate bytes");
    };
    let CborValue::Bytes(y) = &cose[&-3] else {
        panic!("expected y coordinate bytes");
    };
    assert_eq!(x.len(), 32);
    assert_eq!(y.len(), 32);

    // Assert twice and verify sign_count increments + real ECDSA DER signature verification
    for expected_count in 1u32..=2 {
        let assert_req = AssertPasskeyRequest {
            rp_id: "example.com".to_string(),
            origin: "https://app.example.com".to_string(),
            challenge: format!("assert-challenge-{expected_count}").into_bytes(),
            cross_origin: false,
        };
        let assert_resp = get_assertion(&mut entry, assert_req.clone()).unwrap();
        assert_eq!(entry.sign_count, expected_count);
        assert!(entry.last_used_at.is_some());

        // ASN.1 DER ECDSA SEQUENCE starts with 0x30
        let sig_bytes = BASE64URL_NO_PAD
            .decode(&assert_resp.signature_b64url)
            .unwrap();
        assert_eq!(sig_bytes[0], 0x30);

        let assert_auth_data = BASE64URL_NO_PAD
            .decode(&assert_resp.authenticator_data_b64url)
            .unwrap();
        assert_eq!(assert_auth_data.len(), 37);
        assert_eq!(&assert_auth_data[33..37], &expected_count.to_be_bytes());

        assert!(verify_assertion(&entry, &assert_req, &assert_resp).unwrap());
    }
}

#[test]
fn passkey_ed25519_create_assert_verify_and_cbor_layout() {
    let create_req = CreatePasskeyRequest {
        rp_id: "secure.dev".to_string(),
        rp_name: "Secure Dev".to_string(),
        origin: "https://secure.dev:8443".to_string(),
        user_id: b"user-id-ed25519".to_vec(),
        user_name: "bob".to_string(),
        user_display_name: "Bob".to_string(),
        challenge: b"ed25519-create-challenge".to_vec(),
        algorithm: PasskeyAlgorithm::Ed25519,
        discoverable: true,
        backup_eligible: false,
        cross_origin: false,
    };

    let (mut entry, create_resp) = create_credential(create_req).unwrap();
    assert_eq!(create_resp.public_key_algorithm, -8);

    // Verify COSE_Key CBOR for Ed25519 (kty=1, alg=-8, crv=6, x=32B) and non-backup flags 0x45
    let auth_data = BASE64URL_NO_PAD
        .decode(&create_resp.authenticator_data_b64url)
        .unwrap();
    assert_eq!(auth_data[32], 0x45); // UP | UV | AT
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cose_cbor: CborValue = ciborium::from_reader(&auth_data[55 + cred_id_len..]).unwrap();
    let cose = cbor_map_to_int_keys(&cose_cbor);
    assert_eq!(cose[&1], CborValue::Integer(1.into()));
    assert_eq!(cose[&3], CborValue::Integer((-8).into()));
    assert_eq!(cose[&-1], CborValue::Integer(6.into()));
    let CborValue::Bytes(pk_bytes) = &cose[&-2] else {
        panic!("expected Ed25519 x bytes");
    };
    assert_eq!(pk_bytes.len(), 32);

    let assert_req = AssertPasskeyRequest {
        rp_id: "secure.dev".to_string(),
        origin: "https://secure.dev:8443".to_string(),
        challenge: b"ed25519-assert-challenge".to_vec(),
        cross_origin: false,
    };
    let assert_resp = get_assertion(&mut entry, assert_req.clone()).unwrap();
    assert_eq!(entry.sign_count, 1);

    let sig_bytes = BASE64URL_NO_PAD
        .decode(&assert_resp.signature_b64url)
        .unwrap();
    assert_eq!(sig_bytes.len(), 64);

    assert!(verify_assertion(&entry, &assert_req, &assert_resp).unwrap());
}

#[test]
fn passkey_rejects_spoofed_origins_and_tampered_assertions() {
    // Valid cases
    assert!(validate_origin_for_rp_id("https://example.com", "example.com").is_ok());
    assert!(validate_origin_for_rp_id("https://sub.example.com:8443", "example.com").is_ok());
    assert!(validate_origin_for_rp_id("http://localhost:3000", "localhost").is_ok());

    // Spoofed / invalid cases
    for (origin, rp_id) in [
        ("https://evil-example.com", "example.com"),
        ("https://example.com.attacker.org", "example.com"),
        ("http://example.com", "example.com"),
        ("https://other.org", "example.com"),
        ("https://victim.co.uk", "co.uk"),
        ("https://example.com", "com"),
        ("https://127.0.0.1", "127.0.0.1"),
        ("https://example.com/extra/path", "example.com"),
        ("https://user@example.com", "example.com"),
    ] {
        assert!(
            matches!(
                validate_origin_for_rp_id(origin, rp_id),
                Err(VaultError::OriginMismatch { .. })
            ),
            "expected OriginMismatch for origin={origin} rp_id={rp_id}"
        );
    }

    // Create legitimate credential then attempt spoofed assertion
    let (mut entry, _) = create_credential(CreatePasskeyRequest {
        rp_id: "bank.example".into(),
        rp_name: "Bank".into(),
        origin: "https://bank.example".into(),
        user_id: b"uid".to_vec(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        challenge: b"chal1".to_vec(),
        algorithm: PasskeyAlgorithm::Es256,
        discoverable: true,
        backup_eligible: true,
        cross_origin: false,
    })
    .unwrap();

    let spoofed_req = AssertPasskeyRequest {
        rp_id: "bank.example".into(),
        origin: "https://bank.example.evil.com".into(),
        challenge: b"chal2".to_vec(),
        cross_origin: false,
    };
    assert!(matches!(
        get_assertion(&mut entry, spoofed_req),
        Err(VaultError::OriginMismatch { .. })
    ));
    // sign_count MUST NOT increment on rejected assertion
    assert_eq!(entry.sign_count, 0);

    // Valid assertion then tamper with signature, challenge, and authenticatorData
    let valid_req = AssertPasskeyRequest {
        rp_id: "bank.example".into(),
        origin: "https://login.bank.example".into(),
        challenge: b"real-challenge".to_vec(),
        cross_origin: false,
    };
    let valid_resp = get_assertion(&mut entry, valid_req.clone()).unwrap();
    assert!(verify_assertion(&entry, &valid_req, &valid_resp).unwrap());

    // Wrong challenge
    let mut wrong_chal_req = valid_req.clone();
    wrong_chal_req.challenge = b"different-challenge".to_vec();
    assert!(!verify_assertion(&entry, &wrong_chal_req, &valid_resp).unwrap());

    // Tampered signature
    let mut bad_sig_resp = valid_resp.clone();
    let mut sig = BASE64URL_NO_PAD
        .decode(&bad_sig_resp.signature_b64url)
        .unwrap();
    let last = sig.len() - 1;
    sig[last] ^= 0xFF;
    bad_sig_resp.signature_b64url = BASE64URL_NO_PAD.encode(&sig);
    assert!(!verify_assertion(&entry, &valid_req, &bad_sig_resp).unwrap());

    // Tampered authenticatorData
    let mut bad_auth_resp = valid_resp;
    let mut auth = BASE64URL_NO_PAD
        .decode(&bad_auth_resp.authenticator_data_b64url)
        .unwrap();
    auth[36] ^= 0x01;
    bad_auth_resp.authenticator_data_b64url = BASE64URL_NO_PAD.encode(&auth);
    assert!(!verify_assertion(&entry, &valid_req, &bad_auth_resp).unwrap());
}

#[test]
fn vault_passkey_crud_and_rp_lookup() {
    let mut vault = Vault::new();
    let (entry, _) = vault
        .create_passkey(CreatePasskeyRequest {
            rp_id: "astralis.org".into(),
            rp_name: "Astralis".into(),
            origin: "https://astralis.org".into(),
            user_id: b"u-astralis".to_vec(),
            user_name: "dev".into(),
            user_display_name: "Developer".into(),
            challenge: b"c1".to_vec(),
            algorithm: PasskeyAlgorithm::Ed25519,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();

    assert_eq!(vault.find_passkeys_for_rp("ASTRALIS.ORG").len(), 1);
    assert_eq!(
        vault
            .find_passkeys_for_origin("https://id.astralis.org")
            .len(),
        1
    );
    assert!(
        vault
            .find_passkeys_for_origin("https://not-astralis.org")
            .is_empty()
    );

    let req = AssertPasskeyRequest {
        rp_id: "astralis.org".into(),
        origin: "https://id.astralis.org".into(),
        challenge: b"c2".to_vec(),
        cross_origin: false,
    };
    let resp = vault
        .assert_passkey(&entry.credential_id_b64, req.clone())
        .unwrap();
    let updated = vault.get_passkey(&entry.id).unwrap();
    assert_eq!(updated.sign_count, 1);
    assert!(verify_assertion(updated, &req, &resp).unwrap());

    assert!(vault.delete_passkey(&entry.id));
    assert!(vault.find_passkeys_for_rp("astralis.org").is_empty());
}

// =============================================================================
// 3. System Keyring Backends & Helper Tests
// =============================================================================

struct AlwaysUnavailableKeyring;

impl SystemKeyring for AlwaysUnavailableKeyring {
    fn set_secret(&self, _service: &str, _account: &str, _secret: &[u8]) -> astralis_vault::Result<()> {
        Err(VaultError::Keyring("daemon unavailable".into()))
    }

    fn get_secret(
        &self,
        _service: &str,
        _account: &str,
    ) -> astralis_vault::Result<Option<Zeroizing<Vec<u8>>>> {
        Err(VaultError::Keyring("daemon unavailable".into()))
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> astralis_vault::Result<bool> {
        Err(VaultError::Keyring("daemon unavailable".into()))
    }

    fn backend_name(&self) -> &'static str {
        "unavailable-test-backend"
    }
}

#[test]
fn memory_and_encrypted_file_keyrings_work_and_encrypt_at_rest() {
    let mem = MemoryKeyring::new();
    assert_eq!(mem.backend_name(), "memory");
    assert_eq!(mem.get_secret("svc", "acct").unwrap(), None);
    mem.set_secret("svc", "acct", b"secret-bytes-123").unwrap();
    assert_eq!(
        mem.get_secret("svc", "acct").unwrap().unwrap().as_slice(),
        b"secret-bytes-123"
    );
    assert!(mem.delete_secret("svc", "acct").unwrap());
    assert!(!mem.delete_secret("svc", "acct").unwrap());

    // EncryptedFileKeyring persistence + ciphertext check + wrong key failure
    let dir = tempdir().unwrap();
    let kr_path = dir.path().join("fallback.akeyring");
    let key = [0x42u8; 32];
    let file_kr = EncryptedFileKeyring::new(&kr_path, key);
    assert_eq!(file_kr.backend_name(), "encrypted-file");
    file_kr
        .set_secret(
            ASTRALIS_KEYRING_SERVICE,
            "vault-master-key-default",
            b"super-secret-master-key-bytes",
        )
        .unwrap();

    // Verify encrypted at rest and 0600 permissions
    let disk_raw = std::fs::read_to_string(&kr_path).unwrap();
    assert!(!disk_raw.contains("super-secret-master-key-bytes"));
    assert!(!disk_raw.contains("vault-master-key-default"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kr_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Reopen with same key
    let reopened = EncryptedFileKeyring::new(&kr_path, key);
    assert_eq!(
        reopened
            .get_secret(ASTRALIS_KEYRING_SERVICE, "vault-master-key-default")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"super-secret-master-key-bytes"
    );

    // Reopen with wrong key must fail
    let wrong_key_kr = EncryptedFileKeyring::new(&kr_path, [0x99u8; 32]);
    assert!(
        wrong_key_kr
            .get_secret(ASTRALIS_KEYRING_SERVICE, "vault-master-key-default")
            .is_err()
    );

    assert!(
        reopened
            .delete_secret(ASTRALIS_KEYRING_SERVICE, "vault-master-key-default")
            .unwrap()
    );
    assert_eq!(
        reopened
            .get_secret(ASTRALIS_KEYRING_SERVICE, "vault-master-key-default")
            .unwrap(),
        None
    );

    // Machine-key derived encrypted file keyring roundtrip
    let machine_kr = EncryptedFileKeyring::with_machine_key(dir.path().join("machine.akeyring"));
    machine_kr.set_secret("svc", "u", b"machine-protected").unwrap();
    assert_eq!(
        machine_kr.get_secret("svc", "u").unwrap().unwrap().as_slice(),
        b"machine-protected"
    );
}

#[test]
fn auto_keyring_and_vault_keyring_helper() {
    // Native OS keyring name check & non-panicking probe
    let os = OsKeyring::new();
    #[cfg(target_os = "linux")]
    assert_eq!(os.backend_name(), "linux-secret-service");
    #[cfg(target_os = "windows")]
    assert_eq!(os.backend_name(), "windows-credential-manager");
    #[cfg(target_os = "macos")]
    assert_eq!(os.backend_name(), "macos-keychain");
    let _ = os.is_available();

    // AutoKeyring falls back gracefully when primary backend fails
    let dir = tempdir().unwrap();
    let fallback_file = dir.path().join("auto_fallback.akeyring");
    let auto_custom = AutoKeyring::with_custom(
        Box::new(AlwaysUnavailableKeyring),
        Box::new(EncryptedFileKeyring::with_machine_key(&fallback_file)),
    );
    assert_eq!(auto_custom.active_backend(), "encrypted-file");
    assert!(!auto_custom.is_using_os_keyring());

    let helper = VaultKeyringHelper::new(auto_custom);
    assert_eq!(
        VaultKeyringHelper::<AutoKeyring>::account_for_profile("work"),
        "vault-master-key-work"
    );
    assert_eq!(
        VaultKeyringHelper::<AutoKeyring>::account_for_profile("  "),
        "vault-master-key-default"
    );

    let key1 = helper.get_or_create_master_key("work").unwrap();
    let key2 = helper.get_or_create_master_key("work").unwrap();
    assert_eq!(key1.as_ref(), key2.as_ref());
    assert_eq!(
        helper.get_master_key("work").unwrap().unwrap().as_slice(),
        key1.as_ref()
    );
    assert!(helper.delete_master_key("work").unwrap());
    assert_eq!(helper.get_master_key("work").unwrap(), None);

    // Real AutoKeyring::with_fallback_file works cleanly in headless CI or desktop
    let auto_live = AutoKeyring::with_fallback_file(dir.path().join("live_fallback.akeyring"));
    assert!(!auto_live.active_backend().is_empty());
    let live_helper = VaultKeyringHelper::new(auto_live);
    let test_profile = format!("ci-test-{}", uuid::Uuid::new_v4());
    live_helper
        .store_master_key(&test_profile, b"master-key-test-value")
        .unwrap();
    assert_eq!(
        live_helper
            .get_master_key(&test_profile)
            .unwrap()
            .unwrap()
            .as_slice(),
        b"master-key-test-value"
    );
    assert!(live_helper.delete_master_key(&test_profile).unwrap());
}

// =============================================================================
// 4. Browser Password Importer Tests (ALL Formats + Auto + Conflicts)
// =============================================================================

#[test]
fn import_chrome_csv_auto_detect() {
    let csv_data = b"name,url,username,password,note\n\
GitHub,https://github.com/login,octocat,gh-pass-1,Work account\n\
Rust,https://crates.io/,ferris,crab-pass-2,\n";

    assert_eq!(detect_format(csv_data).unwrap(), ImportFormat::ChromeCsv);
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(report.imported, 2);
    assert_eq!(report.failed, 0);
    assert_eq!(vault.passwords().len(), 2);
    assert_eq!(vault.passwords()[0].origin, "https://github.com");
    assert_eq!(vault.passwords()[0].notes, "Work account");
}

#[test]
fn import_firefox_csv_auto_detect() {
    let csv_data = b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
\"https://mozilla.org\",\"fox@example.com\",\"ff-secret\",\"\",\"https://mozilla.org\",\"{guid-1}\",\"1700000000000\",\"1700000500000\",\"1700001000000\"\n";

    assert_eq!(detect_format(csv_data).unwrap(), ImportFormat::FirefoxCsv);
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::FirefoxCsv);
    assert_eq!(report.imported, 1);
    let entry = &vault.passwords()[0];
    assert_eq!(entry.origin, "https://mozilla.org");
    assert_eq!(entry.username, "fox@example.com");
    assert_eq!(entry.password, "ff-secret");
    assert!(entry.created_at.starts_with("2023-11-14T"));
}

#[test]
fn import_firefox_logins_json_plaintext_and_nss_warning() {
    let json_data = br#"{
        "nextId": 3,
        "logins": [
            {
                "id": 1,
                "hostname": "https://plain.example.com",
                "username": "alice",
                "password": "plain-password",
                "timeCreated": 1700000000000,
                "timePasswordChanged": 1700001000000
            },
            {
                "id": 2,
                "hostname": "https://encrypted.example.com",
                "encryptedUsername": "MDoEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcEC...",
                "encryptedPassword": "MDIEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcEC..."
            }
        ]
    }"#;

    assert_eq!(
        detect_format(json_data).unwrap(),
        ImportFormat::FirefoxLoginsJson
    );
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, json_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::FirefoxLoginsJson);
    assert_eq!(report.imported, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("NSS-encrypted"));
    assert_eq!(vault.passwords()[0].password, "plain-password");
}

#[test]
fn import_safari_csv_with_otpauth_auto_detect() {
    let csv_data = b"Title,URL,Username,Password,Notes,OTPAuth\n\
iCloud,https://icloud.com,apple@example.com,safari-pw-1,Personal,otpauth://totp/iCloud:apple@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Apple\n";

    assert_eq!(detect_format(csv_data).unwrap(), ImportFormat::SafariCsv);
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::SafariCsv);
    assert_eq!(report.imported, 1);
    let entry = &vault.passwords()[0];
    assert_eq!(entry.title, "iCloud");
    assert_eq!(entry.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
}

#[test]
fn import_bitwarden_json_and_csv_auto_detect() {
    let bw_json = br#"{
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Engineering" }],
        "items": [
            {
                "id": "i1",
                "type": 1,
                "folderId": "f1",
                "name": "GitLab",
                "notes": "SSH + web",
                "login": {
                    "uris": [{ "uri": "https://gitlab.com/users/sign_in" }],
                    "username": "dev@corp.io",
                    "password": "bw-json-password",
                    "totp": "otpauth://totp/GitLab?secret=NB2HI4DTHIXS6"
                }
            },
            {
                "id": "i2",
                "type": 2,
                "name": "Recovery Note"
            }
        ]
    }"#;

    assert_eq!(detect_format(bw_json).unwrap(), ImportFormat::BitwardenJson);
    let mut vault = Vault::new();
    let rep_json = import_bytes(&mut vault, bw_json, &ImportOptions::default()).unwrap();
    assert_eq!(rep_json.format_detected, ImportFormat::BitwardenJson);
    assert_eq!(rep_json.imported, 1);
    assert_eq!(rep_json.skipped, 1);
    assert_eq!(rep_json.warnings.len(), 1);
    assert_eq!(vault.passwords()[0].tags, vec!["Engineering"]);
    assert_eq!(
        vault.passwords()[0].totp_secret.as_deref(),
        Some("NB2HI4DTHIXS6")
    );

    // Encrypted Bitwarden JSON must error clearly
    let bw_enc = br#"{ "encrypted": true, "items": [] }"#;
    assert!(import_bytes(&mut vault, bw_enc, &ImportOptions::default()).is_err());

    // Bitwarden CSV
    let bw_csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Finance,1,login,Stripe,Billing,,0,https://dashboard.stripe.com/login,fin@corp.io,bw-csv-pass,KRSXG5CTMVRXEZLU\n\
Personal,0,note,WiFi,,\"\",0,,,,\n";

    assert_eq!(detect_format(bw_csv).unwrap(), ImportFormat::BitwardenCsv);
    let rep_csv = import_bytes(&mut vault, bw_csv, &ImportOptions::default()).unwrap();
    assert_eq!(rep_csv.format_detected, ImportFormat::BitwardenCsv);
    assert_eq!(rep_csv.imported, 1);
    assert_eq!(rep_csv.skipped, 1);
    assert_eq!(vault.passwords().len(), 2);
    assert_eq!(vault.passwords()[1].tags, vec!["Finance"]);
    assert_eq!(
        vault.passwords()[1].totp_secret.as_deref(),
        Some("KRSXG5CTMVRXEZLU")
    );
}

#[test]
fn import_chromium_sqlite_plaintext_v10_and_v11() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("Login Data");

    // Build a real synthetic Chromium `Login Data` SQLite DB
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE logins (
            origin_url VARCHAR NOT NULL,
            action_url VARCHAR,
            username_value VARCHAR,
            password_value BLOB,
            signon_realm VARCHAR NOT NULL,
            display_name VARCHAR,
            date_created INTEGER NOT NULL,
            date_password_modified INTEGER NOT NULL,
            blacklisted_by_user INTEGER NOT NULL DEFAULT 0
        );",
    )
    .unwrap();

    // WebKit timestamp for 2024-01-01T00:00:00Z = (1704067200 + 11644473600) * 1_000_000
    let webkit_2024: i64 = (1_704_067_200i64 + 11_644_473_600i64) * 1_000_000;
    let v10_blob = encrypt_chromium_v10_linux("chromium-v10-peanuts-secret!", None);
    let v11_secret = "gnome-keyring-chrome-safe-storage-key";
    let v11_blob = encrypt_chromium_v11_linux("chromium-v11-keyring-secret!", v11_secret);

    // 1. Plaintext row
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
        rusqlite::params![
            "https://plain.chromium.test/login",
            "https://plain.chromium.test/auth",
            "plain_user",
            b"plain-db-pass".as_slice(),
            "https://plain.chromium.test/",
            "Plain Site",
            webkit_2024,
            webkit_2024,
        ],
    )
    .unwrap();

    // 2. Linux v10 encrypted row (PBKDF2-HMAC-SHA1 "peanuts" + AES-128-CBC)
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
        rusqlite::params![
            "https://v10.chromium.test/signin",
            "https://v10.chromium.test/signin",
            "v10_user",
            v10_blob.as_slice(),
            "https://v10.chromium.test/",
            "V10 Site",
            webkit_2024,
            webkit_2024,
        ],
    )
    .unwrap();

    // 3. Linux v11 encrypted row (custom OS Secret Service key)
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
        rusqlite::params![
            "https://v11.chromium.test/signin",
            "https://v11.chromium.test/signin",
            "v11_user",
            v11_blob.as_slice(),
            "https://v11.chromium.test/",
            "V11 Site",
            webkit_2024,
            webkit_2024,
        ],
    )
    .unwrap();

    // 4. Blacklisted "never save" row (should be skipped)
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
        rusqlite::params![
            "https://never.chromium.test/",
            "",
            "",
            b"".as_slice(),
            "https://never.chromium.test/",
            "",
            webkit_2024,
            webkit_2024,
        ],
    )
    .unwrap();
    drop(conn);

    // First import WITHOUT v11 secret: plaintext + v10 succeed, v11 fails with clear warning, blacklisted skipped
    let mut vault_no_v11 = Vault::new();
    let rep_no_v11 = import_file(&mut vault_no_v11, &db_path, &ImportOptions::default()).unwrap();
    assert_eq!(rep_no_v11.format_detected, ImportFormat::ChromiumSqlite);
    assert_eq!(rep_no_v11.imported, 2);
    assert_eq!(rep_no_v11.skipped, 1);
    assert_eq!(rep_no_v11.failed, 1);
    assert_eq!(rep_no_v11.warnings.len(), 1);

    // Now import WITH v11 secret: all 3 credentials decrypt cleanly!
    let mut vault_full = Vault::new();
    let opts = ImportOptions {
        format: ImportFormat::Auto,
        conflict_policy: ImportConflictPolicy::SkipDuplicates,
        chromium_v11_secret: Some(v11_secret.to_string()),
        ..Default::default()
    };
    let rep_full = import_file(&mut vault_full, &db_path, &opts).unwrap();
    assert_eq!(rep_full.format_detected, ImportFormat::ChromiumSqlite);
    assert_eq!(rep_full.imported, 3);
    assert_eq!(rep_full.skipped, 1);
    assert_eq!(rep_full.failed, 0);

    let by_user: HashMap<&str, &PasswordEntry> = vault_full
        .passwords()
        .iter()
        .map(|p| (p.username.as_str(), p))
        .collect();
    assert_eq!(by_user["plain_user"].password, "plain-db-pass");
    assert_eq!(by_user["v10_user"].password, "chromium-v10-peanuts-secret!");
    assert_eq!(by_user["v11_user"].password, "chromium-v11-keyring-secret!");
    assert!(by_user["v10_user"].created_at.starts_with("2024-01-01T00:00:00"));
}

#[test]
fn import_astralis_json_and_conflict_policies() {
    let mut source = Vault::new();
    source.add_password(sample_password("https://site.example", "alice", "v1-pass"));
    let (pk, _) = source
        .create_passkey(CreatePasskeyRequest {
            rp_id: "site.example".into(),
            rp_name: "Site".into(),
            origin: "https://site.example".into(),
            user_id: b"alice-id".to_vec(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            challenge: b"chal".to_vec(),
            algorithm: PasskeyAlgorithm::Es256,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();

    let exported = source.export_canonical_json().unwrap();
    assert_eq!(
        detect_format(exported.as_bytes()).unwrap(),
        ImportFormat::AstralisJson
    );

    // Import into empty target vault
    let mut target = Vault::new();
    let r1 = import_bytes(&mut target, exported.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(r1.format_detected, ImportFormat::AstralisJson);
    assert_eq!(r1.imported, 2); // 1 password + 1 passkey
    assert_eq!(target.passwords().len(), 1);
    assert_eq!(target.passkeys().len(), 1);

    // Imported passkey still produces valid cryptographic assertions
    let req = AssertPasskeyRequest {
        rp_id: "site.example".into(),
        origin: "https://site.example".into(),
        challenge: b"verify-imported".to_vec(),
        cross_origin: false,
    };
    let resp = target
        .assert_passkey(&pk.credential_id_b64, req.clone())
        .unwrap();
    assert!(verify_assertion(&target.passkeys()[0], &req, &resp).unwrap());

    // Conflict policy tests via Chrome CSV
    let dup_csv = b"name,url,username,password\nSite,https://site.example/login,alice,v2-pass\n";

    // 1. SkipDuplicates
    let r_skip = import_bytes(
        &mut target,
        dup_csv,
        &ImportOptions {
            conflict_policy: ImportConflictPolicy::SkipDuplicates,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r_skip.skipped, 1);
    assert_eq!(r_skip.imported, 0);
    assert_eq!(target.passwords()[0].password, "v1-pass");

    // 2. Overwrite
    let r_overwrite = import_bytes(
        &mut target,
        dup_csv,
        &ImportOptions {
            conflict_policy: ImportConflictPolicy::Overwrite,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r_overwrite.updated, 1);
    assert_eq!(target.passwords().len(), 1);
    assert_eq!(target.passwords()[0].password, "v2-pass");

    // 3. KeepBoth
    let dup_csv_v3 = b"name,url,username,password\nSite,https://site.example/login,alice,v3-pass\n";
    let r_keep = import_bytes(
        &mut target,
        dup_csv_v3,
        &ImportOptions {
            conflict_policy: ImportConflictPolicy::KeepBoth,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r_keep.imported, 1);
    assert_eq!(target.passwords().len(), 2);
}

#[test]
fn avault_default_production_kdf_save_and_open() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("prod.avault");

    let mut vault = Vault::new();
    vault.add_password(sample_password(
        "https://prod.example.com",
        "prod-user",
        "prod-secret",
    ));
    vault.save(&path, "strong-production-passphrase").unwrap();

    let envelope = VaultEnvelope::from_json_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(envelope.kdf.memory_kib, 65_536);
    assert_eq!(envelope.kdf.iterations, 3);
    assert_eq!(envelope.kdf.parallelism, 4);

    let reopened = Vault::open(&path, "strong-production-passphrase").unwrap();
    assert_eq!(reopened.passwords().len(), 1);
    assert_eq!(reopened.passwords()[0].password, "prod-secret");
}

#[test]
fn passkey_cross_key_verification_fails_and_input_validation() {
    // Reject empty challenge and oversized user_id
    assert!(
        create_credential(CreatePasskeyRequest {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            origin: "https://example.com".into(),
            user_id: b"uid".to_vec(),
            user_name: "u".into(),
            user_display_name: "U".into(),
            challenge: Vec::new(),
            algorithm: PasskeyAlgorithm::Es256,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .is_err()
    );
    assert!(
        create_credential(CreatePasskeyRequest {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            origin: "https://example.com".into(),
            user_id: vec![1u8; 65],
            user_name: "u".into(),
            user_display_name: "U".into(),
            challenge: b"chal".to_vec(),
            algorithm: PasskeyAlgorithm::Ed25519,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .is_err()
    );

    // Cross-key verification failure for both ES256 and Ed25519
    for alg in [PasskeyAlgorithm::Es256, PasskeyAlgorithm::Ed25519] {
        let (mut key_a, _) = create_credential(CreatePasskeyRequest {
            rp_id: "cross.example".into(),
            rp_name: "Cross".into(),
            origin: "https://cross.example".into(),
            user_id: b"user-a".to_vec(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            challenge: b"reg-a".to_vec(),
            algorithm: alg,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();

        let (mut key_b, _) = create_credential(CreatePasskeyRequest {
            rp_id: "cross.example".into(),
            rp_name: "Cross".into(),
            origin: "https://cross.example".into(),
            user_id: b"user-a".to_vec(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            challenge: b"reg-b".to_vec(),
            algorithm: alg,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();
        // Force identical credential_id so verification reaches cryptographic signature check
        key_b.credential_id_b64 = key_a.credential_id_b64.clone();

        let req = AssertPasskeyRequest {
            rp_id: "cross.example".into(),
            origin: "https://cross.example".into(),
            challenge: b"assert-chal".to_vec(),
            cross_origin: false,
        };
        let resp = get_assertion(&mut key_a, req.clone()).unwrap();
        assert!(verify_assertion(&key_a, &req, &resp).unwrap());
        assert!(!verify_assertion(&key_b, &req, &resp).unwrap());

        // Tampered user_handle_b64url must also fail verification
        let mut bad_handle = resp;
        bad_handle.user_handle_b64url = BASE64URL_NO_PAD.encode(b"other-user");
        assert!(!verify_assertion(&key_a, &req, &bad_handle).unwrap());
    }
}

#[test]
fn import_utf8_bom_and_schemeless_domain_uri() {
    // UTF-8 BOM prefixed Chrome CSV + schemeless domain URI
    let csv_with_bom = "\u{feff}name,url,username,password\nGitHub,github.com/login,octo,bom-pass\n";
    let mut vault = Vault::new();
    let report = import_bytes(
        &mut vault,
        csv_with_bom.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(report.imported, 1);
    assert_eq!(vault.passwords()[0].origin, "https://github.com");

    // Must match HTTPS lookup via find_passwords_for_url
    let matches = vault.find_passwords_for_url(&Url::parse("https://github.com/settings").unwrap());
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].password, "bom-pass");
}

#[test]
fn chromium_macos_v10_decryption_works() {
    use aes::Aes128;
    use cbc::Encryptor;
    use cbc::cipher::block_padding::Pkcs7;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    use pbkdf2::pbkdf2_hmac;
    use sha1::Sha1;

    let mac_secret = "macos-chrome-safe-storage-secret";
    let mut key = [0u8; 16];
    pbkdf2_hmac::<Sha1>(mac_secret.as_bytes(), b"saltysalt", 1003, &mut key);
    let iv = [0x20u8; 16];
    let ct = Encryptor::<Aes128>::new(&key.into(), &iv.into())
        .encrypt_padded_vec::<Pkcs7>(b"macos-v10-password!");

    let mut blob = b"v10".to_vec();
    blob.extend_from_slice(&ct);

    let opts = ImportOptions {
        chromium_macos_secret: Some(mac_secret.to_string()),
        ..Default::default()
    };
    let decrypted = astralis_vault::decrypt_chromium_password(&blob, &opts).unwrap();
    assert_eq!(decrypted, "macos-v10-password!");
}
