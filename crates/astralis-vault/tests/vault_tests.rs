use std::collections::HashMap;

use astralis_vault::{
    ASTRALIS_AAGUID, ASTRALIS_KEYRING_SERVICE, AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_BE,
    AUTH_DATA_FLAG_BS, AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV, AVAULT_MAGIC, AVAULT_VERSION,
    AssertPasskeyRequest, AutoKeyring, CIPHER_XCHACHA20POLY1305, ChromiumBrowserBrand,
    CreatePasskeyRequest, EncryptedFileKeyring, ImportConflictPolicy, ImportFormat, ImportOptions,
    KDF_ALGORITHM_ARGON2ID, KdfParams, MemoryKeyring, OsKeyring, PasskeyAlgorithm, PasswordEntry,
    PasswordGenOptions, SystemKeyring, Vault, VaultEnvelope, VaultError, VaultKeyringHelper,
    astralis_aaguid_string, create_credential, decrypt_chromium_password, detect_format,
    encrypt_chromium_v10_linux, encrypt_chromium_v10_windows_aes_gcm, encrypt_chromium_v11_linux,
    encrypt_chromium_v11_windows_aes_gcm, extract_chromium_local_state_dpapi_blob, get_assertion,
    import_bytes, import_chromium_sqlite_path, import_file, local_state_has_app_bound_key,
    normalize_origin, open_envelope, registrable_domain, resolve_chromium_import_options,
    validate_origin_for_rp_id, verify_assertion,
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
    let decrypted = decrypt_chromium_password(&blob, &opts).unwrap();
    assert_eq!(decrypted, "macos-v10-password!");
}

// =============================================================================
// 5. Chrome CSV Edge Cases, Export Roundtrips, .avault Re-Import & Chromium v10/v11/v20
// =============================================================================

#[test]
fn import_chrome_csv_4col_5col_crlf_lf_bom_quoted_bom_and_whitespace_preservation() {
    // 4-column CRLF with leading blank lines and UTF-8 BOM
    let csv_4col = "\u{feff}\r\n\r\nname,url,username,password\r\n\
        Portal,https://portal.example.com/login,\"  spaced_user  \",\"  p@ss, \"\"quoted\"\" \nline2  \"\r\n";

    assert_eq!(
        detect_format(csv_4col.as_bytes()).unwrap(),
        ImportFormat::ChromeCsv
    );
    let mut vault = Vault::new();
    let r1 = import_bytes(&mut vault, csv_4col.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(r1.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(r1.imported, 1);
    assert_eq!(r1.failed, 0);
    let e1 = &vault.passwords()[0];
    assert_eq!(e1.title, "Portal");
    assert_eq!(e1.origin, "https://portal.example.com");
    assert_eq!(e1.username, "  spaced_user  ");
    assert_eq!(e1.password, "  p@ss, \"quoted\" \nline2  ");

    // Standard 5-column LF Chrome CSV with quoted BOM header (`"\u{feff}name"`), multiline quoted notes,
    // and leading/trailing spaces in notes & password.
    let csv_5col = "\"\u{feff}name\",\"url\",\"username\",\"password\",\"note\"\n\
        \"Notes App\",\"https://notes.example.org/app\",\"alice\",\"\tleading-tab \",\"  note line 1, \"\"hi\"\"\nnote line 2  \"\n";

    assert_eq!(
        detect_format(csv_5col.as_bytes()).unwrap(),
        ImportFormat::ChromeCsv
    );
    let r2 = import_bytes(&mut vault, csv_5col.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(r2.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(r2.imported, 1);
    let e2 = &vault.passwords()[1];
    assert_eq!(e2.title, "Notes App");
    assert_eq!(e2.origin, "https://notes.example.org");
    assert_eq!(e2.username, "alice");
    assert_eq!(e2.password, "\tleading-tab ");
    assert_eq!(e2.notes, "  note line 1, \"hi\"\nnote line 2  ");

    // Empty earlier candidate column falls through (`name` empty -> `title`; `note` empty -> `notes`).
    let csv_fallback = "name,title,url,username,password,note,notes\n\
        ,Fallback Title,https://fallback.example.org/,bob,pw-fb,,\"  from notes col  \"\n";
    assert_eq!(
        detect_format(csv_fallback.as_bytes()).unwrap(),
        ImportFormat::ChromeCsv
    );
    let r3 = import_bytes(
        &mut vault,
        csv_fallback.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(r3.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(r3.imported, 1);
    let e3 = &vault.passwords()[2];
    assert_eq!(e3.title, "Fallback Title");
    assert_eq!(e3.notes, "  from notes col  ");
}

#[test]
fn import_firefox_csv_empty_url_falls_through_to_form_action_origin() {
    let csv_data = b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
        ,fox-user,\" pw with spaces \",,https://auth.firefox.test/submit,{guid},1700000000000,1700000500000,1700001000000\n";

    assert_eq!(detect_format(csv_data).unwrap(), ImportFormat::FirefoxCsv);
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::FirefoxCsv);
    assert_eq!(report.imported, 1);
    assert_eq!(vault.passwords()[0].origin, "https://auth.firefox.test");
    assert_eq!(vault.passwords()[0].url, "https://auth.firefox.test/submit");
    assert_eq!(vault.passwords()[0].password, " pw with spaces ");
}

#[test]
fn import_chrome_csv_android_opaque_urls_and_empty_url_dedup() {
    let csv_data = b"name,url,username,password,note\n\
        Android App,android://abc123hash@com.example.wallet/,wallet_user,wallet-pw,Mobile\n\
        Opaque Android,android:com.opaque.app,opaque_user,opaque-pw,\n\
        Opaque Mail,mailto:ops@example.com,ops_user,mail-pw,\n\
        Local File,file:///etc/hosts,root,file-pw,\n\
        Router,,admin,router-pass,Home router\n\
        NAS,,admin,nas-pass,Home NAS\n\
        router,,admin,router-dup-pass,Duplicate of Router\n";

    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromeCsv);
    // 6 distinct entries imported; 7th ("router" + empty url + "admin") skipped as duplicate!
    assert_eq!(report.imported, 6);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.failed, 0);

    let by_title: HashMap<&str, &PasswordEntry> = vault
        .passwords()
        .iter()
        .map(|e| (e.title.as_str(), e))
        .collect();

    assert_eq!(by_title["Android App"].origin, "android://com.example.wallet");
    assert_eq!(
        by_title["Android App"].url,
        "android://abc123hash@com.example.wallet/"
    );
    assert_eq!(by_title["Opaque Android"].origin, "android:com.opaque.app");
    assert_eq!(by_title["Opaque Mail"].origin, "mailto:ops@example.com");
    assert_eq!(by_title["Local File"].origin, "file:///etc/hosts");
    assert_eq!(by_title["Router"].password, "router-pass");
    assert_eq!(by_title["NAS"].password, "nas-pass");
}

#[test]
fn import_safari_title_url_username_password_note_preserves_note() {
    let csv_data = b"title,url,username,password,note\n\
        Edge Export,https://edge.example.com/signin,edge_user,\" edge-pw \",\"  keep this note  \"\n";

    assert_eq!(detect_format(csv_data).unwrap(), ImportFormat::SafariCsv);
    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, csv_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::SafariCsv);
    assert_eq!(report.imported, 1);
    let entry = &vault.passwords()[0];
    assert_eq!(entry.title, "Edge Export");
    assert_eq!(entry.origin, "https://edge.example.com");
    assert_eq!(entry.password, " edge-pw ");
    assert_eq!(entry.notes, "  keep this note  ");
}

#[test]
fn import_astralis_avault_roundtrip_and_passphrase_validation() {
    let mut source = Vault::new();
    source.add_password(sample_password(
        "https://vault-roundtrip.example/login",
        "alice",
        "avault-pw-123!",
    ));
    let (pk, _) = source
        .create_passkey(CreatePasskeyRequest {
            rp_id: "vault-roundtrip.example".into(),
            rp_name: "Roundtrip".into(),
            origin: "https://vault-roundtrip.example".into(),
            user_id: b"uid-avault".to_vec(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            challenge: b"chal-avault".to_vec(),
            algorithm: PasskeyAlgorithm::Ed25519,
            discoverable: true,
            backup_eligible: true,
            cross_origin: false,
        })
        .unwrap();

    let dir = tempdir().unwrap();
    let avault_path = dir.path().join("backup.avault");
    source
        .save_with_params(&avault_path, "export-passphrase-42", KdfParams::for_tests())
        .unwrap();

    let raw_bytes = std::fs::read(&avault_path).unwrap();
    assert_eq!(
        detect_format(&raw_bytes).unwrap(),
        ImportFormat::AstralisAvault
    );

    // Missing passphrase -> InvalidInput
    let mut target = Vault::new();
    assert!(matches!(
        import_bytes(&mut target, &raw_bytes, &ImportOptions::default()),
        Err(VaultError::InvalidInput(_))
    ));

    // Wrong passphrase -> DecryptionFailed
    let wrong_opts = ImportOptions {
        avault_passphrase: Some(Zeroizing::new("wrong-passphrase".to_string())),
        ..Default::default()
    };
    assert!(matches!(
        import_bytes(&mut target, &raw_bytes, &wrong_opts),
        Err(VaultError::DecryptionFailed)
    ));

    // Correct passphrase -> imports passwords + passkeys cleanly
    let good_opts = ImportOptions {
        avault_passphrase: Some(Zeroizing::new("export-passphrase-42".to_string())),
        ..Default::default()
    };
    let report = import_file(&mut target, &avault_path, &good_opts).unwrap();
    assert_eq!(report.format_detected, ImportFormat::AstralisAvault);
    assert_eq!(report.imported, 2); // 1 password + 1 passkey
    assert_eq!(report.failed, 0);
    assert_eq!(target.passwords().len(), 1);
    assert_eq!(target.passwords()[0].password, "avault-pw-123!");
    assert_eq!(target.passkeys().len(), 1);

    // Verify imported passkey still signs valid WebAuthn assertions
    let req = AssertPasskeyRequest {
        rp_id: "vault-roundtrip.example".into(),
        origin: "https://vault-roundtrip.example".into(),
        challenge: b"assert-after-avault".to_vec(),
        cross_origin: false,
    };
    let resp = target
        .assert_passkey(&pk.credential_id_b64, req.clone())
        .unwrap();
    assert!(verify_assertion(&target.passkeys()[0], &req, &resp).unwrap());

    // Re-importing with SkipDuplicates skips both
    let rep_dup = import_bytes(&mut target, &raw_bytes, &good_opts).unwrap();
    assert_eq!(rep_dup.imported, 0);
    assert_eq!(rep_dup.skipped, 2);
}

#[test]
fn export_chrome_csv_and_restricted_files_lossless_roundtrip() {
    let mut vault = Vault::new();
    // Insert in reverse order to test deterministic sorting by (title, origin, username, id).
    vault.add_password(PasswordEntry {
        id: "id-z".into(),
        title: "Zeta Service".into(),
        origin: "https://zeta.example".into(),
        url: "https://zeta.example/auth".into(),
        username: " zeta_user ".into(),
        password: "  p@ss, \"quote\"\nline2  ".into(),
        totp_secret: None,
        notes: "  multi-line\nnote, with \"quotes\"  ".into(),
        tags: Vec::new(),
        created_at: String::new(),
        updated_at: String::new(),
    });
    vault.add_password(PasswordEntry {
        id: "id-a".into(),
        title: "Alpha Router".into(),
        origin: String::new(),
        url: String::new(),
        username: "admin".into(),
        password: "router-secret".into(),
        totp_secret: None,
        notes: "Basement rack".into(),
        tags: Vec::new(),
        created_at: String::new(),
        updated_at: String::new(),
    });
    vault.add_password(PasswordEntry {
        id: "id-m".into(),
        title: "Android Bank".into(),
        origin: "android://com.bank.mobile".into(),
        url: "android://sigHash@com.bank.mobile/".into(),
        username: "mobile_user".into(),
        password: "pin-9876".into(),
        totp_secret: None,
        notes: String::new(),
        tags: Vec::new(),
        created_at: String::new(),
        updated_at: String::new(),
    });

    let csv_text = vault.export_chrome_csv().unwrap();
    let mut lines = csv_text.lines();
    assert_eq!(lines.next(), Some("name,url,username,password,note"));
    // First data row must be "Alpha Router" (sorted by title ascending)
    assert!(lines.next().unwrap().starts_with("Alpha Router,"));

    // Write both Chrome CSV and canonical JSON files and verify 0600 permissions
    let dir = tempdir().unwrap();
    let csv_path = dir.path().join("passwords.csv");
    let json_path = dir.path().join("vault.json");
    vault.export_chrome_csv_file(&csv_path).unwrap();
    vault.export_canonical_json_file(&json_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&csv_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&json_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    assert_eq!(std::fs::read_to_string(&csv_path).unwrap(), csv_text);
    assert_eq!(
        std::fs::read_to_string(&json_path).unwrap(),
        vault.export_canonical_json().unwrap()
    );

    // Re-import exported Chrome CSV into a fresh Vault and verify lossless roundtrip
    let mut reimported = Vault::new();
    let report = import_bytes(
        &mut reimported,
        csv_text.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromeCsv);
    assert_eq!(report.imported, 3);
    assert_eq!(report.failed, 0);

    assert_eq!(reimported.passwords()[0].title, "Alpha Router");
    assert_eq!(reimported.passwords()[0].url, "");
    assert_eq!(reimported.passwords()[0].origin, "");
    assert_eq!(reimported.passwords()[0].username, "admin");
    assert_eq!(reimported.passwords()[0].password, "router-secret");
    assert_eq!(reimported.passwords()[0].notes, "Basement rack");

    assert_eq!(reimported.passwords()[1].title, "Android Bank");
    assert_eq!(reimported.passwords()[1].origin, "android://com.bank.mobile");
    assert_eq!(
        reimported.passwords()[1].url,
        "android://sigHash@com.bank.mobile/"
    );

    assert_eq!(reimported.passwords()[2].title, "Zeta Service");
    assert_eq!(reimported.passwords()[2].origin, "https://zeta.example");
    assert_eq!(reimported.passwords()[2].url, "https://zeta.example/auth");
    assert_eq!(reimported.passwords()[2].username, " zeta_user ");
    assert_eq!(
        reimported.passwords()[2].password,
        "  p@ss, \"quote\"\nline2  "
    );
    assert_eq!(
        reimported.passwords()[2].notes,
        "  multi-line\nnote, with \"quotes\"  "
    );
}

#[test]
fn chromium_windows_v10_v11_aes_gcm_and_v20_app_bound_detection() {
    let key = [0xA5u8; 32];
    let wrong_key = [0x5Au8; 32];

    let v10_blob = encrypt_chromium_v10_windows_aes_gcm("win-v10-gcm-secret!", &key).unwrap();
    let v11_blob = encrypt_chromium_v11_windows_aes_gcm("win-v11-gcm-secret!", &key).unwrap();
    let mut v20_blob = b"v20".to_vec();
    v20_blob.extend_from_slice(&[0x11u8; 40]);

    let opts_ok = ImportOptions {
        chromium_windows_aes_key: Some(Zeroizing::new(key)),
        ..Default::default()
    };
    let opts_wrong = ImportOptions {
        chromium_windows_aes_key: Some(Zeroizing::new(wrong_key)),
        ..Default::default()
    };

    // Valid AES-256-GCM roundtrip for v10 and v11
    assert_eq!(
        decrypt_chromium_password(&v10_blob, &opts_ok).unwrap(),
        "win-v10-gcm-secret!"
    );
    assert_eq!(
        decrypt_chromium_password(&v11_blob, &opts_ok).unwrap(),
        "win-v11-gcm-secret!"
    );

    // Wrong key must be rejected cleanly
    assert!(matches!(
        decrypt_chromium_password(&v10_blob, &opts_wrong),
        Err(VaultError::Crypto(_))
    ));
    assert!(matches!(
        decrypt_chromium_password(&v11_blob, &opts_wrong),
        Err(VaultError::Crypto(_))
    ));

    // Missing key reports KeyringLocked
    assert!(matches!(
        decrypt_chromium_password(&v10_blob, &ImportOptions::default()),
        Err(VaultError::KeyringLocked(_))
    ));

    // v20 always reports AppBoundEncrypted
    assert!(matches!(
        decrypt_chromium_password(&v20_blob, &opts_ok),
        Err(VaultError::AppBoundEncrypted)
    ));

    // Legacy pre-Chrome-80 DPAPI header reports KeyringLocked on non-Windows
    #[cfg(not(target_os = "windows"))]
    {
        let mut dpapi_blob = vec![0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF];
        dpapi_blob.extend_from_slice(&[0xCCu8; 32]);
        assert!(matches!(
            decrypt_chromium_password(&dpapi_blob, &ImportOptions::default()),
            Err(VaultError::KeyringLocked(_))
        ));
    }

    // End-to-end SQLite import with Windows v10, v11, and v20 rows
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("Login Data");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE logins (
            origin_url VARCHAR NOT NULL,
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

    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
        rusqlite::params![
            "https://win10.example/login",
            "win10_user",
            v10_blob.as_slice(),
            "https://win10.example/",
            "Win10"
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
        rusqlite::params![
            "https://win11.example/login",
            "win11_user",
            v11_blob.as_slice(),
            "https://win11.example/",
            "Win11"
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
        rusqlite::params![
            "https://win20.example/login",
            "win20_user",
            v20_blob.as_slice(),
            "https://win20.example/",
            "Win20"
        ],
    )
    .unwrap();
    drop(conn);

    let mut vault = Vault::new();
    let report = import_chromium_sqlite_path(&mut vault, &db_path, &opts_ok).unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromiumSqlite);
    assert_eq!(report.imported, 2);
    assert_eq!(report.failed, 1);
    assert_eq!(report.locked_app_bound, 1);
    assert_eq!(report.locked_keyring, 0);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("App-Bound Encryption (v20)"));
    assert!(report.warnings[0].contains("CSV"));

    // Import without key reports locked_keyring for v10/v11 and locked_app_bound for v20
    let mut vault_locked = Vault::new();
    let rep_locked =
        import_chromium_sqlite_path(&mut vault_locked, &db_path, &ImportOptions::default())
            .unwrap();
    assert_eq!(rep_locked.imported, 0);
    assert_eq!(rep_locked.failed, 3);
    assert_eq!(rep_locked.locked_app_bound, 1);
    assert_eq!(rep_locked.locked_keyring, 2);
}

#[test]
fn extract_chromium_local_state_dpapi_and_app_bound_key_detection() {
    let raw_dpapi_payload = b"\x01\x00\x00\x00\xD0\x8C\x9D\xDFfake-dpapi-wrapped-aes-key";
    let mut prefixed_dpapi = b"DPAPI".to_vec();
    prefixed_dpapi.extend_from_slice(raw_dpapi_payload);
    let dpapi_b64 = BASE64_STANDARD.encode(&prefixed_dpapi);

    let mut prefixed_appb = b"APPB".to_vec();
    prefixed_appb.extend_from_slice(b"app-bound-encrypted-key-material");
    let appb_b64 = BASE64_STANDARD.encode(&prefixed_appb);

    let local_state_json = format!(
        "\u{feff}{{ \"os_crypt\": {{ \"encrypted_key\": \"{dpapi_b64}\", \"app_bound_encrypted_key\": \"{appb_b64}\" }} }}"
    );

    let extracted = extract_chromium_local_state_dpapi_blob(local_state_json.as_bytes())
        .unwrap()
        .expect("should extract DPAPI blob");
    assert_eq!(extracted.as_slice(), raw_dpapi_payload);
    assert!(local_state_has_app_bound_key(local_state_json.as_bytes()));

    // Non-DPAPI encrypted_key returns Ok(None); non-APPB app_bound_encrypted_key returns false
    let other_b64 = BASE64_STANDARD.encode(b"OTHER12345");
    let non_win = format!(
        "{{ \"os_crypt\": {{ \"encrypted_key\": \"{other_b64}\", \"app_bound_encrypted_key\": \"{other_b64}\" }} }}"
    );
    assert_eq!(
        extract_chromium_local_state_dpapi_blob(non_win.as_bytes()).unwrap(),
        None
    );
    assert!(!local_state_has_app_bound_key(non_win.as_bytes()));

    // Missing os_crypt section
    assert_eq!(extract_chromium_local_state_dpapi_blob(b"{}").unwrap(), None);
    assert!(!local_state_has_app_bound_key(b"{}"));
    assert!(!local_state_has_app_bound_key(b"not-json"));

    // Invalid base64 returns Base64 error
    let bad_b64 = br#"{ "os_crypt": { "encrypted_key": "!!!not-base64!!!" } }"#;
    assert!(matches!(
        extract_chromium_local_state_dpapi_blob(bad_b64),
        Err(VaultError::Base64(_))
    ));

    // resolve_chromium_import_options must not panic or hang in headless environments
    let dir = tempdir().unwrap();
    let _opts = resolve_chromium_import_options(ChromiumBrowserBrand::Chrome, dir.path());
}

#[test]
fn import_chromium_sqlite_path_reads_wal_locked_db_and_wipes_temp() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("Login Data");

    // Keep an active SQLite WAL connection open with uncheckpointed frames + live write lock
    let writer = Connection::open(&db_path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE logins (
                 origin_url VARCHAR NOT NULL,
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

    let v10_first = encrypt_chromium_v10_linux("wal-first-pass", None);
    let v10_second = encrypt_chromium_v10_linux("wal-second-pass", None);

    writer
        .execute(
            "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
            rusqlite::params![
                "https://wal1.example/login",
                "wal_user_1",
                v10_first.as_slice(),
                "https://wal1.example/",
                "WAL One"
            ],
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
            rusqlite::params![
                "https://wal2.example/login",
                "wal_user_2",
                v10_second.as_slice(),
                "https://wal2.example/",
                "WAL Two"
            ],
        )
        .unwrap();

    // Hold an open write transaction (live WAL lock simulating a running Chromium process)
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    writer
        .execute(
            "INSERT INTO logins VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0)",
            rusqlite::params![
                "https://uncommitted.example/login",
                "uncommitted_user",
                b"uncommitted-pw".as_slice(),
                "https://uncommitted.example/",
                "Uncommitted"
            ],
        )
        .unwrap();

    // Confirm the `-wal` sidecar exists and contains uncheckpointed frames
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);
    assert!(wal_path.is_file());
    assert!(std::fs::metadata(&wal_path).unwrap().len() > 0);

    // Import while `writer` STILL holds the active WAL write lock
    let mut vault = Vault::new();
    let report =
        import_chromium_sqlite_path(&mut vault, &db_path, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::ChromiumSqlite);
    assert_eq!(report.imported, 2);
    assert_eq!(report.failed, 0);

    let by_user: HashMap<&str, &PasswordEntry> = vault
        .passwords()
        .iter()
        .map(|p| (p.username.as_str(), p))
        .collect();
    assert_eq!(by_user["wal_user_1"].password, "wal-first-pass");
    assert_eq!(by_user["wal_user_2"].password, "wal-second-pass");
    assert!(!by_user.contains_key("uncommitted_user"));

    // Verify the live source database directory was left completely untouched (isolated 0700 temp
    // cleanup on drop is deterministically verified by
    // `importer::tests::secure_sqlite_temp_copy_uses_0700_dir_and_leaves_zero_files_on_drop`
    // without racing other parallel tests sharing `std::env::temp_dir()`).
    for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            name.starts_with("Login Data"),
            "unexpected file written into source profile dir: {name}"
        );
    }

    let _ = writer.execute_batch("ROLLBACK;");
    drop(writer);
}

#[test]
fn import_firefox_logins_json_reports_locked_nss_counter() {
    let json_data = br#"{
        "logins": [
            {
                "hostname": "https://nss1.example.org",
                "encryptedUsername": "MDoEEPgAAAA=",
                "encryptedPassword": "MDIEEPgAAAA="
            },
            {
                "hostname": "https://nss2.example.org",
                "encryptedUsername": "MDoEEPgBBBB=",
                "encryptedPassword": "MDIEEPgBBBB="
            },
            {
                "hostname": "https://plain.example.org",
                "username": "bob",
                "password": "plain-ff-password"
            }
        ]
    }"#;

    let mut vault = Vault::new();
    let report = import_bytes(&mut vault, json_data, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::FirefoxLoginsJson);
    assert_eq!(report.imported, 1);
    assert_eq!(report.failed, 2);
    assert_eq!(report.locked_keyring, 2);
    assert_eq!(report.locked_app_bound, 0);
    assert_eq!(report.warnings.len(), 2);
    assert!(report.warnings.iter().all(|w| w.contains("NSS-encrypted")));
    assert_eq!(vault.passwords()[0].password, "plain-ff-password");
}

// =============================================================================
// 6. Firefox NSS key4.db + logins.json, Multi-Secret v11, SQLite Edge Cases
// =============================================================================

#[test]
fn firefox_nss_3des_nist_and_hmac_sha1_rfc2202_vectors() {
    use astralis_vault::firefox_nss::{
        des3_ede_cbc_decrypt, des3_ede_cbc_encrypt, des3_ede_decrypt_block,
        des3_ede_encrypt_block, hmac_sha1,
    };

    // 1. Textbook FIPS 46-3 single-DES vector via 3DES EDE with K1 == K2 == K3
    let des_k: [u8; 8] = hex::decode("133457799bbcdff1").unwrap().try_into().unwrap();
    let mut k_single = [0u8; 24];
    k_single[0..8].copy_from_slice(&des_k);
    k_single[8..16].copy_from_slice(&des_k);
    k_single[16..24].copy_from_slice(&des_k);
    let pt_single: [u8; 8] = hex::decode("0123456789abcdef").unwrap().try_into().unwrap();
    let ct_single = des3_ede_encrypt_block(&k_single, pt_single);
    assert_eq!(hex::encode(ct_single), "85e813540f0ab405");
    assert_eq!(des3_ede_decrypt_block(&k_single, ct_single), pt_single);

    // 2. NIST 3-key 3DES-EDE ECB block vector (cross-verified with OpenSSL `des-ede3`)
    let key3: [u8; 24] = hex::decode("0123456789abcdef23456789abcdef01456789abcdef0123")
        .unwrap()
        .try_into()
        .unwrap();
    let pt_ecb: [u8; 8] = *b"The quic";
    let ct_ecb = des3_ede_encrypt_block(&key3, pt_ecb);
    assert_eq!(hex::encode(ct_ecb), "1ccf23869d09333e");
    assert_eq!(des3_ede_decrypt_block(&key3, ct_ecb), pt_ecb);

    // 3. 3-key 3DES-EDE-CBC multi-block PKCS#7 vector (cross-verified with OpenSSL `des-ede3-cbc`)
    let iv: [u8; 8] = hex::decode("1234567890abcdef").unwrap().try_into().unwrap();
    let pt_cbc = b"The quick brown fox jumped over the lazy dog!";
    let ct_cbc = des3_ede_cbc_encrypt(&key3, &iv, pt_cbc);
    assert_eq!(
        hex::encode(&ct_cbc),
        "5ba523a59a5109710da06400f058192a743dc4df1c592655e14c77fb943539c34ad7de9efd4855a2b693d83e93c29cbb"
    );
    let dec_cbc = des3_ede_cbc_decrypt(&key3, &iv, &ct_cbc).unwrap();
    assert_eq!(dec_cbc.as_slice(), pt_cbc);

    // Tampered ciphertext must fail PKCS#7 padding check
    let mut bad_ct = ct_cbc.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0xFF;
    assert!(des3_ede_cbc_decrypt(&key3, &iv, &bad_ct).is_err());

    // 4. RFC 2202 HMAC-SHA1 test cases 1, 2, and 6 (>64-byte key)
    assert_eq!(
        hex::encode(hmac_sha1(&[0x0bu8; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex::encode(hmac_sha1(
            &[0xaau8; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );
}

fn create_synthetic_key4_db(
    path: &std::path::Path,
    global_salt: &[u8],
    item2_blob: &[u8],
    private_rows: &[(&[u8], Vec<u8>)],
) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE metaData (id TEXT, item1 BLOB, item2 BLOB);
         CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?1, ?2)",
        rusqlite::params![global_salt, item2_blob],
    )
    .unwrap();
    for (idx, (a102, a11)) in private_rows.iter().enumerate() {
        conn.execute(
            "INSERT INTO nssPrivate (id, a11, a102) VALUES (?1, ?2, ?3)",
            rusqlite::params![(idx + 1) as i64, a11, *a102],
        )
        .unwrap();
    }
}

#[test]
fn firefox_key4_pbes2_14b_and_16b_iv_3des_and_ff144_aes256_and_auto_sibling() {
    use astralis_vault::firefox_nss::{
        DEFAULT_NSS_SDR_KEY_ID, encode_nss_pbes2_aes256_cbc, encrypt_firefox_sdr_3des,
        encrypt_firefox_sdr_aes256,
    };

    let global_salt = b"0123456789abcdef0123";
    let entry_salt_check = b"check-entry-salt-32-bytes-long!!";
    let entry_salt_3des = b"3des--entry-salt-32-bytes-long!!";
    let entry_salt_aes = b"aes---entry-salt-32-bytes-long!!";

    // Test both 14-byte NSS IV quirk AND standard 16-byte IV in PBES2 `key4.db`.
    let iv_14 = b"14byte-nss-iv!";
    let iv_16 = b"16byte-std-iv!!!";

    let key_3des: [u8; 24] = *b"0123456789abcdef01234567";
    let key_aes256: [u8; 32] = *b"0123456789abcdef0123456789abcdef";

    let item2 = encode_nss_pbes2_aes256_cbc(
        global_salt,
        "",
        entry_salt_check,
        10,
        iv_14,
        b"password-check",
    )
    .unwrap();
    let a11_3des = encode_nss_pbes2_aes256_cbc(
        global_salt,
        "",
        entry_salt_3des,
        10,
        iv_14,
        &key_3des,
    )
    .unwrap();
    let a11_aes256 = encode_nss_pbes2_aes256_cbc(
        global_salt,
        "",
        entry_salt_aes,
        10,
        iv_16,
        &key_aes256,
    )
    .unwrap();

    // Both keys intentionally share `DEFAULT_NSS_SDR_KEY_ID` (matching real Firefox 144+ key4.db!).
    let dir = tempdir().unwrap();
    let key4_path = dir.path().join("key4.db");
    create_synthetic_key4_db(
        &key4_path,
        global_salt,
        &item2,
        &[
            (&DEFAULT_NSS_SDR_KEY_ID, a11_3des),
            (&DEFAULT_NSS_SDR_KEY_ID, a11_aes256),
        ],
    );

    let enc_u_3des =
        encrypt_firefox_sdr_3des(&DEFAULT_NSS_SDR_KEY_ID, &key_3des, b"iv3des01", b"legacy_fox");
    let enc_p_3des = encrypt_firefox_sdr_3des(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_3des,
        b"iv3des02",
        b"pre-ff144-3des-secret!",
    );
    let enc_u_aes16 = encrypt_firefox_sdr_aes256(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_aes256,
        b"ff144-aes-iv-16!",
        b"modern_fox",
    )
    .unwrap();
    let enc_p_aes14 = encrypt_firefox_sdr_aes256(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_aes256,
        b"ff144-iv-14byt",
        b"ff144-aes256-cbc-secret!",
    )
    .unwrap();

    let logins_json = serde_json::json!({
        "nextId": 3,
        "logins": [
            {
                "id": 1,
                "hostname": "https://legacy.firefox.test",
                "encryptedUsername": enc_u_3des,
                "encryptedPassword": enc_p_3des,
                "timeCreated": 1700000000000i64,
                "timePasswordChanged": 1700001000000i64
            },
            {
                "id": 2,
                "hostname": "https://ff144.firefox.test",
                "encryptedUsername": enc_u_aes16,
                "encryptedPassword": enc_p_aes14,
                "timeCreated": 1760000000000i64,
                "timePasswordChanged": 1760001000000i64
            }
        ]
    });
    let logins_path = dir.path().join("logins.json");
    std::fs::write(&logins_path, serde_json::to_vec_pretty(&logins_json).unwrap()).unwrap();

    // `import_file` with default empty options MUST auto-discover sibling `key4.db`!
    let mut vault = Vault::new();
    let report = import_file(&mut vault, &logins_path, &ImportOptions::default()).unwrap();
    assert_eq!(report.format_detected, ImportFormat::FirefoxLoginsJson);
    assert_eq!(report.imported, 2);
    assert_eq!(report.failed, 0);
    assert_eq!(report.locked_keyring, 0);

    let by_user: HashMap<&str, &PasswordEntry> = vault
        .passwords()
        .iter()
        .map(|p| (p.username.as_str(), p))
        .collect();
    assert_eq!(by_user["legacy_fox"].password, "pre-ff144-3des-secret!");
    assert_eq!(by_user["legacy_fox"].origin, "https://legacy.firefox.test");
    assert_eq!(by_user["modern_fox"].password, "ff144-aes256-cbc-secret!");
    assert_eq!(by_user["modern_fox"].origin, "https://ff144.firefox.test");
}

#[test]
fn firefox_key4_legacy_3des_pbe_and_primary_password_locking() {
    use astralis_vault::FirefoxKeyStore;
    use astralis_vault::firefox_nss::{
        DEFAULT_NSS_SDR_KEY_ID, encode_nss_legacy_3des_pbe, encrypt_firefox_sdr_3des,
    };

    let global_salt = b"legacy-global-salt!!";
    let primary_pw = "CorrectPrimaryPassword!42";
    let key_3des: [u8; 24] = *b"legacy3deskeymaterial123";

    let item2 = encode_nss_legacy_3des_pbe(
        global_salt,
        primary_pw,
        b"legacy-check-salt-20",
        b"password-check",
    );
    let a11 = encode_nss_legacy_3des_pbe(
        global_salt,
        primary_pw,
        b"legacy-key-salt-20!!",
        &key_3des,
    );

    let dir = tempdir().unwrap();
    let key4_path = dir.path().join("key4.db");
    create_synthetic_key4_db(
        &key4_path,
        global_salt,
        &item2,
        &[(&DEFAULT_NSS_SDR_KEY_ID, a11)],
    );

    // Opening with empty Primary Password MUST return `VaultError::KeyringLocked`.
    let err = FirefoxKeyStore::open(&key4_path, "").unwrap_err();
    assert!(
        matches!(&err, VaultError::KeyringLocked(msg) if msg.contains("Primary Password")),
        "expected KeyringLocked mentioning Primary Password, got {err:?}"
    );

    let enc_u =
        encrypt_firefox_sdr_3des(&DEFAULT_NSS_SDR_KEY_ID, &key_3des, b"ivlegacy", b"alice_ff");
    let enc_p = encrypt_firefox_sdr_3des(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_3des,
        b"ivlegac2",
        b"protected-secret",
    );
    let logins_path = dir.path().join("logins.json");
    std::fs::write(
        &logins_path,
        serde_json::to_vec(&serde_json::json!({
            "logins": [{
                "hostname": "https://primary.firefox.test",
                "encryptedUsername": enc_u,
                "encryptedPassword": enc_p
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Import without Primary Password -> locked_keyring = 1 with Primary Password warning.
    let mut locked_vault = Vault::new();
    let rep_locked = import_file(&mut locked_vault, &logins_path, &ImportOptions::default()).unwrap();
    assert_eq!(rep_locked.imported, 0);
    assert_eq!(rep_locked.failed, 1);
    assert_eq!(rep_locked.locked_keyring, 1);
    assert!(rep_locked.warnings[0].contains("Primary Password"));

    // Import WITH Primary Password -> decrypts cleanly!
    let mut unlocked_vault = Vault::new();
    let opts = ImportOptions {
        firefox_primary_password: Some(Zeroizing::new(primary_pw.to_string())),
        ..Default::default()
    };
    let dbg = format!("{opts:?}");
    assert!(!dbg.contains(primary_pw), "Debug must redact firefox_primary_password");
    assert!(dbg.contains("[REDACTED]"));

    let rep_ok = import_file(&mut unlocked_vault, &logins_path, &opts).unwrap();
    assert_eq!(rep_ok.imported, 1);
    assert_eq!(rep_ok.failed, 0);
    assert_eq!(rep_ok.locked_keyring, 0);
    assert_eq!(unlocked_vault.passwords()[0].username, "alice_ff");
    assert_eq!(unlocked_vault.passwords()[0].password, "protected-secret");
}

#[test]
fn firefox_key4_wal_locked_db_decrypts_cleanly() {
    use astralis_vault::firefox_nss::{
        DEFAULT_NSS_SDR_KEY_ID, encode_nss_pbes2_aes256_cbc, encrypt_firefox_sdr_aes256,
    };

    let dir = tempdir().unwrap();
    let key4_path = dir.path().join("key4.db");
    let global_salt = b"wal-global-salt-20!!";
    let key_aes: [u8; 32] = *b"wal-aes-256-key-32-bytes-long!!!";
    let item2 = encode_nss_pbes2_aes256_cbc(
        global_salt,
        "",
        b"wal-check-salt-32-bytes-padding!",
        5,
        b"14byte-wal-iv!",
        b"password-check",
    )
    .unwrap();
    let a11 = encode_nss_pbes2_aes256_cbc(
        global_salt,
        "",
        b"wal-a11---salt-32-bytes-padding!",
        5,
        b"16byte-wal-iv!!!",
        &key_aes,
    )
    .unwrap();

    // Open `key4.db` in WAL mode and hold an active write transaction open during import!
    let writer = Connection::open(&key4_path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE metaData (id TEXT, item1 BLOB, item2 BLOB);
             CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB);",
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?1, ?2)",
            rusqlite::params![global_salt.as_slice(), item2],
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO nssPrivate (id, a11, a102) VALUES (1, ?1, ?2)",
            rusqlite::params![a11, DEFAULT_NSS_SDR_KEY_ID.as_slice()],
        )
        .unwrap();
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let logins_path = dir.path().join("logins.json");
    let enc_u = encrypt_firefox_sdr_aes256(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_aes,
        b"16byte-wal-u-iv!",
        b"wal_fox",
    )
    .unwrap();
    let enc_p = encrypt_firefox_sdr_aes256(
        &DEFAULT_NSS_SDR_KEY_ID,
        &key_aes,
        b"16byte-wal-p-iv!",
        b"wal-live-secret!",
    )
    .unwrap();
    std::fs::write(
        &logins_path,
        serde_json::to_vec(&serde_json::json!({
            "logins": [{
                "hostname": "https://wal.firefox.test",
                "encryptedUsername": enc_u,
                "encryptedPassword": enc_p
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut vault = Vault::new();
    let report = import_file(&mut vault, &logins_path, &ImportOptions::default()).unwrap();
    assert_eq!(report.imported, 1);
    assert_eq!(report.failed, 0);
    assert_eq!(vault.passwords()[0].username, "wal_fox");
    assert_eq!(vault.passwords()[0].password, "wal-live-secret!");

    let _ = writer.execute_batch("ROLLBACK;");
    drop(writer);
}

#[test]
fn chromium_linux_v11_multi_secret_and_empty_key_fallbacks() {
    let real_v11_secret = "kwallet-vivaldi-chrome-safe-storage-secret";
    let stale_v11_secret = "stale-wrong-secret";

    let blob_multi = encrypt_chromium_v11_linux("multi-secret-pw!", real_v11_secret);
    let blob_empty_v11 = encrypt_chromium_v11_linux("empty-key-v11-pw!", "");
    let blob_empty_v10 = encrypt_chromium_v10_linux("empty-key-v10-pw!", Some(""));

    // Multi-secret candidate list succeeds even when `chromium_v11_secret` is stale.
    let opts_multi = ImportOptions {
        chromium_v11_secret: Some(stale_v11_secret.to_string()),
        chromium_v11_secrets: vec![
            Zeroizing::new("another-wrong-secret".to_string()),
            Zeroizing::new(real_v11_secret.to_string()),
        ],
        ..Default::default()
    };
    let dbg = format!("{opts_multi:?}");
    assert!(!dbg.contains(real_v11_secret));
    assert!(!dbg.contains(stale_v11_secret));
    assert!(dbg.contains("[2 REDACTED]"));

    assert_eq!(
        decrypt_chromium_password(&blob_multi, &opts_multi).unwrap(),
        "multi-secret-pw!"
    );

    // Empty-string `""` fallback works for BOTH `v11` and `v10` (with default options AND with
    // non-matching explicit `v11` secret).
    assert_eq!(
        decrypt_chromium_password(&blob_empty_v11, &ImportOptions::default()).unwrap(),
        "empty-key-v11-pw!"
    );
    assert_eq!(
        decrypt_chromium_password(&blob_empty_v11, &opts_multi).unwrap(),
        "empty-key-v11-pw!"
    );
    assert_eq!(
        decrypt_chromium_password(&blob_empty_v10, &ImportOptions::default()).unwrap(),
        "empty-key-v10-pw!"
    );

    // Diagnostic propagates into `KeyringLocked` error when no secret is available.
    let opts_diag = ImportOptions {
        key_lookup_diagnostic: Some("KDE KWallet denied access".to_string()),
        ..Default::default()
    };
    let err = decrypt_chromium_password(&blob_multi, &opts_diag).unwrap_err();
    assert!(
        matches!(&err, VaultError::KeyringLocked(m) if m.contains("KDE KWallet denied access")),
        "expected diagnostic in KeyringLocked error, got {err:?}"
    );
}

#[test]
fn chromium_sqlite_text_password_value_action_url_fallback_and_zero_byte_skip() {
    let dir = tempdir().unwrap();

    // 1. 0-byte `Login Data` stub file must be skipped cleanly without errors or warnings.
    let empty_db = dir.path().join("Login Data");
    std::fs::write(&empty_db, b"").unwrap();
    let mut empty_vault = Vault::new();
    let rep_empty_direct =
        import_chromium_sqlite_path(&mut empty_vault, &empty_db, &ImportOptions::default())
            .unwrap();
    assert_eq!(rep_empty_direct.imported, 0);
    assert_eq!(rep_empty_direct.failed, 0);
    assert!(rep_empty_direct.warnings.is_empty());

    let rep_empty_file =
        import_file(&mut empty_vault, &empty_db, &ImportOptions::default()).unwrap();
    assert_eq!(rep_empty_file.format_detected, ImportFormat::ChromiumSqlite);
    assert_eq!(rep_empty_file.imported, 0);
    assert_eq!(rep_empty_file.failed, 0);
    assert!(rep_empty_file.warnings.is_empty());

    // 2. SQLite `TEXT` `password_value` + empty `origin_url` falling back to `action_url`.
    let text_db = dir.path().join("Login Data For Account");
    let conn = Connection::open(&text_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE logins (
            origin_url VARCHAR NOT NULL,
            action_url VARCHAR,
            username_value VARCHAR,
            password_value TEXT,
            signon_realm VARCHAR NOT NULL,
            blacklisted_by_user INTEGER NOT NULL DEFAULT 0
        );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO logins VALUES ('', 'https://action.chromium.test/submit', 'text_user', 'plain-text-col-pw', '', 0)",
        [],
    )
    .unwrap();
    drop(conn);

    let mut vault = Vault::new();
    let rep = import_chromium_sqlite_path(&mut vault, &text_db, &ImportOptions::default()).unwrap();
    assert_eq!(rep.imported, 1);
    assert_eq!(rep.failed, 0);
    assert_eq!(vault.passwords()[0].origin, "https://action.chromium.test");
    assert_eq!(vault.passwords()[0].username, "text_user");
    assert_eq!(vault.passwords()[0].password, "plain-text-col-pw");
}

#[test]
fn vault_schemeless_url_normalization_in_add_update_and_legacy_lookup() {
    let mut vault = Vault::new();

    // 1. Adding a schemeless domain normalizes both url and origin to https://
    let id = vault.add_password(PasswordEntry {
        id: String::new(),
        title: String::new(),
        origin: "github.com".to_string(),
        url: "github.com".to_string(),
        username: "octocat".to_string(),
        password: "pw1".to_string(),
        totp_secret: None,
        notes: String::new(),
        tags: Vec::new(),
        created_at: String::new(),
        updated_at: String::new(),
    });
    let added = vault.get_password(&id).unwrap();
    assert_eq!(added.url, "https://github.com");
    assert_eq!(added.origin, "https://github.com");
    assert_eq!(added.title, "github.com");

    let target = Url::parse("https://github.com/login").unwrap();
    let matches = vault.find_passwords_for_url(&target);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].username, "octocat");

    // 2. Updating with a schemeless URL + path also normalizes cleanly
    let mut updated = added.clone();
    updated.url = "gitlab.com/users/sign_in".to_string();
    updated.origin = String::new();
    vault.update_password(updated).unwrap();
    let refreshed = vault.get_password(&id).unwrap();
    assert_eq!(refreshed.url, "https://gitlab.com/users/sign_in");
    assert_eq!(refreshed.origin, "https://gitlab.com");
    assert_eq!(
        vault
            .find_passwords_for_url(&Url::parse("https://gitlab.com/login").unwrap())
            .len(),
        1
    );

    // 3. Whitespace-containing invalid strings are not mangled with https://
    let bad_id = vault.add_password(sample_password("not a valid url", "u", "p"));
    assert_eq!(vault.get_password(&bad_id).unwrap().url, "not a valid url");

    // 4. Pre-existing legacy payload with schemeless url/origin still matches via extract_entry_url
    let legacy_json = r#"{
        "schema_version": 1,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "passwords": [{
            "id": "legacy-1",
            "title": "Legacy Site",
            "origin": "legacy.example.org",
            "url": "legacy.example.org/signin",
            "username": "legacy-user",
            "password": "legacy-password",
            "totp_secret": null,
            "notes": "",
            "tags": [],
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }],
        "passkeys": []
    }"#;
    let legacy_vault = Vault::import_canonical_json(legacy_json).unwrap();
    let legacy_matches =
        legacy_vault.find_passwords_for_url(&Url::parse("https://legacy.example.org/").unwrap());
    assert_eq!(legacy_matches.len(), 1);
    assert_eq!(legacy_matches[0].username, "legacy-user");
    // Must still refuse HTTPS->HTTP downgrade for normalized legacy schemeless entries
    assert!(
        legacy_vault
            .find_passwords_for_url(&Url::parse("http://legacy.example.org/").unwrap())
            .is_empty()
    );
}

#[test]
fn vault_loopback_and_ip_exact_port_isolation_and_https_downgrade_guard() {
    let mut vault = Vault::new();
    vault.add_password(sample_password(
        "http://localhost:3000/login",
        "dev-3000",
        "pw-3000",
    ));
    vault.add_password(sample_password(
        "http://localhost:8080/login",
        "dev-8080",
        "pw-8080",
    ));
    vault.add_password(sample_password(
        "http://127.0.0.1:4000/admin",
        "loop-4000",
        "pw-4000",
    ));
    vault.add_password(sample_password(
        "http://[::1]:5000/auth",
        "v6-5000",
        "pw-5000",
    ));
    vault.add_password(sample_password(
        "http://192.168.1.50:8080/panel",
        "lan-8080",
        "pw-lan-8080",
    ));
    vault.add_password(sample_password(
        "https://192.168.1.50:8443/panel",
        "lan-tls",
        "pw-lan-tls",
    ));

    // Loopback ports are strictly isolated
    let m3000 = vault.find_passwords_for_url(&Url::parse("http://localhost:3000/app").unwrap());
    assert_eq!(m3000.len(), 1);
    assert_eq!(m3000[0].username, "dev-3000");

    let m8080 = vault.find_passwords_for_url(&Url::parse("http://localhost:8080/").unwrap());
    assert_eq!(m8080.len(), 1);
    assert_eq!(m8080[0].username, "dev-8080");

    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://localhost:9000/").unwrap())
            .is_empty()
    );
    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://localhost/").unwrap())
            .is_empty()
    );

    // 127.0.0.1 and IPv6 ::1 ports are strictly isolated
    assert_eq!(
        vault
            .find_passwords_for_url(&Url::parse("http://127.0.0.1:4000/").unwrap())
            .len(),
        1
    );
    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://127.0.0.1:4001/").unwrap())
            .is_empty()
    );
    assert_eq!(
        vault
            .find_passwords_for_url(&Url::parse("http://[::1]:5000/").unwrap())
            .len(),
        1
    );
    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://[::1]:5001/").unwrap())
            .is_empty()
    );

    // Raw non-loopback IP ports are strictly isolated AND HTTPS->HTTP downgrade stays rejected
    let lan_8080 =
        vault.find_passwords_for_url(&Url::parse("http://192.168.1.50:8080/").unwrap());
    assert_eq!(lan_8080.len(), 1);
    assert_eq!(lan_8080[0].username, "lan-8080");
    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://192.168.1.50:9090/").unwrap())
            .is_empty()
    );
    assert!(
        vault
            .find_passwords_for_url(&Url::parse("http://192.168.1.50:8443/").unwrap())
            .is_empty(),
        "HTTPS credential on non-loopback IP must never downgrade to HTTP"
    );
    assert_eq!(
        vault
            .find_passwords_for_url(&Url::parse("https://192.168.1.50:8443/").unwrap())
            .len(),
        1
    );
}

#[test]
fn vault_and_passkey_expanded_multi_part_public_suffixes_isolate_tenants() {
    let suffixes = [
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
        "com.co",
        "co.id",
        "com.vn",
        "com.my",
        "com.ph",
    ];

    for suffix in suffixes {
        // Bare public suffix must not have a registrable domain and must be rejected as WebAuthn RP ID.
        assert_eq!(
            registrable_domain(suffix),
            None,
            "bare suffix '{suffix}' must not be treated as registrable domain"
        );
        assert!(
            validate_origin_for_rp_id(&format!("https://tenant-a.{suffix}"), suffix).is_err(),
            "bare suffix '{suffix}' must be rejected as rp_id"
        );

        let tenant_a = format!("tenant-a.{suffix}");
        let tenant_b = format!("tenant-b.{suffix}");
        assert_eq!(
            registrable_domain(&format!("login.{tenant_a}")).as_deref(),
            Some(tenant_a.as_str()),
            "subdomain of '{tenant_a}' must map to '{tenant_a}'"
        );

        // Tenant A's password must match Tenant A's subdomain, NEVER Tenant B!
        let mut vault = Vault::new();
        vault.add_password(sample_password(
            &format!("https://{tenant_a}/login"),
            "alice",
            "secret-a",
        ));
        assert_eq!(
            vault
                .find_passwords_for_url(&Url::parse(&format!("https://app.{tenant_a}/")).unwrap())
                .len(),
            1
        );
        assert!(
            vault
                .find_passwords_for_url(&Url::parse(&format!("https://{tenant_b}/login")).unwrap())
                .is_empty(),
            "credentials on '{tenant_a}' must never leak to '{tenant_b}'"
        );
    }
}

#[test]
fn vault_find_by_origin_and_username_classifies_save_vs_update() {
    let mut vault = Vault::new();
    let id = vault.add_password(sample_password(
        "https://Example.COM:443/signin",
        "alice@example.com",
        "initial-pw",
    ));
    vault.add_password(sample_password(
        "https://sub.example.com/signin",
        "alice@example.com",
        "sub-pw",
    ));

    // Exact normalized origin + username matches regardless of path/casing/default port
    let login_url = Url::parse("https://example.com/account/login").unwrap();
    let found = vault
        .find_by_origin_and_username(&login_url, " alice@example.com ")
        .expect("should find exact origin + username entry");
    assert_eq!(found.id, id);
    assert_eq!(found.password, "initial-pw");

    // Different username on same origin -> None (classify as Save)
    assert!(
        vault
            .find_by_origin_and_username(&login_url, "bob@example.com")
            .is_none()
    );

    // Different subdomain/origin -> must NOT return example.com entry (Save vs Update is origin-scoped)
    let other_sub = Url::parse("https://billing.example.com/login").unwrap();
    assert!(
        vault
            .find_by_origin_and_username(&other_sub, "alice@example.com")
            .is_none()
    );
}


