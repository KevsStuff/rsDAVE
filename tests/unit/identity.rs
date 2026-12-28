use super::*;

#[cfg(target_os = "windows")]
#[test]
fn delete_persisted_without_localappdata_reports_missing_key() {
    const CHILD: &str = "RSDAVE_TEST_NO_LOCALAPPDATA";
    if std::env::var_os(CHILD).is_some() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = format!("rsdave-test-absent-{}-{unique}", std::process::id());
        assert_eq!(SigningIdentity::delete_persisted(&id), Ok(false));
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "identity::tests::delete_persisted_without_localappdata_reports_missing_key",
        ])
        .env(CHILD, "1")
        .env_remove("LOCALAPPDATA")
        .output()
        .unwrap();
    assert!(
        child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed;"),
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

#[cfg(any(
    target_os = "windows",
    target_os = "linux",
    all(target_os = "macos", feature = "apple-keychain")
))]
#[test]
fn invalid_persisted_ids_are_rejected_before_storage_access() {
    let invalid = ["nul\0byte"];
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let invalid = invalid
        .into_iter()
        .chain([".", "..", "two/parts", "two\\parts", "D:session"]);
    for id in invalid {
        assert!(matches!(
            SigningIdentity::load_or_create_persisted(id),
            Err(SessionError::Identity)
        ));
        assert_eq!(
            SigningIdentity::delete_persisted(id),
            Err(SessionError::Identity)
        );
    }
}

#[cfg(all(target_os = "macos", feature = "apple-keychain"))]
#[test]
fn keychain_identifiers_are_not_treated_as_file_paths() {
    assert!(validate_persisted_id("tenant:account/session").is_ok());
}

#[test]
fn imports_private_jwk_with_utf8_bom() {
    let key = SigningIdentity::generate();
    let jwk = format!("\u{feff}{}", key.to_jwk());
    assert_eq!(
        SigningIdentity::from_jwk(&jwk).unwrap().public_key(),
        key.public_key()
    );
}

#[test]
fn self_signature_encoding_matches_tls_vectors_at_length_boundaries() {
    let mut public = [7; 65];
    public[0] = 4;
    for session in [String::new(), "会話:🔑".into()]
        .into_iter()
        .chain([1, 63, 64, 127, 128, 189, 190, 16317, 16318, 16319].map(|n| "x".repeat(n)))
    {
        let content = [session.as_bytes(), b":", &public].concat();
        let mut expected = Vec::new();
        VLByteSlice(b"MLS 1.0 DiscordSelfSignature")
            .tls_serialize(&mut expected)
            .unwrap();
        VLByteSlice(&content).tls_serialize(&mut expected).unwrap();
        assert_eq!(self_signature_content(&session, &public).unwrap(), expected);
    }
    for public in [&[][..], &[4; 64], &[4; 66], &[0; 65]] {
        assert!(matches!(
            self_signature_content("会話", public),
            Err(SessionError::Identity)
        ));
    }
}

#[test]
fn self_signatures_bind_the_exact_public_key_encoding() {
    for value in [1, 2] {
        let mut scalar = [0; 32];
        scalar[31] = value;
        let key = P256::from_secret(&scalar).unwrap();
        let public = key.public().unwrap();
        let mut compressed = public[..33].to_vec();
        compressed[0] = 2 | (public[64] & 1);
        let session = "session:会話";
        let sign = |bytes: &[u8]| {
            let mut message = Vec::new();
            VLByteSlice(b"MLS 1.0 DiscordSelfSignature")
                .tls_serialize(&mut message)
                .unwrap();
            VLByteSlice(&[session.as_bytes(), b":", bytes].concat())
                .tls_serialize(&mut message)
                .unwrap();
            key.sign(&message).unwrap()
        };
        let uncompressed_signature = sign(&public);
        let compressed_signature = sign(&compressed);
        verify_self_signature(session, &public, &uncompressed_signature).unwrap();
        verify_self_signature(session, &compressed, &compressed_signature).unwrap();
        assert!(verify_self_signature(session, &compressed, &uncompressed_signature).is_err());
        assert!(verify_self_signature(session, &public, &compressed_signature).is_err());
        assert!(verify_self_signature("other", &compressed, &compressed_signature).is_err());
        let mut invalid = compressed.clone();
        invalid[0] = 4;
        assert!(verify_self_signature(session, &invalid, &compressed_signature).is_err());
        invalid[0] = compressed[0];
        invalid[1..].fill(0xff);
        assert!(verify_self_signature(session, &invalid, &compressed_signature).is_err());
        let mut tampered = compressed_signature;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(verify_self_signature(session, &compressed, &tampered).is_err());
    }
}
