use std::path::PathBuf;

fn main() {
    let bundle = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let functions = [
        "EVP_aead_aes_128_gcm",
        "EVP_aead_aes_256_gcm",
        "EVP_aead_xchacha20_poly1305",
        "EVP_AEAD_CTX_new",
        "EVP_AEAD_CTX_free",
        "EVP_AEAD_CTX_seal_scatter",
        "EVP_AEAD_CTX_open_gather",
        "EVP_AEAD_CTX_sealv",
        "EVP_AEAD_CTX_openv_detached",
        "EVP_PBE_scrypt",
        "SHA256_Init",
        "SHA256_Update",
        "SHA256_Final",
        "SHA384_Init",
        "SHA384_Update",
        "SHA384_Final",
        "SHA512_Init",
        "SHA512_Update",
        "SHA512_Final",
        "EVP_sha256",
        "HMAC",
        "HKDF_extract",
        "HKDF_expand",
        "RAND_bytes",
        "OPENSSL_cleanse",
        "CRYPTO_memcmp",
        "BN_bin2bn",
        "BN_new",
        "BN_CTX_new",
        "BN_CTX_free",
        "BN_nnmod",
        "BN_cmp",
        "BN_free",
        "BN_value_one",
        "EC_GROUP_new_curve_GFp",
        "EC_GROUP_set_generator",
        "EC_KEY_new",
        "EC_KEY_set_group",
        "EC_POINT_set_affine_coordinates_GFp",
        "EC_KEY_new_by_curve_name",
        "EC_GROUP_free",
        "EC_KEY_free",
        "EC_KEY_generate_key",
        "EC_KEY_check_key",
        "EC_KEY_oct2priv",
        "EC_KEY_priv2oct",
        "EC_KEY_oct2key",
        "EC_KEY_get0_group",
        "EC_KEY_get0_private_key",
        "EC_KEY_get0_public_key",
        "EC_KEY_set_public_key",
        "EC_POINT_new",
        "EC_POINT_free",
        "EC_POINT_mul",
        "EC_POINT_point2oct",
        "ECDSA_size",
        "ECDSA_sign",
        "ECDSA_verify",
        "ECDH_compute_key",
        "EVP_PKEY_new",
        "EVP_PKEY_free",
        "EVP_PKEY_set1_RSA",
        "EVP_PKEY_new_raw_public_key",
        "RSA_new",
        "RSA_free",
        "RSA_set0_key",
        "EVP_MD_CTX_new",
        "EVP_MD_CTX_free",
        "EVP_DigestVerifyInit",
        "EVP_DigestVerify",
        "EVP_sha1",
        "EVP_sha384",
        "EVP_sha512",
    ];
    let mut builder = bindgen::Builder::default()
        .header(bundle.join("tools/wrapper.h").to_string_lossy())
        .clang_arg(format!("-I{}", bundle.join("include").display()))
        .clang_arg("--target=x86_64-pc-windows-msvc")
        .allowlist_var("NID_X9_62_prime256v1")
        .allowlist_var("NID_(rsaEncryption|X9_62_id_ecPublicKey|secp384r1|secp521r1|ED25519|ecdsa_with_SHA256|ecdsa_with_SHA384|ecdsa_with_SHA512|sha1WithRSAEncryption|sha256WithRSAEncryption|sha384WithRSAEncryption|sha512WithRSAEncryption)")
        .opaque_type("evp_aead_ctx_st|bignum_st")
        .generate_comments(false)
        .layout_tests(false)
        .derive_debug(false)
        .formatter(bindgen::Formatter::Rustfmt);
    for function in functions {
        builder = builder.allowlist_function(function);
    }
    let bindings = builder.generate().expect("matching BoringSSL headers");
    let output = bundle.join("src/ffi.rs");
    let argument = std::env::args().nth(1);
    assert!(matches!(argument.as_deref(), None | Some("--check")));
    if argument.is_some() {
        assert!(
            std::fs::read_to_string(output).expect("read bindings") == bindings.to_string(),
            "bindings differ: regenerate from the pinned headers"
        );
    } else {
        bindings.write_to_file(output).expect("write bindings");
    }
}
