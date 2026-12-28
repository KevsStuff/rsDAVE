use std::{env, path::PathBuf};
fn main() {
    let target = env::var("TARGET").expect("Cargo TARGET");
    println!("cargo:rustc-check-cfg=cfg(apple_access_group_symbol)");
    if target.ends_with("apple-darwin") && env::var_os("CARGO_FEATURE_APPLE_KEYCHAIN").is_some() {
        println!("cargo:rerun-if-env-changed=KEYCHAIN_ACCESS_GROUP_ID_SYMBOL");
        if let Ok(name) = env::var("KEYCHAIN_ACCESS_GROUP_ID_SYMBOL") {
            assert!(
                !name.is_empty()
                    && name.bytes().enumerate().all(|(i, c)| c == b'_'
                        || c.is_ascii_alphabetic()
                        || (i > 0 && c.is_ascii_digit())),
                "expected a C access-group symbol name"
            );
            println!("cargo:rustc-cfg=apple_access_group_symbol");
            println!("cargo:rustc-env=RSDAVE_ACCESS_GROUP_SYMBOL={name}");
        }
    }
    if matches!(
        target.as_str(),
        "x86_64-unknown-linux-gnu"
            | "aarch64-unknown-linux-gnu"
            | "aarch64-apple-darwin"
            | "x86_64-apple-darwin"
    ) {
        let archive = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("lib")
            .join(&target)
            .join("libcrypto.a");
        assert!(
            archive.is_file(),
            "missing pinned BoringSSL archive: {}",
            archive.display()
        );
        println!("cargo:rerun-if-changed={}", archive.display());
        println!(
            "cargo:rustc-link-search=native={}",
            archive.parent().unwrap().display()
        );
        println!("cargo:rustc-link-lib=static=crypto");
        if target.ends_with("apple-darwin") {
            println!("cargo:rustc-link-lib=c++");
        } else {
            println!("cargo:rustc-link-lib=stdc++");
            println!("cargo:rustc-link-lib=pthread");
        }
        return;
    }
    assert_eq!(
        target, "x86_64-pc-windows-msvc",
        "No pinned BoringSSL archive is available for this target"
    );
    let features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let runtime = if features.split(',').any(|f| f == "crt-static") {
        "mt"
    } else {
        "md"
    };
    let path = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("lib")
        .join(target)
        .join(runtime);
    assert!(
        path.join("crypto.lib").is_file(),
        "missing pinned BoringSSL archive: {}",
        path.display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        path.join("crypto.lib").display()
    );
    println!("cargo:rustc-link-search=native={}", path.display());
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=bcrypt");
}
