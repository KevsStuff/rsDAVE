#![cfg(target_os = "linux")]

use std::{
    fmt::Write as _,
    path::PathBuf,
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn persisted_identity_child() {
    let Ok(session) = std::env::var("RSDAVE_PERSISTENCE_CHILD") else {
        return;
    };
    assert!(matches!(
        session.as_str(),
        "native-first" | "rust-first" | "concurrent" | "scope"
    ));
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = workspace
        .join("target/linux-persistence-tests")
        .canonicalize()
        .unwrap();
    assert!(
        root.starts_with(workspace),
        "test storage must be in the workspace"
    );
    let config = PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap())
        .canonicalize()
        .unwrap();
    assert!(
        config.starts_with(root),
        "persistent identity test must use its isolated directory"
    );
    if session == "scope" {
        // The parent launches only this test in an isolated process with a
        // relative configuration directory. Changing cwd changes the root.
        let key = || {
            rsdave::SigningIdentity::load_or_create_persisted("same-id")
                .unwrap()
                .public_key()
        };
        let first = key();
        let second_root = config.join("second");
        std::fs::create_dir(&second_root).unwrap();
        std::env::set_current_dir(&second_root).unwrap();
        assert_ne!(key(), first);
        std::env::set_current_dir(&config).unwrap();
        assert_eq!(key(), first);
        return;
    }
    if session == "concurrent" {
        // The parent closes stdin after starting every contender.
        assert_eq!(std::io::stdin().read_line(&mut String::new()).unwrap(), 0);
    }
    let identity = rsdave::SigningIdentity::load_or_create_persisted(&session).unwrap();
    let mut public = String::new();
    for byte in identity.public_key() {
        write!(public, "{byte:02x}").unwrap();
    }
    println!("RSDAVE_PERSISTED_PUBLIC={public}");
}

fn persisted_public(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("RSDAVE_PERSISTED_PUBLIC="))
        .unwrap()
        .to_owned()
}

#[test]
fn same_session_uses_distinct_keys_in_different_storage_roots() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let config = root.join("target/linux-persistence-tests").join(format!(
        "scope-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&config).unwrap();
    assert!(config.canonicalize().unwrap().starts_with(&root));
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "persisted_identity_child"])
        .current_dir(&config)
        .env("XDG_CONFIG_HOME", ".")
        .env("RSDAVE_PERSISTENCE_CHILD", "scope")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
}

#[test]
fn concurrent_processes_load_the_same_generic_identity() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let config = root
        .join("target/linux-persistence-tests")
        .join(format!("race-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&config).unwrap();
    assert!(config.canonicalize().unwrap().starts_with(&root));
    let mut children: Vec<_> = (0..8)
        .map(|_| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "persisted_identity_child", "--nocapture"])
                .env("XDG_CONFIG_HOME", &config)
                .env("RSDAVE_PERSISTENCE_CHILD", "concurrent")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in &mut children {
        drop(child.stdin.take());
    }
    let mut keys = children
        .into_iter()
        .map(|child| persisted_public(child.wait_with_output().unwrap()));
    let first = keys.next().unwrap();
    assert_eq!(first.len(), 130);
    assert!(keys.all(|key| key == first));
}

#[test]
#[ignore = "requires a Linux libdave 1.3.0 persistence probe"]
fn native_and_rust_load_each_others_generic_persisted_keys() {
    let reference = std::env::var_os("RSDAVE_LINUX_PERSIST_REFERENCE")
        .expect("set RSDAVE_LINUX_PERSIST_REFERENCE to the native persistence probe");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let target = workspace.join("target").canonicalize().unwrap();
    assert!(
        target.starts_with(&workspace),
        "test target must be in the workspace"
    );
    let test_root = target.join("linux-persistence-tests");
    if test_root.exists() {
        assert!(test_root.canonicalize().unwrap().starts_with(&target));
    }
    std::fs::create_dir_all(&test_root).unwrap();
    let config = test_root.join(format!("{}-{unique}", std::process::id()));
    std::fs::create_dir(&config).unwrap();
    let native = |session: &str| {
        let output = Command::new(&reference)
            .arg(session)
            .env("XDG_CONFIG_HOME", &config)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    let rust = |session: &str| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "persisted_identity_child", "--nocapture"])
            .env("XDG_CONFIG_HOME", &config)
            .env("RSDAVE_PERSISTENCE_CHILD", session)
            .output()
            .unwrap();
        persisted_public(output)
    };
    let first = native("native-first");
    assert_eq!(first.len(), 130);
    assert_eq!(rust("native-first"), first);
    let second = rust("rust-first");
    assert_eq!(second.len(), 130);
    assert_eq!(native("rust-first"), second);
    assert_ne!(first, second);
}
