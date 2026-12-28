use super::*;
const TARGET: &str = "x86_64-pc-windows-msvc";
pub fn identity() -> Result<Value> {
    let names = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "src",
        "bindings/c",
        "bindings/cpp",
        "dependencies/boringssl",
        "dependencies/mls-rs",
        "xtask/src/build.rs",
        "xtask/src/release.rs",
    ];
    let mut args = vec![
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
    ];
    args.extend(names);
    let mut data = Files::new();
    for path in git(&args)?.split_terminator('\0') {
        if Path::new(path).is_file() {
            data.insert(path.into(), fs::read(path)?);
        }
    }
    let base = git(&["rev-parse", "HEAD"])?;
    let mut args = vec!["status", "--porcelain", "--"];
    args.extend(names);
    let commit = git(&args)?.is_empty().then(|| base.trim());
    Ok(json!({"baseCommit":base.trim(),"sourceCommit":commit,"sourceSha256":snapshot(&data)}))
}
pub fn manifest(path: &Path, kind: &str, features: Vec<&str>, files: &Files) -> Result<()> {
    let hashes = files
        .iter()
        .map(|(k, v)| (k, hash(v)))
        .collect::<BTreeMap<_, _>>();
    write(
        path.join("NATIVE-BUILD.json"),
        &json!({"kind":kind,"target":TARGET,"source":identity()?,"features":features,"artifacts":hashes}),
    )
}
fn archive(path: &Path, data: &Files) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    let mut zip = zip::ZipWriter::new(temp.as_file_mut());
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(6))
        .unix_permissions(0o644);
    for (key, bytes) in data {
        zip.start_file(key, options)?;
        zip.write_all(bytes)?;
    }
    zip.finish()?;
    let mut zip = zip::ZipArchive::new(temp.reopen()?)?;
    ensure!(zip.len() == data.len(), "archive count");
    for (name, bytes) in data {
        let mut readback = Vec::new();
        std::io::Read::read_to_end(&mut zip.by_name(name)?, &mut readback)?;
        ensure!(&readback == bytes, "archive readback: {name}");
    }
    drop(zip);
    temp.persist(path)?;
    Ok(())
}
fn source(head: &str) -> Result<Files> {
    let rules = fs::read_to_string("tools/source-files.txt")?;
    let rules = rules
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect::<Vec<_>>();
    ensure!(
        !rules.is_empty() && rules.iter().collect::<BTreeSet<_>>().len() == rules.len(),
        "invalid source rules"
    );
    for name in &rules {
        ensure!(
            !name.starts_with('/')
                && !name.contains(['\\', ':'])
                && !name.split('/').any(|s| s == ".." || s == "."),
            "unsafe rule"
        );
    }
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("source.tar");
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.autocrlf=false", "archive", "--format=tar"])
        .arg(format!("--output={}", path.display()))
        .arg(head);
    cmd.args(
        rules
            .iter()
            .filter(|s| !s.contains("/lib/x86_64-pc-windows-msvc/")),
    );
    run(&mut cmd)?;
    run(Command::new("tar")
        .arg("-xf")
        .arg(&path)
        .arg("-C")
        .arg(temp.path()))?;
    let mut files = files(temp.path())?;
    files.remove("source.tar");
    let build: Value = serde_json::from_slice(&files["dependencies/boringssl/BUILD.json"])?;
    for crt in ["md", "mt"] {
        let name = format!("lib/{TARGET}/{crt}/crypto.lib");
        let entry = &build["libraries"][crt];
        let path = format!("{CRYPTO}/{name}");
        let bytes = fs::read(&path)?;
        ensure!(
            entry["path"] == name && entry["sha256"] == hash(&bytes),
            "bad archive: {path}"
        );
        files.insert(path, bytes);
    }
    for r in rules {
        ensure!(
            files
                .keys()
                .any(|k| k == r || r.ends_with('/') && k.starts_with(r)),
            "missing {r}"
        );
    }
    let mut manifest = std::str::from_utf8(&files["Cargo.toml"])?.parse::<toml::Table>()?;
    let resolver = manifest["workspace"]["resolver"].clone();
    manifest.insert(
        "workspace".into(),
        toml::Value::Table(toml::Table::from_iter([("resolver".into(), resolver)])),
    );
    for key in ["dev-dependencies", "test", "example"] {
        manifest.remove(key);
    }
    manifest
        .get_mut("package")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .remove("include");
    files.insert(
        "Cargo.toml".into(),
        toml::to_string(&manifest)?.into_bytes(),
    );
    let stage_dir = temp.path().join("rsDAVE");
    stage(&files, &stage_dir)?;
    licenses(&stage_dir.join("licenses"))?;
    fs::copy("Cargo.lock", stage_dir.join("Cargo.lock"))?;
    run(Command::new("cargo")
        .args(["check", "--offline"])
        .current_dir(&stage_dir)
        .env("CARGO_TARGET_DIR", temp.path().join("target")))?;
    Ok(files)
}
fn native(dir: &Path, kind: &str) -> Result<(String, Files)> {
    let record = read(dir.join("NATIVE-BUILD.json"))?;
    ensure!(
        record["source"] == identity()? && record["kind"] == kind && record["target"] == TARGET,
        "stale native stage"
    );
    let feature = if kind == "c" {
        "persistent-keys"
    } else {
        "openssl-ratchets"
    };
    let suffix = if record["features"] == json!([]) {
        String::new()
    } else {
        ensure!(record["features"] == json!([feature]), "unknown feature");
        format!("-{feature}")
    };
    let mut artifacts = Files::new();
    if kind == "c" {
        for name in ["bin/libdave.dll", "lib/libdave.lib", "include/dave/dave.h"] {
            artifacts.insert(name.into(), fs::read(dir.join(name))?);
        }
    } else {
        artifacts.insert(
            "lib/rsdave_cpp.lib".into(),
            fs::read(dir.join("lib/rsdave_cpp.lib"))?,
        );
        for (name, data) in files(dir.join("include/dave"))? {
            if name.ends_with(".h") {
                artifacts.insert(format!("include/dave/{name}"), data);
            }
        }
        ensure!(
            artifacts.contains_key("include/dave/dave_interfaces.h"),
            "missing public C++ headers"
        );
    }
    let expected = artifacts
        .iter()
        .map(|(k, v)| (k, hash(v)))
        .collect::<BTreeMap<_, _>>();
    ensure!(json!(expected) == record["artifacts"], "bad native hashes");
    let paths = regex::bytes::Regex::new(r"(?i)[a-z]:[\\/](?:[a-z0-9_. -]+[\\/]){2}")?;
    for (name, data) in &artifacts {
        ensure!(!paths.is_match(data), "absolute path in {name}");
    }
    if kind == "cpp" {
        artifacts.insert("README.md".into(), fs::read("bindings/cpp/README.md")?);
    }
    for (name, data) in licenses(&dir.join("licenses"))? {
        artifacts.insert(format!("licenses/{name}"), data);
    }
    for name in ["LICENSE", "THIRD_PARTY.md"] {
        ensure!(
            artifacts.contains_key(&format!("licenses/{name}")),
            "missing license"
        );
    }
    artifacts.insert(
        "NATIVE-BUILD.json".into(),
        fs::read(dir.join("NATIVE-BUILD.json"))?,
    );
    Ok((suffix, artifacts))
}
pub fn package(args: &[String]) -> Result<()> {
    ensure!(
        git(&["status", "--porcelain"])?.is_empty(),
        "package from a clean commit"
    );
    let head = git(&["rev-parse", "HEAD"])?;
    let head = head.trim();
    let source = source(head)?;
    let version =
        std::str::from_utf8(&source["Cargo.toml"])?.parse::<toml::Table>()?["package"]["version"]
            .as_str()
            .context("version")?
            .to_owned();
    let pin = json!({"sourceCommit":head,"sourceSha256":snapshot(&source),"companionBuildSha256":hash(&source["dependencies/boringssl/BUILD.json"]),"baseCommit":head});
    let mut files = source
        .into_iter()
        .map(|(k, v)| (format!("rsDAVE/{k}"), v))
        .collect::<Files>();
    files.insert(
        "SOURCE.json".into(),
        (serde_json::to_string_pretty(&pin)? + "\n").into_bytes(),
    );
    let mut packages = vec![(format!("rsdave-{version}-source.zip"), files)];
    if args.iter().any(|s| s == "--crypto") {
        check(&["--require-artifacts".into()])?;
        let dir = Path::new(CRYPTO);
        let mut bundle = Files::new();
        for file in [
            "BUILD.json",
            "LINUX_BUILD.json",
            "PORTABLE_BUILDS.json",
            "LICENSE",
            "LICENSE-RUST",
        ] {
            bundle.insert(file.into(), fs::read(dir.join(file))?);
        }
        let mut hashes = BTreeMap::new();
        for (name, data) in files_at_crypto(dir)? {
            hashes.insert(name.clone(), hash(&data));
            bundle.insert(name, data);
        }
        ensure!(hashes.len() == 6, "unexpected native library count");
        bundle.insert(
            "SOURCE.json".into(),
            (serde_json::to_string_pretty(&json!({"sourceCommit":head,"artifacts":hashes}))?
                + "\n")
                .into_bytes(),
        );
        packages.push((format!("rsdave-{version}-boringssl.zip"), bundle));
    }
    for kind in ["c", "cpp"] {
        if let Some(path) = option(args, &format!("--windows-{kind}-stage")) {
            let (suffix, files) = native(Path::new(path), kind)?;
            packages.push((
                format!("rsdave-{version}-windows-x64-{kind}{suffix}.zip"),
                files,
            ));
        }
    }
    ensure!(
        git(&["status", "--porcelain"])?.is_empty() && git(&["rev-parse", "HEAD"])?.trim() == head,
        "checkout changed"
    );
    let dir = Path::new(option(args, "--output").unwrap_or("target/release-dist"));
    fs::create_dir_all(dir)?;
    let mut sums = String::new();
    for (name, data) in packages {
        let path = dir.join(&name);
        archive(&path, &data)?;
        sums.push_str(&format!("{}  {name}\n", hash(fs::read(&path)?)));
        println!("{}", path.display());
    }
    if let Some(npm) = option(args, "--npm") {
        let path = Path::new(npm);
        let name = path
            .file_name()
            .and_then(|x| x.to_str())
            .context("npm filename")?;
        ensure!(
            name == format!("rsdave-verification-{version}.tgz"),
            "unexpected npm filename"
        );
        for file in ["libdave.wasm", "libdave.mjs"] {
            let data = output(
                Command::new("tar")
                    .arg("-xOzf")
                    .arg(path)
                    .arg(format!("package/wasm/{file}")),
            )?;
            ensure!(
                data == fs::read(Path::new(WASM).join(file))?,
                "npm WASM mismatch"
            );
        }
        if path != dir.join(name) {
            fs::copy(path, dir.join(name))?;
        }
        sums.push_str(&format!("{}  {name}\n", hash(fs::read(dir.join(name))?)));
    }
    fs::write(dir.join("SHA256SUMS"), sums)?;
    Ok(())
}

fn files_at_crypto(dir: &Path) -> Result<Files> {
    Ok(files(dir.join("lib"))?
        .into_iter()
        .filter(|(k, _)| k.ends_with("/crypto.lib") || k.ends_with("/libcrypto.a"))
        .map(|(k, v)| (format!("lib/{k}"), v))
        .collect())
}
