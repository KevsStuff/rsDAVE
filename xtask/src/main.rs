use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use walkdir::WalkDir;
mod build;
mod release;
mod vectors;
mod wasm;
type Files = BTreeMap<String, Vec<u8>>;
const CRYPTO: &str = "dependencies/boringssl";
const SOURCE: &str = "dependencies/tools/boringssl.tar.gz";
const WASM: &str = "bindings/javascript/wasm";
const RECORD: &str = "bindings/wasm/BUILD.json";
fn hash(data: impl AsRef<[u8]>) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn read(path: impl AsRef<Path>) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn write(path: impl AsRef<Path>, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    fs::write(path, bytes)?;
    Ok(())
}
fn run(cmd: &mut Command) -> Result<()> {
    ensure!(
        cmd.status().with_context(|| format!("{cmd:?}"))?.success(),
        "failed: {cmd:?}"
    );
    Ok(())
}
fn output(cmd: &mut Command) -> Result<Vec<u8>> {
    let result = cmd.output()?;
    ensure!(
        result.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(result.stdout)
}
fn git(args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(Command::new("git").args(args))?)?)
}
fn files(root: impl AsRef<Path>) -> Result<Files> {
    let root = root.as_ref();
    let mut map = Files::new();
    for entry in WalkDir::new(root) {
        let entry = entry?;
        ensure!(
            !entry.file_type().is_symlink(),
            "unexpected link: {}",
            entry.path().display()
        );
        if entry.file_type().is_file() {
            map.insert(
                entry
                    .path()
                    .strip_prefix(root)?
                    .to_str()
                    .context("non-UTF8 path")?
                    .replace('\\', "/"),
                fs::read(entry.path())?,
            );
        }
    }
    Ok(map)
}
fn snapshot(files: &Files) -> String {
    let mut sha = Sha256::new();
    for (name, bytes) in files {
        sha.update(format!("{}  {name}\n", hash(bytes)))
    }
    sha.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn stage(files: &Files, dir: &Path) -> Result<()> {
    for (name, data) in files {
        let path = dir.join(name);
        ensure!(
            !name.starts_with('/')
                && !name.contains(['\\', ':'])
                && !name.split('/').any(|s| matches!(s, "." | ".." | "")),
            "unsafe staging name"
        );
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, data)?;
    }
    Ok(())
}
fn licenses(dir: &Path) -> Result<Files> {
    let all = files(dir)?;
    let inventory: Value = serde_json::from_slice(&all["inventory.json"])?;
    ensure!(
        inventory["format_version"] == 1 && inventory["notice_layout"] == "package-version",
        "invalid inventory"
    );
    let mut covered = BTreeSet::new();
    let mut paths = BTreeMap::new();
    let mut last = "";
    let mut groups = BTreeMap::new();
    for r in inventory["notices"].as_array().context("missing notices")? {
        let legacy = r["legacy_path"].as_str().context("missing legacy path")?;
        let path = r["text"].as_str().context("missing notice path")?;
        let sha = r["sha256"].as_str().context("missing digest")?;
        ensure!(
            legacy > last
                && !legacy.contains(['\\', ':'])
                && legacy.split('/').all(|s| !matches!(s, "" | "." | "..")),
            "invalid path: {legacy}"
        );
        last = legacy;
        ensure!(
            paths
                .entry(sha)
                .or_insert_with(|| format!("notices/{legacy}"))
                == path,
            "incorrect notice path: {path}"
        );
        ensure!(
            hash(all.get(path).context("missing notice")?) == sha,
            "invalid notice: {path}"
        );
        covered.insert(path);
        let key = (
            r["package"].as_str().context("package")?,
            r["version"].as_str().unwrap_or(""),
        );
        let (expressions, links) = groups
            .entry(key)
            .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
        expressions.insert(r["license_expression"].as_str().context("license")?);
        links.insert(path);
    }
    ensure!(
        covered
            == all
                .keys()
                .filter(|k| k.starts_with("notices/"))
                .map(String::as_str)
                .collect(),
        "extra notices"
    );
    let mut doc = String::from(
        "# Third-party licenses\n\nEach link opens the original notice. Shared texts appear once. [Inventory](inventory.json) contains the hashes and source revisions.\n\n| Package | Version | License | Notices |\n| --- | --- | --- | --- |\n",
    );
    for ((name, version), (expressions, links)) in groups {
        let links = links
            .into_iter()
            .map(|path| format!("[{}]({path})", path.rsplit('/').next().unwrap()))
            .collect::<Vec<_>>()
            .join(", ");
        doc.push_str(&format!(
            "| {name} | {} | {} | {links} |\n",
            if version.is_empty() { "—" } else { version },
            expressions.into_iter().collect::<Vec<_>>().join(" / ")
        ));
    }
    ensure!(
        fs::read_to_string(dir.join("README.md"))?.replace("\r\n", "\n") == doc,
        "license README mismatch"
    );
    Ok(all)
}
fn notices() -> Result<Files> {
    let mut all = licenses(Path::new("licenses"))?;
    for name in ["LICENSE", "THIRD_PARTY.md"] {
        all.insert(name.into(), fs::read(name)?);
    }
    Ok(all)
}
fn crypto() -> Result<Value> {
    read(format!("{CRYPTO}/BUILD.json"))
}
fn verify_source(path: &Path) -> Result<()> {
    ensure!(
        hash(fs::read(path)?) == crypto()?["source"]["archive_sha256"],
        "invalid BoringSSL archive"
    );
    Ok(())
}
fn fetch() -> Result<()> {
    let path = Path::new(SOURCE);
    if !path.exists() {
        fs::create_dir_all(path.parent().unwrap())?;
        let tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        let config = crypto()?;
        run(Command::new("curl")
            .args([
                "-fsSL",
                "--retry",
                "3",
                config["source"]["archive_url"]
                    .as_str()
                    .context("missing url")?,
                "-o",
            ])
            .arg(tmp.path()))?;
        verify_source(tmp.path())?;
        tmp.persist_noclobber(path)?;
    }
    verify_source(path)
}
fn headers(dir: &Path) -> Result<()> {
    let headers = files(dir.join("include"))?;
    let build = crypto()?;
    let expected = build["headers_sha256"].as_object().context("headers")?;
    ensure!(
        headers.keys().filter(|k| k.ends_with(".h")).count() == expected.len(),
        "header inventory changed"
    );
    for (name, sha) in expected {
        ensure!(
            hash(fs::read(dir.join(name))?) == *sha,
            "header mismatch: {name}"
        );
    }
    Ok(())
}
fn normalized(path: &Path) -> Result<Vec<u8>> {
    if !path.starts_with(CRYPTO)
        && matches!(
            path.extension().and_then(|x| x.to_str()),
            Some("rs" | "toml" | "lock" | "mjs")
        )
    {
        return Ok(fs::read_to_string(path)?.replace("\r\n", "\n").into_bytes());
    }
    Ok(fs::read(path)?)
}
fn check(args: &[String]) -> Result<()> {
    let required = args.iter().any(|s| s == "--require-artifacts");
    let b = crypto()?;
    let dir = Path::new(CRYPTO);
    headers(dir)?;
    for (name, sha) in [
        ("LICENSE", &b["license_sha256"]),
        ("src/ffi.rs", &b["bindings"]["sha256"]),
        ("tools/wrapper.h", &b["bindings"]["wrapper_sha256"]),
        (
            "examples/generate_bindings.rs",
            &b["bindings"]["generator_source_sha256"],
        ),
    ] {
        ensure!(hash(fs::read(dir.join(name))?) == *sha, "mismatch: {name}");
    }
    let linux = read(dir.join("LINUX_BUILD.json"))?;
    let portable = read(dir.join("PORTABLE_BUILDS.json"))?;
    for record in [&linux, &portable] {
        for key in ["revision", "archive_sha256"] {
            ensure!(
                record[format!("source_{key}")] == b["source"][key],
                "source mismatch"
            );
        }
    }
    let mut count = 0;
    for record in [
        &b["libraries"]["md"],
        &b["libraries"]["mt"],
        &linux,
        &portable["targets"]["aarch64-unknown-linux-gnu"],
        &portable["targets"]["x86_64-apple-darwin"],
        &portable["targets"]["aarch64-apple-darwin"],
    ] {
        let name = record["path"]
            .as_str()
            .or_else(|| record["archive"].as_str())
            .context("archive path")?;
        ensure!(
            name.starts_with("lib/") && !name.contains("..") && !name.contains(['\\', ':']),
            "unsafe archive name"
        );
        let path = dir.join(name);
        if !required && !path.exists() {
            continue;
        }
        let data = fs::read(path)?;
        let expected = record["sha256"]
            .as_str()
            .or_else(|| record["archive_sha256"].as_str())
            .context("missing hash")?;
        ensure!(
            hash(&data) == expected
                && record["bytes"]
                    .as_u64()
                    .is_none_or(|n| n == data.len() as u64),
            "archive mismatch: {name}"
        );
        count += 1;
    }
    licenses(Path::new("licenses"))?;
    let pin = git(&["rev-parse", "HEAD:dependencies/libdave"])?;
    ensure!(
        pin == git(&["-C", "dependencies/libdave", "rev-parse", "HEAD"])?
            && Path::new("dependencies/libdave/cpp/includes/dave/dave.h").is_file(),
        "wrong libdave revision"
    );
    let root = fs::read_to_string("Cargo.toml")?.parse::<toml::Table>()?;
    for (name, key) in [("boringssl", "rsdave-boringssl"), ("mls-rs", "mls-rs")] {
        let companion = fs::read_to_string(format!("dependencies/{name}/Cargo.toml"))?
            .parse::<toml::Table>()?;
        ensure!(
            companion["package"]["version"] == root["dependencies"][key]["version"],
            "version mismatch: {name}"
        );
    }
    let mut inputs = Files::new();
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "bindings/c/Cargo.toml",
        "xtask/src/wasm.rs",
        "dependencies/mls-rs/Cargo.toml",
        "dependencies/boringssl/Cargo.toml",
        "dependencies/boringssl/BUILD.json",
    ] {
        inputs.insert(name.into(), normalized(Path::new(name))?);
    }
    for tree in [
        "src",
        "bindings/c/src",
        "dependencies/mls-rs/src",
        "dependencies/boringssl/src",
    ] {
        for (name, data) in files(tree)? {
            if name.ends_with(".rs") || name.ends_with(".der") {
                let name = format!("{tree}/{name}");
                inputs.insert(
                    name.clone(),
                    if name.starts_with(CRYPTO) || name.ends_with(".der") {
                        data
                    } else {
                        normalized(Path::new(&name))?
                    },
                );
            }
        }
    }
    let old = read(RECORD)?;
    let mut outputs = json!({});
    let source = option(args, "--record-wasm")
        .map(|s| Path::new(s).canonicalize())
        .transpose()?;
    if let Some(s) = &source {
        ensure!(
            s.starts_with(Path::new("target").canonicalize()?),
            "stage WASM under target"
        );
    }
    let present = Path::new(WASM).join("libdave.mjs").is_file();
    for name in ["libdave.mjs", "libdave.wasm"] {
        let file = Path::new(WASM).join(name);
        ensure!(file.is_file() == present, "incomplete WASM module");
        if present {
            outputs[name] = json!(hash(normalized(&file)?));
        } else {
            ensure!(!required && source.is_none(), "missing WASM");
            outputs[name] = old["outputs"][name].clone();
        }
        if let Some(s) = &source {
            ensure!(
                hash(normalized(&s.join(name))?) == outputs[name],
                "WASM stage mismatch"
            );
        }
    }
    let record = json!({"libdave":pin.trim(),"inputs_sha256":snapshot(&inputs),"outputs":outputs});
    if source.is_some() {
        write(RECORD, &record)?;
    } else {
        ensure!(record == old, "WASM record mismatch");
    }
    println!(
        "Verified {} headers, {count} native archives, licenses, libdave and WASM record",
        b["headers_sha256"].as_object().unwrap().len()
    );
    Ok(())
}
fn option<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|p| p[0] == flag)
        .map(|p| p[1].as_str())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let args = args.get(1..).unwrap_or_default();
    match cmd {
        "fetch" => fetch(),
        "check" => check(args),
        "headers" => headers(Path::new(args.first().context("source directory")?)),
        "licenses" => {
            licenses(Path::new("licenses"))?;
            Ok(())
        }
        "native" => build::native(args),
        "stage-cpp" => build::cpp(args),
        "portable" => build::portable(args),
        "wasm" => wasm::build(args),
        "vectors" => vectors::generate(args),
        "package" => release::package(args),
        _ => bail!(
            "cargo xtask <fetch|check|headers|licenses|native|stage-cpp|portable|wasm|vectors|package>"
        ),
    }
}
