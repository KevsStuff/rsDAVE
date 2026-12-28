use super::*;
const TARGET: &str = "wasm32-unknown-emscripten";
fn substitute(path: &Path, old: &str, new: &str) -> Result<()> {
    let text = fs::read_to_string(path)?.replace("\r\n", "\n");
    ensure!(text.contains(old), "unexpected input: {}", path.display());
    fs::write(path, text.replace(old, new))?;
    Ok(())
}
fn overlay(dir: &Path, cache: &Path) -> Result<()> {
    let patches = dir.join("patches");
    fs::create_dir_all(&patches)?;
    let lock = fs::read_to_string("Cargo.lock")?.parse::<toml::Table>()?;
    for name in ["mls-rs-codec", "mls-rs-core"] {
        let packages = lock["package"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| {
                p["name"].as_str() == Some(name)
                    && p.get("source")
                        .and_then(|s| s.as_str())
                        .is_some_and(|s| s.starts_with("registry+"))
            })
            .collect::<Vec<_>>();
        ensure!(packages.len() == 1, "ambiguous package: {name}");
        let p = packages[0];
        let filename = format!("{name}-{}.crate", p["version"].as_str().unwrap());
        let archives = fs::read_dir(cache.join("registry/cache"))?
            .filter_map(|d| d.ok().map(|d| d.path().join(&filename)))
            .filter(|p| p.is_file())
            .collect::<Vec<_>>();
        ensure!(
            archives.len() == 1 && hash(fs::read(&archives[0])?) == p["checksum"].as_str().unwrap(),
            "invalid crate: {filename}"
        );
        let dest = patches.join(name);
        fs::create_dir_all(&dest)?;
        run(Command::new("tar")
            .arg("-xzf")
            .arg(&archives[0])
            .arg("--strip-components=1")
            .arg("-C")
            .arg(dest))?;
    }
    let fork = patches.join("rsdave-mls-rs");
    stage(&files("dependencies/mls-rs/src")?, &fork.join("src"))?;
    fs::copy("dependencies/mls-rs/Cargo.toml", fork.join("Cargo.toml"))?;
    for name in ["mls-rs-codec", "mls-rs-core", "rsdave-mls-rs"] {
        substitute(
            &patches.join(name).join("Cargo.toml"),
            r#"cfg(target_arch = "wasm32")"#,
            r#"cfg(all(target_arch = "wasm32", not(target_os = "emscripten")))"#,
        )?;
    }
    substitute(
        &patches.join("mls-rs-core/src/time.rs"),
        "#[cfg(target_arch = \"wasm32\")]\nuse wasm_bindgen::prelude::*;",
        "#[cfg(all(target_arch = \"wasm32\", not(target_os = \"emscripten\")))]\nuse wasm_bindgen::prelude::*;",
    )?;
    let companion = dir.join("companion");
    stage(
        &files("dependencies/boringssl/src")?,
        &companion.join("src"),
    )?;
    fs::copy(
        "dependencies/boringssl/Cargo.toml",
        companion.join("Cargo.toml"),
    )?;
    fs::write(
        companion.join("build.rs"),
        r#"fn main() {
 assert_eq!(std::env::var("TARGET").unwrap(), "wasm32-unknown-emscripten");
 println!("cargo:rustc-link-search=native={}",std::env::var("RSDAVE_WASM_CRYPTO_DIR").unwrap());
 println!("cargo:rustc-link-lib=static=crypto");
}"#,
    )?;
    let lib = dir.join("library");
    stage(&files("src")?, &lib.join("src"))?;
    let mut root = fs::read_to_string("Cargo.toml")?.parse::<toml::Table>()?;
    root.get_mut("package")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .retain(|key, _| matches!(key, "name" | "version" | "edition"));
    root.retain(|key, _| matches!(key, "package" | "features" | "dependencies" | "lints"));
    for (key, path) in [
        ("mls-rs", "../patches/rsdave-mls-rs"),
        ("rsdave-boringssl", "../companion"),
    ] {
        root["dependencies"][key]["path"] = toml::Value::String(path.into());
    }
    fs::write(lib.join("Cargo.toml"), toml::to_string(&root)?)?;
    let capi = dir.join("capi");
    stage(&files("bindings/c/src")?, &capi.join("src"))?;
    fs::copy("bindings/c/Cargo.toml", capi.join("Cargo.toml"))?;
    substitute(
        &capi.join("Cargo.toml"),
        r#"path = "../..""#,
        r#"path = "../library""#,
    )?;
    fs::create_dir_all(dir.join("src"))?;
    fs::copy("bindings/wasm/probe.rs", dir.join("src/main.rs"))?;
    fs::copy("Cargo.lock", dir.join("Cargo.lock"))?;
    fs::write(
        dir.join("Cargo.toml"),
        r#"[package]
name = "rsdave-wasm-probe"
version = "0.0.0"
edition = "2024"
[workspace]
members = ["library","capi"]
[dependencies]
rsdave = { path = "library" }
rsdave-boringssl = { path = "companion" }
[patch.crates-io]
mls-rs-codec = { path = "patches/mls-rs-codec" }
mls-rs-core = { path = "patches/mls-rs-core" }
"#,
    )?;
    Ok(())
}
pub fn build(args: &[String]) -> Result<()> {
    let archive = std::path::absolute(option(args, "--boringssl-archive").unwrap_or(SOURCE))?;
    verify_source(&archive)?;
    let sdk = std::path::absolute(option(args, "--emsdk").unwrap_or("dependencies/tools/emsdk"))?;
    let em = sdk.join("upstream/emscripten");
    let linker = em.join(format!("em++{}", std::env::consts::EXE_SUFFIX));
    let compiler = fs::read_to_string(em.join("emscripten-version.txt"))?;
    ensure!(compiler.trim() == "\"7.0.5\"", "wrong Emscripten version");
    let base = Path::new("target/rsdave-wasm-build");
    fs::create_dir_all(base)?;
    let dir = tempfile::tempdir_in(std::path::absolute(base)?)?.keep();
    let cache = Path::new("target/cargo-home");
    fs::create_dir_all(cache)?;
    let cache = std::path::absolute(cache)?;
    let temp = dir.join("temp");
    let src = dir.join("boringssl-source");
    let lib = dir.join("boringssl-build");
    let project = dir.join("overlay");
    fs::create_dir_all(&temp)?;
    fs::create_dir_all(&src)?;
    let mut paths = vec![em.clone(), sdk.join("upstream/bin")];
    if cfg!(windows) {
        paths.push(sdk.join("python/3.13.3_64bit"));
    }
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let path = std::env::join_paths(paths)?;
    let command = |program: &Path| {
        let mut cmd = Command::new(program);
        cmd.env("PATH", &path)
            .env("EM_CONFIG", sdk.join(".emscripten"))
            .env("EM_CACHE", dir.join("emscripten-cache"))
            .env("TMP", &temp)
            .env("TEMP", &temp)
            .env("TMPDIR", &temp)
            .env("CARGO_HOME", &cache)
            .env("RSDAVE_WASM_CRYPTO_DIR", &lib)
            .env("CARGO_TARGET_WASM32_UNKNOWN_EMSCRIPTEN_LINKER", &linker)
            .env("CARGO_TARGET_DIR", project.join("target"))
            .env(
                "CARGO_ENCODED_RUSTFLAGS",
                format!(
                    "--remap-path-prefix={}=/rsdave-wasm\x1f--remap-path-prefix={}=/cargo",
                    dir.display(),
                    cache.display()
                ),
            );
        cmd
    };
    let cargo = Path::new("cargo");
    let node = option(args, "--node").unwrap_or("node");
    let cmake = Path::new(option(args, "--cmake").unwrap_or("cmake"));
    let jobs = option(args, "--jobs").unwrap_or("8");
    run(command(cargo).args(["fetch", "--locked", "--target", TARGET]))?;
    run(Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(&src)
        .arg("--strip-components=1"))?;
    headers(&src)?;
    let source_map = format!(
        "\"-ffile-prefix-map={0}=/boringssl\"",
        src.display().to_string().replace('\\', "/")
    );
    let mut config = command(cmake);
    config
        .arg("-S")
        .arg(&src)
        .arg("-B")
        .arg(&lib)
        .args([
            "-G",
            "Ninja",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_TESTING=OFF",
            "-DOPENSSL_NO_ASM=ON",
        ])
        .arg(format!("-DCMAKE_C_FLAGS={source_map}"))
        .arg(format!("-DCMAKE_CXX_FLAGS={source_map}"))
        .arg(format!(
            "-DCMAKE_TOOLCHAIN_FILE={}",
            em.join("cmake/Modules/Platform/Emscripten.cmake").display()
        ))
        .arg(format!("-DCMAKE_CROSSCOMPILING_EMULATOR={node}"));
    if let Some(ninja) = option(args, "--ninja") {
        config.arg(format!("-DCMAKE_MAKE_PROGRAM={ninja}"));
    }
    run(&mut config)?;
    run(command(cmake)
        .arg("--build")
        .arg(&lib)
        .args(["--target", "crypto", "--parallel", jobs]))?;
    overlay(&project, &cache)?;
    run(command(cargo).current_dir(&project).arg("fetch"))?;
    run(command(cargo).current_dir(&project).args([
        "build",
        "--offline",
        "--target",
        TARGET,
        "--release",
    ]))?;
    let out = project.join("target").join(TARGET).join("release");
    run(command(Path::new(node)).arg(out.join("rsdave-wasm-probe.js")))?;
    let Some(dest) = option(args, "--module-dir") else {
        return Ok(());
    };
    run(command(cargo).current_dir(&project).args([
        "rustc",
        "--offline",
        "-p",
        "rsdave-c",
        "--target",
        TARGET,
        "--release",
        "--crate-type",
        "staticlib",
    ]))?;
    let header = fs::read_to_string("dependencies/libdave/cpp/includes/dave/dave.h")?;
    let mut symbols = regex::Regex::new(r"(?m)^DAVE_EXPORT\s+[^;]*?\b(dave[A-Z]\w*)\s*\(")?
        .captures_iter(&header)
        .map(|c| format!("_{}", &c[1]))
        .collect::<Vec<_>>();
    symbols.extend(
        [
            "malloc",
            "free",
            "rsdaveSessionInitCpp",
            "rsdaveSetLogSinkCallbackAtSeverity",
            "rsdaveEncryptorSetBaseSecret",
            "rsdaveDecryptorSetBaseSecret",
            "rsdaveKeyRatchetSecret",
            "rsdaveTransientKeyCreate",
            "rsdaveTransientKeyDestroy",
            "rsdaveSessionInitWithTransientKey",
        ]
        .map(|name| format!("_{name}")),
    );
    run(command(&linker).args(["-O3","-fwasm-exceptions","--no-entry"]).arg(out.join("libdave.a")).arg(lib.join("libcrypto.a")).args(["-sMODULARIZE=1","-sEXPORT_ES6=1","-sALLOW_MEMORY_GROWTH=1","-sALLOW_TABLE_GROWTH=1","-sENVIRONMENT=web,worker,node"]).arg(format!("-sEXPORTED_FUNCTIONS={}",serde_json::to_string(&symbols)?)).args(["-sEXPORTED_RUNTIME_METHODS=HEAPU8,HEAPU32,ccall,addFunction,removeFunction,UTF8ToString,stringToUTF8,lengthBytesUTF8","-o"]).arg(dir.join("libdave.mjs")))?;
    fs::create_dir_all(dest)?;
    for file in ["libdave.mjs", "libdave.wasm"] {
        fs::copy(dir.join(file), Path::new(dest).join(file))?;
    }
    Ok(())
}
