use super::*;
use regex::Regex;
pub fn cpp(args: &[String]) -> Result<()> {
    let lib = Path::new(args.first().context("library")?);
    let headers = Path::new(args.get(1).context("headers")?);
    let mut artifacts = Files::new();
    artifacts.insert("lib/rsdave_cpp.lib".into(), fs::read(lib)?);
    for (name, bytes) in files(headers)? {
        if name.ends_with(".h") {
            artifacts.insert(format!("include/dave/{name}"), bytes);
        }
    }
    let features = if args.iter().any(|s| s == "--openssl-ratchets") {
        vec!["openssl-ratchets"]
    } else {
        vec![]
    };
    release::manifest(lib.parent().unwrap(), "cpp", features, &artifacts)
}
pub fn native(args: &[String]) -> Result<()> {
    let host = String::from_utf8(output(Command::new("rustc").arg("-vV"))?)?;
    let host = host
        .lines()
        .find_map(|s| s.strip_prefix("host: "))
        .context("missing host")?;
    let target = option(args, "--target").unwrap_or(host);
    let before = release::identity()?;
    let data: Value = serde_json::from_slice(&output(Command::new("cargo").args([
        "metadata",
        "--locked",
        "--no-deps",
        "--format-version",
        "1",
    ]))?)?;
    let root = Path::new(
        data["target_directory"]
            .as_str()
            .context("target directory")?,
    );
    let mut cmd = Command::new("cargo");
    cmd.args([
        "build",
        "--locked",
        "--release",
        "-p",
        "rsdave-c",
        "--target",
        target,
    ])
    .arg("--target-dir")
    .arg(root);
    let persistent = args.iter().any(|s| s == "--persistent-keys");
    if persistent {
        cmd.args(["--features", "persistent-keys"]);
    }
    let windows = target.ends_with("windows-msvc");
    if windows {
        let mut flags = vec![
            "-Ctarget-feature=+crt-static".to_owned(),
            "-Clink-arg=/PDBALTPATH:libdave.pdb".into(),
        ];
        let cache = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::home_dir().unwrap().join(".cargo"));
        for (dir, label) in [
            (std::env::current_dir()?, "/rsdave"),
            (cache, "/cargo"),
            (root.to_owned(), "/build"),
        ] {
            let name = dir.display().to_string();
            for path in [name.clone(), name.replace('\\', "/")] {
                flags.push(format!("--remap-path-prefix={path}={label}"));
            }
        }
        cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"));
    }
    run(&mut cmd)?;
    let build = root.join(target).join("release");
    let dest = root.join("rsdave-native").join(target);
    ensure!(
        !dest.exists(),
        "choose a fresh CARGO_TARGET_DIR for native staging"
    );
    fs::create_dir_all(dest.parent().unwrap())?;
    let tmp = tempfile::tempdir_in(dest.parent().unwrap())?;
    let dir = tmp.path();
    let mut artifacts = Files::new();
    let headers = Path::new("dependencies/libdave/cpp/includes/dave");
    for (name, bytes) in files(headers)? {
        if name.ends_with(".h") {
            artifacts.insert(format!("include/dave/{name}"), bytes);
        }
    }
    stage(&notices()?, &dir.join("licenses"))?;
    if windows {
        let mut names = Vec::new();
        for (path, pattern) in [
            (
                headers.join("dave.h"),
                r"(?m)^DAVE_EXPORT\s+[^;]*?\b(dave[A-Z]\w*)\s*\(",
            ),
            (
                PathBuf::from("bindings/cpp/adapter.cpp"),
                r"(?m)^(?:const uint8_t\*|void\*|void|bool|int) (rsdave\w+)\(",
            ),
        ] {
            let text = fs::read_to_string(path)?;
            names.extend(
                Regex::new(pattern)?
                    .captures_iter(&text)
                    .map(|c| c[1].to_owned()),
            );
        }
        ensure!(!names.is_empty(), "missing exports");
        let def = build.join("libdave.def");
        fs::write(
            &def,
            format!("LIBRARY libdave.dll\nEXPORTS\n{}\n", names.join("\n")),
        )?;
        let sysroot =
            String::from_utf8(output(Command::new("rustc").args(["--print", "sysroot"]))?)?;
        let linker = Path::new(sysroot.trim()).join(format!("lib/rustlib/{host}/bin/rust-lld.exe"));
        fs::create_dir_all(dir.join("lib"))?;
        run(Command::new(linker)
            .args(["-flavor", "link", "/lib", "/machine:x64"])
            .arg(format!("/def:{}", def.display()))
            .arg(format!("/out:{}", dir.join("lib/libdave.lib").display())))?;
        artifacts.insert(
            "lib/libdave.lib".into(),
            fs::read(dir.join("lib/libdave.lib"))?,
        );
        artifacts.insert("bin/libdave.dll".into(), fs::read(build.join("dave.dll"))?);
        if host == target {
            let dump = String::from_utf8_lossy(&output(
                Command::new("dumpbin")
                    .arg("/exports")
                    .arg(build.join("dave.dll")),
            )?)
            .into_owned();
            for name in names {
                ensure!(
                    dump.split_whitespace().any(|s| s == name),
                    "missing export {name}"
                );
            }
        }
        ensure!(before == release::identity()?, "source changed");
        let mut manifest = artifacts.clone();
        manifest.retain(|k, _| !k.starts_with("include/") || k == "include/dave/dave.h");
        release::manifest(
            dir,
            "c",
            if persistent {
                vec!["persistent-keys"]
            } else {
                vec![]
            },
            &manifest,
        )?;
    } else {
        let name = if target.ends_with("apple-darwin") {
            "libdave.dylib"
        } else {
            "libdave.so"
        };
        artifacts.insert(format!("lib/{name}"), fs::read(build.join(name))?);
    }
    stage(&artifacts, dir)?;
    fs::rename(dir, &dest)?;
    println!("{}", dest.display());
    Ok(())
}
fn slash(path: &Path) -> String {
    path.display()
        .to_string()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
}
fn zig_config(
    dir: &Path,
    target: &str,
    zig: &str,
    strip: &str,
    args: &[String],
) -> Result<PathBuf> {
    let arch = target.split('-').next().unwrap();
    let linux = target.contains("linux");
    let triple = if linux {
        format!("{arch}-linux-gnu.2.39")
    } else {
        format!("{arch}-macos.11.0")
    };
    let cpu = if arch == "aarch64" && !linux {
        "arm64"
    } else {
        arch
    };
    let zig = std::path::absolute(zig)?;
    let tools = std::path::absolute(strip)?;
    let tools = tools.parent().unwrap();
    let ext = std::env::consts::EXE_SUFFIX;
    let ar = tools.join(format!("llvm-ar{ext}"));
    ensure!(ar.is_file(), "missing llvm-ar");
    let mut maps = String::new();
    for (path, to) in [
        (dir.join("source"), "."),
        (dir.join("build"), "."),
        (zig.parent().unwrap().to_owned(), "zig"),
    ] {
        maps.push_str(&format!(r#" \"-ffile-prefix-map={}={to}\""#, slash(&path)));
    }
    let mut cxx = maps.clone();
    if linux {
        let inc = Path::new(option(args, "--gnu-headers").context("needs --gnu-headers")?)
            .canonicalize()?;
        cxx.push_str(" -nostdinc++");
        for path in [
            "c++/14".to_string(),
            format!("{arch}-linux-gnu/c++/14"),
            "c++/14/backward".into(),
        ] {
            ensure!(inc.join(&path).is_dir(), "missing GNU headers");
            cxx.push_str(&format!(r#" \"-I{}\""#, slash(&inc.join(path))));
        }
        cxx.push_str(&format!(
            r#" \"-ffile-prefix-map={}=gnu-include\""#,
            slash(&inc)
        ));
    }
    let rules = dir.join("archive-rules.cmake");
    fs::write(
        &rules,
        "foreach(lang C CXX ASM)\nset(CMAKE_${lang}_CREATE_STATIC_LIBRARY \"<CMAKE_AR> rcs <TARGET> <OBJECTS>\")\nendforeach()\n",
    )?;
    let system = if linux { "Linux" } else { "Darwin" };
    let mut text = format!(
        "set(CMAKE_SYSTEM_NAME {system})\nset(CMAKE_SYSTEM_PROCESSOR {cpu})\nset(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)\nset(CMAKE_AR \"{}\")\nset(CMAKE_RANLIB \":\")\nset(CMAKE_USER_MAKE_RULES_OVERRIDE \"{}\")\nset(CMAKE_ASM_COMPILER_ID Clang)\n",
        slash(&ar),
        slash(&rules)
    );
    for (lang, driver, flags) in [
        ("C", "cc", &maps),
        ("CXX", "c++", &cxx),
        ("ASM", "cc", &maps),
    ] {
        text.push_str(&format!("set(CMAKE_{lang}_COMPILER \"{}\" {driver} -target {triple} -mcpu=baseline)\nset(CMAKE_{lang}_FLAGS_INIT \"{flags}\")\n",slash(&zig)));
    }
    if !linux {
        let name = format!("llvm-install-name-tool{ext}");
        let mut tool = tools.join(&name);
        if !tool.exists() {
            tool = dir.join(name);
            fs::copy(tools.join(format!("llvm-objcopy{ext}")), &tool)?;
        }
        text.push_str(&format!(
            "set(CMAKE_INSTALL_NAME_TOOL \"{}\")\nset(CMAKE_OSX_SYSROOT \"\" CACHE STRING \"\")\n",
            slash(&tool)
        ));
    }
    let file = dir.join("zig.cmake");
    fs::write(&file, text)?;
    Ok(file)
}
fn objects(bytes: &[u8], target: &str) -> Result<usize> {
    ensure!(bytes.starts_with(b"!<arch>\n"), "invalid archive");
    let mut data = &bytes[8..];
    let mut count = 0;
    while !data.is_empty() {
        ensure!(
            data.len() >= 60 && &data[58..60] == b"`\n",
            "invalid header"
        );
        let size = std::str::from_utf8(&data[48..58])?
            .trim()
            .parse::<usize>()?;
        ensure!(
            size <= data.len() - 60 && size + size % 2 <= data.len() - 60,
            "short archive"
        );
        let mut obj = &data[60..60 + size];
        let mut name = std::str::from_utf8(&data[..16])?.trim();
        if let Some(n) = name.strip_prefix("#1/") {
            let n = n.parse::<usize>()?;
            ensure!(n <= size, "invalid filename");
            name = std::str::from_utf8(&obj[..n])?.trim_end_matches('\0');
            obj = &obj[n..];
        }
        if !matches!(name, "/" | "//" | "/SYM64/") && !name.starts_with("__.SYMDEF") {
            ensure!(obj.len() >= 20, "short object");
            let arm = target.starts_with("aarch64");
            let valid = if target.contains("linux") {
                obj.starts_with(b"\x7fELF\x02\x01")
                    && u16::from_le_bytes(obj[18..20].try_into()?) == if arm { 183 } else { 62 }
            } else {
                obj.starts_with(b"\xcf\xfa\xed\xfe")
                    && u32::from_le_bytes(obj[4..8].try_into()?)
                        == if arm { 0x100000c } else { 0x1000007 }
            };
            ensure!(valid, "bad architecture: {name}");
            count += 1;
        }
        data = &data[60 + size + size % 2..];
    }
    Ok(count)
}
pub fn portable(args: &[String]) -> Result<()> {
    let target = args.first().context("target triple")?;
    let linux = target.contains("linux");
    let record = if target == "x86_64-unknown-linux-gnu" {
        read(format!("{CRYPTO}/LINUX_BUILD.json"))?
    } else {
        read(format!("{CRYPTO}/PORTABLE_BUILDS.json"))?["targets"][target].clone()
    };
    ensure!(record.is_object(), "unsupported target");
    let archive = Path::new(option(args, "--archive").unwrap_or(SOURCE));
    verify_source(archive)?;
    let base = Path::new(CRYPTO).join("target/rebuild");
    fs::create_dir_all(&base)?;
    let base = std::path::absolute(base)?;
    let dir = tempfile::tempdir_in(&base)?.keep();
    let src = dir.join("source");
    let build = dir.join("build");
    fs::create_dir_all(&src)?;
    run(Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .args(["--strip-components=1", "-C"])
        .arg(&src))?;
    headers(&src)?;
    let layout = slash(
        &Path::new(CRYPTO)
            .join("tools/check_layout.c")
            .canonicalize()?,
    );
    let mut cmake = fs::OpenOptions::new()
        .append(true)
        .open(src.join("CMakeLists.txt"))?;
    writeln!(
        cmake,
        "\nadd_library(rsdave_layout_check OBJECT \"{layout}\")\ntarget_include_directories(rsdave_layout_check PRIVATE \"${{CMAKE_CURRENT_SOURCE_DIR}}/include\")"
    )?;
    let mut configure = Command::new("cmake");
    configure.arg("-S").arg(&src).arg("-B").arg(&build).args([
        "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_TESTING=OFF",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
    ]);
    let mut compile = Command::new("cmake");
    compile.arg("--build").arg(&build).args([
        "--target",
        "crypto",
        "rsdave_layout_check",
        "--parallel",
        option(args, "--jobs").unwrap_or("8"),
    ]);
    if let Some(zig) = option(args, "--zig") {
        let file = zig_config(
            &dir,
            target,
            zig,
            option(args, "--strip").context("missing --strip")?,
            args,
        )?;
        configure
            .args([
                "-G",
                "Ninja",
                "-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG -g0",
                "-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG -g0",
            ])
            .arg(format!("-DCMAKE_TOOLCHAIN_FILE={}", slash(&file)));
        for command in [&mut configure, &mut compile] {
            command
                .env("ZIG_GLOBAL_CACHE_DIR", base.join("zig-cache"))
                .env("ZIG_LOCAL_CACHE_DIR", base.join("zig-local-cache"))
                .env("TMP", &dir)
                .env("TEMP", &dir);
        }
    } else if let Some(toolchain) = option(args, "--toolchain") {
        configure.arg(format!("-DCMAKE_TOOLCHAIN_FILE={toolchain}"));
    } else {
        ensure!(
            target
                == &String::from_utf8(output(Command::new("rustc").arg("-vV"))?)?
                    .lines()
                    .find_map(|l| l.strip_prefix("host: "))
                    .unwrap()
                    .to_owned(),
            "cross build requires --zig or --toolchain"
        );
    }
    if !linux {
        configure
            .arg(format!(
                "-DCMAKE_OSX_ARCHITECTURES={}",
                if target.starts_with("aarch64") {
                    "arm64"
                } else {
                    "x86_64"
                }
            ))
            .arg("-DCMAKE_OSX_DEPLOYMENT_TARGET=11.0");
    }
    run(&mut configure)?;
    run(&mut compile)?;
    let library = build.join("libcrypto.a");
    run(Command::new(option(args, "--strip").unwrap_or("strip"))
        .arg(if linux { "--strip-debug" } else { "-S" })
        .arg(&library))?;
    let data = fs::read(&library)?;
    ensure!(
        record["object_count"] == objects(&data, target)?,
        "object count mismatch"
    );
    let digest = hash(&data);
    println!("{digest} {}", library.display());
    let install = args.iter().any(|s| s == "--install");
    if install || args.iter().any(|s| s == "--expect-shipped") {
        ensure!(
            record["sha256"] == digest || record["archive_sha256"] == digest,
            "archive hash mismatch"
        );
    }
    if install {
        let dest = Path::new(CRYPTO).join(record["archive"].as_str().unwrap());
        if dest.exists() {
            ensure!(fs::read(dest)? == data, "existing library differs");
        } else {
            fs::create_dir_all(dest.parent().unwrap())?;
            fs::copy(library, dest)?;
        }
    }
    Ok(())
}
