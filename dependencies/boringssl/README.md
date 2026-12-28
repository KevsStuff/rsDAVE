# rsdave-boringssl

Safe Rust wrappers for pinned BoringSSL crypto primitives. Enable `x509` for certificate support and `apple-keychain` for macOS Keychain integration.

Build static archives for Windows x64 MSVC, Linux x64/ARM64 GNU and macOS x64/ARM64. Windows selects MD or MT from the target CRT. Linux targets glibc 2.39. The standalone source ZIP includes the two Windows archives.

## Build from Git

The [build record](BUILD.json) identifies the source, compiler, headers and Windows archives. The Git checkout also includes `LINUX_BUILD.json` and `PORTABLE_BUILDS.json`.

From the repository root, run `cargo xtask fetch` to download or verify `dependencies/tools/boringssl.tar.gz`. Native and WASM builds share this archive. Use the tool URLs and hashes in `BUILD.json`. Run the Windows script from an x64 Visual Studio developer shell with the pinned CMake, Ninja, SDK and NASM tools.

```powershell
./dependencies/boringssl/rebuild.ps1 -ClangDirectory ./dependencies/tools/clang -Nasm ./dependencies/tools/nasm/nasm-3.02/nasm.exe -Objcopy ./dependencies/tools/emsdk/upstream/bin/llvm-objcopy.exe
```

For Linux and macOS, use `cargo xtask portable <target> --zig <zig> --strip <llvm-strip> --install`. For Linux, also pass `--gnu-headers <usr/include>`. For a native compiler, omit `--zig` and use the host target. Use `--install` to verify the recorded digest and install the archive under `lib/<target>/`.

Keep the headers, declarations and build records together. The archives are local build outputs. Stop consumers during installation. If an interrupted install leaves `target/rebuild/pending.json`, inspect the recovery manifest and verify both archives against the restored record before clearing it.

The Rust wrappers use [MIT](LICENSE-RUST). The [upstream license](LICENSE) includes BoringSSL's notices.
