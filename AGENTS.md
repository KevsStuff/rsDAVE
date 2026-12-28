# rsDAVE

Run commands from the repository root. Use the pinned Rust toolchain. The [dependency guide](dependencies/dependencies.md) covers the local `dependencies/mls-rs` fork and tool versions.

## Setup

- Initialize the official `dependencies/libdave` submodule with `git submodule update --init --recursive`, then run `cargo xtask check`.
- Keep local tools in `dependencies/tools/`. Run `cargo xtask fetch` to download or verify `dependencies/tools/boringssl.tar.gz` for native and WASM builds.
- Before Cargo, check `dependencies/boringssl/lib/<target>/` for installed archives. If missing, follow the [native build guide](dependencies/boringssl/README.md). Use `rebuild.ps1` from x64 Visual Studio PowerShell for Windows MD and MT, or `cargo xtask portable <target>` with `--install` for Linux and macOS.

## Build and check

```sh
cargo build --locked --release
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features --no-deps -- -D warnings
cargo test --locked --workspace --features log
```

- Before JavaScript and browser tests, run `cargo xtask wasm --module-dir target/wasm-stage` with the [required SDK and tools](bindings/wasm/README.md). Copy both outputs to `bindings/javascript/wasm/`.
- Follow the [reference setup](tests/README.md#windows-reference-checks) before adding `-- --include-ignored` to the test command.
- With both Windows archives, run `cargo xtask package --require-clean`. See [packaging](tests/README.md#packaging) for C, C++ and npm packages.
