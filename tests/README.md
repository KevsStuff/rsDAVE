# Tests

Build the [native crypto archive](../dependencies/boringssl/README.md) first. Run commands from the repository root. The default suite uses local fixtures. The ignored tests require the pinned [official libdave reference](../dependencies/libdave) and optional media tools.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features --no-deps -- -D warnings
cargo test --locked --workspace --features log
cargo test --locked --release --test media media_reuse::
cargo test --locked --release -p rsdave-boringssl --test descriptor_allocations
```

## Windows reference checks

Use PowerShell with Visual Studio C++ Build Tools, and Node 26. The reference build uses the official OpenSSL 3 manifest, a separate pinned vcpkg checkout and the upstream MLS++ revision. FFmpeg and WebRTC are used by the real-media tests.

```powershell
git submodule update --init --recursive
cargo xtask check
./tests/interop/harness/setup-media-tools.ps1
./tests/interop/harness/build-reference.ps1
npm ci --ignore-scripts --prefix tests/interop/harness/verification
npm ci --ignore-scripts --prefix bindings/javascript
cargo test --locked --workspace --features log --no-fail-fast -- --include-ignored
./tests/interop/harness/check-crypto-provider.ps1
npm test --prefix bindings/javascript
```

The reference bridge defaults to `target/libdave-1.3-bridge/Release/rsdave_reference_bridge.exe`. Override it with `RSDAVE_REFERENCE_BRIDGE`. The optional `build-reference-boringssl.ps1` uses a test-only MLS++ SEC1 patch.

## Browser tests

Build [WASM](../bindings/wasm/README.md) before running the JavaScript or browser suites.

```powershell
npm ci --ignore-scripts --prefix tests/interop/harness/browser
node tests/interop/harness/browser/node_modules/playwright/cli.js install chromium
cargo build --locked --release -p rsdave-harness --examples
node --test tests/interop/harness/browser/buffer-reuse.test.mjs tests/interop/harness/browser/bridge-input.test.mjs
node tests/interop/harness/browser/wasm.mjs
$env:RSDAVE_BROWSER_KEYS = 'mls'
foreach ($mode in 'rtx', 'fec') {
    $env:RSDAVE_BROWSER_RECOVERY = $mode
    node tests/interop/harness/browser/run.mjs
    if ($LASTEXITCODE) { throw "Browser recovery failed for $mode" }
}
```

The browser tests use local peers and generated VP8, VP9 and H.264 video.

## Linux persistence

The isolated test uses temporary keys. On Linux x64, build the reference with the pinned MLS++ archive, nlohmann JSON include path and CMake.

```sh
sh tests/interop/harness/linux-persistence/build.sh /path/to/mlspp.tar.gz /path/to/include /path/to/cmake
RSDAVE_LINUX_PERSIST_REFERENCE=/path/to/oracle cargo test --locked --test linux_persistence -- --ignored
```

## Packaging

After building both Windows CRT variants, run `cargo xtask package --require-clean` for the Windows source ZIP and checksums. For native packages, supply the C and C++ stages with `--windows-c-stage` and `--windows-cpp-stage`. Add `--crypto` for the six verified BoringSSL archives and `--npm <path>` for the tarball from `npm pack` in `bindings/javascript`. Verify the exact commit and hashes before distribution.

See [fixture provenance](vectors/README.md) and [compatibility limits](../PARITY.md).
