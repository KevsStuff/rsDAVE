# rsDAVE 1.3.0

Rust implementation of [Discord DAVE v1.3.0](https://daveprotocol.com/) with MLS sessions, identity verification and encrypted Opus, VP8, VP9, H.264, H.265 and AV1 frames. Applications handle gateway signaling and media transport. The reference is official libdave 1.3.0.

## Build

The Rust core uses [BoringSSL](dependencies/boringssl/README.md) for cryptography. For a fresh Git checkout, fetch the pinned source and build the native archive for your target before running Cargo. Reuse the installed archive for subsequent builds. For the browser module, see the [WASM build guide](bindings/wasm/README.md).

```sh
git submodule update --init --recursive
cargo xtask fetch
# Build the native archive using the linked BoringSSL guide.
cargo build --locked --release
cargo test --locked
```

The BoringSSL build supports Windows x64 MSVC, Linux x64/ARM64 GNU and macOS x64/ARM64. The standalone source ZIP includes only the Windows x64 archives. Use the checkout's pinned Rust toolchain or Rust 1.100.1+.

For a Rust application, use `rsdave = { path = "../rsdave" }` or pin a Git revision. The Git checkout also provides C, C++ and JavaScript/WASM bindings.

## Use

Configure `session::Session` with the gateway's external sender. Process proposals and a commit or Welcome with the recognized users. Call `prepare_media_now` and `execute_media` for each transition. Retry preparation on `TransitionBusy` before reporting readiness.

Share one sender across streams. Independent senders and backend changes require fresh media keys. Pass complete encoded frames without RTP headers. AV1 transport must preserve the authenticated trailer.

Logging is opt-in. Trace logs can contain complete MLS messages.

## Reference checks

In the Git checkout, run `git submodule update --init --recursive` and `cargo xtask check`. See `tests/README.md` for reference tests and `PARITY.md` for compatibility limits.

## License

Original rsDAVE work is [MIT](LICENSE). The crate also carries BSD-2-Clause terms for adapted MLS++ code. See [third-party credits](THIRD_PARTY.md) and [license notices](licenses/README.md).
