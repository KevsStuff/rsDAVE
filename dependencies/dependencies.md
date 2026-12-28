# Dependencies

The Git checkout contains the Rust library and two local crates. Cargo resolves registry dependencies through `Cargo.lock`. The standalone source ZIP contains Windows x64 archives only.

| Component | Pin |
| --- | --- |
| [MLS fork](mls-rs/README.md) | mls-rs 0.58.2 |
| HPKE adaptation | mls-rs-crypto-hpke 0.22.1 |
| [BoringSSL](boringssl/README.md) | `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3` |
| Rust | 1.101.0, minimum 1.100.1 |
| Windows build | Chromium Clang 24, NASM 3.02, MSVC 14.52.37025, SDK 10.0.28000.3231 |
| Portable builds | Zig 0.17.1, glibc 2.39 or macOS 11.0 |
| Build tools | CMake 4.5.2, Ninja 1.13.2, Emscripten 7.0.5 |

Use `cargo tree --locked -e features -i rsdave-mls-rs` to inspect the MLS feature set. The DAVE build uses `dave` and `tree_index` with default features disabled. Keep `std` and `commit_time` disabled for libdave lifetime handling.

The Git checkout includes native rebuild scripts and receipts. Run `cargo xtask check` after initializing the libdave submodule. Optional test downloads stay under `dependencies/tools/`.
