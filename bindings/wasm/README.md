# WASM build

Use Node, Emscripten 7.0.5 with its SDK Python interpreter, CMake 4.5.2, Ninja 1.13.2 and Rust with `wasm32-unknown-emscripten`. The source archive and its hash are in [BUILD.json](../../dependencies/boringssl/BUILD.json).

From the repository root, run `cargo xtask fetch` to verify the shared source archive. Run `cargo xtask wasm --module-dir target/wasm-stage` with CMake and Ninja on PATH. The SDK defaults to `dependencies/tools/emsdk`. Pass `--emsdk <path>` for another location. Use this command to build the module and run the MLS and Opus probe.

Copy both generated files into `bindings/javascript/wasm/`. The generated loader and module are ignored by Git. Run the [JavaScript and Chromium checks](../../tests/README.md), then record the verified build.

```sh
cargo xtask check --record-wasm target/wasm-stage
```
