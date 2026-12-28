# C++ adapter

Use `dave/dave_interfaces.h` with the rsDAVE C library, static C++ adapter and matching MLS++ dependencies. The Windows release uses the static CRT. Match the runtime and MLS++ types in the consumer.

## Building from Git

Initialize the libdave submodule. Build the C library first, then supply a CMake prefix with MLS++, its crypto provider and nlohmann_json. Use a fresh `CARGO_TARGET_DIR` when staging a new release.

```sh
cargo xtask native
cmake -S bindings/cpp -B target/cpp-adapter -DCMAKE_BUILD_TYPE=Release  -DCMAKE_PREFIX_PATH=/path/to/dependencies  -DRSDAVE_LIBRARY=/path/to/libdave  -DRSDAVE_TEST_CPP=ON
cmake --build target/cpp-adapter --config Release
ctest --test-dir target/cpp-adapter -C Release --output-on-failure
```

For Windows static CRT builds, set `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded` and include the C stage's `bin` directory in PATH. For release archives, set `RSDAVE_CPP_OBJCOPY` to the pinned Emscripten SDK 7.0.5 tool and install after a clean build.

The default custom ratchet key length is 16 bytes. `RSDAVE_CPP_OPENSSL_RATCHETS=ON` accepts wider keys and uses their first 16 bytes. For a combined Unix shared library, supply `RSDAVE_RUST_ARCHIVE` instead of `RSDAVE_LIBRARY`.
