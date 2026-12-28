#!/bin/sh
# Build a Linux-only persistence oracle from the pinned official source.
set -eu
if [ "$#" -ne 3 ]; then
  echo "usage: $0 MLS_ARCHIVE JSON_INCLUDE_DIR CMAKE" >&2
  exit 2
fi
archive=$(realpath "$1")
json_include=$(realpath "$2")
cmake=$(realpath "$3")
root=$(cd "$(dirname "$0")/../../../.." && pwd -P)
target=$(realpath "$root/target")
case "$target/" in "$root/"*) ;; *) echo 'target must reside in workspace' >&2; exit 1;; esac
revision=$(git -C "$root/dependencies/libdave" rev-parse HEAD)
[ "$revision" = b5463c443df74db75a713c775b09a847621e6d62 ] || { echo 'unexpected libdave revision' >&2; exit 1; }
expected=5d37631e2c47daae1133ef074e60cc09ca2d395f9e11c416f829060e374051cf219d2d7fe98dae49d1d045292e07d6a09f4814a5f16e6cc05e67e7cd96f146c4
actual=$(sha512sum "$archive")
[ "${actual%% *}" = "$expected" ] || { echo 'unexpected MLS++ archive hash' >&2; exit 1; }
crypto="$root/dependencies/boringssl/lib/x86_64-unknown-linux-gnu/libcrypto.a"
actual=$(sha256sum "$crypto")
[ "${actual%% *}" = 62aea4e2df4ce3951a9b0de576519a405653f12db43b55f04bb314aa9b3d4544 ] || { echo 'unexpected BoringSSL archive hash' >&2; exit 1; }
[ -f "$json_include/nlohmann/json.hpp" ] || { echo 'missing nlohmann JSON headers' >&2; exit 1; }
mkdir -p "$target/linux-persistence-builds"
base=$(realpath "$target/linux-persistence-builds")
case "$base/" in "$target/"*) ;; *) echo 'build path escapes workspace' >&2; exit 1;; esac
run=$(mktemp -d "$base/run-XXXXXX")
mkdir -p "$run/source" "$run/json/include" "$run/tmp"
tar -xzf "$archive" -C "$run/source" --strip-components=1
# These two programs are removed by libdave's pinned vcpkg port, too.
sed -i '/^add_subdirectory(mls_ds)$/d; /^add_subdirectory(mls_vectors)$/d' "$run/source/lib/CMakeLists.txt"
cp -R "$json_include/nlohmann" "$run/json/include/"
cat > "$run/json/nlohmann_jsonConfig.cmake" <<'CMAKE'
if(NOT TARGET nlohmann_json::nlohmann_json)
  add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED)
  set_target_properties(nlohmann_json::nlohmann_json PROPERTIES INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_LIST_DIR}/include")
endif()
CMAKE
export TMPDIR="$run/tmp"
"$cmake" -S "$root/tests/interop/harness/linux-persistence" -B "$run/build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON \
  -DMLS_SOURCE="$run/source" -DMLS_CXX_NAMESPACE=mlspp -DDISABLE_GREASE=ON \
  -DDAVE_SOURCE="$root/dependencies/libdave/cpp" -Dnlohmann_json_DIR="$run/json" \
  -DOPENSSL_INCLUDE_DIR="$root/dependencies/boringssl/include" \
  -DOPENSSL_CRYPTO_LIBRARY="$crypto" -DOPENSSL_SSL_LIBRARY="$crypto"
"$cmake" --build "$run/build" --parallel 4
printf 'Persistence oracle: %s\n' "$run/build/persist_probe"
