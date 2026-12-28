#!/bin/sh
# Rebuild the pinned Linux x86_64 archive without changing the bundled archive.
set -eu

if [ "$#" -gt 2 ]; then
    echo "usage: $0 [pinned-boringssl-source.tar.gz] [jobs]" >&2
    exit 2
fi
bundle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
archive=$(realpath "${1:-$bundle/../tools/boringssl.tar.gz}")
jobs=${2:-8}
case "$jobs" in *[!0-9]*|'') echo "jobs must be a positive integer" >&2; exit 2;; esac
if [ "$jobs" -eq 0 ]; then echo "jobs must be a positive integer" >&2; exit 2; fi
for variable in CFLAGS CXXFLAGS CPPFLAGS LDFLAGS CC CXX CMAKE_TOOLCHAIN_FILE; do
    value=$(printenv "$variable" || true)
    if [ -n "$value" ]; then echo "unset $variable before rebuilding" >&2; exit 2; fi
done
expected=289e4feb952fc0d9007e2ad546a86d8a059110c0f5dae717915b4c97e832a1ef
actual=$(sha256sum "$archive")
if [ "${actual%% *}" != "$expected" ]; then echo "source archive hash mismatch" >&2; exit 1; fi

root="$bundle/target/rebuild-linux"
mkdir -p "$root"
work=$(mktemp -d "$root/run-XXXXXXXX")
mkdir -p "$work/source" "$work/tmp"
export TMPDIR="$work/tmp"
tar -xzf "$archive" -C "$work/source" --strip-components=1
(cd "$bundle/../.." && cargo xtask headers "$work/source")
maps="-ffile-prefix-map=$work/source=. -ffile-prefix-map=$work/build=."
cmake -S "$work/source" -B "$work/build" -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    "-DCMAKE_C_FLAGS=$maps" "-DCMAKE_CXX_FLAGS=$maps" "-DCMAKE_ASM_FLAGS=$maps"
cmake --build "$work/build" --target crypto --parallel "$jobs"
cp "$work/build/libcrypto.a" "$work/libcrypto.a"
strip --strip-debug "$work/libcrypto.a"
sha256sum "$work/libcrypto.a"
printf 'Rebuilt archive: %s\n' "$work/libcrypto.a"
printf '%s\n' 'For a pinned installation use cargo xtask portable <target> --install with the recorded cross-build tools.'
