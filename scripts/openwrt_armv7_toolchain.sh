#!/usr/bin/env bash
set -euo pipefail
name=openwrt-toolchain-24.10.4-mvebu-cortexa9_gcc-13.3.0_musl_eabi.Linux-x86_64
digest=7f43c5b0ae39f266a52e4cbb000df2ae7efd2067b431cd61a3868402908791b8
cache="${ARMV7_CACHE_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/forkop-armv7-toolchain}"
mkdir -p "$cache"
archive="$cache/$name.tar.zst"
if [ ! -f "$archive" ]; then
    curl -fLSs --retry 3 "https://downloads.openwrt.org/releases/24.10.4/targets/mvebu/cortexa9/$name.tar.zst" -o "$archive.part"
    echo "$digest  $archive.part" | sha256sum -c - >&2
    mv "$archive.part" "$archive"
fi
echo "$digest  $archive" | sha256sum -c - >&2
if [ ! -d "$cache/$name" ]; then tar --zstd -xf "$archive" -C "$cache"; fi
compilers=("$cache/$name"/toolchain-*/bin/arm-openwrt-linux-muslgnueabi-gcc)
test "${#compilers[@]}" -eq 1
test -x "${compilers[0]}"
printf '%s\n' "${compilers[0]}"
