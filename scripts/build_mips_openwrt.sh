#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${MIPS_TOOLCHAIN:?Set MIPS_TOOLCHAIN to the OpenWrt MIPS 24Kc toolchain directory}"
cpu=${MIPS_CPU:-mipsel}
case "$cpu" in mips|mipsel) ;; *) exit 2 ;; esac
compiler="$MIPS_TOOLCHAIN/bin/$cpu-openwrt-linux-musl-gcc"
test -x "$compiler"
export CARGO_TARGET_${cpu^^}_UNKNOWN_LINUX_MUSL_LINKER="$compiler"
export CC_${cpu}_unknown_linux_musl="$compiler"
export AR_${cpu}_unknown_linux_musl="$MIPS_TOOLCHAIN/bin/$cpu-openwrt-linux-musl-ar"
if [ -z "${STAGING_DIR:-}" ]; then
    export STAGING_DIR="$(dirname "$MIPS_TOOLCHAIN")"
fi
# Stable Rust ships the target specification but no prebuilt std for MIPS.
# Enable only cargo's build-std with the exact rust-src belonging to rustc.
export RUSTC_BOOTSTRAP=1
cargo build --locked -Z build-std=std,panic_abort -p core-cli \
    --no-default-features --features "${XRUST_CLIENT_FEATURE:-forkop-client}" --release --target "$cpu"-unknown-linux-musl "$@"
