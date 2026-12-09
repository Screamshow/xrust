#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler=${ARMV7_CC:-$(bash scripts/openwrt_armv7_toolchain.sh)}
if [ -z "${STAGING_DIR:-}" ]; then
    export STAGING_DIR="$(cd "$(dirname "$compiler")/../.." && pwd)"
fi
# Compile std and the application for the same Cortex-A9 D16 profile.
# Rust checks that the LLVM target features agree across linked Rust crates.
# The rustup target supplies the musl startup objects and native unwind library.
target=arm-unknown-linux-musleabihf
export CC_arm_unknown_linux_musleabihf="$compiler"
export CFLAGS_arm_unknown_linux_musleabihf="-mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard"
export CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$compiler"
export CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="-C target-cpu=cortex-a9 -C target-feature=+crt-static -Z llvm-target-feature=+v7,+vfp3d16,-neon,-d32"
export RUSTC_BOOTSTRAP=1
cargo build --locked -Z build-std=std,panic_abort -p core-cli --no-default-features \
    --features "${XRUST_CLIENT_FEATURE:-forkop-client}" --release --target "$target"
