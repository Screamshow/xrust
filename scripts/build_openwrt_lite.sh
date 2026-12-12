#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 6 ]]; then
    echo "Usage: $0 OUTPUT_DIR [aarch64] [x86_64] [mipsel] [mips] [armv7]" >&2
    exit 2
fi

output=$(mkdir -p "$1" && cd "$1" && pwd)
shift
if [[ $# == 0 ]]; then set -- aarch64; fi
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
upx=${XRUST_UPX:-upx}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}

pending=$(mktemp -d "$output/.upx.XXXXXX")
trap 'rm -f -- "$pending/xrust"; rmdir -- "$pending"' EXIT
for cpu in "$@"; do
    target="$cpu-unknown-linux-musl"
    case "$cpu" in
        aarch64)
            cargo build --locked -p core-cli --no-default-features --features forkop-client-lite \
                --release --target "$target"
            ;;
        x86_64)
            CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-musl-gcc} \
            RUSTFLAGS="${RUSTFLAGS:--C linker=rust-lld -C target-feature=+crt-static -C link-self-contained=yes -C link-arg=--icf=safe -C link-arg=-z -C link-arg=noseparate-code -C link-arg=-z -C link-arg=norelro}" \
                cargo build --locked -p core-cli --no-default-features --features forkop-client-lite \
                    --release --target "$target"
            ;;
        mips)
            MIPS_CPU=mips MIPS_TOOLCHAIN="$MIPS_BE_TOOLCHAIN" XRUST_CLIENT_FEATURE=forkop-client-lite bash scripts/build_mips_openwrt.sh
            ;;
        mipsel)
            XRUST_CLIENT_FEATURE=forkop-client-lite bash scripts/build_mips_openwrt.sh
            ;;
        armv7)
            target=arm-unknown-linux-musleabihf
            XRUST_CLIENT_FEATURE=forkop-client-lite bash scripts/build_armv7_openwrt.sh
            ;;
        *) echo "Unsupported Lite CPU: $cpu" >&2; exit 2 ;;
    esac
    unpacked="$CARGO_TARGET_DIR/$target/release/xrust"
    packed="$output/rust-x-lite-$cpu-v$version"
    "$upx" --best --lzma -o "$pending/xrust" "$unpacked"
    "$upx" -t "$pending/xrust"
    mv -- "$pending/xrust" "$packed"
    wc -c "$unpacked" "$packed"
done
