#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 OUTPUT_DIR (requires UPX and the aarch64-unknown-linux-musl target)" >&2
    exit 2
fi

output=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
target=aarch64-unknown-linux-musl
upx=${XRUST_UPX:-upx}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}

cargo build --locked -p core-cli --no-default-features --features forkop-client-lite \
    --release --target "$target"
install -m 0755 "$CARGO_TARGET_DIR/$target/release/xrust" "$output/xrust-lite-unpacked"
packed="$output/rust-x-lite-aarch64-v$version"
pending=$(mktemp -d "$output/.upx.XXXXXX")
trap 'rm -f -- "$pending/xrust"; rmdir -- "$pending"' EXIT
"$upx" --best --lzma -o "$pending/xrust" "$output/xrust-lite-unpacked"
"$upx" -t "$pending/xrust"
mv -- "$pending/xrust" "$packed"
wc -c "$output/xrust-lite-unpacked" "$packed"
