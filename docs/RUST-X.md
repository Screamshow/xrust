# Xrust protocol profile

OpenWrt packages are built in APK and IPK formats for `x86_64`,
`aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a73`,
`mipsel_24kc` and `arm_cortex-a9_vfpv3-d16`. See
[OpenWrt packages](OPENWRT-PACKAGES.md) for package names and upgrade details.

Xrust supports VLESS/Vision, Trojan outbound, HTTP/HTTPS CONNECT, SOCKS5
outbound, Hysteria2 and WireGuard/AmneziaWG. VLESS and Trojan share TLS,
uTLS, REALITY and the WebSocket, HTTPUpgrade, HTTP/2, gRPC and XHTTP
transports. DNS, SRS, TProxy, Redirect, TUN, direct, selector, urltest and
Clash API are available in both OpenWrt profiles.

SOCKS5 outbound uses `"type": "socks"` and supports TCP CONNECT and UDP
ASSOCIATE. The `version` field defaults to `"5"`. For authentication,
set both `username` and `password`. SOCKS4/4a requests are rejected.
SOCKS5 and HTTP mixed inbounds remain available for Forkop DirectProxy.

Config `check` rejects excluded protocols such as Naive, VMess,
Shadowsocks, TUIC, AnyTLS, Snell, ShadowTLS and FPTN, as well as Trojan
inbound.

The Trojan outbound takes the same `tls` and `transport` options as VLESS and
carries TCP and UDP. It requires TLS, and `multiplex` is refused at `check`.
The version block lists it as `outbound.trojan` in its `Features:` line, which
is what Forkop X looks for before it generates Trojan outbounds. The request
head goes out in the same write as the first payload, as in both reference
clients; a destination that speaks first gets it alone after 100 ms, as with
Xray.

Build profiles:

- `full` is the Cargo default for standalone builds and includes VLESS
  and Hysteria2 server listeners. `rust-x` remains an alias of `full`.
- `forkop-client` builds the OpenWrt `rust-x` package profile. It omits
  VLESS and Hysteria2 server listeners.
- `forkop-client-lite` builds the OpenWrt `rust-x-lite` package profile.
  It also omits MASQUE, Tailscale and XHTTP over HTTP/3. XHTTP over
  HTTP/1.1 and HTTP/2 remains available.

OpenWrt x86_64 client build:
`cargo build --locked -p core-cli --no-default-features --features forkop-client --release --target x86_64-unknown-linux-musl`.

Use `xrust version` to see the capabilities of the installed binary and
`xrust check -c /etc/xrust/config.json` to validate the default Forkop 3
configuration. Profile tests:
`cargo test --locked -p core-config --test rust_x_profile`.

The removed protocols used to sit behind an optional `legacy-protocols` Cargo
feature; that feature and the modules only it compiled were deleted, and can
be recovered from git history if needed: the last tree with them is the
parent of commit `af793ad`. Keep fork-specific fixes in focused
commits and port upstream changes without replacing our DNS, routing,
monitoring or OpenWrt behavior; upstream protocols outside this profile are
not imported.

Shared helpers under VMess/Shadowsocks/FPTN remain in the source because
retained protocols use them. Release LTO removes unreachable implementations.
OpenWrt APK/IPK packaging and installation checks are described in
[OpenWrt packages](OPENWRT-PACKAGES.md).

Forkop subscription testing and the native TLS read-side Vision Direct fix are
documented in [FORKOP-VM25-2026-10-10.md](FORKOP-VM25-2026-10-10.md).

## Historical verification, 2026-10-10

Both historical profiles were built using Rust 1.99.0, locked dependencies and the same x86_64 musl release flags.

| Profile | Binary bytes | MiB |
| --- | ---: | ---: |
| Full, with legacy-protocols | 12,752,656 | 12.16 |
| Xrust default | 11,017,744 | 10.51 |

Reduction: 1,734,912 bytes (1.65 MiB), 13.6%. Binaries are not UPX-packed.
The installed UPX-packed Sing-Box X 1.0.3 binary on VM25 measured 9,972,284
bytes: this Xrust candidate is still 1,045,460 bytes (1.00 MiB, 10.5%) larger.
These are binary file lengths, not total package/dependency or RAM usage.

Xrust SHA-256:
`1acccb6d113c0fad4b09b2f693ceb94813d516f5f034e8de5f98337a9bf76166`.
Full comparison SHA-256:
`079c9946266e594ab2c749fefe6e7eb4fe97d805003f4e90ca2bfd49cb7735f8`.

Two config profile tests passed. Loopback runtime smoke passed HTTP through
SOCKS5 and HTTP mixed inbound, rejected SOCKS4, and rejected removed protocol
types at check time. Full-profile compilation passed as well.
Real VLESS/REALITY/XHTTP/Hysteria2 traffic and OpenWrt deployment were not
tested for this candidate. No OpenWrt VM or mirror changes were made.
