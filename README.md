Xrust — прокси-ядро на Rust для Forkop X 3.x. Профили сборки и
поддерживаемые протоколы описаны в [docs/RUST-X.md](docs/RUST-X.md).
Пакеты OpenWrt используют профили `forkop-client` для Xrust и
`forkop-client-lite` для Xrust Lite. Сборка Cargo по умолчанию использует
профиль `full` с серверными входами VLESS и Hysteria2.

Исходящие протоколы: VLESS (с Vision), Trojan (только клиент), Hysteria2,
WireGuard/AmneziaWG, HTTP/HTTPS CONNECT и SOCKS5. VLESS и Trojan используют
общие транспорты и параметры TLS/uTLS/REALITY. В обычной клиентской сборке
также доступны MASQUE, Tailscale и XHTTP поверх HTTP/3.

Пакеты APK и IPK собираются для OpenWrt
**x86_64, aarch64_generic, aarch64_cortex-a53, aarch64_cortex-a73,
mipsel_24kc и arm_cortex-a9_vfpv3-d16**.
Подробности — в [руководстве по пакетам](docs/OPENWRT-PACKAGES.md).

## Авторство

Screamshow развивает Xrust для Forkop X на основе Tachyon Core, созданного
Dushnilin. [Tachyon Core](https://github.com/Dushnilin/tachyon-core)

MaksSt исправил типы доменных и IPv6-адресов в Trojan.
[Исходный коммит](https://github.com/Screamshow/xrust/commit/549024bd8acf2b8dcee39505bb1081af7299e788)

Исходные метаданные коммитов доступны в истории релиза Xrust 0.0.68.
[Исходники релиза](https://github.com/Screamshow/xrust/tree/rust-x-v0.0.68)

## 📜 Лицензия

**[GPL-3.0-only](LICENSE)**. Сведения об авторстве сохранены в исходниках.
