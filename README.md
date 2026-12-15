<p align="center">
  <img src="docs/icon.png" width="128" height="128" alt="AppNetMap icon">
</p>

<h1 align="center">AppNetMap</h1>

<p align="center">
  See which domains, IPs and countries every app on your Mac talks to, and block the ones you don't want.
</p>

<p align="center">
  <a href="https://github.com/hant35/AppNetMap/releases/latest"><img src="https://img.shields.io/github/v/release/hant35/AppNetMap?label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/macOS-14%2B-blue" alt="macOS 14 or later">
  <img src="https://img.shields.io/badge/Swift-5.10-orange" alt="Swift 5.10">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.vi.md">Tiếng Việt</a>
</p>

![AppNetMap overview: traffic totals, a world map of connections, the busiest apps and the domains in use](docs/overview.png)

## Features

- **Per-app connections.** Every app, background agent and system process with network activity, with live download and upload rates.
- **Real domain names.** Names come from the TLS and QUIC (HTTP/3) handshake and from DNS answers, so you see `tuoitre.vn` instead of the CDN's `static.vnpt.vn`. Names that are only a guess are shown in grey.
- **Where it goes.** Organisation and country for each IP, from an offline database. Nothing is looked up online.
- **World map** of all current connections, per app or for the whole Mac.
- **Alerts** when an app connects to a domain or a country for the first time, as macOS notifications.
- **Blocking** of individual IPs with the built-in packet filter (`pf`).
- **History** of past connections, kept on your Mac for a period you choose.
- Native SwiftUI interface with light and dark appearance.

![App detail: header with block button, totals and the connection table](docs/app-detail.png)

> The interface is currently in Vietnamese. Translations are welcome.

## Install

1. Download `AppNetMap-<version>-macOS-arm64.zip` from [Releases](https://github.com/hant35/AppNetMap/releases/latest).
2. Unzip it and move `AppNetMap.app` to `/Applications`.
3. The app is signed ad hoc and not notarized, so macOS blocks it the first time. Open **System Settings → Privacy & Security** and click **Open Anyway**, or run:

   ```bash
   xattr -dr com.apple.quarantine /Applications/AppNetMap.app
   ```

4. To see domain names, click **Cho phép…** (Allow…) in the app and enter an administrator password. See [Permissions](#permissions).

**Requirements:** macOS 14 Sonoma or later on Apple silicon. Intel Macs can [build from source](#build-from-source).

## How it works

### Connections

AppNetMap runs `nettop` every 2 seconds to list each process's sockets and byte counts, then groups processes by the app bundle they belong to.

### Domain names

For each remote IP, the name comes from the first source that has one:

| Priority | Source | Notes |
|---|---|---|
| 1 | **TLS SNI** of that connection | The server name the app sent when opening HTTPS. For QUIC, the Initial packet is decrypted with the keys every client derives from it ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001), QUIC v1 and v2). |
| 2 | **DNS answer** | The name the app asked for, not the CDN's CNAME. |
| 3 | SNI seen on another connection to the same IP | A guess: shared CDN IPs serve many sites. Shown in grey. |
| 4 | **Reverse DNS** | Usually the ISP's or CDN's name. A guess, shown in grey. |

Sources 1–3 read packets with libpcap ([`DomainSniffer.swift`](Sources/AppNetMapCore/DomainSniffer.swift)). A kernel BPF filter passes only outgoing TCP data to port 443, QUIC long-header packets to port 443 (handshake only) and DNS responses. Only domain names are kept, in memory.

### Blocking

Rules are loaded into a dedicated `pf` anchor, `com.apple/appnetmap`. `/etc/pf.conf` is never modified.

- `pf` works per IP, not per app, so **a blocked IP is blocked for the whole Mac**.
- Rules stay active after you quit AppNetMap and are cleared on restart. The app offers to apply them again.
- macOS asks for an administrator password each time the rules change.

To remove all rules by hand:

```bash
sudo pfctl -a com.apple/appnetmap -F rules
```

## Permissions

Reading packets requires access to `/dev/bpf*`. Like Wireshark's ChmodBPF, AppNetMap asks once for an administrator password and gives these devices to your user account until the next restart. While they are yours, **any program running as your user can capture packets too**. To take access back immediately:

```bash
sudo chown root /dev/bpf*
```

You can turn domain capture off in **Settings → Tên miền** (Domains). Without it, AppNetMap still works and falls back to reverse DNS.

## Privacy

- Everything stays on your Mac. History and the block list live in `~/Library/Application Support/AppNetMap/`.
- The only network requests the app makes itself are reverse DNS lookups, sent to your Mac's DNS server. You can turn them off in Settings.
- No analytics and no telemetry.

## Limitations

- Sampling every 2 seconds can miss very short connections.
- Connections opened before packet capture started have no SNI; DNS or reverse DNS is used instead.
- Browsers using DNS over HTTPS hide their DNS answers, so only SNI applies.
- Sites using Encrypted Client Hello (ECH) only reveal the CDN's public name, such as `cloudflare-ech.com`.
- Per-app blocking and fully accurate names would need a Network Extension, which requires a paid Apple Developer account. Blocking is isolated in [`Firewall.swift`](Sources/AppNetMapCore/Firewall.swift) so it can be replaced later.

## Build from source

Requirements: macOS 14 or later, Xcode 26 or later (to compile the Icon Composer icon), Python 3.

1. Download the free [DB-IP Lite](https://db-ip.com/db/lite.php) databases, in CSV format, into `data/geoip-src/`:

   ```bash
   mkdir -p data/geoip-src && cd data/geoip-src
   curl -LO https://download.db-ip.com/free/dbip-country-lite-$(date +%Y-%m).csv.gz
   curl -LO https://download.db-ip.com/free/dbip-asn-lite-$(date +%Y-%m).csv.gz
   cd ../..
   ```

2. Build and run:

   ```bash
   ./scripts/make-app.sh && open dist/AppNetMap.app
   ```

   The script converts the databases into `Resources/geoip.bin`, builds a release binary, compiles the icon with `actool`, and signs `dist/AppNetMap.app` ad hoc.

3. Run the tests:

   ```bash
   swift test
   ```

   The live capture test is skipped until packet capture has been allowed in the app.

To refresh the GeoIP data, download newer files, delete `Resources/geoip.bin` and build again.

### Project layout

| Path | Contents |
|---|---|
| `Sources/AppNetMapCore` | Monitoring, packet parsing (TLS, QUIC, DNS), GeoIP, history, firewall. No UI. |
| `Sources/AppNetMap` | SwiftUI app. |
| `Sources/CPcap` | System module map for libpcap. |
| `Tests/AppNetMapCoreTests` | Unit tests, including RFC 9001 and RFC 9369 test vectors. |
| `scripts/` | App bundle build, GeoIP and map conversion, icon rendering. |

### App icon

`swift scripts/make_icon.swift` renders `Resources/AppIcon.icon`, an Icon Composer document that macOS 26 and later display with Liquid Glass, and `Resources/AppIcon.icns` for macOS 14 and 15.

## Contributing

Issues and pull requests are welcome. Please run `swift test` before opening a pull request.

## License

AppNetMap is released under the [MIT License](LICENSE).

### Third-party data

- [IP Geolocation by DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Country borders from [Natural Earth](https://www.naturalearthdata.com) (public domain), via [world-atlas](https://github.com/topojson/world-atlas) 2.0.2.
