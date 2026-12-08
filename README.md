# AegisDNS

> **Repository setup in progress:** Documentation is being added first. Firmware source, dashboard screenshot and CI files are not yet fully imported.

**Network Intelligence Edition · v2.3.0-rc.1**

![ESP32-C3](https://img.shields.io/badge/Hardware-ESP32--C3-009688?style=flat-square) ![PlatformIO](https://img.shields.io/badge/PlatformIO-Arduino-orange?style=flat-square) ![C++](https://img.shields.io/badge/Language-C%2B%2B-blue?style=flat-square) ![MIT](https://img.shields.io/badge/Source%20license-MIT-green?style=flat-square) ![Release candidate](https://img.shields.io/badge/Status-Release%20candidate-yellow?style=flat-square)

A lightweight, self-hosted DNS filtering appliance for the ESP32-C3. AegisDNS combines network-wide ad and tracker blocking with a responsive web dashboard, per-client DNS statistics, TTL-aware caching, resolver failover and local over-the-air maintenance — without requiring a Raspberry Pi or external application server.

Built on the MIT-licensed [esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock) project by M-Abozaid (Zed). AegisDNS extends its flash-based filtering engine with a richer interface and additional DNS intelligence. See [credits and data licensing](THIRD_PARTY_NOTICES.md).

> **Release candidate:** V2.3 has compiled and flashed successfully on an ESP32-C3 SuperMini. DNS resolution, blocking and cache activity have been observed on hardware. Full dashboard, failover, update transfer and long-duration stability validation are still pending. Do not rely on it as the only DNS resolver for critical networks.

## Dashboard

![AegisDNS integrated dashboard](docs/images/dashboard.png)

*Integrated frontend captured against a simulated firmware API. Figures and clients in the screenshot are illustrative; the on-device dashboard reads the actual firmware API.*

Eight sections in one embedded interface, with dark/light themes and responsive navigation:

| Section | Features |
| --- | --- |
| Overview | DNS totals, allowed/blocked/errors, CNAME blocks, cache, upstream RTT, heap/minimum heap, filesystem, temperature, signal and uptime |
| Devices | IP and best-effort MAC identity, names, first/last DNS activity, per-client counters, cache/latency, CSV export, DNS ban and session bypass |
| Analytics | Live sampled traffic, query types, cache counters and opt-in buffer-derived top domains |
| Query logs | Optional 32-entry RAM history on C3, search, client/result filters, query types, reasons and CSV |
| Protection | Local domain checker, custom blocklist/allowlist, subdomain and CNAME checks, timed global pause |
| Diagnostics | Primary/secondary resolver tests, threshold alerts and JSON diagnostics |
| Updates | Manual blocklist binary upload, manual firmware OTA, upload progress and validation |
| Settings | Built-in/router/custom DNS, DNS presets, non-secret configuration export, restart and Wi-Fi provisioning |

## How it works

AegisDNS stores sorted, truncated 40-bit FNV-1a domain hashes in LittleFS rather than retaining every domain string in RAM. It checks local rules and the flash index before forwarding eligible requests. Hash-based matching can produce rare false positives; custom allow rules can help recover trusted domains.

```mermaid
flowchart TD
    A[LAN client DNS query] --> B[ESP32-C3 protection engine]
    B --> C{Local rule match / DNS ban?}
    C -->|Blocked| D[Return sinkhole or blocked response]
    C -->|Allowed| E{Eligible cached response?}
    E -->|Hit| F[Return cached DNS reply]
    E -->|Miss or bypass| G[Primary upstream resolver]
    G -->|Failed attempt in built-in mode| H[Quad9 secondary resolver]
    G -->|Valid response| I[Response and CNAME checks]
    H -->|Valid response| I
    I --> J[Cache eligible reply and answer client]
    I -->|Blocked alias| D
```

The built-in upstream is Quad9 (`9.9.9.9`), with `149.112.112.112` as backup in built-in mode. Router/custom resolver modes are available; do not assume automatic failover for every mode. DNS uses UDP port 53. Eligible A/AAAA replies use a 16-entry, TTL-aware cache; complex or EDNS requests may bypass it. This is DNS-level filtering, not packet inspection, a firewall, or a browser content blocker.

## Hardware and measured results

| Item | Value |
| --- | --- |
| Tested board | ESP32-C3 SuperMini, 160 MHz, 4 MB flash |
| PlatformIO environment | `c3` (`esp32-c3-devkitm-1`) |
| Arduino core | 3.3.7 (pinned platform) |
| App slots | Two × 1,376,256 bytes |
| LittleFS partition | 1,376,256 bytes (1.3125 MiB) |
| Integrated build RAM | 104,388 / 327,680 bytes (31.9%) |
| Integrated build flash metric | 1,196,193 / 1,376,256 bytes (86.9%) |
| Observed free heap | 108,320 bytes (105.78 KiB) |
| Observed minimum free heap | 82,564 bytes (80.63 KiB) |

The above are from a maintainer's build and early hardware session, not independent benchmarks. Build size is not runtime heap or necessarily the exact uploaded binary size. Actual memory use depends on traffic, clients, configuration and libraries. Other PlatformIO targets are inherited but unverified for this version.

## Quick start

### Requirements

- ESP32-C3 with 4 MB flash and a reliable USB data cable.
- [PlatformIO Core](https://docs.platformio.org/en/latest/core/installation/index.html) or the PlatformIO extension for VS Code.
- Python 3 and internet access for the toolchain and your chosen blocklist sources.
- A trusted 2.4 GHz Wi-Fi network. Know how to revert router DNS before changing it.

Download the repository source or clone it using the clone URL shown by GitHub, then open the folder containing `platformio.ini`.

### 1. Configure secrets locally

Windows PowerShell:

```powershell
Copy-Item src/secrets.example.h src/secrets.h
```

Linux/macOS:

```bash
cp src/secrets.example.h src/secrets.h
```

Edit `src/secrets.h` with unique `WEB_PASS` and `OTA_PASS` values and a dashboard username. Wi-Fi credentials may be left as placeholders to use the captive setup portal instead. Do not commit or share this file or firmware binaries compiled with real passwords. Authentication uses HTTP Basic over an unencrypted LAN connection, not HTTPS.

### 2. Generate a blocklist

The generated `.bin` file is deliberately excluded from source control. The generator defaults to StevenBlack base and HaGeZi Light; list contents and sizes change. Consult their separate licenses and source terms before downloading or redistributing data. Alternatively, supply your own authorized domain/hosts files.

```bash
python tools/build_blocklist.py data/blocklist.bin
```

Or with local authorized inputs:

```bash
python tools/build_blocklist.py data/blocklist.bin my-domains.txt
```

Verify the resulting file fits LittleFS with space for metadata and local settings. Each hash occupies 5 bytes; a list that fits initially might be too large for safe atomic replacement. The updater requires enough space for the incoming list while retaining the old one.

### 3. Build and flash

```bash
pio run -e c3
pio device list
pio run -e c3 -t upload
```

If automatic port detection fails, specify the actual port (e.g. `--upload-port COM3` on Windows). Close serial monitors before uploading. If connection fails, use the board's BOOT + RESET procedure and check the port again.

**Fresh installation on a new or intentionally reset board only:** after generating `data/blocklist.bin`, upload the filesystem:

```bash
pio run -e c3 -t uploadfs
```

This replaces filesystem contents, including existing local rules and labels. **For existing installations, skip `uploadfs` and do not erase flash or change partitions.** Back up configuration and keep a known-good firmware and USB recovery access.

```bash
pio device monitor -b 115200
```

If Wi-Fi is not configured, the device starts an open `C3-AdBlock-XXXX` setup access point. Provision only in a trusted environment: the portal is not encrypted. Join it, open the captive portal or address shown in serial output, and configure Wi-Fi. Rejoin the normal network afterward.

### 4. Open the dashboard

Visit `http://c3adblock.local` (where mDNS works) or the IP shown in the serial monitor. Authenticate with your configured dashboard credentials. The V2.3 version string is `2.3-integrated`. Hard-refresh after upgrading.

### 5. Enable network-wide filtering

Reserve the ESP32's LAN IP in your router's DHCP settings. Test one device first using its DNS settings or direct queries. Then configure the router's LAN DHCP DNS to distribute the ESP32 IP. Router interfaces differ; save your existing settings before changing them. Renew client leases and test. IPv6 DNS advertisements, encrypted DNS, VPNs and other resolvers can bypass local filtering. Do not forward to a router that forwards back to the ESP32.

**Availability trade-off:** if the ESP32 is the sole advertised DNS server, unplugging it can interrupt domain resolution. A second independent filtering resolver offers better continuity. A public secondary advertised to clients may be used even while AegisDNS is online, bypassing filtering. Internal upstream failover does not fix board downtime. Restore the previous router DNS settings if needed.

## Verify installation

Replace `192.168.1.12` with your board's actual address:

```powershell
nslookup google.com 192.168.1.12
nslookup -type=A doubleclick.net 192.168.1.12
1..20 | ForEach-Object { nslookup -type=A google.com 192.168.1.12 }
```

A known blocked A record should return `0.0.0.0` when local protection is active and the domain is in your list. Normal domains should return valid addresses. `Server: UnKnown` can simply indicate that the DNS server lacks a reverse hostname. Identical responses alone do not demonstrate cache hits; inspect the dashboard's cache counters or authenticate to `/stats.json` in a browser. See [validation notes](docs/VALIDATION.md).

## Updates and maintenance

- Upload a compatible sorted `blocklist.bin` in **Updates**. The current list is retained when preflight or validation rejects a new list. If space is insufficient, do not delete the working list to force an update.
- Upload a locally built compatible firmware binary via the dashboard, or use authenticated ArduinoOTA on the LAN. Use the same board and partition layout. Keep USB recovery access and stable power; hardware OTA verification remains pending.
- Export non-secret configuration from Settings. This is a snapshot, not a supported automatic restore operation. Protect the exported device metadata and rules.
- Remote automatic blocklist fetching and remote firmware downloads are deliberately disabled. See [release notes](CHANGELOG.md) for the distinction between implemented and planned features.

## Limitations

DNS cannot reliably block ads served from the same domain as content (including many video ads), nor requests sent via independent encrypted resolvers. The service is not a full recursive resolver, internet firewall, or Wi-Fi access-control system. A DNS ban applies only to requests through this resolver. Device identity depends on LAN visibility and ARP; private MACs and DHCP changes can affect identification. DNS logs are disabled by default, RAM-only and cleared on mode change or reboot; top-domain counts are sample-based. Traffic charts sample data while the dashboard is open. No persistent 24-hour or seven-day history, encrypted upstream DNS, automatic configuration restore, or rollback is implemented. Only the ESP32-C3 is validated so far.

## Project structure

```text
AegisDNS/
├── src/                    # Firmware, embedded UI, DNS cache and parser
├── data/                   # Locally generated blocklist (not committed)
├── tools/                  # Blocklist builder and host/browser tests
├── preview/                # Offline design and API-dependent frontend
├── docs/                   # Validation, images and historical notes
├── .github/                # CI and issue templates
├── platformio.ini          # Pinned build configuration
├── partitions.csv          # Dual OTA + LittleFS layout
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── THIRD_PARTY_NOTICES.md
└── LICENSE
```

## Development and contribution

Run the native C++ cache/CNAME tests and Python blocklist tests described in [CONTRIBUTING.md](CONTRIBUTING.md). The frontend Playwright test uses a simulated API, not real hardware. CI is configured for the C3 target; its first run is still pending. Report reproducible issues with firmware version and sanitized diagnostic information, never credentials or private client logs. See [security guidance](SECURITY.md).

## Roadmap

- Complete V2.3 hardware regression, failover, manual OTA and sustained-load tests.
- Improve network resilience when the board is unavailable.
- Implement authenticated remote updates with safe staging and verified integrity.
- Evaluate per-device rules, scheduled protection and bounded historical statistics against memory/flash limits.
- Evaluate non-blocking DNS forwarding and encrypted upstream DNS.

## Credits and license

AegisDNS is maintained as an extension of M-Abozaid's [esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock). Original copyright © 2026 zed is retained in [LICENSE](LICENSE). Source code is distributed under MIT; third-party lists and dependencies have their own terms. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No affiliation with Quad9 or any list provider is implied.
