# Third-party notices

## Firmware foundation

AegisDNS derives from [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock), distributed under MIT. Preserve the original `Copyright (c) 2026 zed` and the entire [LICENSE](LICENSE). The source archive did not include an upstream commit identifier, so the precise upstream revision remains to be documented. [UPSTREAM-README.md](UPSTREAM-README.md) is retained as historical attribution, not a current AegisDNS installation guide. It may reference assets or upstream capabilities not present here.

## Blocklist sources

The builder's default sources are [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (project MIT; individual contributing sources may have separate terms) and [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0; see its [license FAQ](https://github.com/hagezi/dns-blocklists/blob/main/FAQ.md) and [source notices](https://github.com/hagezi/dns-blocklists/blob/main/sources.md)). The previously supplied binary's exact inputs, versions and redistribution terms are not established. It is intentionally omitted. Generate data locally from authorized sources; verify license obligations before distributing any generated binaries, including corresponding source, notices and license terms where required. MIT licensing of the firmware does not relicense third-party data.

## Dependencies

PlatformIO, Arduino-ESP32, ESP-IDF and their dependent components have their respective upstream licenses. The project does not redistribute toolchain packages or prebuilt firmware. Review dependency notices before distributing compiled images. Resolver names identify services only; no endorsement is claimed.
