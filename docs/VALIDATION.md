# Validation record — V2.3 integrated candidate

## Hardware results supplied by maintainer (2026-12-08)

| Check | Observed result |
|---|---|
| PlatformIO C3 build | Success; 95.47 s; RAM 104,388 bytes (31.9%); flash metric 1,196,193 bytes (86.9%) |
| USB upload | Success; 22.17 s; image hash verified |
| Allowed domain | google.com returned valid IPv4 and IPv6 addresses |
| Blocked domain | doubleclick.net returned 0.0.0.0 |
| Repeat resolution | 20/20 A queries returned valid addresses |
| API auth | Unauthenticated stats returned 401; authenticated request succeeded |
| Cache snapshot | 24 hits, 42 eligible misses, 50 bypasses; 5/16 entries; eligible hit rate 36.36% |
| Upstream snapshot | Reported average 55 ms, last 47 ms; zero timeouts and zero failover events |
| Heap snapshot | Current 108,320 B; minimum 82,564 B |

These are early single-device observations, not load or reliability benchmarks. Zero failover events does not prove failover works. The same DNS answers alone do not establish caching. Compiler warnings for deprecated NetworkUDP::flush() remain; a future compatibility change should be tested on the pinned and inherited cores.

## Release checklist

- [x] Firmware compiles for C3
- [x] USB flash and hash verification
- [x] Basic allowed/blocked DNS
- [x] Nonzero cache hits and authenticated statistics
- [ ] All eight tabs validated against actual hardware
- [ ] Rule add/remove, device rename, bypass and ban/unban on a test client
- [ ] TTL expiry and cache invalidation behavior on hardware
- [ ] Controlled primary resolver outage and recovery (isolated test client/network)
- [ ] Wi-Fi interruption/reconnect behavior
- [ ] 48–72 hour memory/uptime/load monitoring
- [ ] Manual blocklist OTA, insufficient-space rejection, interruption recovery
- [ ] Manual firmware OTA and USB recovery
- [ ] Public CI first run
- [ ] Review release source provenance and distribution terms

Perform disruptive tests on a test client or isolated network first, not the entire household. Keep independent DNS and a known-good image available. Do not publish raw client logs or credentials.
