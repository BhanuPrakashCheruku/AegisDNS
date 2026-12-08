# Changelog

## v2.3.0-rc.1 — Network Intelligence Edition

Proposed public release tag for the previously integrated `2.3-integrated` firmware. No source changes to the tested firmware in this packaging step.

### Added / improved
- Embedded responsive eight-tab dashboard and dark/light themes.
- 16-entry TTL-aware response cache and built-in Quad9 secondary resolver.
- Per-client identity, first/last activity, latency, cache metrics, DNS ban and session bypass.
- Opt-in 32-entry RAM query history, filtering, sample-based analytics and CSV export.
- Resolver diagnostic probes, system metrics and threshold alerts.
- Manual OTA upload validation and progress; non-secret configuration export.
- Wi-Fi auto-reconnect support and upstream refresh on reconnection.

### Validation
- Maintainer C3 compilation and USB flash passed; normal DNS and blocking returned expected answers.
- API authentication and nonzero cache hits observed.
- Sustained load, actual failover, physical OTA, complete hardware dashboard and reconnect behavior remain unverified.

### Known limitations
Remote updates disabled; no persistent long-term history, scheduled filtering, multiple full blocklist profiles, per-device custom rules, automatic restore or rollback. The default built-in mode has a secondary upstream; board outage resilience is separate. See README for details.
