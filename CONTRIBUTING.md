# Contributing

1. Fork the repository and branch from `main`.
2. Keep changes scoped and preserve working filtering, configuration and OTA behavior.
3. Test against the pinned C3 environment; do not change partitions casually.
4. Include tests, resource-size deltas and clear descriptions of remaining limitations.
5. Never commit `src/secrets.h`, firmware containing secrets, generated blocklists of unknown provenance, private configuration exports or raw DNS logs.

## Local tests (Linux/macOS or compatible shell)

```bash
python -m unittest discover -s tools -p 'test_build_blocklist.py'
g++ -std=c++11 tools/test_dns_alias.cpp -o /tmp/aegis-alias && /tmp/aegis-alias
g++ -std=c++11 tools/test_dns_cache.cpp -o /tmp/aegis-cache && /tmp/aegis-cache
```

Optional browser test:

```bash
python -m pip install playwright
python -m playwright install chromium
python tools/test_live_dashboard.py
```

This uses a mocked API; actual firmware and network functionality need separate hardware testing. Before `pio run -e c3`, copy the example credentials file to `src/secrets.h` and configure local values if testing on hardware.

Please submit issues with board model, version, expected/actual behavior and sanitized logs. Do not share sensitive data. Security issues follow SECURITY.md.
