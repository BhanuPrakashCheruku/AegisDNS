> Historical development notes; not the current installation guide. See the root README.

# AegisDNS V2.1 — source preview

**Not a compiled or hardware-tested firmware release.** Start with the existing working device; do not erase it or flash this source until the build and bench tests pass. This fork retains the original project LICENSE. The UPSTREAM-README.md describes V1 and may not reflect V2 changes.

## Build (Windows, PlatformIO terminal)
1. Copy `src/secrets.example.h` to `src/secrets.h` and set your existing credentials locally. Never commit or share this file.
2. `pio run -e c3`
3. Verify firmware fits the 1,376,256-byte app slot and the build has no errors. Do not upload a build for another board.
4. Back up the working firmware, flash filesystem, and settings; have a USB recovery path. On a spare/test device first, flash **firmware only** (`pio run -e c3 -t upload`). Do not use uploadfs on the working device; it replaces filesystem settings. The included `data/blocklist.bin` is the combined baseline, for recovery/test provisioning only.
5. Open dashboard using its existing IP and web credentials. The stats endpoint now also requires Basic Auth; use only on trusted LAN, never port-forward. Use `Invoke-RestMethod -Uri 'http://192.168.1.12/stats.json' -Credential (Get-Credential) -Authentication Basic -AllowUnencryptedAuthentication` in PowerShell 7, or browser authenticated session. HTTP Basic Auth is not encrypted.

## Implemented in source
- Existing sorted 40-bit hash filtering and IPv4 sinkhole, AAAA NODATA, parent matches, Quad9 default, client counters, pause, custom blocks and OTA.
- Persistent allow rules (maximum 48, domain suffix match with label boundary; takes precedence over filtering, not client bans), CNAME chain checks on successful UDP answers, custom blocking without a main list, basic packet validation.
- Separate DNS error count, smoothed upstream round-trip timing, CNAME block count. Counters reset on restart. Browser-side chart history; optional last 16 blocked requests only, in volatile RAM.
- Responsive dashboard, light/dark, device search, per-client rates, rule management and system controls. No external libraries.
- Dashboard/statistics authentication, no automatic LittleFS formatting on ESP32, staged upload refuses insufficient space and checks sorted/truncated data before attempting rename. Remote updates disabled deliberately: original remote download skipped TLS verification and the existing flash partition cannot hold two combined lists. Full list replacement needs a backed-up USB filesystem operation or later storage redesign. Test rename/rollback on hardware before trusting it.

## Checks and limitations
Host C++ CNAME parser checks and existing Python generator tests passed; dashboard JavaScript parses with Node. The mock dashboard passed Chromium interaction checks (rename, search/filter/sort, CSV, domain check, recent blocks, themes and mobile layout). Real filesystem persistence has not been tested. PlatformIO toolchain unavailable in authoring environment, so no full build, binary size measurement or hardware check was performed; the offline mock dashboard was tested in Chromium. Existing upstream V1 USB/OTA implementation remains. No claim of benchmark improvement. DNS-only cannot block same-host video ads or cosmetic placeholders. DNS TCP, DNS response caching, authenticated remote updates, dedicated new threat list, configurable profiles, full query history and asynchronous forwarding are not implemented in this preview. Current list is unchanged; Quad9 offers upstream malicious-domain filtering when configured. Browser Secure DNS may bypass local filtering. Do not treat no AAAA record as proof a domain has been blocked without comparing a known IPv6-enabled domain.

## Bench test after compilation
- Check normal A/AAAA DNS for a legitimate domain; verify A/AAAA blocking, known CNAME alias test, allowlist override, pause and resume, client ban, and restart persistence.
- Check malformed/truncated DNS packets and loss of upstream; verify errors/latency, watch free heap over several hours, confirm responsive dashboard and Wi-Fi reconnection.
- Try invalid and oversized blocklist upload: current list must survive. Test power-loss behavior on spare hardware. Verify authentication and correct firmware OTA image.
- Run browser benchmark with browser blocking and Secure DNS disabled and compare identical conditions against V1. Restore browser protections after test. Check banking, shopping, messaging and login compatibility.
