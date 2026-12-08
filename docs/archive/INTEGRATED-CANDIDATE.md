> Historical development notes; not the current installation guide. See the root README.

# AegisDNS V2.3 — Network Intelligence (integrated candidate)

This package includes the actual premium eight-tab UI in `src/page.h`, served from the ESP32 firmware at `/`. It is not the V2.1 UI or the offline mock. The previous Phase 1 cache and failover are retained. Version `2.3-integrated` is emitted by `/stats.json` and at boot.

## First build (Windows PowerShell)

Extract the ZIP into a new directory. The archive contains project files at its root (no extra enclosing folder). In the folder containing `platformio.ini`:

```powershell
Copy-Item "$HOME\Desktop\AegisDNS-V2.3\src\secrets.h" .\src\secrets.h
$env:Path += ";$HOME\.platformio\penv\Scripts"
pio run -e c3
```

Use your actual prior project path if different. No Wi-Fi or OTA passwords are included. `src/secrets.example.h` is only a template. Compare memory and firmware size against Phase 1 (29.9% static RAM, 85.1% app partition). Firmware must fit the 1,376,256-byte slot. Runtime heap is separate and must be tested. Keep a known working V2.1/Phase1 firmware and local USB access. **Compile and review the output before uploading.**

After a successful build and review, for the existing COM3 board:

```powershell
pio device list
pio run -e c3 -t upload --upload-port COM3
pio device monitor --port COM3 -b 115200
```

Do not run `uploadfs`, erase flash or change partitions. The packaged blocklist is retained for source completeness, not intended to overwrite the device's current list. The board's downtime can interrupt DNS for the LAN. Open `http://192.168.1.12` (or the IP shown in serial monitor) and hard refresh Ctrl+F5. All eight tabs should appear; the sidebar firmware label should say `2.3-integrated`. If not, check the flashed project, IP and browser cache. Existing HTTP Basic/OTA passwords remain unchanged.

## Implemented

- Approved dark/light sidebar design, mobile layout; all eight tabs query real `/stats.json` and use existing/new authenticated endpoints. No demo numbers or sample clients in the served page. Charts sample the API while open. Stale connections are labelled and settings mutations refused while stale.
- Overview: totals, allowed, blocked, errors, CNAME, blocklist, cache, upstream RTT and failures, filesystem, heap/min heap, signal, temperature, uptime, reconnects, CPU, sketch/OTA slot and top clients.
- Devices: name, MAC/IP identity, first/last DNS activity, totals and block rate, upstream average RTT, cache metrics, CNAME, per-client buffer-derived top domains and history, CSV, renaming, persistent IP DNS ban, session local-filter bypass for known MAC. Session bypass resets on reboot or detected identity change; ARP information is best-effort and neither DNS ban nor bypass controls Wi-Fi connectivity. DNS ban saving now retains unseen bans and reports write errors. Device stats are boot-session counts associated with IP, reset on detected MAC change.
- Analytics: actual DNS type counts, cache/forwarding counters, live traffic, top domains from opt-in buffer (not lifetime analytics).
- Query logs: off by default; blocked-only or all parsed requests; 32 events in RAM on C3; clears on mode changes and reboot. Includes query type, result, reason, elapsed ms, client, age; search, result/client filters and CSV. Existing legacy recent-block API remains available.
- Protection: existing local domain checker, custom blacklist/allowlist, CNAME/subdomain behavior, timed global pause/resume, per-client session bypass. Quad9 default failover and response cache unchanged from Phase 1.
- Diagnostics: passive metrics, threshold alerts, explicit primary/secondary DNS probe of example.com (does not enter user statistics), raw JSON and diagnostic export. 
- Updates: real multipart file upload for blocklist and firmware, CSRF/auth, file preflight, progress, confirmation; firmware handler now requires successful finalization before reboot. PlatformIO LAN OTA remains `c3adblock.local`. Safe list swap checks space, validates before replacing. Keep power connected.
- Settings: built-in/router/custom upstream modes, common presets, non-secret configuration snapshot of all saved labels/rules/bans and DNS mode, Wi-Fi forget, restart. Wi-Fi auto-reconnect enabled and upstream refreshed when reconnection is observed. No change to hostname or partitions.

## Deliberately unavailable in this candidate

Remote/scheduled blocklist fetching, remote signed firmware releases, automatic rollback, persistent hourly/daily query history, device type inference, multiple full list profiles, per-device custom rule sets, scheduled filtering, automatic config restore, dashboard/OTA password changes via UI, and encrypted upstream DNS. These require additional secure implementation and hardware testing; no mock actions or fake data are presented as working. The 4 MB partition layout cannot safely hold two copies of the packaged ~1.03 MiB list in its 1.3125 MiB LittleFS partition. Do not delete the working list to make room. Automatic updates remain disabled. Manual firmware OTA remains supported, but hardware testing is required. This candidate targets ESP32-C3; other environments were not tested.

## Tests run in the preparation environment

- Existing native C++ DNS cache and CNAME parser tests passed.
- Existing Python blocklist builder unit tests passed.
- Node JS syntax check passed.
- Chromium frontend tests passed using an in-memory simulated firmware API: all 8 tabs, rename, bypass, ban, add rule, resolver probe request, DNS preset, pause/resume, query logging, invalid blocklist preflight, theme switch and mobile navigation. This tests UI wiring only, not hardware or actual endpoint execution.
- ESP32 PlatformIO toolchain unavailable in preparation environment: integrated firmware not compiled or flashed. Build/runtime memory, hardware behavior, actual update transfer, Wi-Fi reconnect and sustained DNS load remain unverified. Do not call this a stable release yet.

## Files

- `src/page.h` is embedded live UI; `preview/live-dashboard.html` is the same UI and needs real firmware API to populate.
- `preview/v2.3-approved-mock.html` is the original offline design; only for comparison.
- `V2.3-PHASE1.md`, `V2-START-HERE.md` and `UPSTREAM-README.md` are historical references, not installation instructions for this candidate.
