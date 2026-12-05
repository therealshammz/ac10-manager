# tenda-ac10-manager

Tooling and documentation for the **Tenda AC10 v6** (Siflower SF19A28) — a
Wi-Fi router used as a WISP relay. The main deliverable is a **loopback,
root-driven manager**: a stdlib-only server that drives the stock firmware
through the ATE root shell, `cfm`, `/proc`, `iw` and a small allowlisted set of
service restarts. It does not need the stock webroot, goform, or AES.

The repository contains the manager, its offline tests, and the device notes
needed to run and understand it. The root channel is the same ATE daemon used by
the factory tools.

> Authorized testing only. This controls a device you own or are explicitly
> authorized to test.

## Recent updates

**2026-12-05 — public-release cleanup**
- Replaced MAC sweep/hotspot workflows with one generic **Change MAC** panel:
  current/saved-original MACs, `STA − 3` preview, read-back, reboot warning, and
  restore from the first-seen original.
- Removed sweep/scan, hotspot/captive/reauth, speed ranking, legacy stock-UI
  clone, standalone PoC, and dev-only files. The published tree is now 26 files.
- Generic interface/AP/WISP discovery from the router; no operator SSIDs,
  addresses, MACs, or interface names in the code.
- Dark-first SPA with grouped nav, first-run/Help, per-field explanations,
  unsaved-change guards, toasts, loading states, copy buttons, explicit
  destructive confirmations, and 360 px responsive layout.
- Docker Compose + `make up`/`make down`, a persistent `tenda-state` volume, and
  a loopback-only published port.
- Sanitized README/docs, feature-parity table, screenshots and demo GIF.
- **143 offline tests pass**; Docker container and live read-only status
  verified.

## Quick start (Docker, recommended)

Prerequisites: Docker Engine with Compose v2, and the Docker host connected to
the Tenda LAN (default `192.168.0.0/24`).

```bash
make up                  # build + start; open http://127.0.0.1:8090
make logs                # follow logs
make down                # stop (the state volume persists)
make clean               # stop + delete the state volume
```

Set `TENDA_ROUTER` (and optionally `TENDA_DASH_PORT`) inline if your router is
not at `192.168.0.1`:

```bash
TENDA_ROUTER=192.168.0.1 TENDA_DASH_PORT=8090 make up
```

The container talks to the router over the normal Docker bridge (outbound
UDP/TCP; no host networking required on Linux). The published port is bound to
host **loopback only** by `docker-compose.yml`; do not change it to `0.0.0.0`.
The in-container bind is enabled solely by `TENDA_DASH_ALLOW_CONTAINER=1`; the
loopback Host allowlist and `X-Tenda-Dash` guard still apply to every request.
If the router is not `192.168.0.1`, pass `TENDA_ROUTER` as shown above.

The named `tenda-state` volume stores the original WISP station MAC at
`/app/state/device.json` (mode `0600`). It survives `make down`; only
`make clean` removes it.

> Docker Desktop on macOS/Windows may isolate the container from the LAN. If
> the dashboard reports the router unreachable, run the source install below
> or use a Linux host with Docker bridge networking.

Run `make test` for the offline suite (Docker not required).

## Quick start (source, no Docker)

Connect the laptop to the Tenda LAN (default `192.168.0.0/24`), then:

```bash
python3 src/dash.py 8090
# open http://127.0.0.1:8090
```

No stock webroot or stock UI login is required. The server binds loopback only.
Useful environment overrides:

```bash
TENDA_ROUTER=192.168.0.1 \
TENDA_STATE_DIR=/var/lib/tenda-manager \
TENDA_DASH_HOST=127.0.0.1 \
TENDA_DASH_PORT=8090 \
python3 src/dash.py
```

`TENDA_DASH_HOST` may only be `127.0.0.1`, `localhost` or `::1`; anything else is
refused with exit code 2. The sole exception is a container launched with
`TENDA_DASH_ALLOW_CONTAINER=1`, which may bind `0.0.0.0` while the published
port stays on host loopback. See `docs/10-manager.md` for the full API, apply
matrix, jobs and security model. The UI/API contract is
`docs/11-ui-api-contract.md`; the stock-page mapping is
`docs/12-feature-parity.md`.

### What the manager covers

| Area | Coverage |
|---|---|
| Internet / WISP | Upstream SSID/PSK/security, addressing, MTU, DNS, WAN MAC clone, DDNS ×4, IPTV, dual-WAN flag |
| Wi-Fi 2.4/5 | Enable, SSID, security, channel/bandwidth/mode, power, ATF, beamforming, WPS, isolation, guest AP, schedule, MAC filter |
| LAN / DHCP | LAN IP/mask, DNS, DHCP pool/lease, guest DHCP, remote web, static leases, IP-MAC bindings |
| Parental | Global switch only (rules unavailable) |
| VPN | PPTP/L2TP client and server scalars (server user slots unavailable) |
| Gaming / QoS | Game acceleration + QoS switches (per-client lists unavailable) |
| Advanced | Virtual server, static routes, DMZ, UPnP, Samba/FTP/printer, DLNA, firewall, ARP protection, SNMP, cloud read-only |
| System | Time/SNTP, hostname, LEDs, admin password, scheduled reboot, power saving, logs, config/MTD export (full-file import unavailable); firmware upgrade disabled (fail-closed) |
| Root tools | Clients, Wi-Fi scan, processes/modules/listeners, allowlisted service restarts, MTD dumps, raw command (opt-in) |
| MAC | Generic WISP station change (`wlan1_mac = STA − 3` + reboot), first-use original saved under `state/`, one-click restore |

Unavailable items and reasons are listed in `docs/12-feature-parity.md`.

### MAC change and restore

```bash
# current values + saved original (null until the first change)
curl -s -H 'X-Tenda-Dash: 1' http://127.0.0.1:8090/api/mac

# change (confirm is mandatory; the router reboots)
curl -s -H 'X-Tenda-Dash: 1' -H 'Content-Type: application/json' \
  -d '{"mac":"02:11:22:33:44:55","confirm":true}' \
  http://127.0.0.1:8090/api/mac

# restore the first-seen original (or pass an explicit "mac")
curl -s -H 'X-Tenda-Dash: 1' -H 'Content-Type: application/json' \
  -d '{"confirm":true}' http://127.0.0.1:8090/api/mac/restore
```

The original is written to `<repo>/state/device.json` (or
`$TENDA_STATE_DIR/device.json`) on first use. It is never overwritten by a
spoofed value, and it is not on the router (the router has no writable
persistent storage outside `cfm`). The state file is gitignored and `0600`.

## Screenshots & demo

| Overview | Change MAC |
|---|---|
| ![Overview](docs/images/overview-dark.png) | ![Change MAC](docs/images/mac-dark.png) |

![Walkthrough](docs/images/demo.gif)

The screenshots use representative data. The live UI pulls SSIDs, addresses,
and client details from your own AC10.

## Security (read this)

- The dashboard is **unauthenticated** and must stay on loopback.
- Every `/api/*` call requires `X-Tenda-Dash: 1` and a loopback `Host`. These
  are anti-CSRF/DNS-rebinding guards, **not authentication**. Do not expose port
  8090 or browse untrusted sites while using it.
- Config writes are validated, `cfm Set`-written, and read back. A mismatch
  stops the batch and never auto-applies.
- Raw shell access is **off by default**. Enable only for active debugging:

  ```bash
  TENDA_DASH_ALLOW_RAW=1 python3 src/dash.py 8090
  ```

  `POST /api/raw` requires a confirm flag and can brick the device.
- Firmware upload/flash is **disabled** on this router: it has no
  `md5sum`/`openssl` (or other on-device hash tool), so an image cannot be
  verified. `capabilities.firmware` is `false` and the firmware endpoints
  return 501. Use the manual/stock flash path with a full MTD backup and U-Boot
  recovery only if you must flash (`docs/07-flash-and-recovery.md`).
- Never commit credentials. Real values belong in a gitignored local notes
  file; the committed docs use placeholders.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`pycryptodome` is optional; without it the AES channel uses the `openssl` CLI.
Everything else is Python 3.10+ stdlib.

## Layout

```
tenda-ac10-manager/
├── README.md
├── Dockerfile                # loopback-published container
├── docker-compose.yml        # 127.0.0.1:${TENDA_DASH_PORT} → container
├── Makefile                  # make up / down / logs / test
├── .gitignore
├── .dockerignore
├── LICENSE
├── docs/
│   ├── images/               # screenshots + demo.gif
│   ├── 01-hardware.md
│   ├── 02-rce.md
│   ├── 04-wisp-mac.md
│   ├── 06-config-reference.md
│   ├── 07-flash-and-recovery.md
│   ├── 08-limitations.md
│   ├── 10-manager.md          # root-driven UI/API, security, jobs
│   ├── 11-ui-api-contract.md  # authoritative SPA contract
│   └── 12-feature-parity.md   # every stock page mapped
├── src/
│   ├── tenda_ate.py          # AES/ATE transport + MAC helpers
│   ├── tenda_ctl.py          # root primitives, parsers, schema, state, backup
│   ├── dash.py               # loopback HTTP server + JSON API
│   └── index.html            # self-contained SPA (no CDN)
├── state/                    # saved original MAC (gitignored, 0600)
└── tests/
    ├── __init__.py
    ├── test_core.py          # MAC state, guards, HTTP
    └── test_tenda_ctl.py     # parsers/schema/client/state/discovery
```

## Status (verified)

| Item | Result |
|---|---|
| Root ATE channel | ✅ `Uid 0` (transport in `src/tenda_ate.py`) |
| Root-driven manager API | ✅ live read-only + offline smoke: `/` 200, 11 feature sections, status online/offline, guards 403, 409/502 paths |
| Docker packaging | ✅ image builds; `make up` container healthy; `make down` stops and cleans up the router shell |
| WISP MAC change (`cfm Set wlan1_mac` + reboot) | ✅ operator-verified on hardware; new first-use state flow is offline-tested |
| MAC restore (`/api/mac/restore`) | ✅ saved original or explicit MAC; never overwrites the saved original (offline-tested) |
| Generic interface discovery | ✅ `iw dev` + `/sys/class/net`, arbitrary WISP/AP interface names, config fallback |
| Runtime STA-MAC change (no reboot) | ❌ blocked by driver |
| Persistent router-side app | ❌ no writable FS; firmware partition full |
| Firmware upgrade | ❌ no `md5sum`/`openssl` on-device; capability `firmware:false`, 501 |
| Feature schema / list editors / backup / MTD | ✅ implemented and offline-tested |
| Offline test suite | ✅ 143 tests (`python3 -m unittest discover -s tests -v`) |

## Notes on secrets

The real credentials (web UI password, AP passwords, WISP PSK) are kept out of
the repository. The committed docs, tests and schema use placeholders.
`router-dump.local/` and local notes are also local-only. Rotate any credential
that has ever been captured before publishing anything public.
