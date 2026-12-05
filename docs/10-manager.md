# 10 — Local manager (`src/dash.py` + `src/tenda_ctl.py`)

`dash.py` is a stdlib-only HTTP server on loopback that exposes a JSON API for
the AC10 v6. It drives the router **entirely through the ATE root shell**:
`cfm` for persistent config, `/proc`/`iw` for state, and a small allowlisted set
of service restarts. It never uses the stock goform/AES API and does not need
`src/webroot/`.

`tenda_ctl.py` contains the reusable primitives: parsers, validators, the
feature schema, list serializers, `TendaClient`, interface discovery, state
collection, MTD/config backup; firmware staging is fail-closed because this
device has no hash tool. `tenda_ate.py` contains the AES/ATE transport and pure
MAC helpers. `dash.py` owns HTTP, security, single-flight, jobs and the MAC
change/restore flow.

The UI contract is `docs/11-ui-api-contract.md`. The stock-page mapping is
`docs/12-feature-parity.md`.

```bash
# laptop connected to the Tenda LAN (192.168.0.0/24)
python3 src/dash.py 8090
# open http://127.0.0.1:8090
```

`TENDA_DASH_HOST` only accepts `127.0.0.1`, `localhost` or `::1`; anything else
is refused with exit code 2. The CLI port (`python3 src/dash.py [port]`)
overrides `TENDA_DASH_PORT`.

### Docker / Compose

`Dockerfile`, `docker-compose.yml`, `.dockerignore` and `Makefile` provide a
loopback-published container:

```bash
make up                 # build + start; http://127.0.0.1:8090
make logs
make down               # stop; named state volume persists
make clean              # stop + remove the state volume
```

Pass `TENDA_ROUTER`/`TENDA_DASH_PORT` inline for a non-default router/port.

The container binds `0.0.0.0` internally so Docker can publish it, enabled only
by `TENDA_DASH_ALLOW_CONTAINER=1`; the Compose port is `127.0.0.1:<port>` and
the Host allowlist still requires a loopback Host. Host and container port must
match because the allowlist checks the bound port. The default bridge has
outbound access to the router LAN; if a Docker Desktop setup cannot route to
the router, use the source install instead.

The image owns `/app/state` and the Compose named volume `tenda-state` is
mounted there. It stores `device.json` with the first-seen original STA MAC
(mode `0600`); `state/` is gitignored on the host.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `TENDA_ROUTER` | `192.168.0.1` | Router LAN address (ATE + TCP-80 probe) |
| `TENDA_STATE_DIR` | `<repo>/state` | Directory for `device.json` (saved original MAC) |
| `TENDA_DASH_HOST` | `127.0.0.1` | Loopback bind; `0.0.0.0`/`::` only with the container flag |
| `TENDA_DASH_PORT` | `8090` | Bind port (`0` selects a free port) |
| `TENDA_DASH_ALLOW_RAW` | unset | `1` enables `POST /api/raw` |
| `TENDA_DASH_ALLOW_CONTAINER` | unset | `1` permits the container `0.0.0.0` bind; publish on host loopback only |

There is no separate gateway address variable. `wan.gateway` in `/api/status`
is derived from the router's own route table.

## Architecture

```
src/index.html (SPA)
      │  fetch + X-Tenda-Dash: 1
      ▼
src/dash.py  ── feature schema / parsers / serializers ──► src/tenda_ctl.py
      │                                                        │
      │  one cached root shell (ATE → telnetd)                  │
      ▼                                                        ▼
  cfm Set/Get/post · /proc · iw · wpa_cli · ps · busybox --list · ls · hexdump · flash
```

- The shell is created lazily, serialized by a command lock, and reset once on
  failure.
- Only applets present on this firmware are used: `cat`, `sed`, `grep`, `ls`,
  `hexdump`, `busybox --list`, `ifconfig`, `ps`, `lsmod`, `iw`, `wpa_cli`,
  `wget`, `tftp`, `cfm`, `flash`. There is **no `dd`/`wc`/`which`/`tail`/
  `head`/`tr`/`base64`/`df`/`md5sum`/`openssl`**; log reads use `cat` +
  server-side slicing, and tool detection parses `busybox --list` plus an
  explicit `ls` of the standalone `flash`/`iw`/`wpa_cli` paths.
- `cfm Get ".*"` is cached for ~2 s. Every write is read back before it is
  reported as OK.
- Interface discovery combines `iw dev`, `/sys/class/net` and the config key
  `wl.wisp.ifname`. AP interfaces are taken from `iw` link type (`AP`); the WISP
  station is the configured station interface or the first managed/station
  interface. If discovery is incomplete, AP names are inferred from
  `wlanN_enable` / `wlanN.0_bss_ssid` config keys. No fixed station or AP
  interface names are assumed.
- Status combines one dynamically built tagged `/proc`/`iw` shell command with
  the cached `cfm` dump and is cached for ~5 s.
- Values are validated by type/key and passed through `shlex.quote`; the raw
  command endpoint is the only path that accepts arbitrary shell syntax and is
  off by default.

## Endpoints

Every `/api/*` request requires `X-Tenda-Dash: 1` and a loopback `Host` (the
actual bound port when one is present). Bodies are JSON unless noted. Errors are
`{"error": "..."}` with `400` bad input, `403` guard/raw disabled, `409` busy,
`413` body cap, `502` router unreachable, `500` internal (details on stderr).

| Method | Path | Purpose | Confirm | Apply |
|---|---|---|---|---|
| `GET` | `/` | Serve `src/index.html` | — | — |
| `GET` | `/favicon.ico` | `204` | — | — |
| `GET` | `/api/status` | Cached status (200 even offline) | — | — |
| `GET` | `/api/features` | Feature schema + capabilities | — | — |
| `GET` | `/api/config` | Full `cfm Get ".*"` dump | — | — |
| `POST` | `/api/config` | One arbitrary cfm key (read back) | yes | none |
| `POST` | `/api/config/bulk` | Schema-validated writes | for `reboot` | `none/wisp/dns/reboot` |
| `GET` | `/api/clients` | LAN merge + raw ARP (upstream flagged) | — | — |
| `GET` | `/api/wifi/scan?iface=` | `iw scan` (200 with `error` on failure) | — | — |
| `GET` | `/api/system` | MTD, memory, processes, modules, listeners, tools | — | — |
| `GET` | `/api/logs?limit=` | `cat /var/logs.txt`, last N (1–1000) | — | — |
| `POST` | `/api/logs/clear` | Truncate `/var/logs.txt` | yes | — |
| `GET` | `/api/backup/mtd/<0-9>` | Raw MTD dump (attachment) | — | — |
| `GET` | `/api/backup/config` | `cfm` text dump (attachment) | — | — |
| `POST` | `/api/actions/service` | Restart an allowlisted service | — | — |
| `POST` | `/api/actions/reboot` | Reboot | yes | — |
| `POST` | `/api/raw` | Raw shell command (env-gated) | yes | — |
| `POST` | `/api/firmware` | **501 unavailable** (no on-device hash tool) | — | — |
| `GET` | `/api/firmware/status` | `available:false`, `phase:"disabled"` + reason | — | — |
| `POST` | `/api/firmware/flash` | **501 unavailable** (no on-device hash tool) | yes | — |
| `GET/POST` | `/api/mac` | Current MACs + saved original; change STA MAC | yes (POST) | reboot |
| `POST` | `/api/mac/restore` | Restore saved original or explicit MAC | yes | reboot |
| `GET/POST` | `/api/virtual-server` | Port forwards (`adv.virtualser.*`) | for reboot | `none/reboot` |
| `GET/POST` | `/api/static-routes` | Static routes (`adv.staticroute.*`) | for reboot | `none/reboot` |
| `GET/POST` | `/api/dhcp/static` | DHCP static leases (`dhcps.Staticip*`) | for reboot | `none/reboot` |
| `GET/POST` | `/api/ipbind` | IP-MAC bindings (`security.ipbind*`) | for reboot | `none/reboot` |
| `GET/POST` | `/api/mac-filter` | Wireless MAC filter (`wlanN.0_bss_mac*`) | for reboot | `none/reboot` |
| `GET/POST` | `/api/parental` | Global parental switch; rules unsupported | for reboot only | `none/reboot` |

### Status

`GET /api/status` follows `docs/11-ui-api-contract.md`:

- `router_reachable` is a cached 1.2 s TCP probe of port 80.
- `ate_ok` reports whether the shell command actually returned data.
- `firmware`, `kernel`, `hostname`, `uptime_s`, `load`, `mem`,
  `lan`, `wan`, `wisp`, `radios`, `aps`, `macs`, `rx_bytes`, `tx_bytes`,
  `clients`, `capabilities`.
- `mem` uses the contract names (`total_kb`, `available_kb`, ...).
- `wan.gateway` is derived from `ip route` / `/proc/net/route`; it is display
  data, not an upstream control channel.
- `wisp.signal_dbm` is always `null` on this driver (`wpa_cli signal_poll`
  fails, `/proc/net/wireless` is zero, `iw link` says "Not connected"); the
  additive `wisp.signal_note` says so. Use `/api/wifi/scan` for neighbor RSSI.
- `radios` is a list built from the discovered AP interfaces, each with
  `iface`, `band` (`2.4`/`5`), `ssid`, `enabled`, `channel`, `bandwidth`,
  `txpower`, `clients`, `security`. `aps` is the same data keyed by interface
  name for compatibility.
- `macs.sta` comes from the discovered WISP station interface; `macs.cfg` is
  the firmware config key `wlan1_mac`; `ap5`/`ap24` come from discovered AP
  interfaces (or config fallback).
- `hostname`, work mode, `wlan1_mac`, LAN fallbacks, AP SSIDs/security and WISP
  security come from the cached cfm dump; live `/proc`/`iw` values win for
  addresses, channels and client counts. The tagged shell parser strips
  `~ #`/`hostname #` prompt echoes between sections, so prompt text never
  becomes a field value.
- `clients` is the LAN count: unique MACs from DHCP leases, AP stations and
  `br0` ARP. ARP rows on the upstream station are excluded.
- Legacy fields (`sta_mac`, `cfg_mac`, `wan_ip`, `load_text`, `mem_text`, `rx`,
  `tx`, ...) are included for older UI builds.
- Offline returns the same shape with empty/zero values and HTTP `200`,
  immediately (probe + status caches).

### Clients

`GET /api/clients` returns:

- `merged` — DHCP leases + `br0` ARP + discovered AP stations, one row per MAC.
  This is the LAN view used by the Clients page.
- `arp` — the complete `/proc/net/arp` table. Every row carries
  `upstream: true|false` (`iface != "br0"` is upstream). The UI can render these
  separately; they are never merged.
- `dhcp` and `wifi` — the raw lease/station tabs. `wifi` is keyed by the
  discovered AP interface name.
- `hostname` comes from the lease or `client.devicename<MAC>` config;
  `signal_dbm` is preserved from `iw station dump`.

### Logs

`GET /api/logs?limit=300` reads `/var/logs.txt` with `cat` (this busybox has no
`tail`), parses `time;level;message` lines and returns the **last** `limit`
entries (1–1000). `POST /api/logs/clear` truncates the file with
`: > /var/logs.txt`; both are tested offline.

### Feature schema

`GET /api/features` returns `sections` built from the live cfm dump. Each field
has `key`, `label`, `type`, `value`, `options`, `min`, `max`, `step`,
`placeholder`, `help`, `secret`, `readonly`, `supported`, `reason` and `apply`.
Every field has a one-line `help`; when the schema definition omits one the
backend generates `"<label> (cfm key <key>); applied with <apply>."`.
`type` is one of `text`, `password`, `number`, `radio`, `select`, `checkbox`,
`readonly`, `info`.

Sections: `wisp`, `wan`, `ddns`, `wifi24`, `wifi5`, `lan`, `parental`, `vpn`,
`gaming`, `advanced`, `system`. Entries that cannot be driven safely are marked
`supported: false` with a reason and/or listed under the section's
`unavailable`.

### Bulk config

```json
POST /api/config/bulk
{"values": {"wlan1.x_extend_ssid": "NEW", "wlan1.x_extend_wpapsk_key": "..."},
 "apply": "wisp"}
```

- Only keys present in the schema are accepted; `readonly`/`info`/unsupported
  fields are rejected.
- Every value is validated by type and key (`MAC`, `IPv4`, netmask, port, SSID
  bytes, PSK, hostname, time, schedule bits, QR-like lists).
- Writes are sequential `cfm Set` + `cfm Get` read-back. The first mismatch
  stops the batch and the requested apply is **not** run.
- `apply: "reboot"` requires `"confirm": true` and is sent only after all reads
  verify. `apply: "wisp"` runs the WISP down/up sequence and verifies
  `wpa_cli` on the discovered station interface. `apply: "dns"` restarts
  `dnrd-wisp`.
- `sys.admin_password` is a virtual field: the backend writes
  `md5(plaintext)` to `sys.userpass`, matching the stock login.

Response:

```json
{"ok": true, "applied": true,
 "results": [{"key": "wlan1.x_extend_ssid", "ok": true, "value": "...", "error": ""}],
 "message": "..."}
```

### MAC change and saved original

`GET /api/mac` returns:

```json
{
  "current": {"sta": "02:11:22:33:44:55", "cfg": "02:11:22:33:44:52", "ap5": "...", "ap24": "..."},
  "original": {"original_sta": "02:00:00:00:00:1b", "original_cfg": "02:00:00:00:00:18", "saved_at": "2026-01-01T00:00:00Z"}
}
```

`original` is `null` until the first change. Current values are read from the
cached cfm dump and live interface discovery; an offline request returns blanks
(and still returns the saved original if present).

`POST /api/mac`:

```json
{"mac": "02:11:22:33:44:55", "confirm": true}
```

1. Validates with `sta_mac_error`: well-formed, unicast, not all-zero or
   broadcast, and `>= 00:00:00:00:00:03` (the firmware derives the station as
   `wlan1_mac + 3`, so lower values underflow).
2. Takes the one global mutation lock; refuses if a MAC change is already
   waiting for reboot or the router is unreachable.
3. Reads the current STA from live discovery. If no saved original exists, it
   writes `{original_sta, original_cfg, saved_at}` to `state/device.json`
   (0600, atomic replace). If the live STA cannot be read safely, the request
   fails rather than saving a guess.
4. Derives `wlan1_mac = STA − 3`, writes it, requires a `cfm Get` read-back
   match, then schedules a reboot (~90 s) and returns
   `{"ok":true,"sta_mac":...,"cfg_mac":...,"original":...,"message":...}`.
5. A read-back failure returns `502` and clears the pending state; the saved
   original (if newly written) remains the true first-seen MAC, never the
   spoofed value.

`POST /api/mac/restore`:

```json
{"confirm": true}
{"confirm": true, "mac": "02:00:00:00:00:1b"}
```

- Uses the saved original when `mac` is omitted.
- With neither a saved original nor an explicit MAC, returns `400` with an
  actionable message.
- An explicit MAC is validated the same way. If no state exists, a successful
  explicit restore records that MAC as the original. If state already exists,
  it is **never overwritten**.
- Writes, reads back, then reboots. The response shape matches `POST /api/mac`.

### Apply matrix

| `apply` | What runs | Typical use |
|---|---|---|
| `none` | Writes + read-back only | staged edits, config browser |
| `dns` | `dnrd-wisp` restart (manual recovery) | use `wisp` for `wl.wisp.dns1/2`; `dns` only restarts the forwarder |
| `wisp` | `cfm post netctrl 2?op=13,wan_id=5`, 2 s, `op=12`, verify `wpa_cli` on the discovered station interface | WISP SSID/PSK/addressing |
| `reboot` | `reboot` after all reads verify (confirm required) | Wi-Fi, LAN, WAN, VPN, USB, system |

Applying `reboot` never happens automatically at the end of a failed write.
WISP reinitialisation does not change the STA MAC; only a reboot after
`cfm Set wlan1_mac` does (see `04-wisp-mac.md`).

### Backups

- `GET /api/backup/config` → normalized `cfm Get ".*"` text.
- `GET /api/backup/mtd/<0-9>` → raw partition bytes. The backend reads
  `/proc/mtd` for the size, then reads 64 KiB spans directly with
  `hexdump -v -e '1/1 "%02x"' -s <offset> -n <length> /dev/mtdN` (no `dd`
  applet is required) and decodes them server-side. The decoder normalizes
  CR/LF, ignores echoed commands/prompts with embedded CRs, and accepts only
  whitespace-separated hex-digit lines. A short span is retried once with a 3 s
  read window, then split into 32/16 KiB spans if still short; the exact
  expected length is required (no padding or truncation), otherwise the request
  fails. Dumps are capped at 8 MiB; `mtd4` (7.5 MB) takes a few minutes and
  returns an `X-Tenda-Warning` header. It is a synchronous read-only download
  (no mutation lock) with progress logged to stderr. Never write mtd0–mtd3.

### Services

Only three exact names are allowed (`tenda_ctl.SERVICE_COMMANDS`):

| Name | Command source | Verification |
|---|---|---|
| `dnrd-wisp` | `lan.ip` + `wl.wisp.dns1/2` from cfm (fallbacks: router address, no DNS flags) | `ps` |
| `dhcpcd_wisp` | discovered WISP station interface from `wl.wisp.ifname`/`iw dev` | `ps` |
| `wisp-reconnect` | `wpa_cli -p /var/run/wpa_supplicant-<sta> -i <sta> reassociate` | `wpa_state=COMPLETED` |

Commands are built at call time from validated config values; no interface,
LAN address or operator SSID is hardcoded. `hostapd`, `httpd`, `cfmd`,
`netctrl` and anything else are intentionally not restartable from the API.

### Raw command (disabled by default)

```bash
TENDA_DASH_ALLOW_RAW=1 python3 src/dash.py 8090
```

`POST /api/raw` requires `{"command": "...", "confirm": true}`. Commands are
single-line, ≤4 KiB, run on the root shell with a 1–30 s read window, and output
is truncated at 256 KiB. This is an operator escape hatch: it can brick the
device. `capabilities.raw` reflects the flag. Leave it off unless you are
actively debugging.

### Firmware (unavailable / fail-closed)

This firmware has **no `md5sum`, `openssl`, or other on-device hash tool**, so
the dashboard cannot verify a staged `/data/fw.bin` before flashing. Rather than
stage or flash unverified bytes, the capability is disabled:

- `capabilities.firmware` is `false` with
  `firmware_reason = "router has no md5sum/openssl; firmware integrity cannot be verified"`.
- `POST /api/firmware` and `POST /api/firmware/flash` return **501** with that
  reason (before reading the upload body).
- `GET /api/firmware/status` returns `available:false`, `phase:"disabled"` and
  the same reason.
- No temp file is created, no router `wget` is run, and no flash command is
  issued. `tenda_ctl.stage_firmware()` is a fail-closed stub.

The local MTD/config backup paths remain available. A future TFTP pull-back
verifier (or a firmware with a hash applet) can re-enable the capability.

## Single-flight and concurrency

One global mutation lock covers: MAC change/restore, config bulk and single-key
writes, list writes, parental, service restarts, reboot, log clear, and raw
commands. Firmware staging/flash is disabled and returns 501. MTD/config
backups are **read-only** and do not take the mutation lock; a long mtd4 dump
runs in its own request thread (with progress on stderr) and never blocks
config writes. A conflicting request gets
`409 {"error": "another mutation is already in progress"}` (or a more specific
message). Read endpoints (`status`, `features`, `config` GET, `clients`,
`system`, `logs`, `wifi/scan`, list GETs, `GET /api/mac`) are not blocked.

After a successful MAC write the router is rebooted from a daemon thread after
~2 s; `_mac_pending` keeps other mutations out until that reboot command is
sent. Shutdown closes the root shell and removes any tracked temp file.

## Security model

- **Loopback bind is enforced.** Non-loopback `TENDA_DASH_HOST` exits 2. The
  sole exception is `TENDA_DASH_ALLOW_CONTAINER=1` for the container's internal
  `0.0.0.0` bind; `docker-compose.yml` publishes the port on `127.0.0.1` only.
  This flag is not authentication — never publish the port on a LAN interface.
- **Host allowlist** on every `/api/*` request (DNS-rebinding defence).
- **`X-Tenda-Dash: 1`** header required (cross-origin forms cannot set it).
- **No CORS** headers are emitted.
- **Response headers**: `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'`, `Referrer-Policy:
  no-referrer`.
- **Body caps**: 64 KiB JSON and 256 KiB raw output; chunked request bodies are
  rejected. The firmware body cap is inert because the firmware endpoints
  return 501 on this device.
- **No command injection**: keys match `[A-Za-z0-9_.-]+`; values are length-
  capped, control-character-free in typed fields, and always `shlex.quote`d.
  Interface names used in discovery/status/scan are matched against
  `[A-Za-z0-9_.:-]+` and, when discovery is available, must be known.
  List serializers rebuild the exact cfm grammar from validated fields.
- **Read-back**: every write is confirmed with `cfm Get`; a mismatch stops the
  batch and no apply runs.
- **Secrets** (WISP/AP PSKs, DDNS/VPN/Samba passwords, `sys.userpass`) are only
  readable over loopback via `/api/config`; they are never logged. The feature
  schema marks password fields `secret: true`.
- **State file** (`state/device.json`) is written atomically with mode `0600`
  inside a `0700` directory and is never committed. It contains only the
  original STA/config MACs and a timestamp.
- **Tool discovery** parses `busybox --list` (the applet source of truth), plus
  an explicit `ls` of standalone `flash`/`iw`/`wpa_cli`; it does not trust
  symlinks or `command -v`.
- **Errors** are generic to the client; tracebacks stay on stderr. Validation
  failures (`tenda_ctl.ValidationError`) map to `400` with the validation
  message, including config-browser keys/values and MTD parse errors.
- **Shell cleanup**: SIGTERM/atexit blocks new shells, closes the cached shell,
  and calls `kill_shells()` to remove the router-side telnetd. If no cached
  shell exists it does not kill unrelated telnetd. SIGKILL cannot run cleanup.
- The dashboard is **not authenticated**. Do not expose port 8090, and do not
  browse untrusted sites while using it.

## Not exposed / unavailable

| Feature | Why |
|---|---|
| TR-069 | No cfm keys on this firmware |
| Xunlei download | No cfm keys |
| Parental rule list | Format undocumented; only the global switch is written |
| VPN server user slots | `vpn.ser.pptpuserN` composite format undocumented |
| Per-client QoS / bandwidth lists | `adv.qos.list*`, `bandwidth.mode.*` undocumented |
| URL/P2P/application filters | `filter.*` list formats undocumented |
| Factory reset | No documented non-destructive cfm path |
| Online upgrade | Stock service not driven by cfm; local staging/flash is disabled (no on-device hash tool) |
| Ethernet PPPoE/L2TP/PPTP WAN profiles | Not exposed in the schema; this unit runs WISP |
| Static WISP IP | `wl.wisp.ip` is absent from the live dump/default.cfg; the schema marks it `supported:false` |
| AP-mode toggle / USB storage status | Not represented by documented cfm keys |

The full stock-page mapping is in `docs/12-feature-parity.md`.

## Testing

Offline only — no router, nmcli or root:

```bash
python3 -m py_compile src/*.py tests/*.py
python3 -m unittest discover -s tests -v
python3 -m unittest tests.test_tenda_ctl -v
python3 -m unittest tests.test_core -v
```

The suite covers: cfm/`/proc`/`iw`/`ps`/`lsmod`/`/proc/net/tcp`/`wpa_cli`/log
parsing, hexdump decode, validators (MAC/IP/netmask/port/SSID/PSK/WEP/
hostname/channel/STA underflow), schema values, field help and unsupported
entries, list serializer round-trips, quoted `cfm` writes with read-back
mismatch and partial-bulk stop, generic interface discovery with arbitrary
interface names, status radios/`aps`/MACs, LAN/upstream ARP scope, cat-based
last-N log reads, contaminated hexdump transcripts/64 KiB retry, ipbind CR/LF
writer ordering/partial commits, fail-closed firmware capability/501 checks,
MTD/config backup, MAC validation/underflow, first-use original persistence,
restore behavior, read-back failure, a no-hardcoded-network source scan, HTTP
guards, 403/409/413/502 behaviour, and loopback HTTP status/features.
