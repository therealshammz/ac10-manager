# 11 — Root-driven UI/API contract

This is the contract between `src/dash.py` (server) and `src/index.html` (SPA).
Everything is loopback-only and stdlib-only. The stock webroot is **not** part
of this UI; root (ATE) + `cfm` + `/proc` + `iw` + selective service restarts are
the only backends.

## Common rules

- Every `/api/*` request requires `X-Tenda-Dash: 1` and a loopback `Host`
  (`127.0.0.1`, `localhost`, `::1`, actual bound port).
- Mutations are `POST` JSON and single-flight/mutually exclusive with MAC
  changes/restores, config writes, list writes and raw commands.
- Every config write is validated, written with `cfm Set`, then read back with
  `cfm Get`. A mismatch is an error and must not be auto-applied.
- Errors: JSON `{"error": "..."}` with `400` (bad input, including
  `tenda_ctl.ValidationError`), `403` (guard/raw disabled), `409` (busy),
  `413` (body cap), `502` (router unreachable), `500` (internal; details only in
  server stderr).
- Destructive calls require `"confirm": true` (reboot, raw, config-browser
  write, log clear, MAC change/restore). Firmware endpoints are 501 on this
  device.
- `GET /api/status` and `GET /api/features` are read-only and cached briefly.

## Status

`GET /api/status` → 200:

```json
{
  "router_reachable": true,
  "ate_ok": true,
  "firmware": "ac10v6_V16.03.62.11(1381)_multi",
  "kernel": "Linux 4.14.90",
  "hostname": "Tenda",
  "uptime_s": 1234.5,
  "load": [0.1, 0.2, 0.3],
  "mem": {"total_kb": 56440, "available_kb": 21000},
  "lan": {"ip": "192.168.0.1", "mask": "255.255.255.0", "mac": "02:00:00:00:00:10"},
  "wan": {"ip": "198.51.100.10", "gateway": "198.51.100.1", "ifname": "wisp0", "mode": "wisp"},
  "wisp": {"ssid": "upstream-net", "bssid": "00:11:22:33:44:55", "signal_dbm": null, "signal_note": "driver does not expose STA RSSI; use WiFi scan", "link": true, "security": "WPA2-PSK"},
  "radios": [
    {"iface": "wlan2", "band": "2.4", "ssid": "Downstairs", "enabled": true, "channel": 11, "bandwidth": "20 MHz", "txpower": 20, "clients": 1, "security": "WPA2-PSK"},
    {"iface": "wlan7", "band": "5", "ssid": "Upstairs", "enabled": true, "channel": 44, "bandwidth": "40 MHz", "txpower": 17, "clients": 1, "security": "WPA2-PSK"}
  ],
  "aps": {
    "wlan2": {"ssid": "Downstairs", "enabled": true, "channel": 11, "bandwidth": "20 MHz", "txpower": 20, "clients": 1, "security": "WPA2-PSK"},
    "wlan7": {"ssid": "Upstairs", "enabled": true, "channel": 44, "bandwidth": "40 MHz", "txpower": 17, "clients": 1, "security": "WPA2-PSK"}
  },
  "macs": {"sta": "02:00:00:00:00:bb", "cfg": "02:00:00:00:00:B8", "ap5": "02:00:00:00:00:b8", "ap24": "02:00:00:00:00:14"},
  "rx_bytes": 277240207,
  "tx_bytes": 601278897,
  "clients": 4,
  "capabilities": {"raw": false, "firmware": false, "firmware_reason": "router has no md5sum/openssl; firmware integrity cannot be verified", "config_browser": true, "mtd": true}
}
```

`wan.gateway` is **route-derived display data** from `ip route` /
`/proc/net/route`. It is display data only, not a separate control channel.

`radios` is the authoritative list. `aps` is the same radios keyed by interface
name for compatibility. Interface names and SSIDs are discovered at runtime;
never assume `wlan0`, `wlan1` or a fixed BSSID.

If the router is unreachable return the same shape with `router_reachable=false`,
`ate_ok=false`, zero/empty values, and HTTP 200.

`wisp.signal_dbm` is `null` on this firmware: `wpa_cli signal_poll` returns
`FAIL`, `/proc/net/wireless` is all zeros, and `iw dev <sta> link` reports
"Not connected" even while associated. The additive `wisp.signal_note` explains
this; use the WiFi scan panel for neighbor RSSI. Do not treat `null` as an
error.

## Feature schema

`GET /api/features` → 200:

```json
{
  "sections": [
    {
      "id": "wisp",
      "title": "WISP / Internet",
      "description": "Upstream station and addressing",
      "apply": "wisp",
      "notes": ["Changing the upstream SSID/PSK reinitialises the WISP link."],
      "fields": [
        {
          "key": "wlan1.x_extend_ssid",
          "label": "Upstream SSID",
          "type": "text",
          "value": "upstream-net",
          "options": [],
          "min": null,
          "max": null,
          "step": null,
          "placeholder": "",
          "help": "2.4/5 GHz upstream network name",
          "secret": false,
          "readonly": false,
          "supported": true,
          "reason": "",
          "apply": "wisp"
        }
      ],
      "unavailable": [
        {"label": "TR-069", "reason": "No cfm keys on this firmware"}
      ]
    }
  ],
  "capabilities": {"raw": false, "firmware": false, "firmware_reason": "router has no md5sum/openssl; firmware integrity cannot be verified", "config_browser": true, "mtd": true}
}
```

Field types: `text`, `password`, `number`, `radio`, `select`, `checkbox`,
`readonly`, `info`. `value` is always a string (`"0"`/`"1"` for checkbox).
`radio`/`select` carry `options: [{"value":"...","label":"..."}]`
(exclusive choices must render as radio boxes where the list is short).
Every field has a one-line `help`; the backend generates one from the label,
cfm key and apply mode when a field definition omits it.

On this firmware the WISP DNS fields use `apply: "wisp"` (full reinit);
`apply: "dns"` is retained for a manual `dnrd-wisp` restart.

`secret: true` renders a masked input with a reveal toggle. `supported: false`
renders disabled with `reason`. `apply` is `none`, `wisp`, `dns`, or `reboot`.

`POST /api/config/bulk`:

```json
{"values": {"wlan1.x_extend_ssid": "NEW", "wlan1.x_extend_wpapsk_key": "..."}, "apply": "wisp"}
```

Response:

```json
{"ok": true, "applied": true, "results": [{"key": "...", "ok": true, "value": "...", "error": ""}], "message": "..."}
```

Only keys present in the feature schema are accepted here. Values are validated
by type and field. If any read-back fails, `ok=false`, `applied=false`, and the
message names the failed keys. `apply:"reboot"` schedules a reboot only after
all writes verify. `apply:"wisp"` runs `cfm post netctrl` down/up and verifies
`wpa_cli` on the discovered station interface.

## Config browser

- `GET /api/config` → `{"values": {"key": "value", ...}, "keys": ["..."]}`.
  Full `cfm Get ".*"` dump; includes secrets, loopback only.
- `POST /api/config` `{"key": "...", "value": "...", "confirm": true}`. Key must
  match `[A-Za-z0-9_.-]+`; value is quoted for the shell, length-capped, and
  read back. Returns `{"ok":true,"value":"...","reboot_required":true}`.
  No automatic apply; the UI warns that most keys need a reboot or service
  restart.

## Clients

`GET /api/clients`:

```json
{
  "merged": [
    {"mac": "...", "ip": "...", "hostname": "...", "source": "dhcp|arp|wifi",
     "wifi": {"iface": "wlan2", "signal_dbm": -29, "rx_bytes": 1, "tx_bytes": 2, "connected_s": 2779}}
  ],
  "dhcp": [{"expires": 615699, "mac": "...", "ip": "...", "hostname": "...", "client_id": "..."}],
  "arp": [{"ip": "...", "mac": "...", "iface": "br0", "flags": "0x2", "upstream": false}],
  "wifi": {"wlan2": [], "wlan7": []}
}
```

`arp` is the complete `/proc/net/arp` table, including the upstream WISP
interface. Each row carries `upstream: true` when `iface != "br0"`.
`merged` is the **LAN** view: DHCP leases + `br0` ARP + discovered AP Wi-Fi
stations; ARP rows from the upstream station are never merged. The `wifi` keys
are the discovered AP interface names, not a fixed pair. Use `arp` with
`upstream: true` if the UI wants a separate upstream-neighbour panel.

`status.clients` is the same LAN scope: unique MACs from DHCP leases, AP
stations and `br0` ARP (upstream ARP excluded).

## WiFi scan

`GET /api/wifi/scan?iface=<discovered-iface>` →

```json
{"iface": "wlan2", "networks": [{"ssid": "...", "bssid": "...", "signal_dbm": -50, "channel": 6, "security": "WPA2"}], "error": ""}
```

The interface must be a discovered interface name (`iw dev` plus
`/sys/class/net`); an unknown name is `400`. Scanning can fail while an AP is
active; return `200` with `error` text.

## System / root

`GET /api/system`:

```json
{
  "firmware": "...", "kernel": "...", "mtd": [{"dev": "mtd7", "size": 65536, "name": "CFM"}],
  "mem": {}, "load": [], "uptime_s": 1.0,
  "processes": [{"pid": 1, "user": "root", "cmd": "init"}],
  "modules": ["..."],
  "listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": 80, "state": "LISTEN"}],
  "services": [{"name": "wisp-reconnect", "label": "WISP reassociate", "available": true}],
  "tools": {"wget": true, "hexdump": true, "tftp": true, "iw": true, "wpa_cli": true, "flash": true}
}
```

- `GET /api/logs?limit=300` → `{"lines": [{"time": "...", "level": "1", "message": "..."}]}`.
  The backend reads `/var/logs.txt` with `cat` (this busybox has no `tail`)
  and returns the last `limit` parsed entries (1–1000).
- `POST /api/logs/clear` `{"confirm": true}`
- `GET /api/backup/mtd/<0-9>` → binary attachment (`application/octet-stream`). The backend filters echoed/CR-contaminated `hexdump` output to hex-only lines, retries short 64 KiB chunks once, and requires the exact partition length. Genuinely invalid hex is 400.
- `GET /api/backup/config` → text attachment (`cfm Get ".*"`)
- `POST /api/actions/service` `{"name": "dnrd-wisp|dhcpcd_wisp|wisp-reconnect", "action": "restart"}`
- `POST /api/actions/reboot` `{"confirm": true}`
- `POST /api/raw` `{"command": "...", "confirm": true}` → `{"ok":true,"output":"..."}`; 403 unless `TENDA_DASH_ALLOW_RAW=1`.
- Firmware: this firmware has **no `md5sum`/`openssl`**, so integrity cannot be verified. `capabilities.firmware` is `false` with `firmware_reason`. `POST /api/firmware` and `POST /api/firmware/flash` return **501** with that reason before reading an upload body; `GET /api/firmware/status` returns `available:false`, `phase:"disabled"` and the reason. No staging, temp file, `wget`, or flash command occurs. There is no override.

## MAC change and saved original

`GET /api/mac` → 200:

```json
{
  "current": {"sta": "02:11:22:33:44:55", "cfg": "02:11:22:33:44:52", "ap5": "02:11:22:33:44:52", "ap24": "02:00:00:00:00:14"},
  "original": {"original_sta": "02:00:00:00:00:1b", "original_cfg": "02:00:00:00:00:18", "saved_at": "2026-01-01T00:00:00Z"}
}
```

- `current.sta` is the live WISP station address from the discovered station
  interface.
- `current.cfg` is the firmware config key `wlan1_mac`.
- `current.ap5`/`current.ap24` come from the discovered AP interfaces (config
  fallback only when discovery is incomplete).
- `original` is `null` until the first successful change. It is persisted on
  the server at `<repo>/state/device.json` (or `$TENDA_STATE_DIR/device.json`),
  mode `0600`. It is never committed and never stored on the router.

`POST /api/mac`:

```json
{"mac": "02:11:22:33:44:55", "confirm": true}
```

- Validates the MAC: well-formed, unicast, not all-zero, not broadcast, and at
  least `00:00:00:00:00:03` (the firmware config value is `STA − 3`, so lower
  values underflow).
- Requires `confirm: true`, the mutation lock, and a reachable router.
- On first use, saves the current live STA and matching `wlan1_mac` as
  `original`; if the live STA cannot be read, the request fails instead of
  guessing.
- Writes `wlan1_mac = STA − 3`, requires a `cfm Get` read-back match, then
  reboots (~90 s). Returns
  `{"ok":true,"sta_mac":"...","cfg_mac":"...","original":{...},"message":"..."}`.
- A read-back failure is `502` and does not schedule a reboot.

`POST /api/mac/restore`:

```json
{"confirm": true}
{"confirm": true, "mac": "02:00:00:00:00:1b"}
```

- Uses the saved original when `mac` is omitted.
- If neither a saved original nor an explicit MAC exists, returns `400` with an
  actionable message.
- Validates, writes, reads back, and reboots exactly like `POST /api/mac`.
- Never overwrites an existing saved original. If no state exists, a successful
  explicit restore records the supplied MAC as the original.

## List editors

All use POST JSON with `items` plus `apply:"reboot"` (most need reboot):

- `GET|POST /api/virtual-server` → `{items:[{"ip":"192.168.0.10","in_port":80,"out_port":8080,"protocol":0}], "max":32}`. Protocol 0=TCP&UDP, 1=TCP, 2=UDP. CFM format: `ip,in,out,proto~`.
- `GET|POST /api/static-routes` → `{items:[{"network":"10.0.0.0","mask":"255.255.255.0","gateway":"192.168.0.2","iface":"br0"}]}`. CFM: `network,mask,gateway,iface~`.
- `GET|POST /api/dhcp/static` → `{items:[{"ip":"192.168.0.14","mac":"...","enabled":true}], "max":32}`. CFM: `dhcps.StaticipN=ip;mac;0|1`, `dhcps.Staticnum`.
- `GET|POST /api/ipbind` → `{enabled:false,"mode":0,items:[{"name":"pc","mac":"...","ip":"..."}]}`. CFM: `security.ipbindenable`, `security.ipbindmode`, `security.ipbind.listN=name\rMAC\rIP\n`. The row value contains literal CR/LF; the backend uses a scoped raw setter that allows only CR/LF plus printable text (DEL/C1/other controls are rejected), validates names/MACs/IPs, normalizes CR/LF on read-back, writes rows → `listnum` → stale clears → `ipbindenable`/`ipbindmode` LAST. A row failure leaves the previous enable/mode untouched; a `listnum` failure attempts to disable the binding and reports the partial commit.
- `GET|POST /api/mac-filter?iface=wlan0|wlan1` → `{mode:"disabled|allow|deny",items:[{"mac":"...","enabled":true}],max:32}`. CFM: `wlanN.0_bss_macmode`, `wlanN.0_bss_maclistK=mac,1|0`, `wlanN.0_bss_maclist_num`. Rows/counts are written before `bss_macmode`; a row failure never arms deny/allow against a partial list.
- `GET|POST /api/parental` → `{enabled:false, supported:false, reason:"Rule list format is not documented on this firmware", rules:[]}`. POST may change only `enabled` (`parent.global.en`). Do not fake rule editing.

## UI requirements

- Single SPA, left nav: Overview, Internet/WAN, WiFi 2.4G, WiFi 5G, Clients,
  Parental, VPN, Gaming, Advanced, System, Root tools.
- Render feature sections from `/api/features`; use radio boxes for exclusive
  choices, checkboxes for booleans, masked inputs for `secret`, and an explicit
  reveal toggle.
- Render `radios` rather than assuming `aps.wlan0`/`aps.wlan1`; use the `iface`
  field for scan calls and client tabs.
- Save per section; show per-key read-back results; confirm before reboot,
  WISP reinit, config-browser writes, raw commands, log clear, and MAC
  change/restore. Firmware controls are hidden when the capability is false.
- Poll `/api/status` every 5 s; pause while a mutation is in flight; show
  offline/cached state without breaking.
- No CDN/fonts/external assets. Render dynamic data with `textContent` only.
- Feature-parity table in `docs/12-feature-parity.md` must mark every stock page
  Supported / Read-only / Unavailable with the mechanism and apply type.
