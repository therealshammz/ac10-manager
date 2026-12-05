# 04 — WISP MAC mechanics

The AC10 is in **WISP mode**: it joins an upstream Wi-Fi network (`<upstream SSID>`)
as a client (station) and NATs the LAN behind it. The MAC the upstream network
authenticates is the **WISP station MAC**, which is derived from the router's
`wlan1_mac` config value.

## Interfaces

| iface | role | MAC source |
|---|---|---|
| `wlan1-vxd` | WISP station (STA, 5 GHz, managed) | **`wlan1_mac` + 3** |
| `wlan1` | AP `<5 GHz SSID>` (5 GHz) | `wlan1_mac` |
| `wlan0` | AP `<2.4 GHz SSID>` (2.4 GHz) | `wlan0_mac` (stable, `lan_mac`-derived) |

Observed: `wlan1_mac = 02:00:00:00:00:18` → `wlan1 = …:18`,
`wlan1-vxd = …:1B` (+3). Base/factory MAC `02:00:00:00:00:10` lives in mtd3
offset 0.

## Where it is stored

- `wlan1_mac` is a **cfm config key**, persisted in **mtd7 (CFM)** (and mirrored
  in mtd8/mtd9) as ASCII `wlan1_mac=02:00:00:00:00:18`.
- `wl.wisp.ifname = wlan1-vxd`
- `wl.wisp.access_mode = dhcp`
- `wlan1.x_extend_ssid = <upstream SSID>`
- `wlan1.x_extend_wpapsk_key = <PSK>`
- `wlan1.x_extend_mac = 00:11:22:33:44:55`  (remembered upstream BSSID)

## Changing the WISP MAC

### Persistent (reliable) — `cfm Set` + reboot

```sh
# STA target = X  ->  set wlan1_mac = X - 3
cfm Set wlan1_mac 02:00:00:00:00:B8     # -> STA 02:00:00:00:00:BB
reboot
```

- Persists in mtd7.
- **Also changes the 5 GHz AP MAC**, because both derive from
  `wlan1_mac` → the 5 GHz AP BSSID changes on reboot (clients reconnect).
- The 2.4 GHz AP (`wlan0`, `<2.4 GHz SSID>`) is **unaffected** (stable control
  channel).
- Verified: the config MAC and live STA MAC match after reboot, and internet works.

### Runtime (STA-only) — NOT possible on this driver

Attempts and results (all failed to keep the link):

| Attempt | Result |
|---|---|
| `ifconfig wlan1-vxd down; ifconfig wlan1-vxd hw ether <MAC>; ifconfig wlan1-vxd up` | down `SIOCSIFFLAGS: I/O error`; MAC changes but `up` fails → WISP crashes |
| `ip link set wlan1-vxd down; ip link set wlan1-vxd address <MAC>; ip link set wlan1-vxd up` | `RTNETLINK: I/O error` on up |
| `wpa_cli interface_remove` → down → `hw ether` → up | MAC changes, `up` `I/O error`, repeater fails |
| `wpa_cli interface_remove` → down → `hw ether` → `interface_add` | `interface_add` FAIL |
| `cfm Set wlan1_mac` + `cfm post netctrl op=13/12` (WISP reinit) | MAC **not applied**; WISP drops |
| `GODEBUG=asyncpreemptoff=1` etc. (unrelated Go binary) | segfault |

**Conclusion:** the Siflower driver cannot re-address the STA vif at runtime while
the AP shares the radio. A true STA-only, no-reboot MAC change is not supported.
The only reliable apply is **reboot**.

### Recovery if the WISP drops

```sh
wpa_cli -p /var/run/wpa_supplicant-wlan1-vxd -i wlan1-vxd reassociate
```
(or reboot). A stale lease (interface up with an old IP but `iw link` shows
"Not connected") is cleared by reassociate/reboot.

## Derivation helper

```python
def mac_sub(mac, n):        # STA = wlan1_mac + 3  ->  wlan1_mac = STA - 3
    v = 0
    for p in mac.split(":"): v = (v << 8) | int(p, 16)
    v = (v - n) & ((1 << 48) - 1)
    return ":".join(f"{(v >> s) & 0xff:02x}" for s in (40, 32, 24, 16, 8, 0))
```

## Why this matters

Some upstream networks authorize or shape clients **by MAC address**.
Changing the WISP STA MAC lets the relay present a different (provisioned) MAC —
