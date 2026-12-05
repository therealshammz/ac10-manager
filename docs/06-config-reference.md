# 06 — Config reference (`cfm`)

The stock firmware uses the **`cfm`** config tool (managed by `cfmd`). Config is
persisted in **mtd7 (CFM)** and mirrored in mtd8/mtd9 as ASCII `key=value`.

## `cfm` CLI

```
cfm Set <Name> <Value>
cfm UnSet <Name>
cfm Get <Name>            # Name supports regexp: ^.*  ^lan.*  .*enable$
cfm Post Msg <Name>
cfm show <stdout|fileName>
cfm Restore
cfm Upload
cfm mac <value>           # prints/sets base MAC
cfm w <file> <mtdname>
cfm apmib_set <Name> <Value>
cfm apmib_unset <Name>
cfm apmib_get <Name>
cfm apmib_show
cfm apmib_default
```

Examples:
```sh
cfm Get ".*mac.*"
cfm Get ".*wisp.*"
cfm Set wlan1_mac 02:00:00:00:00:B8
cfm show /tmp/cfg.txt
```

## Keys observed (relevant subset)

### MACs
```
lan_mac=02:00:00:00:00:10
wlan0_mac=02:00:00:00:00:14
wlan1_mac=02:00:00:00:00:18          # AP wlan1 + STA wlan1-vxd (+3)
wan1.macaddr=0A:B9:AE:DD:99:AA      # ethernet WAN
wan1.mac.clone.en=0
wan1.mac.clone.type=2
wlan1.x_extend_mac=00:11:22:33:44:55  # remembered upstream BSSID
```

### WISP (station)
```
sys.workmode=wisp
wlan1_workmode=wisp
wl.wisp.ifname=wlan1-vxd
wl.wisp.access_mode=dhcp
wl.wisp.mtu=1500
wl.wisp.pppoe_mtu=1480
wl.wisp.dns1=192.168.0.14
wl.wisp.dns2=9.9.9.9
wl.wisp.gateway=
wl.wisp.mask=
wl.wisp.ip=                 # absent from the live dump/default.cfg; schema marks it unsupported
wisp.ipv6.enable.flag=1
sys.vlan_wisp_config=1 1 1 1
```

### WISP upstream (x_extend)
```
wlan1.x_extend_enable=1
wlan1.x_extend_ssid=<upstream SSID>
wlan1.x_extend_ssid_encode=other
wlan1.x_extend_security=wpapsk
wlan1.x_extend_wpapsk_key=<PSK>
wlan1.x_extend_wpapsk_type=psk+psk2
wlan1.x_extend_wpapsk_crypto=aes
wlan1.x_extend_wps_enable=1
wlan1.x_extend_mac=<upstream BSSID>
```

### APs
```
wlan1.0_bss_wpapsk_key=<5 GHz PSK>
wlan1.0_bss_ssid_encode=utf-8
wlan0.* (2.4 GHz AP `<2.4 GHz SSID>`)
```

### DHCP / LAN
```
dhcps.start=192.168.0.1
dhcps.gst.1.start=192.168.10.100
```

## Apply behaviour

- `cfm Set` updates the in-RAM config and **persists to mtd7** immediately
  (verified: the new `wlan1_mac` appears in `/dev/mtdblock7`).
- It does **not** apply to the live interfaces; the WiFi is (re)created from
  config at **boot** (rcS → driver → hostapd/wpa_supplicant).
- `cfm post netctrl 2?op=13,wan_id=5` = WISP down; `op=12` = WISP up;
  `op=20` = DNS change (from `/etc/dhcpc-wan-up0.sh`).
- `cfm mac` with no arg prints the base MAC.

## Notes

- `cfm Get` accepts a regexp, so `cfm Get ".*"` dumps everything (can be large).
- There is **no** config-driven startup/command hook (rcS has no `cfm` eval).
- No separate STA-MAC key exists — the STA MAC is derived (`wlan1_mac + 3`).
