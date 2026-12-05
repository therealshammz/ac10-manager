# 01 — Hardware & firmware

## Device

| Property | Value |
|---|---|
| Model | Tenda **AC10 v6** |
| SoC | Siflower **SF19A28** (`sf19a28-ac28s`) |
| CPU | MIPS interAptiv (multi) V2.8, mips32r1/r2, **little-endian**, BogoMIPS 531.66 |
| RAM | **56 MB** (MemTotal 56440 kB) |
| Flash | **8 MB SPI NOR** (w25q64-class) |
| Kernel | Linux **4.14.90** (`uImage`, LZMA, MIPS) |
| Stock firmware | `ac10v6_V16.03.62.11(1381)_multi` (UI: `V16.03.62.11_multi`) |
| Rootfs | squashfs 4.0, **xz**, block 262144 (256 KB) |

`/proc/cpuinfo`:
```
system type : MIPS sf19a28
machine     : sf19a28-ac28s
cpu model   : MIPS interAptiv (multi) V2.8  FPU V0.0
isa         : mips1 mips2 mips32r1 mips32r2
```

## Flash map (`/proc/mtd`)

| mtd | offset | size | name | notes |
|---|---|---|---|---|
| mtd0 | `0x000000` | `0x008000` | spl-loader | read-only; never write |
| mtd1 | `0x008000` | `0x067000` | u-boot | U-Boot 2016.07; never write |
| mtd2 | `0x06f000` | `0x001000` | u-boot-env | blank (defaults compiled in) |
| mtd3 | `0x070000` | `0x010000` | factory | **base MAC at offset 0** (`02:00:00:00:00:10`), then 0xFF padding |
| mtd4 | `0x080000` | `0x750000` | firmware | kernel+rootfs; **only write target** |
| mtd5 | — | `0x1f20e1` | kernel | uImage, 2,040,033 B |
| mtd6 | — | `0x55df1f` | rootfs | squashfs, 5,627,679 B |
| mtd7 | `0x7d0000` | `0x010000` | CFM | live Tenda config (ASCII key=value) |
| mtd8 | `0x7e0000` | `0x010000` | CFM_BACKUP | config backup |
| mtd9 | `0x7f0000` | `0x010000` | CFG | factory/serial + config (ASCII) |

`mtd4 = mtd5 + mtd6` **exactly** (2,040,033 + 5,627,679 = 7,667,712 = `0x750000`).
The firmware partition is **full** — there is no free tail for a `rootfs_data`
overlay.

## Runtime filesystem

| Mount | Type | Writable? | Survives reboot? |
|---|---|---|---|
| `/` | squashfs | **ro** | yes (read-only) |
| `/var` | ramfs | rw | **no** (RAM) |
| `/data` | tmpfs | rw | **no** (RAM) |
| `/tmp` | tmpfs (3 MB) | rw | **no** (RAM) |
| `/dev` | ramfs | rw | no |

**Consequence:** there is no persistent writable filesystem. Any custom file
(script, binary, webroot) placed in `/data`/`/var` is lost on reboot or power
loss. Only the CFM/CFG config partitions persist, via the `cfm` tool.

## WiFi

Two radios (Siflower `sf16a18_fmac`):

| iface | band | role | MAC |
|---|---|---|---|
| `wlan0` | 2.4 GHz | AP (`<2.4 GHz SSID>`) | `02:00:00:00:00:14` (from `wlan0_mac`) |
| `wlan1` | 5 GHz | AP (`<5 GHz SSID>`) | derived from `wlan1_mac` |
| `wlan1-vxd` | 5 GHz | **WISP station** (STA to upstream) | **`wlan1_mac + 3`** |

The 2.4 GHz AP (`wlan0`) MAC is derived from `lan_mac`/`wlan0_mac`, so it is
**stable across `wlan1_mac` changes** — useful as a control channel.

## Boot modules (rcS, `/etc/init.d/rcS`)

```
insmod /lib/modules/sfax8_factory_read.ko
insmod /lib/modules/sfax8_netlink.ko
insmod /lib/modules/sfhnat.ko        # hardware NAT
insmod /lib/modules/sf_eswitch.ko
insmod /lib/modules/sgmac.ko
insmod /lib/modules/cfg80211.ko
insmod /lib/modules/sf16a18_fmac.ko force_mod_name=sf16a18_lb_fmac ...   # 2.4G
insmod /lib/modules/sf16a18_fmac.ko force_mod_name=sf16a18_hb_fmac ...   # 5G
...
insmod /lib/modules/fastnat.ko
insmod /lib/modules/mac_group.ko
insmod /lib/modules/mac_filter.ko
insmod /lib/modules/url_filter.ko
insmod /lib/modules/dns_cache.ko
insmod /lib/modules/dnsredirect.ko
insmod /lib/modules/ddos_ip_fence.ko
insmod /lib/modules/wifi_led.ko
insmod /lib/modules/fast_l2.ko
```

Key userspace processes: `cfmd` (config daemon), `httpd` (Tenda web UI),
`wpa_supplicant -g /var/run/wpa_supplicant-global` (STA), `hostapd`
(`/var/run/hostapd-wlan1.conf`), `dhcpcd_wisp … wlan1-vxd` (WISP DHCP),
`dnrd-wisp` (DNS), `miniupnpd`, `vsftpd`, `redis`.
