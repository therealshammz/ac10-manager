# 08 — Limitations & hard constraints

These are the walls we hit. They define what is realistically buildable.

## 1. No persistent writable filesystem

- `/` = squashfs **read-only**.
- `/var`, `/data`, `/tmp` = RAM (lost on reboot / power loss).
- Only the CFM/CFG config partitions persist (via `cfm`).

⇒ Any app/script placed on-device is **ephemeral**. A router-side UI/app must be
re-deployed after every reboot, or the firmware must be rebuilt.

## 2. Stock webroot is read-only and hardcoded

- `/bin/httpd` contains `/webroot_ro` (3×); it serves that path directly.
- `/var/webroot → /webroot_ro` symlink exists, but the binary uses the real path.
- ⇒ The stock UI cannot be extended on-device without a firmware rebuild. The
  root manager in this repo is the separate local UI: it does not serve or modify
  the stock webroot.

## 3. No config-driven startup hook

- `rcS` has no `cfm`/`eval`/startup hook; no cron.
- ⇒ Can't persist a boot-time action via config.

## 4. Firmware partition is full

- `mtd4` = kernel + rootfs **exactly** (7,667,712 B).
- ⇒ No room for a persistent app without shrinking the rootfs.

## 5. Driver cannot re-address the STA vif at runtime

- `ifconfig`/`ip link` up after a MAC change → `I/O error`.
- `wpa_cli interface_add` → FAIL.
- `cfm Set` + WISP reinit (`op=13/12`) → MAC not applied.
- AP (`wlan1`) and STA (`wlan1-vxd`) share `wlan1_mac`.
- ⇒ The only reliable WISP-MAC apply is **reboot** (which also changes the 5 GHz
  AP BSSID).

## 6. Go binaries segfault on this kernel

- A Go 1.26 `mipsle` static binary **segfaults** on kernel 4.14 (even with
  `GODEBUG=asyncpreemptoff=1 GOMAXPROCS=1`).
- ⇒ Don't ship a Go web server for on-device use; the laptop-side manager and a
  tiny C binary are the realistic options.

## 7. No busybox httpd / nc / curl

- `busybox --list` has `wget`, `awk`, `sed`, `sh` — but **no** `httpd`, `nc`,
  `socat`, `curl`.
- The router's `wget` is **HTTP-only** (no HTTPS): `wget: not an http or ftp url: https://…`.
- ⇒ On-device web serving needs a custom binary. File transfer can use the
  router's HTTP-only `wget` or its `tftp` client (no `scp`/`nc`/`curl`); the
  dashboard's read-only MTD/config downloads use the root shell instead.

## 8. ISP shaper is the real speed ceiling

- `sfhnat`/`fastnat` HW-NAT loaded, Wi-Fi at max `30 dBm`, load low.
- Local tuning is marginal; the upstream network's shaper/queue is the cap.
- Per-MAC profiles differ, which is why the MAC swap matters.

## 9. Secret hygiene

- The web UI password, 2.4G AP password and WISP PSK are real credentials.
- Kept in `NOTES.local.md` (gitignored). Do not commit or publish them.
