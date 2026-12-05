# 07 — Flash, backup & recovery

> ⚠️ Writing flash can brick the device. Always have the full backup and a
> recovery path first.

## Backup (full flash)

Read every MTD from the device and keep it:

```sh
# on the device (root; this busybox has no dd applet)
# /tmp is only 3 MB; use /data (RAM), then pull the files off promptly.
mkdir -p /data/backup
for i in 0 1 2 3 4 5 6 7 8 9; do
  cat /dev/mtd$i > /data/backup/mtd$i.bin 2>/dev/null
done
# pull one at a time with the router's tftp client (wget is HTTP-only and
# cannot upload); point the laptop at a local TFTP server:
# tftp -p -l /data/backup/mtdN.bin -r mtdN.bin <laptop-ip>
```

Alternatively, use the dashboard's read-only `GET /api/backup/mtd/<0-9>`
(8 MiB cap, streams to the browser) for mtd0–3, 7–9; mtd4 is ~7.7 MB and takes
roughly two minutes. `/data` is tmpfs, so a reboot or power loss loses these
copies.

Reference backup set (from this device):
```
mtd0 32768    mtd1 421888   mtd2 4096     mtd3 65536
mtd4 7667712  mtd5 2040033  mtd6 5627679
mtd7 65536    mtd8 65536    mtd9 65536
```
- `mtd4 = mtd5 + mtd6` exactly.
- `mtd5` = uImage kernel (`Linux-4.14.90`, LZMA, load `0x80100000`).
- `mtd6` = squashfs 4.0 xz, 256 KB block.

**Never write mtd0–mtd3** (bootloader/factory). A bad bootloader write needs a
programmer.

## Stock flashing helper

`/bin/flash` (Tenda's own binary):
```
flash read  <mtd> <offset> <len> [-c|-x]
flash write firmware <file>
```

## Recovery without UART

The stock U-Boot is a **pepe2k `u-boot_mod`** with a web recovery server:
1. Power off.
2. Hold **Reset**, power on, keep holding (triggers `preboot=btn_httpd_detect 192.168.4.1`).
3. Set the host NIC to `192.168.4.2/24`, connect a LAN port.
4. Open `http://192.168.4.1` and upload the **official Tenda AC10 v6 firmware**.

The page also offers U-Boot/ART uploads — do **not** use those.

UART fallback: `ttyS0` @ 115200, `tftpboot` + `sf`.

## Rebuilding the stock rootfs (for a persistent mod)

We have `unsquashfs`/`mksquashfs`. To add files to the stock rootfs:

```sh
unsquashfs -d rootfs mtd6.bin
# modify rootfs/ ...
mksquashfs rootfs new_rootfs.squashfs -comp xz -b 262144 -noappend
# repack firmware = mtd5 (kernel, unchanged) + new squashfs
cat mtd5.bin new_rootfs.squashfs > new_firmware.bin
# then flash to mtd4 via `flash write firmware` or the web upgrade
```

### Hard constraint

The firmware partition (`mtd4`, `0x750000`) is **exactly full** (kernel + rootfs).
Adding a multi-MB binary is not possible without **removing** equivalent content
from the rootfs. Options:
- shrink the rootfs (remove unused pages/binaries) to create `rootfs_data`, or
- use a very small (~tens of KB) C web server/app instead of a Go binary.

## Recovery state after a bad flash

If the custom firmware fails to boot, use the U-Boot web recovery (above) to
re-flash the official firmware. Keep the official image on hand.

## Note on OpenWrt

A full OpenWrt port was attempted in a separate tree; it stalls on the host
toolchain (mkimage vs GCC 15/glibc 2.43). Modifying the **stock** squashfs is far
simpler (kernel unchanged) and is the recommended path for a persistent tweak.
