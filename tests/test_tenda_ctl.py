"""Offline tests for tenda_ctl (parsers, validation, schema, client, state).

No router, nmcli or non-loopback network is used.  ``TendaClient`` is
always driven by a fake runner; the only sockets are loopback HTTP servers
created by the tests themselves.
"""

import hashlib
import http.client
import os
import re
import shlex
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

import tenda_ctl as ctl  # noqa: E402


# ---------------------------------------------------------------- captured text

CFM_TRANSCRIPT = """cfm Get ".*"
5_nettype=an+ac
adv.ddns1.pwd=pa ss;word=ok
lan.ip=192.168.0.1
wlan1.x_extend_ssid=STANZA SPECTRA
wlan1.0_bss_maclist1=AA:BB:CC:DD:EE:FF,1
~ #
"""

MEMINFO = """MemTotal:          56440 kB
MemFree:            6776 kB
MemAvailable:      14780 kB
Buffers:              76 kB
Cached:            16384 kB
"""

MTD = """dev:    size   erasesize  name
mtd0: 00008000 00010000 "spl-loader"
mtd7: 00010000 00010000 "CFM"
"""

LEASES = """615699 02:00:00:00:00:95 192.168.0.95 * 01:02:00:00:00:00:95 (null)
629904 02:00:00:00:00:77 192.168.0.77 test-laptop 01:02:00:00:00:00:77 test-laptop
615699 02:00:00:00:00:95 192.168.0.95 * 01:02:00:00:00:00:95 (null)
"""

ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.0.77     0x1         0x2         02:00:00:00:00:77     *        br0
198.51.100.1    0x1         0x2         02:00:00:00:00:01     *        wlan1-vxd
"""

IFCONFIG = """br0       Link encap:Ethernet  HWaddr 02:00:00:00:00:10
          inet addr:192.168.0.1  Bcast:192.168.0.255  Mask:255.255.255.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
          RX packets:841605 errors:0 dropped:0 overruns:0 frame:0
          RX bytes:243203979 (231.9 MiB)  TX bytes:202803240 (193.4 MiB)

wlan1-vxd Link encap:Ethernet  HWaddr 02:00:00:00:00:BB
          inet addr:198.51.100.10  Bcast:198.51.100.255  Mask:255.255.252.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
          RX bytes:2245113704 (2.0 GiB)  TX bytes:1190144802 (1.1 GiB)
"""

IW_DEV = """phy#1
        Interface wlan1-vxd
                ifindex 14
                addr 02:00:00:00:00:bb
                ssid example-upstream
                type managed
                channel 44 (5220 MHz), width: 40 MHz, center1: 5230 MHz
                txpower 0.00 dBm
        Interface wlan1
                addr 02:00:00:00:00:b8
                ssid example-5g
                type AP
                channel 44 (5220 MHz), width: 40 MHz, center1: 5230 MHz
                txpower 17.00 dBm
phy#0
        Interface wlan0
                addr 02:00:00:00:00:14
                ssid example-2g
                type AP
                channel 11 (2462 MHz), width: 20 MHz, center1: 2462 MHz
                txpower 20.00 dBm
"""

STATIONS = """Station 02:00:00:00:00:77 (on wlan0)
        inactive time:  0 ms
        rx bytes:       272479977
        tx bytes:       599887202
        signal:         -30 [-23, -49] dBm
        signal avg:     -30 dBm
        connected time: 2542 seconds
        authorized:     yes
"""

SCAN = """BSS 00:11:22:33:44:55(on wlan1-vxd) -- associated
        freq: 5220
        signal: -58.00 dBm
        SSID: example-upstream
        RSN:     * Version: 1
                 * Group cipher: CCMP
BSS 00:11:22:33:44:55(on wlan1-vxd)
        freq: 2412
        signal: -71.00 dBm
        SSID: open-net
        capability: ESS Privacy ShortSlotTime (0x0411)
"""

PS = """PID   USER     TIME   COMMAND
    1 root       0:01 init
  405 root       9:34 cfmd
17152 root       0:00 dhcpcd_wisp -c /etc/resolv_wisp.conf -m wisp_dhcp wlan1-vxd
"""

LSMOD = """Module                  Size  Used by    Not tainted
fast_l2 4928 0 - Live 0x8262c000
sf16a18_hb_fmac" 359321 0 - Live 0x82f80000
"""

TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3506
   1: 0100A8C0:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3602
   2: 0100007F:2712 0100007F:8C84 01 00000000:00000000 00:00000000 00000000     0        0 39587
"""

WPA = """bssid=00:11:22:33:44:55
freq=5220
ssid=example-upstream
mode=station
pairwise_cipher=CCMP
key_mgmt=WPA2-PSK
wpa_state=COMPLETED
ip_address=198.51.100.10
address=02:00:00:00:00:bb
"""

LOGS = """2000-01-01 00:00:01;1;System start.
2000-01-01 00:00:03;1;2.4G:  enable=1 ssid=example-2g bandwidth=auto channel=auto nettype=bgn power=high
2000-01-01 00:00:26;3;DHCP_OFFER received from  (198.51.100.1)

"""


def _sections(**kwargs):
    return "\n".join(f"@@{name}\n{body}" for name, body in kwargs.items())


class FakeClient:
    def __init__(
        self,
        outputs=None,
        router="192.168.0.1",
        gw="198.51.100.1",
        up=True,
        config=None,
    ):
        self.router = router
        self.gw = gw
        self.up = up
        self.calls = []
        self.outputs = outputs or {}
        self.config = dict(config or {})

    def router_up(self, force=False):
        return self.up

    def dump_config(self, force=False):
        return dict(self.config)

    def run(self, cmd, wait=1.5):
        self.calls.append((cmd, wait))
        if callable(self.outputs):
            return self.outputs(cmd, wait)
        for marker, value in self.outputs.items():
            if marker in cmd:
                return value
        return ""


class CfmDumpTests(unittest.TestCase):
    def test_values_split_once_and_keep_spaces_semicolons(self):
        data = ctl.parse_cfm_dump(CFM_TRANSCRIPT)
        self.assertEqual(data["adv.ddns1.pwd"], "pa ss;word=ok")
        self.assertEqual(data["wlan1.x_extend_ssid"], "STANZA SPECTRA")
        self.assertEqual(data["lan.ip"], "192.168.0.1")
        self.assertNotIn("cfm Get", data)
        self.assertNotIn("~ #", data)

    def test_single_value_and_prompt(self):
        self.assertEqual(
            ctl.parse_cfm_value("cfm Get lan.ip\nlan.ip=10.0.0.1\n~ # ", "lan.ip"),
            "10.0.0.1",
        )
        self.assertEqual(
            ctl.parse_cfm_value(
                "cfm Get wlan1_mac\n02:00:00:00:00:B8\n~ # ", "wlan1_mac"
            ),
            "02:00:00:00:00:B8",
        )
        self.assertIsNone(ctl.parse_cfm_value("", "missing"))

    def test_ansi_is_stripped(self):
        text = "cfm Get x\n\x1b[1;32mlan.ip=1.2.3.4\x1b[0m\n~ # "
        self.assertEqual(ctl.parse_cfm_dump(text)["lan.ip"], "1.2.3.4")

    def test_parse_sections(self):
        raw = _sections(UP="1.0 2.0", LOAD="0.1 0.2 0.3")
        sections = ctl.parse_sections(raw)
        self.assertEqual(sections["UP"].strip(), "1.0 2.0")
        self.assertEqual(sections["LOAD"].strip(), "0.1 0.2 0.3")

    def test_sections_strip_prompts_echoes_and_ansi(self):
        raw = (
            "\x1b[1;32m~ # echo @@UP; cat /proc/uptime\x1b[0m\n"
            "@@UP\n"
            "1234.50 1000.00\n"
            "linux-10acf0f34008 # echo @@HOST; cat /proc/sys/kernel/hostname\n"
            "@@HOST\n"
            "Tenda\n"
            "~ # echo @@VER; cat /etc/fireversion.cfg 2>/dev/null; cat /proc/version\n"
            "@@VER\n"
            "fireversion=ac10v6_V16.03.62.11(1381)_multi\n"
            "~ # \n"
            "# echo @@LOAD\n"
            "@@LOAD\n"
            "0.10 0.20 0.30 1/42 9\n"
        )
        sections = ctl.parse_sections(raw)
        self.assertEqual(sections["UP"].strip(), "1234.50 1000.00")
        self.assertEqual(sections["HOST"].strip(), "Tenda")
        self.assertEqual(sections["LOAD"].strip(), "0.10 0.20 0.30 1/42 9")
        for body in sections.values():
            self.assertNotIn("~ #", body)
            self.assertNotIn("echo @@", body)
            self.assertNotIn("\x1b", body)


class ParserTests(unittest.TestCase):
    def test_mem_load_uptime(self):
        mem = ctl.parse_meminfo(MEMINFO)
        self.assertEqual(mem["memtotal_kb"], 56440)
        self.assertEqual(mem["memavailable_kb"], 14780)
        self.assertEqual(ctl.parse_loadavg("0.10 0.20 0.30 1/42 9"), [0.1, 0.2, 0.3])
        self.assertEqual(ctl.parse_loadavg("nan bad"), [])
        self.assertAlmostEqual(ctl.parse_uptime("1234.50 900.00"), 1234.5)
        self.assertEqual(ctl.parse_uptime(""), 0.0)

    def test_netdev(self):
        text = "Inter-| Receive | Transmit\n wlan1-vxd: 2245113704 3350934 0 1 0 0 0 0 1190144802 1856246 0 0 0 0 0 0\n"
        data = ctl.parse_netdev(text)
        self.assertEqual(data["wlan1-vxd"]["rx_bytes"], 2245113704)
        self.assertEqual(data["wlan1-vxd"]["tx_packets"], 1856246)

    def test_mtd(self):
        entries = ctl.parse_mtd(MTD)
        self.assertEqual(entries[0]["dev"], "mtd0")
        self.assertEqual(entries[0]["size"], 0x8000)
        self.assertEqual(entries[1]["name"], "CFM")

    def test_dhcp_leases_dedupe(self):
        leases = ctl.parse_dhcp_leases(LEASES)
        self.assertEqual(len(leases), 2)
        self.assertEqual(leases[1]["hostname"], "test-laptop")
        self.assertEqual(leases[0]["hostname"], "")
        self.assertEqual(leases[0]["client_id"], "01:02:00:00:00:00:95")

    def test_arp(self):
        rows = ctl.parse_arp(ARP)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["mac"], "02:00:00:00:00:77")
        self.assertFalse(rows[0]["upstream"])
        self.assertEqual(rows[1]["iface"], "wlan1-vxd")
        self.assertTrue(rows[1]["upstream"])

    def test_ifconfig(self):
        data = ctl.parse_ifconfig(IFCONFIG)
        self.assertEqual(data["br0"]["ip"], "192.168.0.1")
        self.assertEqual(data["br0"]["mask"], "255.255.255.0")
        self.assertEqual(data["wlan1-vxd"]["mac"], "02:00:00:00:00:bb")
        self.assertEqual(data["wlan1-vxd"]["tx_bytes"], 1190144802)

    def test_iw_dev(self):
        data = ctl.parse_iw_dev(IW_DEV)
        self.assertEqual(data["wlan0"]["ssid"], "example-2g")
        self.assertEqual(data["wlan0"]["channel"], 11)
        self.assertEqual(data["wlan0"]["width"], "20 MHz")
        self.assertEqual(data["wlan0"]["txpower_dbm"], 20)
        self.assertEqual(data["wlan1-vxd"]["type"], "managed")

    def test_station_dump(self):
        rows = ctl.parse_station_dump(STATIONS)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["signal_dbm"], -30)
        self.assertEqual(rows[0]["connected_s"], 2542)
        self.assertTrue(rows[0]["authorized"])

    def test_iw_scan_security_and_channel(self):
        rows = ctl.parse_iw_scan(SCAN)
        self.assertEqual(rows[0]["ssid"], "example-upstream")
        self.assertEqual(rows[0]["channel"], 44)
        self.assertEqual(rows[0]["security"], "WPA2")
        self.assertEqual(rows[1]["channel"], 1)
        self.assertEqual(rows[1]["security"], "WEP")

    def test_ps_lsmod(self):
        procs = ctl.parse_ps(PS)
        self.assertEqual(procs[0]["pid"], 1)
        self.assertEqual(procs[-1]["cmd"].split()[0], "dhcpcd_wisp")
        self.assertEqual(ctl.parse_lsmod(LSMOD), ["fast_l2", "sf16a18_hb_fmac"])

    def test_busybox_list_and_tool_paths(self):
        applets = ctl.parse_busybox_list(
            "busybox --list\r\n[\r\nwget\r\nhexdump\r\ntftp\r\n"
            "dd\r\nwc\r\nwhich\r\ntail\r\nmd5sum\r\n~ # "
        )
        self.assertIn("wget", applets)
        self.assertIn("hexdump", applets)
        self.assertIn("dd", applets)
        bins = ctl.parse_tool_paths(
            "ls /bin/flash /sbin/iw /sbin/wpa_cli\n"
            "/bin/flash\n/sbin/iw\n/sbin/wpa_cli\n~ # "
        )
        self.assertEqual(bins, {"flash", "iw", "wpa_cli"})

    def test_tcp_listeners(self):
        rows = ctl.parse_tcp_listeners(TCP)
        self.assertEqual(
            rows,
            [
                {"proto": "tcp", "addr": "0.0.0.0", "port": 9000, "state": "LISTEN"},
                {"proto": "tcp", "addr": "192.168.0.1", "port": 80, "state": "LISTEN"},
            ],
        )

    def test_wpa_fireversion_logs(self):
        wpa = ctl.parse_wpa_status(WPA)
        self.assertEqual(wpa["wpa_state"], "COMPLETED")
        self.assertEqual(wpa["ssid"], "example-upstream")
        version = ctl.parse_fireversion(
            "fireversion=ac10v6_V16.03.62.11(1381)_multi\nVersion: 1381\nLinux version 4.14.90 (root@x) #4 SMP\n"
        )
        self.assertEqual(version["firmware"], "ac10v6_V16.03.62.11(1381)_multi")
        self.assertEqual(version["version"], "1381")
        logs = ctl.parse_logs(LOGS)
        self.assertEqual(len(logs), 3)
        self.assertEqual(logs[1]["level"], "1")
        self.assertIn("bandwidth=auto", logs[1]["message"])

    def test_hexdump_with_prompt(self):
        self.assertEqual(ctl.parse_hexdump("00ff10\n~ # "), b"\x00\xff\x10")
        self.assertEqual(ctl.parse_hexdump("00ff~ #"), b"\x00\xff")
        self.assertEqual(ctl.parse_hexdump("~ # \n''\n\"'\"\nzz\n"), b"")
        with self.assertRaises(ctl.ValidationError):
            ctl.parse_hexdump("abc\n")

    def test_hexdump_ignores_echoed_command_with_embedded_cr(self):
        transcript = (
            "dd if=/dev/mtd7 bs=64 skip=0 count=1 2>/dev/null "
            "| hexdump -v -e '1/1 \"%02x\"\r\r\n'\r\n"
            "~ # \r\n"
            "00112233445566778899aabbccddeeff\r\n"
            "~ # "
        )
        self.assertEqual(
            ctl.parse_hexdump(transcript),
            bytes.fromhex("00112233445566778899aabbccddeeff"),
        )

    def test_merge_clients(self):
        dhcp = ctl.parse_dhcp_leases(LEASES)
        arp = ctl.parse_arp(ARP)
        wifi = {"wlan0": ctl.parse_station_dump(STATIONS), "wlan1": []}
        merged = ctl.merge_clients(dhcp, arp, wifi, {"02:00:00:00:00:77": "phone"})
        by_mac = {row["mac"]: row for row in merged}
        station = by_mac["02:00:00:00:00:77"]
        self.assertEqual(station["source"], "wifi")
        self.assertEqual(station["wifi"]["signal_dbm"], -30)
        self.assertEqual(station["hostname"], "test-laptop")
        self.assertEqual(by_mac["02:00:00:00:00:95"]["source"], "dhcp")
        self.assertNotIn("02:00:00:00:00:01", by_mac)  # upstream wlan1-vxd
        self.assertEqual(len(merged), 2)

    def test_merge_clients_preserves_lan_row_for_duplicate_mac(self):
        rows = ctl.parse_arp(
            "IP address       HW type Flags HW address Mask Device\n"
            "192.168.0.77     0x1 0x2 aa:bb:cc:dd:ee:ff * br0\n"
            "192.168.164.77   0x1 0x2 aa:bb:cc:dd:ee:ff * wlan1-vxd\n"
        )
        self.assertEqual(len(rows), 2)
        merged = ctl.merge_clients([], rows, {})
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["ip"], "192.168.0.77")
        self.assertEqual(merged[0]["source"], "arp")


class ValidationTests(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(ctl.validate_key("adv.ddns1.pwd"), "adv.ddns1.pwd")
        for bad in ("", "a b", "a/b", "a;b", "x" * 200):
            with self.subTest(bad=bad):
                with self.assertRaises(ctl.ValidationError):
                    ctl.validate_key(bad)

    def test_mac_ip_netmask_port(self):
        self.assertEqual(ctl.validate_mac("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(ctl.validate_mac("", allow_empty=True), "")
        self.assertTrue(ctl.valid_ipv4("192.168.0.1"))
        self.assertFalse(ctl.valid_ipv4("192.168.0.256"))
        self.assertTrue(ctl.valid_netmask("255.255.252.0"))
        self.assertFalse(ctl.valid_netmask("255.0.255.0"))
        self.assertEqual(ctl.validate_port("80"), "80")
        for bad in ("0", "65536", "abc"):
            with self.assertRaises(ctl.ValidationError):
                ctl.validate_port(bad)

    def test_ssid_psk_wep(self):
        self.assertEqual(len(ctl.validate_ssid("é" * 16)), 16)
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_ssid("é" * 17)
        self.assertEqual(ctl.validate_psk("12345678"), "12345678")
        self.assertEqual(ctl.validate_psk("a" * 64), "a" * 64)
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_psk("short")
        self.assertEqual(ctl.validate_wep("abcde"), "abcde")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_wep("abcd")

    def test_hostname_channel_station(self):
        self.assertEqual(ctl.validate_hostname("Tenda"), "Tenda")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_hostname("bad host")
        self.assertEqual(ctl.validate_channel("0", 0), "0")
        self.assertEqual(ctl.validate_channel("6", 0), "6")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_channel("14", 0)
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_channel("37", 1)
        self.assertEqual(ctl.validate_sta_mac("02:00:00:00:00:bb"), "02:00:00:00:00:bb")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_sta_mac("00:00:00:00:00:02")

    def test_control_characters_rejected(self):
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_raw_value("a\nb")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("wlan1.x_extend_ssid", "a\x00b")

    def test_schema_validation(self):
        sections = ctl.feature_sections(
            {"wlan1.x_extend_ssid": "UP", "wlan1.x_extend_wpapsk_key": "12345678"}
        )
        mapping = ctl.feature_field_map(sections)
        field = mapping["wlan1.x_extend_ssid"][1]
        self.assertEqual(
            ctl.validate_config_value("wlan1.x_extend_ssid", "New net", field),
            "New net",
        )
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value(
                "wlan1.x_extend_wpapsk_key",
                "short",
                mapping["wlan1.x_extend_wpapsk_key"][1],
            )
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("wlan1.x_extend_mac", "not-a-mac")

    def test_time_schedule_values(self):
        self.assertEqual(
            ctl.validate_config_value("sys.schedulereboot.end_time", "05:30"), "05:30"
        )
        self.assertEqual(
            ctl.validate_config_value("sys.sched.led.time", "00:00-07:00"),
            "00:00-07:00",
        )
        self.assertEqual(
            ctl.validate_config_value("sys.sched.wifi.repeats", "1,1,1,1,1,0,0"),
            "1,1,1,1,1,0,0",
        )
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("sys.schedulereboot.end_time", "25:00")
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("sys.sched.wifi.repeats", "1,1,1")

    def test_admin_password(self):
        self.assertEqual(
            ctl.validate_config_value("sys.admin_password", "hunter2hunter2"),
            "hunter2hunter2",
        )
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("sys.admin_password", "short")


class ListSerializerTests(unittest.TestCase):
    def test_virtual_servers_roundtrip(self):
        items = [
            {"ip": "192.168.0.10", "in_port": 80, "out_port": 8080, "protocol": 0},
            {"ip": "192.168.0.11", "in_port": 443, "out_port": 8443, "protocol": 1},
        ]
        pairs = ctl.serialize_virtual_servers(items, old_count=3)
        self.assertEqual(pairs["adv.virtualser.listnum"], "2")
        self.assertEqual(pairs["adv.virtualser.list3"], "")
        parsed = ctl.parse_virtual_servers(pairs)
        self.assertEqual(parsed, items)

    def test_virtual_servers_reject_bad(self):
        with self.assertRaises(ctl.ValidationError):
            ctl.serialize_virtual_servers(
                [{"ip": "bad", "in_port": 1, "out_port": 2, "protocol": 0}]
            )
        with self.assertRaises(ctl.ValidationError):
            ctl.serialize_virtual_servers(
                [{"ip": "192.168.0.2", "in_port": 1, "out_port": 2, "protocol": 9}]
            )

    def test_static_routes_roundtrip(self):
        items = [
            {
                "network": "10.0.0.0",
                "mask": "255.255.255.0",
                "gateway": "192.168.0.2",
                "iface": "br0",
            }
        ]
        pairs = ctl.serialize_static_routes(items)
        self.assertEqual(ctl.parse_static_routes(pairs), items)

    def test_dhcp_static_roundtrip_and_bool_string(self):
        items = [
            {"ip": "192.168.0.14", "mac": "00:4e:01:9f:97:9d", "enabled": "0"},
            {"ip": "192.168.0.15", "mac": "00:4e:01:9f:97:9e", "enabled": True},
        ]
        pairs = ctl.serialize_dhcp_static(items)
        self.assertEqual(pairs["dhcps.Staticip1"], "192.168.0.14;00:4e:01:9f:97:9d;0")
        parsed = ctl.parse_dhcp_static(pairs)
        self.assertFalse(parsed[0]["enabled"])
        self.assertTrue(parsed[1]["enabled"])

    def test_ipbind_roundtrip(self):
        items = [{"name": "desk pc", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.0.10"}]
        pairs = ctl.serialize_ipbind(items, enabled=True, mode=1, old_count=2)
        self.assertEqual(pairs["security.ipbindenable"], "1")
        parsed = ctl.parse_ipbind(pairs)
        self.assertTrue(parsed["enabled"])
        self.assertEqual(parsed["mode"], 1)
        self.assertEqual(parsed["items"], items)

    def test_ipbind_rejects_newline_name(self):
        with self.assertRaises(ctl.ValidationError):
            ctl.serialize_ipbind(
                [{"name": "a\rb", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.0.10"}]
            )

    def test_count_keys_are_written_last(self):
        virtual = ctl.serialize_virtual_servers(
            [{"ip": "192.168.0.10", "in_port": 80, "out_port": 8080, "protocol": 0}]
        )
        self.assertEqual(list(virtual)[-1], "adv.virtualser.listnum")
        routes = ctl.serialize_static_routes(
            [
                {
                    "network": "10.0.0.0",
                    "mask": "255.255.255.0",
                    "gateway": "192.168.0.2",
                    "iface": "br0",
                }
            ]
        )
        self.assertEqual(list(routes)[-1], "adv.staticroute.listnum")
        leases = ctl.serialize_dhcp_static(
            [{"ip": "192.168.0.14", "mac": "00:4e:01:9f:97:9d", "enabled": True}]
        )
        self.assertEqual(list(leases)[-1], "dhcps.Staticnum")
        macs = ctl.serialize_mac_filter(
            [{"mac": "aa:bb:cc:dd:ee:ff", "enabled": True}], iface="wlan0"
        )
        keys = list(macs)
        self.assertLess(
            keys.index("wlan0.0_bss_maclist1"), keys.index("wlan0.0_bss_maclist_num")
        )
        self.assertLess(
            keys.index("wlan0.0_bss_maclist_num"), keys.index("wlan0.0_bss_macnum")
        )
        self.assertEqual(keys[-1], "wlan0.0_bss_macmode")

    def test_mac_filter_roundtrip(self):
        items = [
            {"mac": "AA:BB:CC:DD:EE:FF", "enabled": True},
            {"mac": "00:11:22:33:44:55", "enabled": "0"},
        ]
        pairs = ctl.serialize_mac_filter(items, mode="deny", iface="wlan0", old_count=4)
        self.assertEqual(pairs["wlan0.0_bss_macmode"], "deny")
        self.assertEqual(pairs["wlan0.0_bss_maclist1"], "aa:bb:cc:dd:ee:ff,1")
        self.assertEqual(pairs["wlan0.0_bss_maclist2"], "00:11:22:33:44:55,0")
        parsed = ctl.parse_mac_filter(pairs, "wlan0")
        self.assertEqual(parsed["mode"], "deny")
        self.assertEqual(parsed["items"][0]["enabled"], True)
        self.assertEqual(parsed["items"][1]["enabled"], False)

    def test_list_limits(self):
        too_many = [{"mac": "aa:bb:cc:dd:ee:ff"}] * (ctl.MAX_MAC_FILTER + 1)
        with self.assertRaises(ctl.ValidationError):
            ctl.serialize_mac_filter(too_many)


class ClientTests(unittest.TestCase):
    def _store_client(self, fail=None):
        store = {"lan.ip": "192.168.0.1"}
        calls = []

        def runner(cmd, wait=1.5):
            calls.append(cmd)
            parts = shlex.split(cmd)
            if parts[:2] == ["cfm", "Set"]:
                store[parts[2]] = parts[3]
                return ""
            if parts[:2] == ["cfm", "Get"]:
                key = parts[2]
                value = store.get(key, "")
                if fail and key == fail:
                    value = "mismatch"
                return f"{key}={value}\n~ # "
            if cmd.strip().startswith("cfm Get"):
                return "\n".join(f"{k}={v}" for k, v in store.items()) + "\n~ # "
            if cmd.startswith("ps | grep"):
                return "dnrd-wisp\n" if "dnrd-wisp" in cmd else "dhcpcd_wisp\n"
            if "wpa_cli" in cmd and "status" in cmd:
                return "wpa_state=COMPLETED\n"
            return ""

        return ctl.TendaClient(runner=runner, probe=lambda: True), store, calls

    def test_set_quotes_values_and_reads_back(self):
        client, store, calls = self._store_client()
        result = client.set("adv.ddns1.pwd", "pa ss;word=ok")
        self.assertTrue(result["ok"])
        self.assertEqual(store["adv.ddns1.pwd"], "pa ss;word=ok")
        self.assertTrue(any(cmd.startswith("cfm Set") for cmd in calls))

    def test_set_mismatch_reports_error(self):
        client, _store, _calls = self._store_client(fail="lan.ip")
        result = client.set("lan.ip", "10.0.0.1")
        self.assertFalse(result["ok"])
        self.assertIn("mismatch", result["error"])

    def test_bulk_stops_after_failure(self):
        store = {"a.one": "1", "a.two": "2", "a.three": "3"}
        calls = []

        def runner(cmd, wait=1.5):
            calls.append(cmd)
            parts = shlex.split(cmd)
            if parts[:2] == ["cfm", "Set"]:
                store[parts[2]] = parts[3]
                return ""
            if parts[:2] == ["cfm", "Get"]:
                key = parts[2]
                value = "bad" if key == "a.two" else store.get(key, "")
                return f"{key}={value}\n~ # "
            return ""

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        results = client.bulk_set([("a.one", "10"), ("a.two", "20"), ("a.three", "30")])
        self.assertEqual([row["key"] for row in results], ["a.one", "a.two"])
        self.assertTrue(results[0]["ok"])
        self.assertFalse(results[1]["ok"])
        self.assertEqual(store["a.three"], "3")  # never written

    def test_dump_cache(self):
        calls = []

        def runner(cmd, wait=1.5):
            calls.append(cmd)
            return "lan.ip=192.168.0.1\n~ # "

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        self.assertEqual(client.dump_config()["lan.ip"], "192.168.0.1")
        client.dump_config()
        self.assertEqual(len(calls), 1)
        client.dump_config(force=True)
        self.assertEqual(len(calls), 2)

    def test_wisp_iface_is_discovered_not_hardcoded(self):
        def runner(cmd, wait=1.5):
            if cmd.startswith('cfm Get ".*"'):
                return "wl.wisp.ifname=wisp9\n"
            if cmd.startswith("iw dev"):
                return "Interface wisp9\n\ttype managed\n"
            return ""

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        self.assertEqual(client.wisp_iface(), "wisp9")
        self.assertEqual(
            client.wpa_control_path("wisp9"), "/var/run/wpa_supplicant-wisp9"
        )

        def no_name(cmd, wait=1.5):
            if cmd.startswith("iw dev"):
                return "Interface sta7\n\ttype managed\n"
            return ""

        fallback = ctl.TendaClient(runner=no_name, probe=lambda: True)
        self.assertEqual(fallback.wisp_iface(), "sta7")

    def test_apply_wisp_and_reconnect(self):
        calls = []

        def runner(cmd, wait=1.5):
            calls.append(cmd)
            if "status" in cmd:
                return "wpa_state=COMPLETED\nbssid=00:11:22:33:44:55\n"
            return ""

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        with (
            mock.patch.object(ctl.time, "sleep", return_value=None),
            mock.patch.object(client, "wisp_iface", return_value="wisp9"),
        ):
            result = client.apply_wisp()
            self.assertTrue(result["ok"])
            self.assertTrue(result["linked"])
            self.assertNotIn("gateway_reachable", result)
            self.assertTrue(client.reconnect_wisp()["ok"])
        self.assertTrue(any("op=13" in cmd for cmd in calls))
        self.assertTrue(any("op=12" in cmd for cmd in calls))
        self.assertTrue(any("-i wisp9 status" in cmd for cmd in calls))

    def test_service_allowlist(self):
        client, _store, _calls = self._store_client()
        with self.assertRaises(ctl.ValidationError):
            client.restart_service("hostapd")
        result = client.restart_service("dnrd-wisp")
        self.assertTrue(result["ok"])
        self.assertIn("-a 192.168.0.1", result["command"])
        with mock.patch.object(client, "wisp_iface", return_value="wisp9"):
            dhcp = client.restart_service("dhcpcd_wisp")
        self.assertIn("wisp9", dhcp["command"])
        self.assertIn("-x /etc/dhcpc-wan-up0.sh", dhcp["command"])

    def test_standalone_client_wraps_ate(self):
        class FakeShell:
            def __init__(self):
                self.commands = []

            def run(self, cmd, wait=1.5):
                self.commands.append(cmd)
                return "ok"

            def close(self):
                pass

        class FakeAte:
            def __init__(self, host):
                self.host = host
                self.shells = 0
                self.killed = 0

            def start(self):
                return "mfg"

            def shell(self):
                self.shells += 1
                return FakeShell()

            def kill_shells(self):
                self.killed += 1

        with mock.patch.object(ctl, "AteClient", FakeAte):
            client = ctl.TendaClient(router="192.0.2.1")
            self.assertEqual(client.run("echo ok"), "ok")
            client.close()
        self.assertEqual(client._ate.shells, 1)
        self.assertGreaterEqual(client._ate.killed, 1)

    def test_cfm_facade_delegates(self):
        calls = []

        class Fake:
            def dump_config(self, force=False):
                calls.append(("dump", force))
                return {"lan.ip": "192.168.0.1"}

            def get(self, key):
                calls.append(("get", key))
                return "192.168.0.1"

            def set(self, key, value):
                calls.append(("set", key, value))
                return {"key": key, "ok": True, "value": value, "error": ""}

            def bulk_set(self, pairs):
                calls.append(("bulk", tuple(pairs)))
                return []

            def invalidate(self):
                calls.append(("invalidate",))

        facade = ctl.CfmClient(Fake())
        self.assertEqual(facade.dump_config()["lan.ip"], "192.168.0.1")
        self.assertEqual(facade.get("lan.ip"), "192.168.0.1")
        self.assertTrue(facade.set("lan.ip", "192.168.0.1")["ok"])
        self.assertEqual(facade.bulk_set([("a", "b")]), [])
        facade.invalidate()
        self.assertEqual(
            calls,
            [
                ("dump", False),
                ("get", "lan.ip"),
                ("set", "lan.ip", "192.168.0.1"),
                ("bulk", (("a", "b"),)),
                ("invalidate",),
            ],
        )

    def test_ipbind_write_rows_before_listnum_and_roundtrip(self):
        client, store, calls = self._store_client()
        items = [
            {"name": "desk pc", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.0.10"},
            {"name": "phone", "mac": "00:11:22:33:44:55", "ip": "192.168.0.11"},
        ]
        result = client.write_ipbind(items, enabled=True, mode=1, old_count=0)
        self.assertTrue(result["ok"])
        self.assertTrue(result["listnum_written"])
        self.assertEqual(store["security.ipbind.listnum"], "2")
        self.assertEqual(ctl.parse_ipbind(store)["items"], items)
        set_keys = [shlex.split(cmd)[2] for cmd in calls if cmd.startswith("cfm Set")]
        self.assertLess(
            set_keys.index("security.ipbind.list1"),
            set_keys.index("security.ipbind.list2"),
        )
        self.assertLess(
            set_keys.index("security.ipbind.list2"),
            set_keys.index("security.ipbind.listnum"),
        )
        self.assertLess(
            set_keys.index("security.ipbind.listnum"),
            set_keys.index("security.ipbindenable"),
        )
        self.assertLess(
            set_keys.index("security.ipbindenable"),
            set_keys.index("security.ipbindmode"),
        )

    def test_ipbind_row_failure_does_not_advance_listnum(self):
        client, store, calls = self._store_client(fail="security.ipbind.list2")
        store["security.ipbindenable"] = "1"
        store["security.ipbindmode"] = "1"
        items = [
            {"name": "one", "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.0.10"},
            {"name": "two", "mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.0.11"},
            {"name": "three", "mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.0.12"},
        ]
        result = client.write_ipbind(items, enabled=False, mode=0, old_count=0)
        self.assertFalse(result["ok"])
        self.assertFalse(result["listnum_written"])
        self.assertIn("listnum was not updated", result["message"])
        set_keys = [shlex.split(cmd)[2] for cmd in calls if cmd.startswith("cfm Set")]
        self.assertIn("security.ipbind.list1", set_keys)
        self.assertNotIn("security.ipbind.listnum", set_keys)
        self.assertNotIn("security.ipbindenable", set_keys)
        self.assertNotIn("security.ipbindmode", set_keys)
        self.assertEqual(store.get("security.ipbind.listnum", ""), "")
        self.assertEqual(store["security.ipbindenable"], "1")
        self.assertEqual(store["security.ipbindmode"], "1")

    def test_ipbind_listnum_failure_reports_partial_and_disables(self):
        client, store, _calls = self._store_client(fail="security.ipbind.listnum")
        store["security.ipbindenable"] = "1"
        items = [{"name": "one", "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.0.10"}]
        result = client.write_ipbind(items, enabled=True, mode=0, old_count=0)
        self.assertFalse(result["ok"])
        self.assertIn("listnum failed", result["message"])
        self.assertIn("binding disabled", result["message"])
        self.assertIn("security.ipbind.list1", result["committed"])
        self.assertEqual(store["security.ipbindenable"], "0")

    def test_ipbind_raw_readback_normalizes_crlf(self):
        def runner(cmd, wait=1.5):
            if cmd.startswith("cfm Set"):
                return ""
            return (
                "security.ipbind.list1=desk\r\nAA:BB:CC:DD:EE:FF\r\n192.168.0.10\n~ # "
            )

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        result = client.set_raw(
            "security.ipbind.list1",
            "desk\rAA:BB:CC:DD:EE:FF\r192.168.0.10\n",
            allow_controls=True,
        )
        self.assertTrue(result["ok"])

    def test_generic_set_still_rejects_controls(self):
        client, _store, _calls = self._store_client()
        with self.assertRaises(ctl.ValidationError):
            client.set("lan.ip", "a\rb")
        with self.assertRaises(ctl.ValidationError):
            client.set_raw("lan.ip", "a\rb", allow_controls=True)

    def test_mac_filter_row_failure_does_not_write_mode(self):
        client, store, calls = self._store_client(fail="wlan0.0_bss_maclist2")
        store["wlan0.0_bss_macmode"] = "disabled"
        pairs = ctl.serialize_mac_filter(
            [
                {"mac": "aa:bb:cc:dd:ee:01", "enabled": True},
                {"mac": "aa:bb:cc:dd:ee:02", "enabled": True},
            ],
            mode="deny",
            iface="wlan0",
        )
        self.assertEqual(list(pairs)[-1], "wlan0.0_bss_macmode")
        results = client.bulk_set(pairs)
        self.assertFalse(results[-1]["ok"])
        set_keys = [shlex.split(cmd)[2] for cmd in calls if cmd.startswith("cfm Set")]
        self.assertIn("wlan0.0_bss_maclist1", set_keys)
        self.assertNotIn("wlan0.0_bss_maclist_num", set_keys)
        self.assertNotIn("wlan0.0_bss_macmode", set_keys)
        self.assertEqual(store["wlan0.0_bss_macmode"], "disabled")

    def test_ipbind_dry_run_validates_before_any_write(self):
        client, _store, calls = self._store_client()
        with self.assertRaises(ctl.ValidationError):
            client.write_ipbind(
                [
                    {"name": "ok", "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.0.10"},
                    {"name": "bad", "mac": "not-a-mac", "ip": "192.168.0.11"},
                ],
                enabled=False,
                mode=0,
                old_count=0,
            )
        self.assertFalse(
            any(cmd.startswith("cfm Set") for cmd in calls),
            "validation must complete before any cfm write",
        )

    def test_set_raw_rejects_del_and_other_controls(self):
        client, _store, _calls = self._store_client()
        for value in ("a\x7fb", "a\tb", "a\x00b", "a\x85b"):
            with self.subTest(value=value):
                with self.assertRaises(ctl.ValidationError):
                    client.set_raw("security.ipbind.list1", value, allow_controls=True)

    def test_ipbind_parse_respects_listnum(self):
        config = {
            "security.ipbind.listnum": "1",
            "security.ipbind.list1": "one\raa:bb:cc:dd:ee:01\r192.168.0.10\n",
            "security.ipbind.list2": "stale\raa:bb:cc:dd:ee:02\r192.168.0.11\n",
        }
        parsed = ctl.parse_ipbind(config)
        self.assertEqual(len(parsed["items"]), 1)
        self.assertEqual(parsed["items"][0]["name"], "one")

    def test_dump_config_race_does_not_cache_stale_snapshot(self):
        holder = {}

        def runner(cmd, wait=1.5):
            if cmd.startswith('cfm Get ".*"'):
                holder["client"].invalidate()
                return "lan.ip=192.168.0.1\n~ # "
            return ""

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        holder["client"] = client
        self.assertEqual(client.dump_config()["lan.ip"], "192.168.0.1")
        self.assertIsNone(client._dump)

    def test_dump_config_does_not_cache_empty(self):
        calls = []

        def runner(cmd, wait=1.5):
            calls.append(cmd)
            if len(calls) == 1:
                return "~ # \n"
            return "lan.ip=192.168.0.1\n~ # "

        client = ctl.TendaClient(runner=runner, probe=lambda: True)
        self.assertEqual(client.dump_config(), {})
        self.assertEqual(client.dump_config()["lan.ip"], "192.168.0.1")
        self.assertEqual(len(calls), 2)

    def test_router_probe_cached(self):
        hits = []

        def probe():
            hits.append(1)
            return False

        client = ctl.TendaClient(runner=lambda cmd, wait=1.5: "", probe=probe)
        self.assertFalse(client.router_up())
        self.assertFalse(client.router_up())
        self.assertEqual(len(hits), 1)


class StateTests(unittest.TestCase):
    def _status_client(self, up=True):
        body = _sections(
            UP="1234.50 1000.00",
            LOAD="0.10 0.20 0.30 1/42 123",
            MEM=MEMINFO,
            HOST="Tenda",
            VER=(
                "fireversion=ac10v6_V16.03.62.11(1381)_multi\n"
                "Linux version 4.14.90 (root@x) #4 SMP\n"
            ),
            IF=IFCONFIG,
            IW=IW_DEV,
            ST0=STATIONS,
            ST1="",
            LINK="Not connected.\n",
            WPA=WPA,
            NETDEV="wlan1-vxd: 2245113704 3350934 0 1 0 0 0 0 1190144802 1856246 0 0 0 0 0 0\n",
            ROUTE="default via 198.51.100.1 dev wlan1-vxd\n",
            LEASES=LEASES,
            ARP=ARP,
            CFG=(
                "sys.workmode=wisp\n"
                "wlan1_mac=02:00:00:00:00:B8\n"
                "lan.ip=192.168.0.1\n"
                "lan.mask=255.255.255.0\n"
                "wl.wisp.ifname=wlan1-vxd\n"
                "wlan0.0_bss_security=wpapsk\n"
                "wlan1.0_bss_security=wpapsk\n"
                "wlan0.0_bss_wpapsk_type=psk2\n"
                "wlan1.0_bss_wpapsk_type=psk2\n"
                "wlan1.x_extend_security=wpapsk\n"
                "wlan1.x_extend_wpapsk_type=psk+psk2\n"
            ),
        )
        config = {
            "sys.hostname": "Tenda",
            "sys.workmode": "wisp",
            "wlan0_enable": "1",
            "wlan1_enable": "1",
            "wlan1_mac": "02:00:00:00:00:B8",
            "lan.ip": "192.168.0.1",
            "lan.mask": "255.255.255.0",
            "wl.wisp.ifname": "wlan1-vxd",
            "wlan0.0_bss_security": "wpapsk",
            "wlan1.0_bss_security": "wpapsk",
            "wlan0.0_bss_wpapsk_type": "psk2",
            "wlan1.0_bss_wpapsk_type": "psk2",
            "wlan1.x_extend_security": "wpapsk",
            "wlan1.x_extend_wpapsk_type": "psk+psk2",
            "wlan1.x_extend_ssid": "example-upstream",
        }
        return FakeClient(
            outputs={cmd: body for cmd in ("echo @@UP",)}, up=up, config=config
        )

    def test_offline_status_shape(self):
        client = FakeClient(up=False)
        data = ctl.collect_status(client)
        self.assertFalse(data["router_reachable"])
        self.assertFalse(data["ate_ok"])
        self.assertEqual(data["load"], [])
        self.assertEqual(data["mem"], {})
        self.assertFalse(data["wisp"]["link"])
        self.assertEqual(data["macs"]["sta"], "")

    def test_status_collection(self):
        data = ctl.collect_status(self._status_client())
        self.assertTrue(data["router_reachable"])
        self.assertTrue(data["ate_ok"])
        self.assertEqual(data["hostname"], "Tenda")
        self.assertEqual(data["firmware"], "ac10v6_V16.03.62.11(1381)_multi")
        self.assertEqual(data["kernel"], "Linux 4.14.90")
        self.assertEqual(data["mem"]["available_kb"], 14780)
        self.assertEqual(data["lan"]["ip"], "192.168.0.1")
        self.assertEqual(data["wan"]["gateway"], "198.51.100.1")
        self.assertEqual(data["wan"]["mode"], "wisp")
        self.assertEqual(data["wisp"]["ssid"], "example-upstream")
        self.assertEqual(data["wisp"]["security"], "WPA2-PSK")
        self.assertIsNone(data["wisp"]["signal_dbm"])
        self.assertIn("driver does not expose", data["wisp"]["signal_note"])
        self.assertEqual(data["aps"]["wlan0"]["security"], "WPA2-PSK")
        self.assertEqual(data["aps"]["wlan1"]["security"], "WPA2-PSK")
        self.assertEqual(data["macs"]["cfg"], "02:00:00:00:00:B8")
        self.assertEqual(data["rx_bytes"], 2245113704)
        self.assertEqual(data["clients"], 2)

    def test_status_with_prompt_noise_does_not_leak(self):
        noisy = (
            "\x1b[1;32m~ # echo @@UP; cat /proc/uptime\x1b[0m\n"
            "@@UP\n"
            "1234.50 1000.00\n"
            "linux-10acf0f34008 # echo @@HOST; cat /proc/sys/kernel/hostname\n"
            "@@HOST\n"
            "linux-10acf0f34008\n"
            "~ # echo @@VER; cat /etc/fireversion.cfg 2>/dev/null; cat /proc/version\n"
            "@@VER\n"
            "fireversion=ac10v6_V16.03.62.11(1381)_multi\n"
            "Linux version 4.14.90 (root@x) #4 SMP\n"
            "~ # echo @@WPA; wpa_cli -p /var/run/wpa_supplicant-wlan1-vxd -i wlan1-vxd status\n"
            "@@WPA\n" + WPA + "~ # echo @@DONE\n"
        )
        config = {
            "sys.hostname": "Tenda",
            "sys.workmode": "wisp",
            "wlan0_enable": "1",
            "wlan1_enable": "1",
            "wlan1_mac": "02:00:00:00:00:B8",
            "wlan0.0_bss_security": "wpapsk",
            "wlan1.0_bss_security": "wpapsk",
            "wlan0.0_bss_wpapsk_type": "psk2",
            "wlan1.0_bss_wpapsk_type": "psk+psk2",
            "wlan1.x_extend_security": "wpapsk",
            "wlan1.x_extend_wpapsk_type": "psk+psk2",
        }
        data = ctl.collect_status(
            FakeClient(outputs={"echo @@UP": noisy}, config=config)
        )
        self.assertEqual(data["hostname"], "Tenda")
        self.assertEqual(data["wan"]["mode"], "wisp")
        self.assertEqual(data["macs"]["cfg"], "02:00:00:00:00:B8")
        self.assertEqual(data["wisp"]["security"], "WPA2-PSK")
        self.assertEqual(data["aps"]["wlan0"]["security"], "WPA2-PSK")
        self.assertEqual(data["aps"]["wlan1"]["security"], "WPA/WPA2-PSK")
        self.assertIsNone(data["wisp"]["signal_dbm"])

        def walk(value):
            if isinstance(value, str):
                self.assertNotIn("~ #", value)
                self.assertNotIn("echo @@", value)
            elif isinstance(value, dict):
                for item in value.values():
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)

        walk(data)

    def test_status_clients_use_lan_merged_scope(self):
        arp = (
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.0.77 0x1 0x2 02:00:00:00:00:77 * br0\n"
            "192.168.0.88 0x1 0x2 02:11:22:33:44:55 * br0\n"
            "192.168.164.77 0x1 0x2 02:00:00:00:00:01 * wlan1-vxd\n"
        )
        body = _sections(
            UP="10.0 10.0",
            LOAD="0.1 0.1 0.1",
            MEM=MEMINFO,
            HOST="linux-10acf0f34008",
            VER="fireversion=ac10v6_V16.03.62.11(1381)_multi\n",
            ST0=STATIONS,
            ST1="",
            ARP=arp,
            LEASES=LEASES,
            WPA=WPA,
            IF=IFCONFIG,
            IW=IW_DEV,
            NETDEV="",
            ROUTE="",
        )
        data = ctl.collect_status(FakeClient(outputs={"echo @@UP": body}))
        lan_merged = ctl.merge_clients(
            ctl.parse_dhcp_leases(LEASES), ctl.parse_arp(arp), {}
        )
        self.assertEqual(data["clients"], len(lan_merged))
        self.assertEqual(data["clients"], 3)  # 9c + 02:11 + 62:78, not 18:fd

    def test_ap_enabled_requires_cfg_flag(self):
        config = {
            "wlan0_enable": "0",
            "wlan1_enable": "1",
            "wlan0.0_bss_security": "wpapsk",
            "wlan1.0_bss_security": "wpapsk",
            "wlan0.0_bss_wpapsk_type": "psk2",
            "wlan1.0_bss_wpapsk_type": "psk2",
        }
        body = _sections(
            UP="10.0 10.0",
            LOAD="0.1 0.1 0.1",
            MEM=MEMINFO,
            HOST="Tenda",
            VER="fireversion=x\n",
            IF=IFCONFIG,
            IW=IW_DEV,
            ST0=STATIONS,
            ST1="",
            WPA=WPA,
            ARP=ARP,
            LEASES=LEASES,
        )
        data = ctl.collect_status(
            FakeClient(outputs={"echo @@UP": body}, config=config)
        )
        self.assertFalse(data["aps"]["wlan0"]["enabled"])
        self.assertTrue(data["aps"]["wlan1"]["enabled"])

    def test_status_falls_back_to_config_when_live_output_empty(self):
        config = {
            "sys.hostname": "Tenda",
            "sys.workmode": "wisp",
            "wlan0_enable": "1",
            "wlan1_enable": "1",
            "wlan1_mac": "02:00:00:00:00:B8",
            "lan.ip": "192.168.0.1",
            "lan.mask": "255.255.255.0",
            "wl.wisp.ifname": "wlan1-vxd",
            "wlan0.0_bss_security": "wpapsk",
            "wlan1.0_bss_security": "wpapsk",
            "wlan0.0_bss_wpapsk_type": "psk2",
            "wlan1.0_bss_wpapsk_type": "psk2",
            "wlan1.x_extend_security": "wpapsk",
            "wlan1.x_extend_wpapsk_type": "psk2",
        }
        data = ctl.collect_status(FakeClient(outputs={}, config=config))
        self.assertTrue(data["router_reachable"])
        self.assertTrue(data["ate_ok"])
        self.assertEqual(data["hostname"], "Tenda")
        self.assertEqual(data["wan"]["mode"], "wisp")
        self.assertEqual(data["lan"]["ip"], "192.168.0.1")
        self.assertEqual(data["macs"]["cfg"], "02:00:00:00:00:B8")
        self.assertEqual(data["aps"]["wlan0"]["security"], "WPA2-PSK")
        self.assertEqual(data["wisp"]["security"], "WPA2-PSK")

    def test_clients_collection(self):
        body = _sections(
            DHCP=LEASES,
            ARP=ARP,
            S0=STATIONS,
            S1="",
            NAMES="",
        )
        client = FakeClient(
            outputs={"cat /etc/dhcps.leases": body},
            config={
                "wl.wisp.ifname": "wlan1-vxd",
                "wlan0.0_bss_ssid": "lan-ap",
                "wlan1.0_bss_ssid": "lan-ap-5g",
            },
        )
        data = ctl.collect_clients(client)
        self.assertEqual(len(data["merged"]), 2)
        self.assertEqual(data["wifi"]["wlan0"][0]["signal_dbm"], -30)
        flags = {row["mac"]: row["upstream"] for row in data["arp"]}
        self.assertFalse(flags["02:00:00:00:00:77"])
        self.assertTrue(flags["02:00:00:00:00:01"])
        self.assertNotIn("02:00:00:00:00:01", {row["mac"] for row in data["merged"]})

    def test_discovery_uses_arbitrary_interface_names(self):
        iw = """phy#2
        Interface wisp0
                addr 02:00:00:00:10:03
                ssid upstream-net
                type managed
                channel 6 (2437 MHz), width: 20 MHz
        Interface wlan7
                addr 02:00:00:00:20:07
                ssid Upstairs
                type AP
                channel 44 (5220 MHz), width: 40 MHz
        Interface wlan2
                addr 02:00:00:00:20:02
                ssid Downstairs
                type AP
                channel 1 (2412 MHz), width: 20 MHz
"""
        client = FakeClient(
            outputs={
                "echo @@IW": _sections(NET="lo\nbr0\nwisp0\nwlan7\nwlan2\n", IW=iw)
            }
        )
        discovery = ctl.discover_interfaces(client, {"wl.wisp.ifname": "wisp0"})
        self.assertEqual(discovery["sta"], "wisp0")
        self.assertEqual(discovery["aps"], ["wlan2", "wlan7"])
        self.assertEqual(discovery["wireless"], ["wisp0", "wlan7", "wlan2"])

    def test_status_generic_radios_and_macs(self):
        iw = """Interface wisp0
        addr 02:00:00:00:10:03
        ssid upstream-net
        type managed
        channel 6 (2437 MHz), width: 20 MHz
Interface wlan7
        addr 02:00:00:00:20:07
        ssid Upstairs
        type AP
        channel 44 (5220 MHz), width: 40 MHz
Interface wlan2
        addr 02:00:00:00:20:02
        ssid Downstairs
        type AP
        channel 1 (2412 MHz), width: 20 MHz
"""
        ifconfig = """br0       Link encap:Ethernet  HWaddr 02:00:00:00:30:01
          inet addr:10.20.30.1  Mask:255.255.255.0
          UP BROADCAST RUNNING  MTU:1500
wisp0     Link encap:Ethernet  HWaddr 02:00:00:00:10:03
          inet addr:10.99.0.9  Mask:255.255.252.0
          UP BROADCAST RUNNING  MTU:1500
          RX bytes:1000 TX bytes:2000
"""
        body = _sections(
            UP="77.0 10.0",
            LOAD="0.1 0.2 0.3",
            MEM=MEMINFO,
            HOST="router-x",
            VER="fireversion=generic-build\n",
            IF=ifconfig,
            ST0="",
            ST1="",
            WPA="wpa_state=COMPLETED\nssid=upstream-net\nbssid=02:aa:bb:cc:dd:ee\n"
            "key_mgmt=WPA2-PSK\n",
            NETDEV="wisp0: 9000 10 0 0 0 0 0 0 8000 10 0 0 0 0 0 0\n",
            ROUTE="default via 10.99.0.1 dev wisp0\n",
            ARP="",
            LEASES="",
        )
        config = {
            "sys.hostname": "router-x",
            "sys.workmode": "wisp",
            "wl.wisp.ifname": "wisp0",
            "wlan1_mac": "02:00:00:00:10:00",
            "wlan2_enable": "1",
            "wlan7_enable": "1",
            "wlan2.0_bss_ssid": "Downstairs",
            "wlan7.0_bss_ssid": "Upstairs",
            "wlan2.0_bss_security": "wpapsk",
            "wlan7.0_bss_security": "wpapsk",
            "wlan2.0_bss_wpapsk_type": "psk2",
            "wlan7.0_bss_wpapsk_type": "psk2",
            "wlan1.x_extend_ssid": "upstream-net",
            "wlan1.x_extend_security": "wpapsk",
            "wlan1.x_extend_wpapsk_type": "psk2",
        }
        data = ctl.collect_status(
            FakeClient(
                outputs={
                    "echo @@IW": _sections(NET="lo\nbr0\nwisp0\nwlan7\nwlan2\n", IW=iw),
                    "echo @@UP": body,
                },
                config=config,
            )
        )
        self.assertEqual(data["wan"]["ifname"], "wisp0")
        self.assertEqual(data["wan"]["gateway"], "10.99.0.1")
        self.assertEqual(data["lan"]["ip"], "10.20.30.1")
        self.assertEqual(data["macs"]["sta"], "02:00:00:00:10:03")
        self.assertEqual(
            [radio["iface"] for radio in data["radios"]], ["wlan2", "wlan7"]
        )
        self.assertEqual([radio["band"] for radio in data["radios"]], ["2.4", "5"])
        self.assertEqual(data["radios"][1]["ssid"], "Upstairs")
        self.assertIn("wlan2", data["aps"])
        self.assertNotIn("wlan0", data["aps"])

    def test_system_collection(self):
        body = _sections(
            MTD=MTD,
            MEM=MEMINFO,
            LOAD="0.1 0.2 0.3",
            UP="100.0 90.0",
            PS=PS,
            LSMOD=LSMOD,
            TCP=TCP,
            TCP6="",
            BUSYBOX=(
                "wget\nhexdump\ntftp\ndd\nwc\nwhich\ntail\nhead\ntr\nbase64\ndf\n"
            ),
            BINS="/bin/flash\n/sbin/iw\n/sbin/wpa_cli\n",
            VER="fireversion=ac10v6_V16.03.62.11(1381)_multi\n",
        )
        client = FakeClient(outputs={"cat /proc/mtd": body})
        data = ctl.collect_system(client)
        self.assertEqual(data["firmware"], "ac10v6_V16.03.62.11(1381)_multi")
        self.assertEqual(len(data["mtd"]), 2)
        self.assertEqual(len(data["listeners"]), 2)
        self.assertTrue(data["tools"]["wget"])
        self.assertTrue(data["tools"]["hexdump"])
        self.assertTrue(data["tools"]["tftp"])
        self.assertTrue(data["tools"]["iw"])
        self.assertTrue(data["tools"]["wpa_cli"])
        self.assertTrue(data["tools"]["flash"])
        for missing in (
            "dd",
            "wc",
            "which",
            "tail",
            "head",
            "tr",
            "base64",
            "df",
            "md5sum",
        ):
            self.assertNotIn(missing, data["tools"])
        commands = [cmd for cmd, _wait in client.calls]
        self.assertTrue(any("busybox --list" in cmd for cmd in commands))
        self.assertFalse(
            any("which " in cmd or "command -v" in cmd for cmd in commands)
        )
        services = {row["name"]: row["available"] for row in data["services"]}
        self.assertTrue(services["dhcpcd_wisp"])  # present in ps
        self.assertTrue(services["wisp-reconnect"])  # wpa_cli present

    def test_scan_wifi_error(self):
        client = FakeClient(
            outputs={
                "echo @@IW": _sections(
                    NET="wlan0\nwlan1\nwlan1-vxd\nlo\neth0\n",
                    IW=IW_DEV,
                ),
                "iw dev wlan0 scan": "command failed: Device or resource busy (-16)\n",
            }
        )
        data = ctl.scan_wifi(client, "wlan0")
        self.assertEqual(data["networks"], [])
        self.assertIn("scan failed", data["error"])
        with self.assertRaises(ctl.ValidationError):
            ctl.scan_wifi(client, "wlan9")

    def test_read_logs_uses_cat_and_returns_last_limit(self):
        client = FakeClient(outputs={"cat /var/logs.txt": LOGS})
        data = ctl.read_logs(client, 100)
        self.assertEqual(len(data["lines"]), 3)
        self.assertEqual(data["lines"][0]["message"], "System start.")
        limited = ctl.read_logs(client, 2)
        self.assertEqual(len(limited["lines"]), 2)
        self.assertEqual(limited["lines"][-1]["message"][:9], "DHCP_OFFE")
        for command, _wait in client.calls:
            self.assertNotIn("tail", command)
            self.assertIn("cat /var/logs.txt", command)
        with self.assertRaises(ctl.ValidationError):
            ctl.read_logs(client, 0)

    def test_clear_logs_command(self):
        client = FakeClient()
        ctl.clear_logs(client)
        self.assertEqual(client.calls[0][0], ": > /var/logs.txt")

    def test_mtd_backup_hex_decode(self):
        payload = bytes(range(32))
        hexed = payload.hex()

        def outputs(cmd, wait):
            if cmd.startswith("cat /proc/mtd"):
                return 'mtd0: 00000020 00010000 "spl-loader"\n'
            if cmd.startswith("hexdump"):
                return hexed + "~ # "
            return ""

        client = FakeClient(outputs=outputs)
        data = ctl.mtd_backup(client, 0)
        self.assertEqual(data, payload)
        commands = [cmd for cmd, _wait in client.calls]
        self.assertTrue(any(cmd.startswith("hexdump") for cmd in commands))
        self.assertFalse(any("dd if=" in cmd for cmd in commands))
        with self.assertRaises(ctl.ValidationError):
            ctl.mtd_backup(client, 10)

    def test_mtd_backup_retries_short_hexdump(self):
        payload = bytes(range(32))
        calls = {"dd": 0}

        def outputs(cmd, wait):
            if cmd.startswith("cat /proc/mtd"):
                return 'mtd0: 00000020 00010000 "spl-loader"\n'
            if cmd.startswith("hexdump"):
                calls["dd"] += 1
                if calls["dd"] == 1:
                    return payload[:16].hex() + "\n~ # "
                return payload.hex() + "\n~ # "
            return ""

        data = ctl.mtd_backup(FakeClient(outputs=outputs), 0)
        self.assertEqual(data, payload)
        self.assertEqual(calls["dd"], 2)

    def test_mtd_backup_splits_a_still_short_64k_chunk(self):
        payload = bytes(range(256)) * 256  # 64 KiB

        def outputs(cmd, wait):
            if cmd.startswith("cat /proc/mtd"):
                return 'mtd0: 00010000 00010000 "spl-loader"\n'
            if cmd.startswith("hexdump"):
                match = re.search(r"-s (\d+) -n (\d+) /dev/mtd0", cmd)
                self.assertIsNotNone(match)
                offset, length = int(match.group(1)), int(match.group(2))
                if length == 65536:
                    length = 32768  # simulate a still-truncated 64 KiB read
                return payload[offset : offset + length].hex() + "~ # "
            return ""

        data = ctl.mtd_backup(FakeClient(outputs=outputs), 0)
        self.assertEqual(data, payload)

    def test_mtd_backup_rejects_overlong_chunk(self):
        payload = bytes(range(32))

        def outputs(cmd, wait):
            if cmd.startswith("cat /proc/mtd"):
                return 'mtd0: 00000020 00010000 "spl-loader"\n'
            if cmd.startswith("hexdump"):
                return (payload + payload).hex() + "\n~ # "
            return ""

        with self.assertRaises(RuntimeError):
            ctl.mtd_backup(FakeClient(outputs=outputs), 0)

    def test_config_backup_text(self):
        client = FakeClient(outputs={'cfm Get ".*"': CFM_TRANSCRIPT})
        text = ctl.config_backup(client)
        self.assertIn("lan.ip=192.168.0.1", text)
        self.assertNotIn("~ #", text)


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.sections = ctl.feature_sections(
            {
                "wlan1.x_extend_ssid": "example-upstream",
                "wlan1.x_extend_wpapsk_key": "12345678",
                "parent.global.en": "1",
                "dhcps.leasetime": "604800",
            }
        )
        self.mapping = ctl.feature_field_map(self.sections)

    def test_sections_and_unique_keys(self):
        ids = [section["id"] for section in self.sections]
        self.assertEqual(
            ids,
            [
                "wisp",
                "wan",
                "ddns",
                "wifi24",
                "wifi5",
                "lan",
                "parental",
                "vpn",
                "gaming",
                "advanced",
                "system",
            ],
        )
        keys = [
            field["key"] for section in self.sections for field in section["fields"]
        ]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(self.mapping), len(keys))

    def test_every_field_has_one_line_help(self):
        for section in self.sections:
            for field in section["fields"]:
                with self.subTest(key=field["key"]):
                    self.assertTrue(field["help"])
                    self.assertNotIn("\n", field["help"])

    def test_values_come_from_config(self):
        self.assertEqual(
            self.mapping["wlan1.x_extend_ssid"][1]["value"], "example-upstream"
        )
        self.assertEqual(self.mapping["parent.global.en"][1]["value"], "1")
        self.assertTrue(self.mapping["wlan1.x_extend_wpapsk_key"][1]["secret"])
        self.assertEqual(self.mapping["dhcps.leasetime"][1]["type"], "number")

    def test_unsupported_entries_are_marked(self):
        parental = next(
            section for section in self.sections if section["id"] == "parental"
        )
        rule = next(
            field
            for field in parental["fields"]
            if field["key"] == "editor.parent.rules"
        )
        self.assertFalse(rule["supported"])
        self.assertTrue(rule["reason"])
        self.assertTrue(parental["unavailable"])
        labels = {
            item["label"]
            for section in self.sections
            for item in section["unavailable"]
        }
        self.assertIn("TR-069", labels)
        self.assertIn("Xunlei download", labels)
        vpn = next(section for section in self.sections if section["id"] == "vpn")
        slots = [
            field
            for field in vpn["fields"]
            if field["key"].startswith("vpn.ser.pptpuser")
        ]
        self.assertEqual(len(slots), 9)
        self.assertTrue(all(not field["supported"] for field in slots))

    def test_vpn_server_netseg_key_and_unverified_fields(self):
        self.assertIn("vpn.ser.pptpdnetseg", self.mapping)
        self.assertNotIn("vpn.ser.pptpnetseg", self.mapping)
        self.assertIn("vpn.cli.pptpnetseg", self.mapping)
        ip_field = self.mapping["wl.wisp.ip"][1]
        self.assertFalse(ip_field["supported"])
        self.assertIn("absent", ip_field["reason"])
        start = self.mapping["sys.sched.wifi.start"][1]
        self.assertIn("absent from the live dump", start["help"])

    def test_admin_password_and_editors(self):
        self.assertIn("sys.admin_password", self.mapping)
        self.assertEqual(self.mapping["sys.admin_password"][1]["type"], "password")
        self.assertIn("editor.virtual_server", self.mapping)
        self.assertIn("editor.mac_filter", self.mapping)

    def test_checkbox_and_select_validation(self):
        section = next(
            section for section in self.sections if section["id"] == "wifi24"
        )
        security = next(
            field
            for field in section["fields"]
            if field["key"] == "wlan0.0_bss_security"
        )
        self.assertEqual(
            ctl.validate_config_value("wlan0.0_bss_security", "wpapsk", security),
            "wpapsk",
        )
        with self.assertRaises(ctl.ValidationError):
            ctl.validate_config_value("wlan0.0_bss_security", "bogus", security)


class FirmwareStagingTests(unittest.TestCase):
    def test_one_shot_server_serves_only_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fw.bin")
            payload = b"\x00FIRMWARE" * 100
            with open(path, "wb") as handle:
                handle.write(payload)
            server = ctl.OneShotFileServer(
                path, bind_host="127.0.0.1", token="abc123", timeout=5
            )
            server.start()
            try:
                port = server.port
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/wrong")
                self.assertEqual(conn.getresponse().status, 404)
                conn.close()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/abc123")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), payload)
                conn.close()
                self.assertTrue(server.served.wait(2))
            finally:
                server.stop()

    def test_stage_firmware_fails_closed_without_hash_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fw.bin")
            with open(path, "wb") as handle:
                handle.write(b"firmware")
            with self.assertRaisesRegex(RuntimeError, "md5sum"):
                ctl.stage_firmware(
                    FakeClient(outputs={}),
                    path,
                    host="127.0.0.1",
                    bind_host="127.0.0.1",
                    timeout=10,
                )

    def test_remote_file_size_uses_ls_only(self):
        client = FakeClient(
            outputs={"ls -l": "-rw-r--r-- 1 root root 1234 Jan  1 00:00 /data/fw.bin\n"}
        )
        self.assertEqual(ctl.remote_file_size(client), 1234)
        commands = [cmd for cmd, _wait in client.calls]
        self.assertFalse(any("wc" in cmd for cmd in commands))
        empty = FakeClient(outputs={})
        self.assertIsNone(ctl.remote_file_size(empty))
        self.assertFalse(any("wc" in cmd for cmd, _wait in empty.calls))

    def test_flash_requires_explicit_sentinel_not_echo(self):
        plain = FakeClient(outputs={"flash write firmware": "success\n"})
        result = ctl.flash_firmware(plain)
        self.assertFalse(result["ok"])
        self.assertIn("did not report FW_FLASH_OK", result["detail"])

        echoed = FakeClient(
            outputs={
                "flash write firmware": (
                    "flash write firmware /data/fw.bin && echo FW_FLASH_OK\n"
                    "success\n~ # "
                )
            }
        )
        self.assertFalse(ctl.flash_firmware(echoed)["ok"])

        sentinel = FakeClient(
            outputs={
                "flash write firmware": (
                    "~ # flash write firmware /data/fw.bin && echo FW_FLASH_OK\n"
                    "FW_FLASH_OK\n~ # "
                )
            }
        )
        result = ctl.flash_firmware(sentinel)
        self.assertTrue(result["ok"])
        self.assertIn("reboot is never automatic", result["detail"])


if __name__ == "__main__":
    unittest.main()
