#!/usr/bin/env python3
"""
tenda_ctl — root-driven control primitives for the Tenda AC10 v6.

Everything here talks to the stock firmware through the ATE root shell:
``cfm`` for persistent config, ``/proc`` and ``iw`` for state, and a small
allowlist of service restarts.  The stock goform/AES web API and the extracted
webroot are not used.

The module is deliberately stdlib-only and importable without a router: every
device interaction goes through a ``runner`` callable (see ``TendaClient``), so
the parsers, validators, serializers and feature schema are unit-testable
offline.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
import secrets
import shlex
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tenda_ate import AteClient, sta_mac_error, valid_mac

# ------------------------------------------------------------------ constants

CFG_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PROMPT_RE = re.compile(r"^\s*~?\s*#\s*$")
SECTION_MARKER_RE = re.compile(r"^@@([A-Za-z0-9_.-]+)\s*$")
PROMPT_ONLY_RE = re.compile(r"^(?:~|/|[A-Za-z0-9_.-]+)?\s*#\s*$")
PROMPT_ECHO_RE = re.compile(r"^(?:~|/|[A-Za-z0-9_.-]+)?\s*#\s*echo\s+@@", re.I)
PROMPT_CMD_RE = re.compile(r"^(?:~|/|[A-Za-z0-9_.-]+)?\s*#\s+\S")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
STRICT_RE = re.compile(r"[`$;&|<>\\\"'()\s]")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$")
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
PSK_HEX_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

MAX_VALUE = 4096
FIRMWARE_INTEGRITY_REASON = (
    "router has no md5sum/openssl; firmware integrity cannot be verified"
)
IPBIND_ROW_RE = re.compile(r"^security\.ipbind\.list\d+$")
DUMP_TTL = 2.0
PROBE_TTL = 2.0
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
WPA_CTRL_PREFIX = "/var/run/wpa_supplicant-"
AP_CFG_RE = re.compile(r"^(wlan[0-9]+)(?:_enable|\.0_bss_ssid)$")

MAX_VIRTUAL = 32
MAX_STATIC_ROUTES = 32
MAX_DHCP_STATIC = 32
MAX_IPBIND = 32
MAX_MAC_FILTER = 32

MTD_CHUNK = 64 * 1024
MTD_MAX_BYTES = 8 * 1024 * 1024
MTD_WARNINGS = {
    0: "mtd0 is the SPL bootloader. Reading is safe; never write it.",
    1: "mtd1 is U-Boot. Reading is safe; never write it.",
    2: "mtd2 is the U-Boot environment. Reading is safe; never write it.",
    3: "mtd3 is the factory/ART partition. Reading is safe; never write it.",
    4: "mtd4 is the 7.5 MB firmware partition; a full dump takes ~2 minutes.",
}


class ValidationError(ValueError):
    """A config value or list entry the router would reject."""


# ------------------------------------------------------------------ shell text


def strip_ansi(text):
    return ANSI_RE.sub("", text or "")


def parse_sections(text):
    """Split ``@@NAME``-tagged command output into ``{name: body}``.

    The router's interactive shell prints a prompt (and sometimes the echoed
    command) between lines of a multi-line script, e.g.::

        ~ # echo @@VER; cat /etc/fireversion.cfg

    Those prompt/echo lines must never become section data.  ANSI colour codes
    are stripped first; plain ``echo @@...`` command echoes are dropped too.
    """
    sections = {}
    current = None
    lines = strip_ansi(text or "").replace("\r\n", "\n").split("\n")
    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            if current is not None:
                sections[current].append("")
            continue
        # Prompt lines: "~ #", "#", "linux-xyz #", "/ #" (optionally followed
        # by the echoed command).
        if PROMPT_ONLY_RE.match(stripped) or PROMPT_ECHO_RE.match(stripped):
            continue
        if stripped.startswith("echo @@"):
            continue
        marker = SECTION_MARKER_RE.match(stripped)
        if marker:
            current = marker.group(1)
            sections[current] = []
            continue
        if current is not None:
            sections[current].append(line)
    return {name: "\n".join(body) for name, body in sections.items()}


def normalize_cfm_text(text):
    """Drop prompts/echoes and ANSI noise from a ``cfm`` transcript."""
    out = []
    for raw in (text or "").replace("\r\n", "\n").split("\n"):
        line = strip_ansi(raw).strip()
        if not line or PROMPT_RE.match(line):
            continue
        if line.startswith("cfm ") or line.startswith("echo "):
            continue
        out.append(line)
    return "\n".join(out)


def parse_cfm_dump(text):
    """Parse ``cfm Get ".*"`` output into ``{key: value}``.

    Values may contain ``=``, spaces and semicolons; only the first ``=`` is a
    separator.  Prompt lines, the echoed command and ANSI escapes are removed.
    """
    data = {}
    for line in normalize_cfm_text(text).split("\n"):
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not CFG_KEY_RE.match(key):
            continue
        data[key] = value.strip()
    return data


def parse_cfm_value(text, key):
    """Return one key's value from a ``cfm Get`` transcript (or ``None``)."""
    data = parse_cfm_dump(text)
    if key in data:
        return data[key]
    # Some builds print only the value for a single-key Get.
    candidates = []
    for line in normalize_cfm_text(text).split("\n"):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
        if "=" not in line and line.strip():
            candidates.append(line.strip())
    if len(candidates) == 1:
        return candidates[0]
    return None


def normalize_raw_cfm_value(value):
    """Normalize CR/LF variants for ipbind row comparison only."""
    return _text(value).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")


def parse_cfm_raw_value(text, key):
    """Return a single cfm value preserving embedded CR/LF.

    Used for ``security.ipbind.listN`` rows, whose value contains literal
    ``\r`` separators and a trailing ``\n``.  Prompt/echo lines are stripped,
    the value is allowed to span multiple terminal lines, and CR/LF variants are
    normalized for comparison via :func:`normalize_raw_cfm_value`.
    """
    lines = []
    started = False
    for raw in (
        strip_ansi(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    ):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            if started:
                lines.append("")
            continue
        if PROMPT_ONLY_RE.match(stripped):
            if started:
                break
            continue
        if PROMPT_CMD_RE.match(stripped):
            if started:
                break
            continue
        if stripped.startswith("cfm ") or stripped.startswith("echo "):
            continue
        if not started and stripped.startswith(key + "="):
            lines.append(stripped.split("=", 1)[1])
            started = True
            continue
        if not started:
            started = True
        lines.append(line)
    if not lines:
        return None
    return "\n".join(lines)


# ------------------------------------------------------------------ parsers


def _to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _to_float(value, default=None):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def parse_meminfo(text):
    data = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        parts = rest.split()
        if not parts:
            continue
        value = _to_int(parts[0])
        unit = parts[1].lower() if len(parts) > 1 else ""
        if unit == "kb":
            data[name.strip().lower() + "_kb"] = value
        else:
            data[name.strip().lower()] = value
    return data


def parse_loadavg(text):
    parts = (text or "").split()
    values = []
    for part in parts[:3]:
        number = _to_float(part)
        if number is None:
            return []
        values.append(number)
    return values


def parse_uptime(text):
    parts = (text or "").split()
    if not parts:
        return 0.0
    return _to_float(parts[0], 0.0) or 0.0


def parse_netdev(text):
    data = {}
    for line in (text or "").splitlines():
        if ":" not in line or "|" in line:
            continue
        name, rest = line.split(":", 1)
        fields = rest.split()
        if len(fields) < 10:
            continue
        data[name.strip()] = {
            "rx_bytes": _to_int(fields[0]),
            "rx_packets": _to_int(fields[1]),
            "rx_errors": _to_int(fields[2]),
            "rx_dropped": _to_int(fields[3]),
            "tx_bytes": _to_int(fields[8]),
            "tx_packets": _to_int(fields[9]),
            "tx_errors": _to_int(fields[10]) if len(fields) > 10 else 0,
            "tx_dropped": _to_int(fields[11]) if len(fields) > 11 else 0,
        }
    return data


def parse_mtd(text):
    entries = []
    for line in (text or "").splitlines():
        match = re.match(
            r"^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+\"(.*)\"", line.strip()
        )
        if not match:
            continue
        entries.append(
            {
                "dev": match.group(1),
                "size": int(match.group(2), 16),
                "erasesize": int(match.group(3), 16),
                "name": match.group(4),
            }
        )
    return entries


def parse_dhcp_leases(text):
    leases = []
    seen = set()
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        expiry, mac, ip = fields[0], fields[1].lower(), fields[2]
        if not valid_mac(mac) or not valid_ipv4(ip):
            continue
        hostname = fields[3] if fields[3] != "*" else ""
        client_id = ""
        if len(fields) >= 6:
            client_id = fields[4]
        key = (mac, ip)
        if key in seen:
            continue
        seen.add(key)
        leases.append(
            {
                "expires": _to_int(expiry),
                "mac": mac,
                "ip": ip,
                "hostname": "" if hostname == "(null)" else hostname,
                "client_id": client_id,
            }
        )
    return leases


def parse_arp(text):
    entries = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("ip address"):
            continue
        fields = line.split()
        if len(fields) < 6:
            continue
        ip, hw_type, flags, mac, mask, iface = fields[:6]
        if not valid_ipv4(ip) or not valid_mac(mac):
            continue
        entries.append(
            {
                "ip": ip,
                "mac": mac.lower(),
                "hw_type": hw_type,
                "flags": flags,
                "iface": iface,
                # br0 is the LAN bridge; other interfaces are upstream.
                # Preserve the raw row and flag its scope for the UI.
                "upstream": iface != "br0",
            }
        )
    return entries


def parse_ifconfig(text):
    data = {}
    current = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        header = re.match(r"^([A-Za-z0-9_.:-]+)\s+Link encap", line)
        if header:
            current = header.group(1)
            data[current] = {
                "ip": "",
                "mask": "",
                "mac": "",
                "mtu": 0,
                "rx_bytes": 0,
                "tx_bytes": 0,
                "up": False,
            }
            mac = re.search(r"HWaddr\s+([0-9A-Fa-f:]{17})", line)
            if mac:
                data[current]["mac"] = mac.group(1).lower()
            continue
        if current is None:
            continue
        inet = re.search(r"inet addr:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if inet:
            data[current]["ip"] = inet.group(1)
        mask = re.search(r"Mask:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if mask:
            data[current]["mask"] = mask.group(1)
        mtu = re.search(r"MTU:(\d+)", line)
        if mtu:
            data[current]["mtu"] = _to_int(mtu.group(1))
        traffic = re.search(r"RX bytes:(\d+).*?TX bytes:(\d+)", line)
        if traffic:
            data[current]["rx_bytes"] = _to_int(traffic.group(1))
            data[current]["tx_bytes"] = _to_int(traffic.group(2))
        if re.search(r"\bUP\b", line):
            data[current]["up"] = True
    return data


def _width_mhz(text):
    match = re.search(r"width:\s*(\d+)\s*MHz", text)
    return f"{match.group(1)} MHz" if match else ""


def parse_iw_dev(text):
    data = {}
    current = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        iface = re.match(r"^\s*Interface\s+(\S+)", line)
        if iface:
            current = iface.group(1)
            data[current] = {
                "iface": current,
                "addr": "",
                "ssid": "",
                "type": "",
                "channel": 0,
                "freq": 0,
                "width": "",
                "txpower_dbm": None,
            }
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("addr "):
            data[current]["addr"] = stripped.split(None, 1)[1].strip().lower()
        elif stripped.startswith("ssid "):
            data[current]["ssid"] = stripped.split(None, 1)[1].strip()
        elif stripped.startswith("type "):
            data[current]["type"] = stripped.split(None, 1)[1].strip()
        elif stripped.startswith("channel "):
            match = re.match(
                r"channel\s+(\d+)\s*\((\d+)\s*MHz\),\s*width:\s*(\d+)\s*MHz", stripped
            )
            if match:
                data[current]["channel"] = _to_int(match.group(1))
                data[current]["freq"] = _to_int(match.group(2))
                data[current]["width"] = match.group(3) + " MHz"
        elif stripped.startswith("txpower "):
            match = re.search(r"txpower\s+(-?\d+(?:\.\d+)?)\s*dBm", stripped)
            if match:
                value = _to_float(match.group(1))
                data[current]["txpower_dbm"] = (
                    int(round(value)) if value is not None else None
                )
    return data


def parse_station_dump(text):
    stations = []
    current = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        match = re.match(r"^Station\s+([0-9A-Fa-f:]{17})\s+\(on\s+(\S+)\)", line)
        if match:
            current = {
                "mac": match.group(1).lower(),
                "iface": match.group(2),
                "signal_dbm": None,
                "signal_avg_dbm": None,
                "rx_bytes": 0,
                "tx_bytes": 0,
                "connected_s": 0,
                "authorized": False,
            }
            stations.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("signal:"):
            value = re.search(r"(-?\d+(?:\.\d+)?)", stripped.split(":", 1)[1])
            if value:
                number = _to_float(value.group(1))
                current["signal_dbm"] = (
                    int(round(number)) if number is not None else None
                )
        elif stripped.startswith("signal avg:"):
            value = re.search(r"(-?\d+(?:\.\d+)?)", stripped.split(":", 1)[1])
            if value:
                number = _to_float(value.group(1))
                current["signal_avg_dbm"] = (
                    int(round(number)) if number is not None else None
                )
        elif stripped.startswith("rx bytes:"):
            current["rx_bytes"] = _to_int(re.search(r"(\d+)", stripped).group(1))
        elif stripped.startswith("tx bytes:"):
            current["tx_bytes"] = _to_int(re.search(r"(\d+)", stripped).group(1))
        elif stripped.startswith("connected time:"):
            current["connected_s"] = _to_int(re.search(r"(\d+)", stripped).group(1))
        elif stripped.startswith("authorized:"):
            current["authorized"] = stripped.split(":")[1].strip() == "yes"
    return stations


def _freq_channel(freq):
    if freq == 2484:
        return 14
    if 2407 <= freq <= 2472:
        return (freq - 2407) // 5
    for channel, base in (
        (36, 5180),
        (40, 5200),
        (44, 5220),
        (48, 5240),
        (52, 5260),
        (56, 5280),
        (60, 5300),
        (64, 5320),
        (100, 5500),
        (104, 5520),
        (108, 5540),
        (112, 5560),
        (116, 5580),
        (120, 5600),
        (124, 5620),
        (128, 5640),
        (132, 5660),
        (136, 5680),
        (140, 5700),
        (144, 5720),
        (149, 5745),
        (153, 5765),
        (157, 5785),
        (161, 5805),
        (165, 5825),
    ):
        if freq == base:
            return channel
    return 0


def parse_iw_scan(text):
    networks = []
    current = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        match = re.match(r"^BSS\s+([0-9A-Fa-f:]{17})", line)
        if match:
            current = {
                "ssid": "",
                "bssid": match.group(1).lower(),
                "signal_dbm": None,
                "channel": 0,
                "security": "",
                "_privacy": False,
                "_wpa": False,
                "_rsn": False,
                "_sae": False,
                "_wep": False,
            }
            networks.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("SSID:"):
            current["ssid"] = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("signal:"):
            value = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", stripped)
            if value:
                number = _to_float(value.group(1))
                current["signal_dbm"] = (
                    int(round(number)) if number is not None else None
                )
        elif stripped.startswith("freq:"):
            current["channel"] = _freq_channel(_to_int(stripped.split(":", 1)[1]))
        elif stripped.startswith("DS Parameter set:"):
            match = re.search(r"channel\s+(\d+)", stripped)
            if match:
                current["channel"] = _to_int(match.group(1))
        elif stripped.startswith("WPA:"):
            current["_wpa"] = True
        elif stripped.startswith("RSN:"):
            current["_rsn"] = True
        elif stripped.startswith("WEP:"):
            current["_wep"] = True
        elif stripped.startswith("capability:"):
            if "Privacy" in stripped:
                current["_privacy"] = True
        elif "SAE" in stripped:
            current["_sae"] = True
    for network in networks:
        if network["_rsn"]:
            network["security"] = "WPA3" if network["_sae"] else "WPA2"
        elif network["_wpa"]:
            network["security"] = "WPA"
        elif network["_wep"] or network["_privacy"]:
            network["security"] = "WEP"
        else:
            network["security"] = "Open"
        for key in ("_privacy", "_wpa", "_rsn", "_sae", "_wep"):
            network.pop(key, None)
    return networks


def parse_ps(text):
    processes = []
    for line in (text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("PID"):
            continue
        fields = line.split(None, 3)
        if len(fields) < 4 or not fields[0].isdigit():
            continue
        processes.append(
            {
                "pid": _to_int(fields[0]),
                "user": fields[1],
                "time": fields[2],
                "cmd": fields[3].strip(),
            }
        )
    return processes


def parse_lsmod(text):
    modules = []
    for line in (text or "").splitlines():
        fields = line.split()
        if not fields:
            continue
        name = fields[0].strip('"')
        if not name or name.startswith("Module"):
            continue
        modules.append(name)
    return modules


def _tcp_addr(hex_addr, proto):
    if proto == "tcp6":
        return "::" if int(hex_addr, 16) == 0 else "[ipv6]"
    if len(hex_addr) != 8:
        return ""
    octets = [int(hex_addr[i : i + 2], 16) for i in (6, 4, 2, 0)]
    return ".".join(str(o) for o in octets)


def parse_tcp_listeners(text, proto="tcp"):
    listeners = []
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[0].endswith(":"):
            continue
        local = fields[1]
        state = fields[3].upper()
        if state != "0A":
            continue
        if ":" not in local:
            continue
        addr_hex, port_hex = local.rsplit(":", 1)
        listeners.append(
            {
                "proto": proto,
                "addr": _tcp_addr(addr_hex, proto),
                "port": int(port_hex, 16),
                "state": "LISTEN",
            }
        )
    return listeners


def parse_wpa_status(text):
    data = {}
    for line in (text or "").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            data[key] = value.strip()
    return data


def parse_busybox_list(text):
    """Parse ``busybox --list`` into an applet-name set (prompts stripped)."""
    applets = set()
    for raw in strip_ansi(text or "").replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or PROMPT_ONLY_RE.match(line) or PROMPT_CMD_RE.match(line):
            continue
        if line.startswith("busybox") or line.startswith("echo "):
            continue
        if re.fullmatch(r"[A-Za-z0-9_.:-]+", line):
            applets.add(line)
    return applets


def parse_tool_paths(text):
    """Parse ``ls`` output of standalone tool paths into basenames."""
    names = set()
    for raw in strip_ansi(text or "").replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or PROMPT_ONLY_RE.match(line) or PROMPT_CMD_RE.match(line):
            continue
        if line.startswith("ls ") or line.startswith("echo "):
            continue
        name = line.rstrip("/").rsplit("/", 1)[-1]
        if re.fullmatch(r"[A-Za-z0-9_.:-]+", name):
            names.add(name)
    return names


def parse_fireversion(text):
    data = {"firmware": "", "version": "", "buildtime": "", "kernel": ""}
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("fireversion="):
            data["firmware"] = line.split("=", 1)[1].strip()
        elif line.startswith("Version:"):
            data["version"] = line.split(":", 1)[1].strip()
        elif line.startswith("buildtime:"):
            data["buildtime"] = line.split(":", 1)[1].strip()
        elif line.startswith("Linux version"):
            data["kernel"] = line
    return data


def parse_logs(text):
    entries = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or ";" not in line:
            continue
        parts = line.split(";", 2)
        if len(parts) != 3:
            continue
        entries.append(
            {
                "time": parts[0].strip(),
                "level": parts[1].strip(),
                "message": parts[2].strip(),
            }
        )
    return entries


def parse_hexdump(text):
    """Decode ``hexdump -v -e '1/1 "%02x"'`` output.

    The interactive shell echoes the command (including the format string and
    embedded CRs) between output lines, so only lines that consist solely of
    hex digits/whitespace are considered.  Non-hex lines (echoes, prompts,
    quotes, ``~ #``) are ignored.  No hex lines means an empty result; an odd
    number of hex digits is invalid.
    """
    normalized = strip_ansi(text or "").replace("\r\n", "\n").replace("\r", "\n")
    chunks = []
    for raw in normalized.split("\n"):
        line = raw.strip()
        # Drop a prompt appended to the last data line without regex
        # backtracking over the (potentially 128 KiB) hex string.
        if line.endswith("#"):
            line = line[:-1].rstrip()
            if line.endswith("~") or line.endswith("/"):
                line = line[:-1].rstrip()
            elif " " in line:
                head, tail = line.rsplit(None, 1)
                if any(ch not in "0123456789abcdefABCDEF" for ch in tail):
                    line = head
        if not line:
            continue
        if any(ch not in "0123456789abcdefABCDEF \t" for ch in line):
            continue
        chunks.append(line)
    compact = re.sub(r"\s+", "", "".join(chunks))
    if not compact:
        return b""
    if len(compact) % 2:
        raise ValidationError("invalid hexdump output: odd number of hex digits")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise ValidationError(f"invalid hexdump output: {exc}")


def merge_clients(dhcp, arp, wifi, names=None):
    """Union LAN DHCP leases, br0 ARP rows and AP Wi-Fi stations by MAC.

    ARP rows outside the LAN bridge (the upstream WISP station) are excluded
    from the LAN merge; ``collect_clients`` returns them in the raw ``arp``
    list with ``upstream: true`` so the UI can show them separately.
    """
    names = names or {}
    merged = {}

    def entry(mac):
        return merged.setdefault(
            mac,
            {
                "mac": mac,
                "ip": "",
                "hostname": "",
                "source": "",
                "dhcp": None,
                "arp": None,
                "wifi": None,
            },
        )

    for lease in dhcp or []:
        mac = (lease.get("mac") or "").lower()
        if not valid_mac(mac):
            continue
        item = entry(mac)
        item["dhcp"] = lease
        item["ip"] = item["ip"] or lease.get("ip", "")
        item["hostname"] = item["hostname"] or lease.get("hostname", "")
        item["source"] = item["source"] or "dhcp"

    for row in arp or []:
        mac = (row.get("mac") or "").lower()
        if not valid_mac(mac):
            continue
        upstream = row.get("upstream")
        if upstream is None:
            upstream = row.get("iface") != "br0"
        if upstream:
            continue
        item = entry(mac)
        item["arp"] = row
        item["ip"] = item["ip"] or row.get("ip", "")
        item["source"] = item["source"] or "arp"

    for iface, stations in (wifi or {}).items():
        for station in stations or []:
            mac = (station.get("mac") or "").lower()
            if not valid_mac(mac):
                continue
            station_iface = station.get("iface") or iface
            if not station_iface:
                continue
            item = entry(mac)
            item["wifi"] = dict(station)
            item["wifi"]["iface"] = station_iface
            item["source"] = "wifi"

    for mac, item in merged.items():
        if not item["hostname"]:
            item["hostname"] = names.get(mac, "")
        item.pop("dhcp", None)
        item.pop("arp", None)
        if item["wifi"] is None:
            item.pop("wifi")

    def sort_key(item):
        try:
            return (0, int(ipaddress.IPv4Address(item["ip"])))
        except (ValueError, TypeError):
            return (1, item["mac"])

    return sorted(merged.values(), key=sort_key)


def names_from_config(config):
    names = {}
    for key, value in (config or {}).items():
        if not key.startswith("client.devicename"):
            continue
        mac = key[len("client.devicename") :].lower()
        if not valid_mac(mac):
            continue
        names[mac] = value.split(";", 1)[0].strip()
    return names


# ------------------------------------------------------------------ validation


def _text(value):
    return "" if value is None else str(value)


def validate_key(key):
    key = _text(key).strip()
    if not key or len(key) > 128 or not CFG_KEY_RE.match(key):
        raise ValidationError(
            "key must match [A-Za-z0-9_.-]+ and be at most 128 characters"
        )
    return key


def validate_raw_value(value, cap=MAX_VALUE):
    value = _text(value)
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValidationError("value is not valid UTF-8")
    if size > cap:
        raise ValidationError(f"value is too long (max {cap} bytes)")
    if CONTROL_RE.search(value):
        raise ValidationError("value must not contain control characters")
    return value


def validate_mac(value, allow_empty=False):
    value = _text(value).strip()
    if not value and allow_empty:
        return ""
    if not valid_mac(value):
        raise ValidationError("invalid MAC address (expected aa:bb:cc:dd:ee:ff)")
    return value.lower()


def valid_ipv4(value):
    value = _text(value).strip()
    if not IPV4_RE.match(value):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def validate_ipv4(value, allow_empty=False, name="IPv4 address"):
    value = _text(value).strip()
    if not value and allow_empty:
        return ""
    if not valid_ipv4(value):
        raise ValidationError(f"invalid {name}")
    return value


def valid_netmask(value):
    value = _text(value).strip()
    if not valid_ipv4(value):
        return False
    packed = int(ipaddress.IPv4Address(value))
    inverted = (~packed) & 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0


def validate_netmask(value, allow_empty=False):
    value = _text(value).strip()
    if not value and allow_empty:
        return ""
    if not valid_netmask(value):
        raise ValidationError("invalid netmask")
    return value


def validate_port(value):
    value = _text(value).strip()
    if not re.match(r"^\d{1,5}$", value):
        raise ValidationError("port must be an integer")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValidationError("port must be between 1 and 65535")
    return str(port)


def validate_ssid(value, allow_empty=True):
    value = _text(value)
    if not value and allow_empty:
        return ""
    if CONTROL_RE.search(value):
        raise ValidationError("SSID must not contain control characters")
    if len(value.encode("utf-8")) > 32:
        raise ValidationError("SSID must be at most 32 bytes (UTF-8)")
    return value


def validate_psk(value, allow_empty=True):
    value = _text(value)
    if not value and allow_empty:
        return ""
    if len(value) == 64 and PSK_HEX_RE.match(value):
        return value
    if not 8 <= len(value) <= 63:
        raise ValidationError("WPA passphrase must be 8-63 characters or 64 hex digits")
    if CONTROL_RE.search(value):
        raise ValidationError("passphrase must not contain control characters")
    return value


def validate_wep(value, allow_empty=True):
    value = _text(value)
    if not value and allow_empty:
        return ""
    if len(value) in (5, 13) and not CONTROL_RE.search(value):
        return value
    if len(value) in (10, 26) and HEX_RE.match(value):
        return value
    raise ValidationError("WEP key must be 5/13 ASCII or 10/26 hex characters")


def validate_hostname(value, allow_empty=True):
    value = _text(value).strip()
    if not value and allow_empty:
        return ""
    if len(value) > 253 or not HOSTNAME_RE.match(value):
        raise ValidationError("invalid hostname")
    return value


def validate_channel(value, band=None):
    value = _text(value).strip()
    if value == "0" or value == "":
        return "0"
    if not re.match(r"^\d{1,3}$", value):
        raise ValidationError("channel must be 0 (auto) or a number")
    channel = int(value)
    if band == 0:
        if not 1 <= channel <= 13:
            raise ValidationError("2.4 GHz channel must be 1-13")
    elif band == 1:
        allowed = {
            36,
            40,
            44,
            48,
            52,
            56,
            60,
            64,
            100,
            104,
            108,
            112,
            116,
            120,
            124,
            128,
            132,
            136,
            140,
            144,
            149,
            153,
            157,
            161,
            165,
        }
        if channel not in allowed:
            raise ValidationError("5 GHz channel is not in the supported list")
    elif not 0 <= channel <= 196:
        raise ValidationError("channel out of range")
    return str(channel)


def validate_sta_mac(mac):
    mac = _text(mac).strip().lower()
    error = sta_mac_error(mac)
    if error:
        raise ValidationError(error)
    return mac


def _reject_strict(value, name):
    if STRICT_RE.search(value):
        raise ValidationError(f"{name} contains characters that are not allowed")
    return value


def validate_int(value, minimum, maximum, name="value"):
    value = _text(value).strip()
    if not re.match(r"^-?\d+$", value):
        raise ValidationError(f"{name} must be an integer")
    number = int(value)
    if not minimum <= number <= maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum}")
    return str(number)


def _validate_time(value, allow_range=False):
    value = _text(value).strip()
    if not value:
        return ""
    pattern = (
        r"^([0-2]?\d):([0-5]\d)$"
        if not allow_range
        else r"^([0-2]?\d):([0-5]\d)-([0-2]?\d):([0-5]\d)$"
    )
    match = re.match(pattern, value)
    if not match:
        raise ValidationError(
            "time must be HH:MM" + (" or HH:MM-HH:MM" if allow_range else "")
        )
    groups = match.groups()
    hours = [groups[0]] if not allow_range else [groups[0], groups[2]]
    for hour in hours:
        if int(hour) > 23:
            raise ValidationError("hour must be 00-23")
    return value


def _validate_bits(value, separator, name):
    value = _text(value).strip()
    if not value:
        return ""
    parts = value.split(separator)
    if len(parts) != 7 or any(part not in ("0", "1") for part in parts):
        raise ValidationError(f"{name} must be 7 {separator!r}-separated 0/1 values")
    return value


def _validate_pptpd_range(value):
    value = _text(value).strip()
    if not value:
        return ""
    match = re.match(r"^(\d+\.\d+\.\d+\.\d+)-(\d{1,3})$", value)
    if not match:
        raise ValidationError("client range must look like 10.0.0.100-200")
    validate_ipv4(match.group(1))
    if not 1 <= int(match.group(2)) <= 254:
        raise ValidationError("client range end must be 1-254")
    return value


def validate_config_value(key, value, field=None):
    """Validate a value for *key* (and optional schema *field*)."""
    key = validate_key(key)
    value = _text(value)
    if field is not None:
        if field.get("readonly"):
            raise ValidationError(f"{key} is read-only")
        if not field.get("supported", True):
            raise ValidationError(field.get("reason") or f"{key} is not supported")
        kind = field.get("type", "text")
        if kind in ("readonly", "info"):
            raise ValidationError(f"{key} is read-only")
        if kind == "checkbox":
            if isinstance(value, bool):
                return "1" if value else "0"
            text = value.strip().lower()
            if text in ("1", "true", "yes", "on"):
                return "1"
            if text in ("0", "false", "no", "off", ""):
                return "0"
            raise ValidationError(f"{key} must be 0 or 1")
        if kind == "number":
            minimum = field.get("min")
            maximum = field.get("max")
            return validate_int(
                value,
                -2147483648 if minimum is None else int(minimum),
                2147483647 if maximum is None else int(maximum),
                field.get("label") or key,
            )
        if kind in ("radio", "select"):
            options = [str(option.get("value")) for option in field.get("options", [])]
            value = value.strip()
            if value not in options:
                raise ValidationError(
                    f"{field.get('label') or key} must be one of: {', '.join(options)}"
                )
            return value
        if kind in ("text", "password"):
            cap = 4096
            if key.endswith("_ssid") or ".0_bss_ssid" in key or ".1_bss_ssid" in key:
                cap = 32
            elif field.get("max") is not None:
                cap = int(field["max"])
            if len(value.encode("utf-8")) > cap:
                raise ValidationError(f"{key} is too long (max {cap} bytes)")
            if CONTROL_RE.search(value):
                raise ValidationError(f"{key} must not contain control characters")

    if len(value.encode("utf-8")) > MAX_VALUE:
        raise ValidationError(f"value is too long (max {MAX_VALUE} bytes)")
    if CONTROL_RE.search(value):
        raise ValidationError("value must not contain control characters")

    # Key-derived checks apply to both schema and config-browser writes.
    if (
        key.endswith("_ssid")
        or key.endswith(".0_bss_ssid")
        or key.endswith(".1_bss_ssid")
    ):
        return validate_ssid(value)
    if re.search(r"\.x_extend_ssid$", key):
        return validate_ssid(value)
    if "wpapsk_key" in key:
        return validate_psk(value)
    if "wep_key" in key:
        return validate_wep(value)
    if key.endswith("_mac") or key.endswith(".macaddr") or key.endswith("x_extend_mac"):
        return validate_mac(value, allow_empty=True)
    if key.endswith("_mask") or key.endswith(".mask"):
        return validate_netmask(value, allow_empty=True)
    if re.search(
        r"(\.ip$|\.ipstart$|\.gateway$|\.dns[12]$|\.hand[12]$|"
        r"^dhcps\.start$|^dhcps\.end$|^wan1\.dmzip$|^lan\.webip$|^wl\.wisp\.ip$|"
        r"^wl\.wisp\.gateway$|^vpn\.ser\.pptpserver$)",
        key,
    ):
        return validate_ipv4(value, allow_empty=True)
    if (
        key.endswith("_port")
        or key.endswith(".port")
        or key
        in (
            "lan.webport",
            "adv.iptv.stbport",
            "adv.iptv.wanport",
        )
    ):
        return validate_port(value)
    if key.endswith("_channel"):
        band = 0 if key.startswith("wlan0") else 1 if key.startswith("wlan1") else None
        return validate_channel(value, band)
    if key in ("sys.hostname", "sys.timentpserver", "dlna.server.name"):
        return validate_hostname(value, allow_empty=True)
    if key.endswith(".domain"):
        return validate_hostname(value, allow_empty=True)
    if key in ("sys.sched.wifi.start", "sys.sched.wifi.end"):
        return _validate_time(value)
    if key == "sys.sched.led.time":
        return _validate_time(value, allow_range=True)
    if key in (
        "sys.schedulereboot.end_time",
        "sys.powersleep.start_time",
        "sys.powersleep.end_time",
    ):
        return _validate_time(value)
    if key == "sys.sched.wifi.repeats":
        return _validate_bits(value, ",", "weekday list")
    if key in ("sys.schedulereboot.wday", "sys.powersleep.wday"):
        return _validate_bits(value, ";", "weekday list")
    if key == "vpn.ser.pptpipcli":
        return _validate_pptpd_range(value)
    if key in (
        "wl.wisp.mtu",
        "wl.wisp.pppoe_mtu",
        "wan1.pppoe.mtu",
        "wan1.l2tp.mtu",
        "wan1.pptp.mtu",
    ):
        return validate_int(value, 576, 1500, "MTU")
    if key == "sys.admin_password":
        value = _text(value)
        if not 8 <= len(value) <= 63:
            raise ValidationError("admin password must be 8-63 characters")
        return value
    return value


def field_options(values):
    """``[("0", "Off"), ...]`` -> contract option objects."""
    return [{"value": str(value), "label": label} for value, label in values]


# ------------------------------------------------------------------ feature schema


def _field(
    key,
    label,
    kind="text",
    value="",
    options=None,
    minimum=None,
    maximum=None,
    step=None,
    placeholder="",
    help_text="",
    secret=False,
    readonly=False,
    supported=True,
    reason="",
    apply="reboot",
):
    text_value = "" if value is None else str(value)
    if not help_text:
        help_text = f"{label} (cfm key {key}); applied with {apply}."
    option_list = list(options or [])
    if kind == "checkbox" and text_value not in ("0", "1"):
        text_value = "0"
    if kind in ("radio", "select") and text_value:
        known = {str(option.get("value")) for option in option_list}
        if text_value not in known:
            option_list.append(
                {"value": text_value, "label": f"{text_value} (current)"}
            )
    return {
        "key": key,
        "label": label,
        "type": kind,
        "value": text_value,
        "options": option_list,
        "min": minimum,
        "max": maximum,
        "step": step,
        "placeholder": placeholder,
        "help": help_text,
        "secret": bool(secret),
        "readonly": bool(readonly),
        "supported": bool(supported),
        "reason": reason,
        "apply": apply,
    }


def _section(
    section_id, title, description, apply, fields, notes=None, unavailable=None
):
    return {
        "id": section_id,
        "title": title,
        "description": description,
        "apply": apply,
        "notes": list(notes or []),
        "fields": fields,
        "unavailable": list(unavailable or []),
    }


def _cfg(config, key):
    return _text((config or {}).get(key, ""))


def _security_label(security, psk_type=""):
    security = (security or "").lower()
    psk_type = (psk_type or "").lower()
    if security in ("wpapsk", "wpa2psk"):
        if "psk2" in psk_type and "psk+" not in psk_type:
            return "WPA2-PSK"
        if psk_type in ("psk+psk2", "psk+psk2+psk3"):
            return "WPA/WPA2-PSK"
        if psk_type == "psk":
            return "WPA-PSK"
        return "WPA2-PSK"
    mapping = {
        "none": "Open",
        "wpa": "WPA-Enterprise",
        "wep": "WEP",
        "wpa2": "WPA2-Enterprise",
        "wpa3": "WPA3",
    }
    return mapping.get(security, security.upper() if security else "")


def _channel_options(band):
    options = [("0", "Auto")]
    if band == 0:
        options += [(str(ch), f"Channel {ch}") for ch in range(1, 14)]
    else:
        for ch in (
            36,
            40,
            44,
            48,
            52,
            56,
            60,
            64,
            100,
            104,
            108,
            112,
            116,
            120,
            124,
            128,
            132,
            136,
            140,
            144,
            149,
            153,
            157,
            161,
            165,
        ):
            options.append((str(ch), f"Channel {ch}"))
    return field_options(options)


def _bandwidth_options(band):
    options = [("0", "Auto"), ("1", "20 MHz"), ("2", "40 MHz")]
    if band == 1:
        options.append(("3", "80 MHz"))
    return field_options(options)


def _wifi_fields(config, band):
    prefix = f"wlan{band}"
    apply = "reboot"
    guest = "24" if band == 0 else "5"
    fields = [
        _field(
            f"{prefix}_enable",
            "Radio enabled",
            "checkbox",
            _cfg(config, f"{prefix}_enable"),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_ssid",
            "SSID",
            "text",
            _cfg(config, f"{prefix}.0_bss_ssid"),
            help_text="Primary network name (max 32 bytes UTF-8)",
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_security",
            "Security",
            "radio",
            _cfg(config, f"{prefix}.0_bss_security"),
            options=field_options(
                [
                    ("none", "Open"),
                    ("wpapsk", "WPA2-PSK"),
                    ("wpa", "WPA-Enterprise"),
                    ("wep", "WEP"),
                ]
            ),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_wpapsk_key",
            "Wi-Fi password",
            "password",
            _cfg(config, f"{prefix}.0_bss_wpapsk_key"),
            secret=True,
            help_text="8-63 characters, or 64 hex digits",
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_wpapsk_type",
            "WPA mode",
            "radio",
            _cfg(config, f"{prefix}.0_bss_wpapsk_type"),
            options=field_options(
                [("psk", "WPA-PSK"), ("psk2", "WPA2-PSK"), ("psk+psk2", "WPA/WPA2-PSK")]
            ),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_wpapsk_crypto",
            "Encryption",
            "select",
            _cfg(config, f"{prefix}.0_bss_wpapsk_crypto"),
            options=field_options(
                [("aes", "AES"), ("tkip", "TKIP"), ("aes+tkip", "AES+TKIP")]
            ),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_hide",
            "Hide SSID",
            "checkbox",
            _cfg(config, f"{prefix}.0_bss_hide"),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_sta_isolate",
            "Client isolation",
            "checkbox",
            _cfg(config, f"{prefix}.0_bss_sta_isolate"),
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_sta_maxnum",
            "Max clients",
            "number",
            _cfg(config, f"{prefix}.0_bss_sta_maxnum"),
            minimum=1,
            maximum=64,
            apply=apply,
        ),
        _field(
            f"{prefix}.0_bss_wps_enable",
            "WPS",
            "checkbox",
            _cfg(config, f"{prefix}.0_bss_wps_enable"),
            apply=apply,
        ),
        _field(
            f"{prefix}_channel",
            "Channel",
            "select",
            _cfg(config, f"{prefix}_channel"),
            options=_channel_options(band),
            apply=apply,
        ),
        _field(
            f"{prefix}_bandwidth",
            "Bandwidth",
            "select",
            _cfg(config, f"{prefix}_bandwidth"),
            options=_bandwidth_options(band),
            help_text="0=auto (stock config value); 20/40/80 MHz mapping",
            apply=apply,
        ),
        _field(
            f"{prefix}_nettype",
            "Wireless mode",
            "select",
            _cfg(config, f"{prefix}_nettype"),
            options=(
                field_options(
                    [("bgn", "802.11b/g/n"), ("bg", "802.11b/g"), ("n", "802.11n")]
                )
                if band == 0
                else field_options(
                    [
                        ("an+ac", "802.11a/n/ac"),
                        ("an", "802.11a/n"),
                        ("ac", "802.11ac"),
                        ("a", "802.11a"),
                    ]
                )
            ),
            apply=apply,
        ),
        _field(
            f"{prefix}_power",
            "Transmit power",
            "radio",
            _cfg(config, f"{prefix}_power"),
            options=field_options(
                [("high", "High"), ("middle", "Medium"), ("low", "Low")]
            ),
            apply=apply,
        ),
        _field(
            f"{prefix}_atf",
            "Air time fairness (ATF)",
            "checkbox",
            _cfg(config, f"{prefix}_atf"),
            apply=apply,
        ),
        _field(
            f"{prefix}_beamforming_mu",
            "Beamforming (MU)",
            "checkbox",
            _cfg(config, f"{prefix}_beamforming_mu"),
            apply=apply,
        ),
        _field(
            f"{prefix}_txbf_mu",
            "Transmit beamforming",
            "checkbox",
            _cfg(config, f"{prefix}_txbf_mu"),
            apply=apply,
        ),
        _field(
            f"{prefix}_antijamming_enable",
            "Anti-jamming",
            "select",
            _cfg(config, f"{prefix}_antijamming_enable"),
            options=field_options([("0", "Off"), ("1", "On"), ("2", "Auto")]),
            help_text="Stock selector; 2 is the observed default",
            apply=apply,
        ),
        _field(
            f"{prefix}_interference",
            "Interference mitigation",
            "select",
            _cfg(config, f"{prefix}_interference"),
            options=field_options([("0", "Off"), ("1", "On"), ("2", "Auto")]),
            apply=apply,
        ),
        _field(
            f"wl.guest.{guest}_enable",
            f"{'2.4' if band == 0 else '5'} GHz guest network",
            "checkbox",
            _cfg(config, f"wl.guest.{guest}_enable"),
            apply=apply,
        ),
        _field(
            f"{prefix}.1_bss_ssid",
            "Guest SSID",
            "text",
            _cfg(config, f"{prefix}.1_bss_ssid"),
            apply=apply,
        ),
        _field(
            f"{prefix}.1_bss_security",
            "Guest security",
            "radio",
            _cfg(config, f"{prefix}.1_bss_security"),
            options=field_options([("none", "Open"), ("wpapsk", "WPA2-PSK")]),
            apply=apply,
        ),
        _field(
            f"{prefix}.1_bss_wpapsk_key",
            "Guest password",
            "password",
            _cfg(config, f"{prefix}.1_bss_wpapsk_key"),
            secret=True,
            apply=apply,
        ),
        _field(
            "editor.mac_filter." + ("2g" if band == 0 else "5g"),
            "MAC filter",
            "info",
            "",
            readonly=True,
            supported=True,
            help_text=f"Use GET/POST /api/mac-filter?iface=wlan{band} (max {MAX_MAC_FILTER} entries)",
            apply=apply,
        ),
    ]
    if band == 0:
        fields += [
            _field(
                "sys.sched.wifi.enable",
                "Wi-Fi schedule",
                "checkbox",
                _cfg(config, "sys.sched.wifi.enable"),
                apply=apply,
            ),
            _field(
                "sys.sched.wifi.start",
                "Schedule start",
                "text",
                _cfg(config, "sys.sched.wifi.start"),
                placeholder="HH:MM",
                help_text=(
                    "Present in default.cfg but absent from the live dump; "
                    "verify with a write before relying on it"
                ),
                apply=apply,
            ),
            _field(
                "sys.sched.wifi.end",
                "Schedule end",
                "text",
                _cfg(config, "sys.sched.wifi.end"),
                placeholder="HH:MM",
                apply=apply,
            ),
            _field(
                "sys.sched.wifi.repeats",
                "Schedule days",
                "text",
                _cfg(config, "sys.sched.wifi.repeats"),
                placeholder="1,1,1,1,1,0,0",
                help_text="Seven 0/1 values, Monday first",
                apply=apply,
            ),
            _field(
                "sys.sched.wifi.timeType",
                "Schedule mode",
                "number",
                _cfg(config, "sys.sched.wifi.timeType"),
                minimum=0,
                maximum=9,
                readonly=True,
                apply=apply,
            ),
        ]
    return fields


def feature_sections(config):
    """Return the UI feature schema for the live ``cfm`` config."""
    config = config or {}
    sections = []

    wisp_fields = [
        _field(
            "wlan1.x_extend_enable",
            "WISP client enabled",
            "checkbox",
            _cfg(config, "wlan1.x_extend_enable"),
            help_text="Join an upstream Wi-Fi network as a station",
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_ssid",
            "Upstream SSID",
            "text",
            _cfg(config, "wlan1.x_extend_ssid"),
            help_text="2.4/5 GHz upstream network name",
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_security",
            "Upstream security",
            "radio",
            _cfg(config, "wlan1.x_extend_security"),
            options=field_options(
                [
                    ("none", "Open"),
                    ("wpapsk", "WPA2-PSK"),
                    ("wpa", "WPA-Enterprise"),
                    ("wep", "WEP"),
                ]
            ),
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_wpapsk_type",
            "Upstream WPA mode",
            "radio",
            _cfg(config, "wlan1.x_extend_wpapsk_type"),
            options=field_options(
                [("psk", "WPA-PSK"), ("psk2", "WPA2-PSK"), ("psk+psk2", "WPA/WPA2-PSK")]
            ),
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_wpapsk_crypto",
            "Upstream encryption",
            "select",
            _cfg(config, "wlan1.x_extend_wpapsk_crypto"),
            options=field_options(
                [("aes", "AES"), ("tkip", "TKIP"), ("aes+tkip", "AES+TKIP")]
            ),
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_wpapsk_key",
            "Upstream password",
            "password",
            _cfg(config, "wlan1.x_extend_wpapsk_key"),
            secret=True,
            help_text="8-63 characters, or 64 hex digits",
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_wps_enable",
            "Upstream WPS",
            "checkbox",
            _cfg(config, "wlan1.x_extend_wps_enable"),
            apply="wisp",
        ),
        _field(
            "wlan1.x_extend_mac",
            "Upstream BSSID",
            "text",
            _cfg(config, "wlan1.x_extend_mac"),
            placeholder="aa:bb:cc:dd:ee:ff",
            help_text="Optional; leave empty to scan",
            apply="wisp",
        ),
        _field(
            "wl.wisp.access_mode",
            "WISP addressing",
            "radio",
            _cfg(config, "wl.wisp.access_mode"),
            options=field_options(
                [("dhcp", "DHCP"), ("static", "Static"), ("pppoe", "PPPoE")]
            ),
            apply="wisp",
        ),
        _field(
            "wl.wisp.ip",
            "Static WISP IP",
            "text",
            _cfg(config, "wl.wisp.ip"),
            placeholder="0.0.0.0",
            supported=False,
            reason="static WISP IP key absent on this firmware",
            apply="wisp",
        ),
        _field(
            "wl.wisp.mask",
            "Static WISP mask",
            "text",
            _cfg(config, "wl.wisp.mask"),
            placeholder="255.255.255.0",
            apply="wisp",
        ),
        _field(
            "wl.wisp.gateway",
            "Static WISP gateway",
            "text",
            _cfg(config, "wl.wisp.gateway"),
            apply="wisp",
        ),
        _field(
            "wl.wisp.mtu",
            "WISP MTU",
            "number",
            _cfg(config, "wl.wisp.mtu"),
            minimum=576,
            maximum=1500,
            apply="wisp",
        ),
        _field(
            "wl.wisp.dns1",
            "WISP DNS 1",
            "text",
            _cfg(config, "wl.wisp.dns1"),
            apply="wisp",
        ),
        _field(
            "wl.wisp.dns2",
            "WISP DNS 2",
            "text",
            _cfg(config, "wl.wisp.dns2"),
            apply="wisp",
        ),
        _field(
            "sys.workmode",
            "Work mode",
            "readonly",
            _cfg(config, "sys.workmode"),
            readonly=True,
            apply="none",
        ),
    ]
    sections.append(
        _section(
            "wisp",
            "Internet / WISP",
            "Upstream station, addressing and DNS",
            "wisp",
            wisp_fields,
            notes=[
                "Saving runs cfm post netctrl WISP down/up and verifies the wpa_cli link state.",
                "Static WISP IP is unavailable: wl.wisp.ip is absent from this firmware; mask/gateway keys exist.",
                "The WISP station MAC has its own panel (GET/POST /api/mac); wlan1_mac = STA - 3.",
            ],
        )
    )

    wan_fields = [
        _field(
            "wan1.mac.clone.en",
            "Clone WAN MAC",
            "checkbox",
            _cfg(config, "wan1.mac.clone.en"),
            apply="reboot",
        ),
        _field(
            "wan1.mac.clone.type",
            "Clone type",
            "select",
            _cfg(config, "wan1.mac.clone.type"),
            options=field_options(
                [("0", "Default"), ("1", "Clone computer"), ("2", "Manual MAC")]
            ),
            help_text="Stock selector; type 2 uses wan1.macaddr",
            apply="reboot",
        ),
        _field(
            "wan1.macaddr",
            "WAN MAC address",
            "text",
            _cfg(config, "wan1.macaddr"),
            placeholder="aa:bb:cc:dd:ee:ff",
            apply="reboot",
        ),
        _field(
            "iptv.enable",
            "IPTV enabled",
            "checkbox",
            _cfg(config, "iptv.enable"),
            apply="reboot",
        ),
        _field(
            "iptv.stb.enable",
            "IPTV set-top box",
            "checkbox",
            _cfg(config, "iptv.stb.enable"),
            apply="reboot",
        ),
        _field(
            "adv.iptv.stbport",
            "STB port",
            "number",
            _cfg(config, "adv.iptv.stbport"),
            minimum=1,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "adv.iptv.wanport",
            "IPTV WAN port",
            "number",
            _cfg(config, "adv.iptv.wanport"),
            minimum=1,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "adv.iptv.stbpvid",
            "STB PVID",
            "text",
            _cfg(config, "adv.iptv.stbpvid"),
            apply="reboot",
        ),
        _field(
            "adv.iptv.stballvlans",
            "STB all VLANs",
            "text",
            _cfg(config, "adv.iptv.stballvlans"),
            apply="reboot",
        ),
        _field(
            "adv.iptv.stboldvlans",
            "STB old VLANs",
            "text",
            _cfg(config, "adv.iptv.stboldvlans"),
            apply="reboot",
        ),
        _field(
            "igmp.enable",
            "IGMP snooping",
            "checkbox",
            _cfg(config, "igmp.enable"),
            apply="reboot",
        ),
        _field(
            "multiWAN.demon",
            "Dual-WAN",
            "checkbox",
            _cfg(config, "multiWAN.demon"),
            help_text="Enables the stock multi-WAN daemon; can interrupt WISP routing",
            apply="reboot",
        ),
        _field(
            "wan.detecttype",
            "WAN detect type",
            "readonly",
            _cfg(config, "wan.detecttype"),
            readonly=True,
            apply="none",
        ),
        _field(
            "wan.detecttype.enable",
            "WAN detect enabled",
            "readonly",
            _cfg(config, "wan.detecttype.enable"),
            readonly=True,
            apply="none",
        ),
    ]
    sections.append(
        _section(
            "wan",
            "WAN / IPTV",
            "WAN MAC clone, IPTV VLANs and dual-WAN",
            "reboot",
            wan_fields,
            notes=["WAN-side changes are applied by rebooting the router."],
        )
    )

    ddns_fields = []
    for index in range(1, 5):
        prefix = f"adv.ddns{index}"
        ddns_fields += [
            _field(
                f"{prefix}.en",
                f"DDNS {index} enabled",
                "checkbox",
                _cfg(config, f"{prefix}.en"),
                apply="reboot",
            ),
            _field(
                f"{prefix}.type",
                f"DDNS {index} provider",
                "text",
                _cfg(config, f"{prefix}.type"),
                apply="reboot",
            ),
            _field(
                f"{prefix}.user",
                f"DDNS {index} user",
                "text",
                _cfg(config, f"{prefix}.user"),
                apply="reboot",
            ),
            _field(
                f"{prefix}.pwd",
                f"DDNS {index} password",
                "password",
                _cfg(config, f"{prefix}.pwd"),
                secret=True,
                apply="reboot",
            ),
            _field(
                f"{prefix}.domain",
                f"DDNS {index} domain",
                "text",
                _cfg(config, f"{prefix}.domain"),
                apply="reboot",
            ),
            _field(
                f"{prefix}.status",
                f"DDNS {index} status",
                "readonly",
                _cfg(config, f"{prefix}.status"),
                readonly=True,
                apply="none",
            ),
        ]
    sections.append(
        _section(
            "ddns",
            "Dynamic DNS",
            "Four DDNS providers",
            "reboot",
            ddns_fields,
            notes=[
                "Provider identifiers are free text because the stock list varies by region."
            ],
        )
    )

    sections.append(
        _section(
            "wifi24",
            "Wi-Fi 2.4 GHz",
            "Primary and guest AP, radio and schedule",
            "reboot",
            _wifi_fields(config, 0),
            notes=[
                "Radio, security and schedule changes are applied by rebooting the router."
            ],
        )
    )
    sections.append(
        _section(
            "wifi5",
            "Wi-Fi 5 GHz",
            "Primary and guest AP and radio",
            "reboot",
            _wifi_fields(config, 1),
            notes=[
                "Radio, security and bandwidth changes are applied by rebooting the router."
            ],
        )
    )

    lan_fields = [
        _field(
            "lan.ip", "LAN IP address", "text", _cfg(config, "lan.ip"), apply="reboot"
        ),
        _field(
            "lan.mask", "LAN netmask", "text", _cfg(config, "lan.mask"), apply="reboot"
        ),
        _field(
            "lan.dns.auto",
            "LAN DNS mode",
            "radio",
            _cfg(config, "lan.dns.auto"),
            options=field_options([("0", "Manual"), ("1", "Automatic")]),
            apply="reboot",
        ),
        _field(
            "lan.dns.hand1",
            "LAN DNS 1",
            "text",
            _cfg(config, "lan.dns.hand1"),
            apply="reboot",
        ),
        _field(
            "lan.dns.hand2",
            "LAN DNS 2",
            "text",
            _cfg(config, "lan.dns.hand2"),
            apply="reboot",
        ),
        _field(
            "dhcps.en",
            "DHCP server",
            "checkbox",
            _cfg(config, "dhcps.en"),
            apply="reboot",
        ),
        _field(
            "dhcps.start",
            "DHCP start",
            "text",
            _cfg(config, "dhcps.start"),
            apply="reboot",
        ),
        _field(
            "dhcps.end", "DHCP end", "text", _cfg(config, "dhcps.end"), apply="reboot"
        ),
        _field(
            "dhcps.leasetime",
            "DHCP lease (seconds)",
            "number",
            _cfg(config, "dhcps.leasetime"),
            minimum=60,
            maximum=31536000,
            apply="reboot",
        ),
        _field(
            "dhcps.dns1",
            "DHCP DNS 1",
            "text",
            _cfg(config, "dhcps.dns1"),
            apply="reboot",
        ),
        _field(
            "dhcps.dns2",
            "DHCP DNS 2",
            "text",
            _cfg(config, "dhcps.dns2"),
            apply="reboot",
        ),
        _field(
            "wl.guest.dhcps_enable",
            "Guest DHCP",
            "checkbox",
            _cfg(config, "wl.guest.dhcps_enable"),
            apply="reboot",
        ),
        _field(
            "wl.guest.dhcps_ip",
            "Guest gateway",
            "text",
            _cfg(config, "wl.guest.dhcps_ip"),
            apply="reboot",
        ),
        _field(
            "wl.guest.dhcps_ipstart",
            "Guest DHCP start",
            "text",
            _cfg(config, "wl.guest.dhcps_ipstart"),
            apply="reboot",
        ),
        _field(
            "wl.guest.dhcps_mask",
            "Guest netmask",
            "text",
            _cfg(config, "wl.guest.dhcps_mask"),
            apply="reboot",
        ),
        _field(
            "dhcps.gst.1.en",
            "Guest DHCP server",
            "checkbox",
            _cfg(config, "dhcps.gst.1.en"),
            apply="reboot",
        ),
        _field(
            "dhcps.gst.1.start",
            "Guest pool start",
            "text",
            _cfg(config, "dhcps.gst.1.start"),
            apply="reboot",
        ),
        _field(
            "dhcps.gst.1.end",
            "Guest pool end",
            "text",
            _cfg(config, "dhcps.gst.1.end"),
            apply="reboot",
        ),
        _field(
            "dhcps.gst.1.dns1",
            "Guest DNS 1",
            "text",
            _cfg(config, "dhcps.gst.1.dns1"),
            apply="reboot",
        ),
        _field(
            "dhcps.gst.1.dns2",
            "Guest DNS 2",
            "text",
            _cfg(config, "dhcps.gst.1.dns2"),
            apply="reboot",
        ),
        _field(
            "lan.webipen",
            "Remote web management",
            "checkbox",
            _cfg(config, "lan.webipen"),
            apply="reboot",
        ),
        _field(
            "lan.webip",
            "Remote web address",
            "text",
            _cfg(config, "lan.webip"),
            apply="reboot",
        ),
        _field(
            "lan.webport",
            "Web management port",
            "number",
            _cfg(config, "lan.webport"),
            minimum=1,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "lan.webiplansslen",
            "Remote web LAN only",
            "checkbox",
            _cfg(config, "lan.webiplansslen"),
            apply="reboot",
        ),
        _field(
            "lan.portmirror",
            "Port mirroring",
            "readonly",
            _cfg(config, "lan.portmirror"),
            readonly=True,
            apply="none",
        ),
        _field(
            "lan.snat.en",
            "LAN SNAT",
            "readonly",
            _cfg(config, "lan.snat.en"),
            readonly=True,
            apply="none",
        ),
        _field(
            "adv.snat.en",
            "Advanced SNAT",
            "readonly",
            _cfg(config, "adv.snat.en"),
            readonly=True,
            apply="none",
        ),
    ]
    sections.append(
        _section(
            "lan",
            "LAN / DHCP",
            "LAN addressing, DHCP pools and remote management",
            "reboot",
            lan_fields,
            notes=[
                "Changing the LAN IP drops the current connection; reconnect on the new address."
            ],
            unavailable=[
                {
                    "label": "Port mirroring / SNAT editors",
                    "reason": "The list format is not documented on this firmware; values are shown read-only.",
                }
            ],
        )
    )

    parent_fields = [
        _field(
            "parent.global.en",
            "Parental control enabled",
            "checkbox",
            _cfg(config, "parent.global.en"),
            apply="reboot",
        ),
        _field(
            "editor.parent.rules",
            "Parental rules",
            "info",
            "",
            readonly=True,
            supported=False,
            reason="Rule list format is not documented on this firmware",
            apply="reboot",
        ),
    ]
    sections.append(
        _section(
            "parental",
            "Parental Control",
            "Global parental-control switch",
            "reboot",
            parent_fields,
            unavailable=[
                {
                    "label": "Parental rules",
                    "reason": "Rule list format is not documented on this firmware; only the global switch is exposed.",
                }
            ],
        )
    )

    vpn_fields = [
        _field(
            "vpn.cli.type",
            "VPN client type",
            "radio",
            _cfg(config, "vpn.cli.type"),
            options=field_options([("pptp", "PPTP"), ("l2tp", "L2TP")]),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpEnable",
            "PPTP client",
            "checkbox",
            _cfg(config, "vpn.cli.pptpEnable"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpEnable",
            "L2TP client",
            "checkbox",
            _cfg(config, "vpn.cli.l2tpEnable"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpservIP",
            "PPTP server",
            "text",
            _cfg(config, "vpn.cli.pptpservIP"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpPUN",
            "PPTP user",
            "text",
            _cfg(config, "vpn.cli.pptpPUN"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpPPW",
            "PPTP password",
            "password",
            _cfg(config, "vpn.cli.pptpPPW"),
            secret=True,
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpMPPE",
            "PPTP MPPE",
            "checkbox",
            _cfg(config, "vpn.cli.pptpMPPE"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpMPPE.op",
            "PPTP MPPE bits",
            "select",
            _cfg(config, "vpn.cli.pptpMPPE.op"),
            options=field_options([("40", "40 bit"), ("128", "128 bit")]),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpnetseg",
            "PPTP remote network",
            "text",
            _cfg(config, "vpn.cli.pptpnetseg"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpnetmsk",
            "PPTP remote mask",
            "text",
            _cfg(config, "vpn.cli.pptpnetmsk"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.pptpwanid",
            "PPTP WAN",
            "number",
            _cfg(config, "vpn.cli.pptpwanid"),
            minimum=1,
            maximum=8,
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpservIP",
            "L2TP server",
            "text",
            _cfg(config, "vpn.cli.l2tpservIP"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpPUN",
            "L2TP user",
            "text",
            _cfg(config, "vpn.cli.l2tpPUN"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpPPW",
            "L2TP password",
            "password",
            _cfg(config, "vpn.cli.l2tpPPW"),
            secret=True,
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpMPPE",
            "L2TP MPPE",
            "checkbox",
            _cfg(config, "vpn.cli.l2tpMPPE"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpnetseg",
            "L2TP remote network",
            "text",
            _cfg(config, "vpn.cli.l2tpnetseg"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpnetmsk",
            "L2TP remote mask",
            "text",
            _cfg(config, "vpn.cli.l2tpnetmsk"),
            apply="reboot",
        ),
        _field(
            "vpn.cli.l2tpwanid",
            "L2TP WAN",
            "number",
            _cfg(config, "vpn.cli.l2tpwanid"),
            minimum=1,
            maximum=8,
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpdEnable",
            "PPTP server",
            "checkbox",
            _cfg(config, "vpn.ser.pptpdEnable"),
            apply="reboot",
        ),
        _field(
            "vpn.ser.l2tpdEnable",
            "L2TP server",
            "checkbox",
            _cfg(config, "vpn.ser.l2tpdEnable"),
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpserver",
            "PPTP server address",
            "text",
            _cfg(config, "vpn.ser.pptpserver"),
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpipcli",
            "PPTP client range",
            "text",
            _cfg(config, "vpn.ser.pptpipcli"),
            placeholder="10.0.0.100-200",
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpdmppe",
            "PPTP server MPPE",
            "checkbox",
            _cfg(config, "vpn.ser.pptpdmppe"),
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpdnetseg",
            "PPTP server network",
            "text",
            _cfg(config, "vpn.ser.pptpdnetseg"),
            apply="reboot",
        ),
        _field(
            "vpn.ser.pptpwanid",
            "PPTP server WAN",
            "number",
            _cfg(config, "vpn.ser.pptpwanid"),
            minimum=1,
            maximum=8,
            apply="reboot",
        ),
        _field(
            "vpn.ser.mode",
            "VPN server mode",
            "readonly",
            _cfg(config, "vpn.ser.mode"),
            readonly=True,
            apply="none",
        ),
        _field(
            "vpn.ser.modiuser",
            "VPN server RADIUS user",
            "readonly",
            _cfg(config, "vpn.ser.modiuser"),
            readonly=True,
            apply="none",
        ),
    ]
    for slot in range(9):
        key = f"vpn.ser.pptpuser{slot}"
        vpn_fields.append(
            _field(
                key,
                f"VPN user {slot + 1}",
                "info",
                "",
                readonly=True,
                supported=False,
                reason="User slots use an undocumented composite format",
                apply="reboot",
            )
        )
    sections.append(
        _section(
            "vpn",
            "VPN",
            "PPTP/L2TP client and server",
            "reboot",
            vpn_fields,
            notes=["VPN settings are applied by rebooting the router."],
            unavailable=[
                {
                    "label": "VPN server user slots",
                    "reason": "vpn.ser.pptpuserN uses an undocumented composite format; manage users in the stock UI.",
                }
            ],
        )
    )

    gaming_fields = [
        _field(
            "oppoGameAccelEn",
            "Game acceleration",
            "checkbox",
            _cfg(config, "oppoGameAccelEn"),
            apply="reboot",
        ),
        _field(
            "adv.qos.en",
            "QoS enabled",
            "checkbox",
            _cfg(config, "adv.qos.en"),
            apply="reboot",
        ),
        _field(
            "adv.qos.mode",
            "QoS mode",
            "select",
            _cfg(config, "adv.qos.mode"),
            options=field_options([("0", "Mode 0"), ("1", "Mode 1"), ("2", "Mode 2")]),
            help_text="Stock QoS selector; the label meaning is region-specific",
            apply="reboot",
        ),
        _field(
            "qos.auto.en",
            "Automatic QoS",
            "checkbox",
            _cfg(config, "qos.auto.en"),
            apply="reboot",
        ),
        _field(
            "qos.auto.mode",
            "Automatic QoS mode",
            "select",
            _cfg(config, "qos.auto.mode"),
            options=field_options([("0", "Mode 0"), ("1", "Mode 1"), ("2", "Mode 2")]),
            apply="reboot",
        ),
        _field(
            "qos.ucloud.flag",
            "Cloud QoS",
            "readonly",
            _cfg(config, "qos.ucloud.flag"),
            readonly=True,
            apply="none",
        ),
    ]
    sections.append(
        _section(
            "gaming",
            "Gaming / QoS",
            "Game acceleration and QoS switches",
            "reboot",
            gaming_fields,
            unavailable=[
                {
                    "label": "Per-client bandwidth / QoS lists",
                    "reason": "adv.qos.list*, bandwidth.mode.* and adv.p2p.* formats are not documented; left read-only.",
                }
            ],
        )
    )

    advanced_fields = [
        _field(
            "wan1.dmzen",
            "DMZ enabled",
            "checkbox",
            _cfg(config, "wan1.dmzen"),
            apply="reboot",
        ),
        _field(
            "wan1.dmzip", "DMZ host", "text", _cfg(config, "wan1.dmzip"), apply="reboot"
        ),
        _field(
            "adv.upnp.en",
            "UPnP",
            "checkbox",
            _cfg(config, "adv.upnp.en"),
            apply="reboot",
        ),
        _field(
            "adv.upnp.manufacturer",
            "UPnP manufacturer",
            "readonly",
            _cfg(config, "adv.upnp.manufacturer"),
            readonly=True,
            apply="none",
        ),
        _field(
            "adv.upnp.osname",
            "UPnP model",
            "readonly",
            _cfg(config, "adv.upnp.osname"),
            readonly=True,
            apply="none",
        ),
        _field(
            "adv.upnp.osurl",
            "UPnP URL",
            "readonly",
            _cfg(config, "adv.upnp.osurl"),
            readonly=True,
            apply="none",
        ),
        _field(
            "adv.upnp.osversion",
            "UPnP OS version",
            "readonly",
            _cfg(config, "adv.upnp.osversion"),
            readonly=True,
            apply="none",
        ),
        _field(
            "adv.upnp.version",
            "UPnP version",
            "readonly",
            _cfg(config, "adv.upnp.version"),
            readonly=True,
            apply="none",
        ),
        _field(
            "usb.samba.enable",
            "Samba",
            "checkbox",
            _cfg(config, "usb.samba.enable"),
            apply="reboot",
        ),
        _field(
            "usb.samba.devicename",
            "Samba device name",
            "text",
            _cfg(config, "usb.samba.devicename"),
            apply="reboot",
        ),
        _field(
            "usb.samba.workgroup",
            "Samba workgroup",
            "text",
            _cfg(config, "usb.samba.workgroup"),
            apply="reboot",
        ),
        _field(
            "usb.samba.user",
            "Samba user",
            "text",
            _cfg(config, "usb.samba.user"),
            apply="reboot",
        ),
        _field(
            "usb.samba.pwd",
            "Samba password",
            "password",
            _cfg(config, "usb.samba.pwd"),
            secret=True,
            apply="reboot",
        ),
        _field(
            "usb.samba.guest.user",
            "Samba guest user",
            "text",
            _cfg(config, "usb.samba.guest.user"),
            apply="reboot",
        ),
        _field(
            "usb.samba.guest.pwd",
            "Samba guest password",
            "password",
            _cfg(config, "usb.samba.guest.pwd"),
            secret=True,
            apply="reboot",
        ),
        _field(
            "usb.samba.guest.acess",
            "Samba guest access",
            "select",
            _cfg(config, "usb.samba.guest.acess"),
            options=field_options([("r", "Read-only"), ("rw", "Read/write")]),
            apply="reboot",
        ),
        _field(
            "usb.ftp.enable",
            "FTP",
            "checkbox",
            _cfg(config, "usb.ftp.enable"),
            apply="reboot",
        ),
        _field(
            "usb.ftp.port",
            "FTP port",
            "number",
            _cfg(config, "usb.ftp.port"),
            minimum=1,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "usb.ftp.user",
            "FTP user",
            "text",
            _cfg(config, "usb.ftp.user"),
            apply="reboot",
        ),
        _field(
            "usb.ftp.pwd",
            "FTP password",
            "password",
            _cfg(config, "usb.ftp.pwd"),
            secret=True,
            apply="reboot",
        ),
        _field(
            "usb.ftp.charset",
            "FTP charset",
            "select",
            _cfg(config, "usb.ftp.charset"),
            options=field_options([("GBK", "GBK"), ("UTF-8", "UTF-8")]),
            apply="reboot",
        ),
        _field(
            "usb.ftp.remote.acess",
            "FTP remote access",
            "text",
            _cfg(config, "usb.ftp.remote.acess"),
            apply="reboot",
        ),
        _field(
            "usb.ftp.remote.port",
            "FTP remote port",
            "number",
            _cfg(config, "usb.ftp.remote.port"),
            minimum=1,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "usb.ippd.enable",
            "USB printer",
            "checkbox",
            _cfg(config, "usb.ippd.enable"),
            apply="reboot",
        ),
        _field("dlna.en", "DLNA", "checkbox", _cfg(config, "dlna.en"), apply="reboot"),
        _field(
            "dlna.server.name",
            "DLNA server name",
            "text",
            _cfg(config, "dlna.server.name"),
            apply="reboot",
        ),
        _field(
            "firewall.pingwan",
            "Respond to WAN ping",
            "checkbox",
            _cfg(config, "firewall.pingwan"),
            apply="reboot",
        ),
        _field(
            "security.arp.en",
            "ARP anti-spoof",
            "checkbox",
            _cfg(config, "security.arp.en"),
            apply="reboot",
        ),
        _field(
            "security.arp.timetmp",
            "ARP check interval",
            "number",
            _cfg(config, "security.arp.timetmp"),
            minimum=1,
            maximum=3600,
            apply="reboot",
        ),
        _field(
            "snmp.enable",
            "SNMP",
            "checkbox",
            _cfg(config, "snmp.enable"),
            apply="reboot",
        ),
        _field(
            "snmp.devicename",
            "SNMP device name",
            "text",
            _cfg(config, "snmp.devicename"),
            apply="reboot",
        ),
        _field(
            "ucloud.en",
            "Cloud management",
            "readonly",
            _cfg(config, "ucloud.en"),
            readonly=True,
            apply="none",
        ),
        _field(
            "cloud.account",
            "Cloud account",
            "readonly",
            _cfg(config, "cloud.account"),
            readonly=True,
            apply="none",
        ),
        _field(
            "cloud.register_status",
            "Cloud status",
            "readonly",
            _cfg(config, "cloud.register_status"),
            readonly=True,
            apply="none",
        ),
        _field(
            "editor.virtual_server",
            "Virtual server",
            "info",
            "",
            readonly=True,
            help_text="GET/POST /api/virtual-server",
            apply="reboot",
        ),
        _field(
            "editor.static_routes",
            "Static routes",
            "info",
            "",
            readonly=True,
            help_text="GET/POST /api/static-routes",
            apply="reboot",
        ),
        _field(
            "editor.dhcp_static",
            "DHCP static leases",
            "info",
            "",
            readonly=True,
            help_text="GET/POST /api/dhcp/static",
            apply="reboot",
        ),
        _field(
            "editor.ipbind",
            "IP-MAC bindings",
            "info",
            "",
            readonly=True,
            help_text="GET/POST /api/ipbind",
            apply="reboot",
        ),
        _field(
            "editor.mac_filter",
            "Wireless MAC filter",
            "info",
            "",
            readonly=True,
            help_text="GET/POST /api/mac-filter?iface=wlan0|wlan1",
            apply="reboot",
        ),
    ]
    sections.append(
        _section(
            "advanced",
            "Advanced",
            "Port forwarding, routes, USB services, firewall and cloud",
            "reboot",
            advanced_fields,
            unavailable=[
                {"label": "Xunlei download", "reason": "No cfm keys on this firmware"},
                {"label": "TR-069", "reason": "No cfm keys on this firmware"},
                {
                    "label": "Portal / authentication",
                    "reason": "auth.* and portal.* have no documented writable schema",
                },
                {
                    "label": "URL / P2P / application filters",
                    "reason": "filter.* list formats are undocumented; not exposed",
                },
                {
                    "label": "Per-client QoS lists",
                    "reason": "adv.qos.list*, bandwidth.mode.* formats are undocumented",
                },
            ],
        )
    )

    system_fields = [
        _field(
            "sys.timemode",
            "Time mode",
            "radio",
            _cfg(config, "sys.timemode"),
            options=field_options([("auto", "Automatic (SNTP)"), ("manual", "Manual")]),
            apply="reboot",
        ),
        _field(
            "sys.timentpserver",
            "NTP server",
            "text",
            _cfg(config, "sys.timentpserver"),
            apply="reboot",
        ),
        _field(
            "sys.timezone",
            "Timezone index",
            "number",
            _cfg(config, "sys.timezone"),
            minimum=0,
            maximum=100,
            help_text="Stock timezone index (this unit: 17)",
            apply="reboot",
        ),
        _field(
            "sys.timesyn",
            "SNTP enabled",
            "checkbox",
            _cfg(config, "sys.timesyn"),
            apply="reboot",
        ),
        _field(
            "sys.DST.en",
            "Daylight saving",
            "checkbox",
            _cfg(config, "sys.DST.en"),
            apply="reboot",
        ),
        _field(
            "sys.hostname",
            "Hostname",
            "text",
            _cfg(config, "sys.hostname"),
            apply="reboot",
        ),
        _field(
            "sys.led.state",
            "LEDs enabled",
            "checkbox",
            _cfg(config, "sys.led.state"),
            apply="reboot",
        ),
        _field(
            "sys.sched.led.type",
            "LED schedule mode",
            "select",
            _cfg(config, "sys.sched.led.type"),
            options=field_options(
                [("open", "On during window"), ("close", "Off during window")]
            ),
            apply="reboot",
        ),
        _field(
            "sys.sched.led.time",
            "LED schedule window",
            "text",
            _cfg(config, "sys.sched.led.time"),
            placeholder="00:00-07:00",
            apply="reboot",
        ),
        _field(
            "sys.sched.led.closetype",
            "LED off mode",
            "text",
            _cfg(config, "sys.sched.led.closetype"),
            apply="reboot",
        ),
        _field(
            "sys.admin_password",
            "Admin password",
            "password",
            "",
            secret=True,
            help_text="Plaintext; stored as md5(sys.userpass) exactly like the stock UI",
            apply="reboot",
        ),
        _field(
            "sys.username",
            "Admin username",
            "readonly",
            _cfg(config, "sys.username"),
            readonly=True,
            apply="none",
        ),
        _field(
            "sys.baseusername",
            "Base username",
            "readonly",
            _cfg(config, "sys.baseusername"),
            readonly=True,
            apply="none",
        ),
        _field(
            "sys.schedulereboot.enable",
            "Scheduled reboot",
            "checkbox",
            _cfg(config, "sys.schedulereboot.enable"),
            apply="reboot",
        ),
        _field(
            "sys.schedulereboot.type",
            "Reboot schedule type",
            "number",
            _cfg(config, "sys.schedulereboot.type"),
            minimum=0,
            maximum=9,
            apply="reboot",
        ),
        _field(
            "sys.schedulereboot.interval",
            "Reboot interval (minutes)",
            "number",
            _cfg(config, "sys.schedulereboot.interval"),
            minimum=1,
            maximum=10080,
            apply="reboot",
        ),
        _field(
            "sys.schedulereboot.end_time",
            "Reboot time",
            "text",
            _cfg(config, "sys.schedulereboot.end_time"),
            placeholder="05:30",
            apply="reboot",
        ),
        _field(
            "sys.schedulereboot.wday",
            "Reboot days",
            "text",
            _cfg(config, "sys.schedulereboot.wday"),
            placeholder="1;1;1;1;1;1;1",
            apply="reboot",
        ),
        _field(
            "sys.powersleep.enable",
            "Power saving",
            "checkbox",
            _cfg(config, "sys.powersleep.enable"),
            apply="reboot",
        ),
        _field(
            "sys.powersleep.type",
            "Power saving type",
            "number",
            _cfg(config, "sys.powersleep.type"),
            minimum=0,
            maximum=9,
            apply="reboot",
        ),
        _field(
            "sys.powersleep.start_time",
            "Power saving start",
            "text",
            _cfg(config, "sys.powersleep.start_time"),
            placeholder="00:00",
            apply="reboot",
        ),
        _field(
            "sys.powersleep.end_time",
            "Power saving end",
            "text",
            _cfg(config, "sys.powersleep.end_time"),
            placeholder="07:00",
            apply="reboot",
        ),
        _field(
            "sys.powersleep.wday",
            "Power saving days",
            "text",
            _cfg(config, "sys.powersleep.wday"),
            placeholder="1;1;1;1;1;1;1",
            apply="reboot",
        ),
        _field(
            "sys.logs_en",
            "System log enabled",
            "checkbox",
            _cfg(config, "sys.logs_en"),
            apply="reboot",
        ),
        _field(
            "sys.maxconn",
            "Max connections",
            "number",
            _cfg(config, "sys.maxconn"),
            minimum=100,
            maximum=65535,
            apply="reboot",
        ),
        _field(
            "sys.sslenable",
            "HTTPS web UI",
            "checkbox",
            _cfg(config, "sys.sslenable"),
            apply="reboot",
        ),
        _field(
            "sys.alarm.switch",
            "Alarm switches",
            "readonly",
            _cfg(config, "sys.alarm.switch"),
            readonly=True,
            apply="none",
        ),
        _field(
            "editor.logs",
            "System log",
            "info",
            "",
            readonly=True,
            help_text="GET /api/logs and POST /api/logs/clear",
            apply="none",
        ),
        _field(
            "editor.backup_config",
            "Config backup",
            "info",
            "",
            readonly=True,
            help_text="GET /api/backup/config",
            apply="none",
        ),
        _field(
            "editor.backup_mtd",
            "Flash backup",
            "info",
            "",
            readonly=True,
            help_text="GET /api/backup/mtd/<0-9>",
            apply="none",
        ),
        _field(
            "editor.firmware",
            "Firmware staging",
            "info",
            "",
            readonly=True,
            help_text="POST /api/firmware, GET /api/firmware/status, POST /api/firmware/flash",
            apply="none",
        ),
    ]
    sections.append(
        _section(
            "system",
            "System",
            "Time, identity, LEDs, passwords, schedules and backups",
            "reboot",
            system_fields,
            notes=["Most system changes are applied by rebooting the router."],
            unavailable=[
                {
                    "label": "Factory reset",
                    "reason": "No documented non-destructive cfm path; use the stock UI or the hardware reset button.",
                },
                {
                    "label": "Online upgrade",
                    "reason": "The stock online-upgrade service is not driven by cfm, and local flashing is disabled because this firmware has no md5sum/openssl to verify an image.",
                },
            ],
        )
    )
    return sections


def feature_field_map(sections):
    mapping = {}
    for section in sections or []:
        for field in section.get("fields", []):
            mapping[field["key"]] = (section, field)
    return mapping


# ------------------------------------------------------------------ list editors


def _indexed_keys(config, prefix):
    pattern = re.compile(r"^" + re.escape(prefix) + r"(\d+)$")
    found = []
    for key in config or {}:
        match = pattern.match(key)
        if match:
            found.append((int(match.group(1)), key))
    return [key for _index, key in sorted(found)]


def _split_entries(raw):
    return [entry.strip() for entry in _text(raw).split("~") if entry.strip()]


def _boolish(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def parse_virtual_servers(config):
    items = []
    for key in _indexed_keys(config, "adv.virtualser.list"):
        for entry in _split_entries(_cfg(config, key)):
            parts = entry.split(",")
            if len(parts) != 4:
                continue
            ip, in_port, out_port, proto = parts
            try:
                items.append(
                    {
                        "ip": validate_ipv4(ip),
                        "in_port": int(validate_port(in_port)),
                        "out_port": int(validate_port(out_port)),
                        "protocol": int(validate_int(proto, 0, 2, "protocol")),
                    }
                )
            except ValidationError:
                continue
    return items


def serialize_virtual_servers(items, old_count=0):
    if len(items) > MAX_VIRTUAL:
        raise ValidationError(f"at most {MAX_VIRTUAL} virtual-server rules are allowed")
    entries = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValidationError(f"rule {index} must be an object")
        ip = validate_ipv4(item.get("ip"))
        in_port = validate_port(item.get("in_port"))
        out_port = validate_port(item.get("out_port"))
        proto = validate_int(item.get("protocol", 0), 0, 2, "protocol")
        entries.append(f"{ip},{in_port},{out_port},{proto}")
    pairs = {}
    for index, entry in enumerate(entries, 1):
        pairs[f"adv.virtualser.list{index}"] = entry
    # Count keys are written last so a row failure cannot advertise rows that
    # were never stored.
    pairs["adv.virtualser.listnum"] = str(len(entries))
    for index in range(len(entries) + 1, max(old_count, len(entries)) + 1):
        pairs[f"adv.virtualser.list{index}"] = ""
    return pairs


def parse_static_routes(config):
    items = []
    for key in _indexed_keys(config, "adv.staticroute.list"):
        for entry in _split_entries(_cfg(config, key)):
            parts = entry.split(",")
            if len(parts) != 4:
                continue
            network, mask, gateway, iface = parts
            try:
                items.append(
                    {
                        "network": validate_ipv4(network),
                        "mask": validate_netmask(mask),
                        "gateway": validate_ipv4(gateway, allow_empty=True)
                        or "0.0.0.0",
                        "iface": _reject_strict(iface or "br0", "interface"),
                    }
                )
            except ValidationError:
                continue
    return items


def serialize_static_routes(items, old_count=0):
    if len(items) > MAX_STATIC_ROUTES:
        raise ValidationError(f"at most {MAX_STATIC_ROUTES} routes are allowed")
    entries = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValidationError(f"route {index} must be an object")
        network = validate_ipv4(item.get("network"))
        mask = validate_netmask(item.get("mask"))
        gateway = validate_ipv4(item.get("gateway"), allow_empty=True) or "0.0.0.0"
        iface = _reject_strict(_text(item.get("iface") or "br0").strip(), "interface")
        if not re.match(r"^[A-Za-z0-9_.:-]{1,16}$", iface):
            raise ValidationError("invalid interface name")
        entries.append(f"{network},{mask},{gateway},{iface}")
    pairs = {}
    for index, entry in enumerate(entries, 1):
        pairs[f"adv.staticroute.list{index}"] = entry
    pairs["adv.staticroute.listnum"] = str(len(entries))
    for index in range(len(entries) + 1, max(old_count, len(entries)) + 1):
        pairs[f"adv.staticroute.list{index}"] = ""
    return pairs


def parse_dhcp_static(config):
    items = []
    for key in _indexed_keys(config, "dhcps.Staticip"):
        raw = _cfg(config, key).strip()
        if not raw:
            continue
        parts = raw.split(";")
        if len(parts) < 3:
            continue
        ip, mac, enabled = parts[0], parts[1], parts[2]
        try:
            items.append(
                {
                    "ip": validate_ipv4(ip),
                    "mac": validate_mac(mac),
                    "enabled": enabled.strip() == "1",
                }
            )
        except ValidationError:
            continue
    return items


def serialize_dhcp_static(items, old_count=0):
    if len(items) > MAX_DHCP_STATIC:
        raise ValidationError(f"at most {MAX_DHCP_STATIC} static leases are allowed")
    values = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValidationError(f"lease {index} must be an object")
        ip = validate_ipv4(item.get("ip"))
        mac = validate_mac(item.get("mac"))
        enabled = "1" if _boolish(item.get("enabled")) else "0"
        values.append(f"{ip};{mac};{enabled}")
    pairs = {}
    for index, value in enumerate(values, 1):
        pairs[f"dhcps.Staticip{index}"] = value
    pairs["dhcps.Staticnum"] = str(len(values))
    for index in range(len(values) + 1, max(old_count, len(values)) + 1):
        pairs[f"dhcps.Staticip{index}"] = ""
    return pairs


def parse_ipbind(config):
    items = []
    count_raw = _cfg(config, "security.ipbind.listnum").strip()
    count = int(count_raw) if count_raw.isdigit() else None
    for key in _indexed_keys(config, "security.ipbind.list"):
        if count is not None:
            suffix = key.rsplit("list", 1)[-1]
            if suffix.isdigit() and int(suffix) > count:
                continue
        raw = _cfg(config, key)
        for entry in raw.split("\n"):
            entry = entry.strip()
            if not entry:
                continue
            parts = entry.split("\r")
            if len(parts) < 3:
                continue
            name, mac, ip = parts[0], parts[1], parts[2]
            if not name:
                continue
            try:
                items.append(
                    {
                        "name": _text(urllib.parse.unquote(name))[:64],
                        "mac": validate_mac(mac),
                        "ip": validate_ipv4(ip),
                    }
                )
            except ValidationError:
                continue
    return {
        "enabled": _cfg(config, "security.ipbindenable").strip() == "1",
        "mode": _to_int(_cfg(config, "security.ipbindmode"), 0),
        "items": items,
        "max": MAX_IPBIND,
    }


def serialize_ipbind(items, enabled=False, mode=0, old_count=0):
    if len(items) > MAX_IPBIND:
        raise ValidationError(f"at most {MAX_IPBIND} bindings are allowed")
    entries = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValidationError(f"binding {index} must be an object")
        name = validate_raw_value(item.get("name"), cap=64)
        if not name.strip():
            raise ValidationError("binding name must not be empty")
        if "\r" in name or "\n" in name:
            raise ValidationError("binding name must not contain newlines")
        mac = validate_mac(item.get("mac"))
        ip = validate_ipv4(item.get("ip"))
        entries.append(f"{name}\r{mac}\r{ip}\n")
    pairs = {}
    for index, entry in enumerate(entries, 1):
        pairs[f"security.ipbind.list{index}"] = entry
    pairs["security.ipbind.listnum"] = str(len(entries))
    for index in range(len(entries) + 1, max(old_count, len(entries)) + 1):
        pairs[f"security.ipbind.list{index}"] = ""
    # Enable/mode are last: callers that bulk-write this mapping cannot arm a
    # partial row set.
    pairs["security.ipbindenable"] = "1" if _boolish(enabled) else "0"
    pairs["security.ipbindmode"] = validate_int(mode, 0, 1, "mode")
    return pairs


MAC_FILTER_MODES = ("disabled", "allow", "deny")


def parse_mac_filter(config, iface="wlan0"):
    if iface not in ("wlan0", "wlan1"):
        raise ValidationError("iface must be wlan0 or wlan1")
    base = iface
    mode = _cfg(config, f"{base}.0_bss_macmode").strip().lower() or "disabled"
    if mode not in MAC_FILTER_MODES:
        mode = "disabled"
    items = []
    for key in _indexed_keys(config, f"{base}.0_bss_maclist"):
        raw = _cfg(config, key).strip()
        if not raw:
            continue
        parts = raw.split(",")
        if len(parts) != 2:
            continue
        try:
            items.append(
                {"mac": validate_mac(parts[0]), "enabled": parts[1].strip() == "1"}
            )
        except ValidationError:
            continue
    return {
        "iface": iface,
        "mode": mode,
        "items": items,
        "max": _to_int(_cfg(config, f"{base}.0_bss_macnum"), MAX_MAC_FILTER)
        or MAX_MAC_FILTER,
    }


def serialize_mac_filter(items, mode="disabled", iface="wlan0", old_count=0):
    if iface not in ("wlan0", "wlan1"):
        raise ValidationError("iface must be wlan0 or wlan1")
    mode = _text(mode).strip().lower() or "disabled"
    if mode not in MAC_FILTER_MODES:
        raise ValidationError("mode must be disabled, allow or deny")
    if len(items) > MAX_MAC_FILTER:
        raise ValidationError(
            f"at most {MAX_MAC_FILTER} MAC filter entries are allowed"
        )
    entries = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValidationError(f"entry {index} must be an object")
        mac = validate_mac(item.get("mac"))
        enabled = "1" if _boolish(item.get("enabled")) else "0"
        entries.append(f"{mac},{enabled}")
    pairs = {}
    for index, entry in enumerate(entries, 1):
        pairs[f"{iface}.0_bss_maclist{index}"] = entry
    # Count/max keys follow the rows; the mode is written LAST so a row or
    # count failure can never arm deny/allow against a partial list.
    pairs[f"{iface}.0_bss_maclist_num"] = str(len(entries))
    pairs[f"{iface}.0_bss_macnum"] = str(max(MAX_MAC_FILTER, len(entries)))
    for index in range(len(entries) + 1, max(old_count, len(entries)) + 1):
        pairs[f"{iface}.0_bss_maclist{index}"] = ""
    pairs[f"{iface}.0_bss_macmode"] = mode
    return pairs


# ------------------------------------------------------------------ client


def tcp_probe(host, port=80, timeout=1.2):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return True
    except OSError:
        return False


def _values_match(key, expected, actual):
    expected = normalize_raw_cfm_value(expected)
    actual = normalize_raw_cfm_value(actual)
    if expected == actual:
        return True
    # cfm preserves the text it is given, but the stock UI normalises MAC
    # casing.  Accept a case-only difference for MAC-typed keys.
    if key.endswith("_mac") or key.endswith(".macaddr") or key.endswith("x_extend_mac"):
        return expected.lower() == actual.lower() and valid_mac(expected)
    return False


class TendaClient:
    """Root-shell client with cached probing and a short-lived config dump."""

    def __init__(self, router="192.168.0.1", runner=None, probe=None):
        self.router = router
        self._runner = runner
        self._probe = probe
        self._probe_lock = threading.Lock()
        self._probe_cache = {"at": 0.0, "up": None}
        self._dump_lock = threading.Lock()
        self._dump = None
        self._dump_at = 0.0
        self._dump_gen = 0
        # Standalone shell management (used when no runner is injected).
        self._ate = None
        self._shell = None
        self._shell_lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self._closed = False

    # -- transport
    def run(self, cmd, wait=1.5):
        if self._runner is not None:
            return self._runner(cmd, wait=wait) or ""
        return self._own_run(cmd, wait=wait)

    def _own_shell(self):
        with self._shell_lock:
            if self._closed:
                raise RuntimeError("tenda_ctl: client is closed")
            if self._shell is None:
                if self._ate is None:
                    self._ate = AteClient(self.router)
                self._ate.start()
                self._shell = self._ate.shell()
            return self._shell

    def _own_run(self, cmd, wait=1.5):
        with self._cmd_lock:
            for _ in range(2):
                try:
                    return self._own_shell().run(cmd, wait=wait)
                except Exception:
                    if self._closed:
                        return ""
                    try:
                        if self._ate is not None:
                            self._ate.kill_shells()
                    except Exception:
                        pass
                    with self._shell_lock:
                        self._shell = None
                    time.sleep(0.4)
            return ""

    def close(self):
        """Close the standalone shell and remove the router-side telnetd."""
        self._closed = True
        with self._shell_lock:
            shell = self._shell
            self._shell = None
        if shell is not None:
            try:
                shell.close()
            except Exception:
                pass
        if self._ate is not None:
            try:
                self._ate.kill_shells()
            except Exception:
                pass

    def router_up(self, force=False):
        now = time.monotonic()
        with self._probe_lock:
            if not force and self._probe_cache["up"] is not None:
                if now - self._probe_cache["at"] < PROBE_TTL:
                    return self._probe_cache["up"]
        up = self._probe() if self._probe is not None else tcp_probe(self.router)
        with self._probe_lock:
            self._probe_cache["at"] = time.monotonic()
            self._probe_cache["up"] = bool(up)
        return bool(up)

    def ate_ok(self):
        return bool(self.run("echo ATE_OK", wait=0.6).strip())

    # -- cfm
    def dump_config(self, force=False):
        now = time.monotonic()
        with self._dump_lock:
            if not force and self._dump is not None and now - self._dump_at < DUMP_TTL:
                return dict(self._dump)
            generation = self._dump_gen
        raw = self.run('cfm Get ".*"', wait=2.0)
        data = parse_cfm_dump(raw)
        with self._dump_lock:
            if generation != self._dump_gen:
                # A write invalidated the cache while this dump was in flight.
                # Do not cache this snapshot (it may predate the write); the
                # next call will read fresh.
                return dict(data) if data else {}
            if data:
                self._dump = data
                self._dump_at = time.monotonic()
                return dict(data)
            # A transient shell failure must not poison the cache with an
            # empty dump while the router is otherwise reachable.
            if self._dump:
                return dict(self._dump)
        return {}

    def invalidate(self):
        with self._dump_lock:
            self._dump = None
            self._dump_at = 0.0
            self._dump_gen += 1

    def get(self, key):
        key = validate_key(key)
        raw = self.run(f"cfm Get {shlex.quote(key)}", wait=1.2)
        return parse_cfm_value(raw, key)

    def set(self, key, value):
        return self.set_raw(key, value, allow_controls=False)

    def set_raw(self, key, value, allow_controls=False):
        """Write one cfm key and verify it byte-for-byte (CR/LF-normalized).

        ``allow_controls`` is restricted to ``security.ipbind.listN`` rows,
        whose documented value format embeds literal CR/LF separators
        (``name\rMAC\rIP\n``).  Every other key keeps the ordinary control-
        character rejection.
        """
        key = validate_key(key)
        value = _text(value)
        if allow_controls:
            if not IPBIND_ROW_RE.match(key):
                raise ValidationError(
                    "control characters are only allowed for security.ipbind.listN"
                )
            if "\x00" in value or any(
                (not ch.isprintable()) and ch not in "\r\n" for ch in value
            ):
                raise ValidationError(
                    "only CR/LF control characters are allowed for ipbind rows"
                )
            if len(value.encode("utf-8")) > MAX_VALUE:
                raise ValidationError(f"value is too long (max {MAX_VALUE} bytes)")
        else:
            value = validate_raw_value(value)
        cmd = f"cfm Set {shlex.quote(key)} {shlex.quote(value)}"
        self.run(cmd, wait=1.2)
        actual = parse_cfm_raw_value(
            self.run(f"cfm Get {shlex.quote(key)}", wait=1.2), key
        )
        ok = actual is not None and _values_match(key, value, actual)
        self.invalidate()
        return {
            "key": key,
            "ok": bool(ok),
            "value": "" if actual is None else actual,
            "error": "" if ok else "read-back mismatch",
        }

    def write_ipbind(self, items, enabled=False, mode=0, old_count=0):
        """Write an IP-MAC binding list safely.

        All rows are validated first, then written; ``security.ipbind.listnum``
        is written only after every row verifies, stale rows are cleared, and
        ``security.ipbindenable``/``ipbindmode`` are written LAST.  A row or
        count failure therefore leaves the previous enable/mode untouched.
        Partial commits are reported exactly; ``listnum`` is never advanced
        when a row failed.
        """
        pairs = serialize_ipbind(items, enabled=enabled, mode=mode, old_count=old_count)
        results = []
        committed = []
        count = len(items)

        def record(result):
            results.append(result)
            if result["ok"]:
                committed.append(result["key"])

        def partial(message):
            return {
                "ok": False,
                "applied": False,
                "results": results,
                "committed": committed,
                "rows_written": sum(
                    1
                    for index in range(1, count + 1)
                    if f"security.ipbind.list{index}" in committed
                ),
                "listnum_written": "security.ipbind.listnum" in committed,
                "message": message,
            }

        for index in range(1, count + 1):
            key = f"security.ipbind.list{index}"
            result = self.set_raw(key, pairs[key], allow_controls=True)
            record(result)
            if not result["ok"]:
                written = sum(
                    1
                    for check in range(1, index)
                    if f"security.ipbind.list{check}" in committed
                )
                return partial(
                    f"row {index} failed after {written} row(s) were written "
                    f"({', '.join(committed) or 'none'}); "
                    "listnum was not updated; apply skipped"
                )

        result = self.set_raw(
            "security.ipbind.listnum", str(count), allow_controls=False
        )
        record(result)
        if not result["ok"]:
            # Keep the binding disabled when the count could not be advanced.
            disabled = self.set("security.ipbindenable", "0")
            record(disabled)
            state = (
                "binding disabled"
                if disabled["ok"]
                else "disabling the binding also failed; previous enable remains"
            )
            return partial(
                f"{count} row(s) were written, but security.ipbind.listnum "
                f"failed; {state}; apply skipped"
            )

        cleared = 0
        for index in range(count + 1, max(old_count, count) + 1):
            key = f"security.ipbind.list{index}"
            result = self.set_raw(key, "", allow_controls=True)
            record(result)
            if not result["ok"]:
                return partial(
                    f"listnum={count} was written, but clearing {key} failed; "
                    "extra rows remain beyond listnum; apply skipped"
                )
            cleared += 1

        for key in ("security.ipbindenable", "security.ipbindmode"):
            result = self.set(key, pairs[key])
            record(result)
            if not result["ok"]:
                return partial(
                    f"rows/listnum were committed, but {key} failed; "
                    "the previous enable/mode remains; apply skipped"
                )

        return {
            "ok": True,
            "applied": False,
            "results": results,
            "committed": committed,
            "rows_written": count,
            "listnum_written": True,
            "message": (
                f"wrote {count} row(s), listnum={count}"
                + (f", cleared {cleared} old row(s)" if cleared else "")
            ),
        }

    def bulk_set(self, pairs):
        values = pairs.items() if isinstance(pairs, dict) else pairs
        results = []
        for key, value in values:
            try:
                result = self.set(key, value)
            except ValidationError as exc:
                result = {
                    "key": _text(key),
                    "ok": False,
                    "value": "",
                    "error": str(exc),
                }
            results.append(result)
            if not result["ok"]:
                break
        return results

    # -- actions
    def wisp_iface(self):
        """Discover the WISP station interface from config then ``iw dev``.

        The config key ``wl.wisp.ifname`` is authoritative when present. When
        discovery is incomplete, fall back to the first managed/station
        interface; never assume a fixed name. Returns an empty string if no
        safe candidate is available.
        """
        cfg = self.dump_config()
        configured = _text(cfg.get("wl.wisp.ifname")).strip()
        iw = parse_iw_dev(self.run("iw dev 2>/dev/null", wait=1.2))
        if configured and IFACE_RE.match(configured):
            return configured
        for iface, info in iw.items():
            if (info.get("type") or "").lower() in (
                "managed",
                "station",
            ) and IFACE_RE.match(iface):
                return iface
        return ""

    @staticmethod
    def wpa_control_path(iface):
        return f"{WPA_CTRL_PREFIX}{iface}" if iface else ""

    def apply_wisp(self):
        iface = self.wisp_iface()
        if not iface:
            return {
                "ok": False,
                "linked": False,
                "wpa": {},
                "detail": "WISP station interface could not be discovered",
            }
        self.run("cfm post netctrl 2?op=13,wan_id=5", wait=1.0)
        time.sleep(2)
        self.run("cfm post netctrl 2?op=12,wan_id=5", wait=1.5)
        status = parse_wpa_status(
            self.run(
                f"wpa_cli -p {self.wpa_control_path(iface)} -i {iface} "
                "status 2>/dev/null",
                wait=1.5,
            )
        )
        linked = status.get("wpa_state") == "COMPLETED" or bool(status.get("bssid"))
        if not linked:
            info = parse_iw_dev(
                self.run(f"iw dev {iface} info 2>/dev/null", wait=1.0)
            ).get(iface, {})
            linked = bool(info.get("ssid"))
        return {
            "ok": bool(linked),
            "linked": bool(linked),
            "wpa": status,
            "detail": (
                "WISP link up"
                if linked
                else "WISP reinit ran, but wpa_supplicant did not report COMPLETED"
            ),
        }

    def apply_dns(self):
        return self.restart_service("dnrd-wisp")

    def reconnect_wisp(self):
        iface = self.wisp_iface()
        if not iface:
            return {
                "ok": False,
                "wpa": {},
                "detail": "WISP station interface could not be discovered",
            }
        self.run(
            f"wpa_cli -p {self.wpa_control_path(iface)} -i {iface} reassociate",
            wait=1.5,
        )
        status = parse_wpa_status(
            self.run(
                f"wpa_cli -p {self.wpa_control_path(iface)} -i {iface} "
                "status 2>/dev/null",
                wait=1.5,
            )
        )
        return {
            "ok": status.get("wpa_state") == "COMPLETED",
            "wpa": status,
            "detail": status.get("wpa_state", "unknown"),
        }

    def reboot(self):
        self.run("reboot", wait=0.3)

    def restart_service(self, name):
        spec = SERVICE_COMMANDS.get(name)
        if spec is None:
            raise ValidationError(f"service {name!r} is not on the restart allowlist")
        command = spec["build"](self)
        output = self.run(command, wait=1.5)
        check = spec.get("check")
        verified = None
        if check:
            if callable(check):
                check = check(self)
            if check:
                probe = self.run(check, wait=1.0)
                if name == "wisp-reconnect":
                    verified = "wpa_state=COMPLETED" in probe
                else:
                    verified = name in probe
        return {
            "ok": verified is not False,
            "name": name,
            "command": command,
            "verified": verified,
            "output": output[-4096:],
        }


class CfmClient:
    """Config-only facade over a :class:`TendaClient`.

    Useful for callers that only need ``cfm`` access and want the same
    validation/read-back semantics without constructing shell commands.
    """

    def __init__(self, client=None):
        self.client = client if client is not None else TendaClient()

    def dump_config(self, force=False):
        return self.client.dump_config(force=force)

    def invalidate(self):
        return self.client.invalidate()

    def get(self, key):
        return self.client.get(key)

    def set(self, key, value):
        return self.client.set(key, value)

    def bulk_set(self, pairs):
        return self.client.bulk_set(pairs)


def _config_ipv4(config, key):
    value = _text((config or {}).get(key)).strip()
    return value if valid_ipv4(value) else ""


def _service_dnrd_command(client):
    config = client.dump_config()
    router = _text(getattr(client, "router", "")).strip()
    lan_ip = _config_ipv4(config, "lan.ip")
    if not lan_ip and valid_ipv4(router):
        lan_ip = router
    if not lan_ip:
        raise ValidationError("no valid LAN IPv4 address for dnrd-wisp")
    command = f"killall dnrd-wisp; dnrd-wisp -a {lan_ip} -c 2000:4000 -R /etc/dnrd_wisp"
    for key in ("wl.wisp.dns1", "wl.wisp.dns2"):
        dns = _config_ipv4(config, key)
        if dns:
            command += f" -s {dns}"
    return command


def _service_dhcpcd_command(client):
    iface = client.wisp_iface()
    if not iface:
        raise ValidationError("WISP station interface could not be discovered")
    return (
        "killall dhcpcd_wisp; dhcpcd_wisp -c /etc/resolv_wisp.conf "
        f"-m wisp_dhcp {iface} -x /etc/dhcpc-wan-up0.sh"
    )


def _service_reconnect_command(client):
    iface = client.wisp_iface()
    if not iface:
        raise ValidationError("WISP station interface could not be discovered")
    ctrl = client.wpa_control_path(iface)
    return f"wpa_cli -p {ctrl} -i {iface} reassociate"


def _service_reconnect_check(client):
    iface = client.wisp_iface()
    if not iface:
        return ""
    return f"wpa_cli -p {client.wpa_control_path(iface)} -i {iface} status"


SERVICE_COMMANDS = {
    "dnrd-wisp": {
        "label": "WISP DNS forwarder",
        "build": _service_dnrd_command,
        "check": "ps | grep dnrd-wisp | grep -v grep",
    },
    "dhcpcd_wisp": {
        "label": "WISP DHCP client",
        "build": _service_dhcpcd_command,
        "check": "ps | grep dhcpcd_wisp | grep -v grep",
    },
    "wisp-reconnect": {
        "label": "WISP reassociate",
        "build": _service_reconnect_command,
        "check": _service_reconnect_check,
    },
}


def service_list(available=None):
    entries = []
    for name, spec in SERVICE_COMMANDS.items():
        present = True if available is None else name in available
        entries.append({"name": name, "label": spec["label"], "available": present})
    return entries


# ------------------------------------------------------------------ state


def empty_status():
    return {
        "router_reachable": False,
        "ate_ok": False,
        "firmware": "",
        "kernel": "",
        "hostname": "",
        "uptime_s": 0.0,
        "load": [],
        "mem": {},
        "lan": {"ip": "", "mask": "", "mac": ""},
        "wan": {"ip": "", "gateway": "", "ifname": "", "mode": ""},
        "wisp": {
            "ssid": "",
            "bssid": "",
            "signal_dbm": None,
            "signal_note": "driver does not expose STA RSSI; use WiFi scan",
            "link": False,
            "security": "",
        },
        "radios": [],
        "aps": {},
        "macs": {"sta": "", "cfg": "", "ap5": "", "ap24": ""},
        "rx_bytes": 0,
        "tx_bytes": 0,
        "clients": 0,
        # legacy shape kept for older UI builds
        "router": "",
        "sta_mac": "",
        "ap_mac": "",
        "cfg_mac": "",
        "wan_ip": "",
        "uptime": "",
        "load_text": "",
        "mem_text": "",
        "rx": "",
        "tx": "",
    }


DISCOVERY_COMMAND = """
echo @@NET; ls -1 /sys/class/net 2>/dev/null
echo @@IW; iw dev 2>/dev/null
echo @@DONE
"""


def iface_band(channel, freq):
    """Classify an interface as ``2.4`` or ``5`` from channel/frequency."""
    try:
        channel = int(channel or 0)
    except (TypeError, ValueError):
        channel = 0
    try:
        freq = int(freq or 0)
    except (TypeError, ValueError):
        freq = 0
    if 1 <= channel <= 14 or 2400 <= freq < 2500:
        return "2.4"
    if channel >= 32 or 4900 <= freq < 5900:
        return "5"
    return ""


def _config_ap_ifaces(config):
    """Infer AP interface names from cfm keys without assuming wlan0/wlan1."""
    names = set()
    for key in config or {}:
        match = AP_CFG_RE.match(key or "")
        if match:
            names.add(match.group(1))
    return sorted(names)


def discover_interfaces(client, config=None):
    """Discover wireless interfaces from ``iw dev`` and ``/sys/class/net``.

    Returns a dict with the raw ``iw``/``net`` views plus:
    ``sta`` (WISP station interface), ``aps`` (AP interfaces), ``wireless``
    (all wireless interfaces) and ``ap_prefixes`` (config fallback).  It never
    raises for missing or partial command output; callers fall back to config
    keys when discovery is incomplete.
    """
    config = config or {}
    try:
        raw = client.run(DISCOVERY_COMMAND, wait=1.8)
    except Exception:
        raw = ""
    sections = parse_sections(raw)
    iw = parse_iw_dev(sections.get("IW", ""))
    net = [
        line.strip()
        for line in sections.get("NET", "").splitlines()
        if line.strip() and IFACE_RE.match(line.strip())
    ]
    wireless = []
    for iface, info in iw.items():
        kind = (info.get("type") or "").lower()
        if kind in (
            "managed",
            "station",
            "ap",
            "monitor",
            "mesh",
            "adhoc",
        ) and IFACE_RE.match(iface):
            wireless.append(iface)
    station = _text(config.get("wl.wisp.ifname")).strip()
    if not station or not IFACE_RE.match(station):
        station = ""
    if not station:
        for iface in wireless:
            if (iw.get(iface, {}).get("type") or "").lower() in (
                "managed",
                "station",
            ):
                station = iface
                break
    aps = [
        iface
        for iface in wireless
        if (iw.get(iface, {}).get("type") or "").lower() == "ap"
    ]
    aps.sort(
        key=lambda name: (
            iface_band(iw[name].get("channel"), iw[name].get("freq")),
            name,
        )
    )
    ap_prefixes = _config_ap_ifaces(config)
    if not aps:
        aps = ap_prefixes
    return {
        "iw": iw,
        "net": net,
        "wireless": wireless,
        "sta": station,
        "aps": aps,
        "ap_prefixes": ap_prefixes,
    }


def status_command(discovery):
    """Build the tagged status command for the discovered interfaces."""
    discovery = discovery or {}
    lines = [
        "echo @@UP; cat /proc/uptime",
        "echo @@LOAD; cat /proc/loadavg",
        "echo @@MEM; cat /proc/meminfo",
        "echo @@HOST; cat /proc/sys/kernel/hostname",
        "echo @@VER; cat /etc/fireversion.cfg 2>/dev/null; cat /proc/version",
        "echo @@IF; ifconfig 2>/dev/null",
    ]
    aps = [iface for iface in discovery.get("aps") or [] if IFACE_RE.match(iface)]
    for index, iface in enumerate(aps):
        lines.append(f"echo @@ST{index}; iw dev {iface} station dump 2>/dev/null")
    station = discovery.get("sta") or ""
    if station and IFACE_RE.match(station):
        ctrl = f"{WPA_CTRL_PREFIX}{station}"
        lines.append(f"echo @@WPA; wpa_cli -p {ctrl} -i {station} status 2>/dev/null")
    else:
        lines.append("echo @@WPA; true")
    lines += [
        "echo @@NETDEV; cat /proc/net/dev",
        "echo @@ROUTE; ip route 2>/dev/null; cat /proc/net/route 2>/dev/null",
        "echo @@ARP; cat /proc/net/arp 2>/dev/null",
        "echo @@LEASES; cat /etc/dhcps.leases 2>/dev/null",
        "echo @@DONE",
    ]
    return "\n".join(lines) + "\n"


def _default_gateway(text):
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == "default" and fields[1] == "via":
            if valid_ipv4(fields[2]):
                return fields[2]
    # /proc/net/route fallback: destination 00000000, gateway is little-endian hex.
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0] == "Iface":
            continue
        if fields[1] != "00000000" or len(fields[2]) != 8:
            continue
        try:
            octets = [int(fields[2][i : i + 2], 16) for i in (6, 4, 2, 0)]
        except ValueError:
            continue
        candidate = ".".join(str(octet) for octet in octets)
        if valid_ipv4(candidate) and candidate != "0.0.0.0":
            return candidate
    return ""


def _status_mem(mem):
    """Map /proc/meminfo keys to the contract's status.mem shape."""
    return {
        "total_kb": mem.get("memtotal_kb", 0),
        "free_kb": mem.get("memfree_kb", 0),
        "available_kb": mem.get("memavailable_kb", 0),
        "buffers_kb": mem.get("buffers_kb", 0),
        "cached_kb": mem.get("cached_kb", 0),
    }


def _short_kernel(text):
    match = re.search(r"Linux version\s+(\S+)", text or "")
    return f"Linux {match.group(1)}" if match else (text or "").strip()


def _client_config(client):
    """Best-effort cached cfm dump; never poison status with a transient miss."""
    dump = getattr(client, "dump_config", None)
    if dump is None:
        return {}
    try:
        cfg = dump() or {}
    except Exception:
        return {}
    if not cfg:
        try:
            cfg = dump(force=True) or {}
        except TypeError:
            cfg = {}
        except Exception:
            cfg = {}
    return cfg or {}


def _first_line(value):
    for line in _text(value).splitlines():
        line = line.strip()
        if not line or PROMPT_ONLY_RE.match(line) or PROMPT_ECHO_RE.match(line):
            continue
        if line.startswith("echo @@") or line.startswith("@@"):
            continue
        return line
    return ""


def _wpa_security_label(value):
    text = _text(value).strip()
    if not text:
        return ""
    upper = text.upper().replace("_", "-")
    if "SAE" in upper or "WPA3" in upper:
        return "WPA3"
    if "WPA2-PSK" in upper and "WPA-PSK" in upper:
        return "WPA/WPA2-PSK"
    if "WPA2-PSK" in upper or ("WPA2" in upper and "PSK" in upper):
        return "WPA2-PSK"
    if "WPA-PSK" in upper or ("WPA" in upper and "PSK" in upper):
        return "WPA-PSK"
    return text


def _ap_prefix(iface):
    match = re.match(r"^(wlan[0-9]+)", iface or "")
    return match.group(1) if match else (iface or "")


def collect_status(client):
    data = empty_status()
    data["router"] = getattr(client, "router", "")
    if not client.router_up():
        return data
    data["router_reachable"] = True
    cfg = _client_config(client)
    discovery = discover_interfaces(client, cfg)
    sections = parse_sections(client.run(status_command(discovery), wait=2.5))
    if not sections and not cfg:
        # The shell answered with nothing useful; keep router_reachable but do
        # not mark the ATE channel as healthy.
        return data
    data["ate_ok"] = True

    data["uptime_s"] = parse_uptime(sections.get("UP", ""))
    data["load"] = parse_loadavg(sections.get("LOAD", ""))
    data["mem"] = _status_mem(parse_meminfo(sections.get("MEM", "")))
    data["hostname"] = _first_line(cfg.get("sys.hostname")) or _first_line(
        sections.get("HOST", "")
    )
    version = parse_fireversion(sections.get("VER", ""))
    data["firmware"] = version["firmware"]
    data["kernel"] = _short_kernel(version["kernel"])

    interfaces = parse_ifconfig(sections.get("IF", ""))
    iw = discovery["iw"]
    wpa = parse_wpa_status(sections.get("WPA", ""))
    netdev = parse_netdev(sections.get("NETDEV", ""))
    leases = parse_dhcp_leases(sections.get("LEASES", ""))
    arp = parse_arp(sections.get("ARP", ""))

    lan = interfaces.get("br0", {})
    data["lan"] = {
        "ip": lan.get("ip", "") or cfg.get("lan.ip", ""),
        "mask": lan.get("mask", "") or cfg.get("lan.mask", ""),
        "mac": lan.get("mac", ""),
    }
    ifname = discovery["sta"]
    wan_if = interfaces.get(ifname, {})
    route = netdev.get(ifname, {})
    data["wan"] = {
        "ip": wan_if.get("ip", "") or wpa.get("ip_address", ""),
        "gateway": _default_gateway(sections.get("ROUTE", "")),
        "ifname": ifname,
        "mode": cfg.get("sys.workmode", "") or "wisp",
    }
    data["rx_bytes"] = route.get("rx_bytes", wan_if.get("rx_bytes", 0))
    data["tx_bytes"] = route.get("tx_bytes", wan_if.get("tx_bytes", 0))

    wisp_iw = iw.get(ifname, {})
    data["wisp"] = {
        "ssid": wpa.get("ssid")
        or wisp_iw.get("ssid", "")
        or cfg.get("wlan1.x_extend_ssid", ""),
        "bssid": wpa.get("bssid", ""),
        # The Siflower driver returns "Not connected" for iw link and FAIL for
        # wpa_cli signal_poll even when associated; never fabricate RSSI.
        "signal_dbm": None,
        "signal_note": "driver does not expose STA RSSI; use WiFi scan",
        "link": (
            wpa.get("wpa_state") == "COMPLETED"
            or bool(wpa.get("bssid"))
            or bool(wisp_iw.get("ssid"))
        ),
        "security": _wpa_security_label(wpa.get("key_mgmt"))
        or _security_label(
            cfg.get("wlan1.x_extend_security", ""),
            cfg.get("wlan1.x_extend_wpapsk_type", ""),
        ),
    }

    ap_ifaces = [iface for iface in discovery["aps"] if iface]
    if not ap_ifaces:
        ap_ifaces = list(discovery["ap_prefixes"])
    stations_by_iface = {
        iface: parse_station_dump(sections.get(f"ST{index}", ""))
        for index, iface in enumerate(discovery["aps"])
    }
    radios = []
    for iface in ap_ifaces:
        prefix = _ap_prefix(iface)
        info = iw.get(iface, {})
        stations = stations_by_iface.get(iface, [])
        band = iface_band(info.get("channel"), info.get("freq"))
        enabled_cfg = cfg.get(f"{prefix}_enable", "").strip()
        if enabled_cfg == "0":
            enabled = False
        elif info or iface in interfaces:
            enabled = True
        else:
            enabled = enabled_cfg == "1"
        radio = {
            "iface": iface,
            "band": band,
            "ssid": info.get("ssid", "") or cfg.get(f"{prefix}.0_bss_ssid", ""),
            "enabled": enabled,
            "channel": info.get("channel", 0),
            "bandwidth": info.get("width", ""),
            "txpower": info.get("txpower_dbm"),
            "clients": len(stations),
            "security": _security_label(
                cfg.get(f"{prefix}.0_bss_security", ""),
                cfg.get(f"{prefix}.0_bss_wpapsk_type", ""),
            ),
        }
        radios.append(radio)
        data["aps"][iface] = {
            key: value for key, value in radio.items() if key != "iface"
        }
    data["radios"] = radios

    def ap_mac(band):
        for radio in radios:
            if radio["band"] == band and radio["iface"] in interfaces:
                return interfaces[radio["iface"]].get("mac", "")
        return ""

    data["macs"] = {
        "sta": (
            interfaces.get(ifname, {}).get("mac", "") or wisp_iw.get("addr", "")
        ).lower(),
        "cfg": cfg.get("wlan1_mac", ""),
        "ap5": ap_mac("5") or cfg.get("wlan1_mac", "").lower(),
        "ap24": ap_mac("2.4") or cfg.get("wlan0_mac", "").lower(),
    }

    # Keep `clients` consistent with the LAN merge: AP stations + DHCP leases
    # + br0 ARP rows. ARP rows on the upstream station are excluded.
    lan_macs = {
        station["mac"]
        for stations in stations_by_iface.values()
        for station in stations
    }
    lan_macs |= {lease["mac"] for lease in leases}
    lan_macs |= {row["mac"] for row in arp if not row.get("upstream")}
    data["clients"] = len(lan_macs)

    # Legacy text fields.
    data["sta_mac"] = data["macs"]["sta"]
    data["ap_mac"] = data["macs"]["ap5"]
    data["cfg_mac"] = data["macs"]["cfg"]
    data["wan_ip"] = data["wan"]["ip"]
    data["uptime"] = f"{data['uptime_s']:.2f}"
    data["load_text"] = " ".join(f"{value:.2f}" for value in data["load"])
    available = data["mem"].get("available_kb")
    data["mem_text"] = f"MemAvailable: {available} kB" if available is not None else ""
    data["rx"] = str(data["rx_bytes"])
    data["tx"] = str(data["tx_bytes"])
    return data


def collect_clients(client):
    cfg = _client_config(client)
    discovery = discover_interfaces(client, cfg)
    ap_ifaces = [iface for iface in discovery["aps"] if iface]
    lines = [
        "echo @@DHCP; cat /etc/dhcps.leases 2>/dev/null",
        "echo @@ARP; cat /proc/net/arp 2>/dev/null",
    ]
    for index, iface in enumerate(ap_ifaces):
        lines.append(f"echo @@S{index}; iw dev {iface} station dump 2>/dev/null")
    lines += [
        'echo @@NAMES; cfm Get "client.devicename.*"',
        "echo @@DONE",
    ]
    sections = parse_sections(client.run("\n".join(lines) + "\n", wait=2.5))
    dhcp = parse_dhcp_leases(sections.get("DHCP", ""))
    arp = parse_arp(sections.get("ARP", ""))
    wifi = {
        iface: parse_station_dump(sections.get(f"S{index}", ""))
        for index, iface in enumerate(ap_ifaces)
    }
    names = names_from_config(parse_cfm_dump(sections.get("NAMES", "")))
    return {
        "merged": merge_clients(dhcp, arp, wifi, names),
        "dhcp": dhcp,
        "arp": arp,
        "wifi": wifi,
    }


def collect_system(client):
    raw = client.run(
        """
echo @@MTD; cat /proc/mtd
echo @@MEM; cat /proc/meminfo
echo @@LOAD; cat /proc/loadavg
echo @@UP; cat /proc/uptime
echo @@PS; ps
echo @@LSMOD; lsmod
echo @@TCP; cat /proc/net/tcp
echo @@TCP6; cat /proc/net/tcp6 2>/dev/null
echo @@BUSYBOX; busybox --list 2>/dev/null
echo @@BINS; ls -1 /bin/flash /sbin/iw /sbin/wpa_cli 2>/dev/null
echo @@VER; cat /etc/fireversion.cfg 2>/dev/null; cat /proc/version
echo @@DONE
""",
        wait=3.0,
    )
    sections = parse_sections(raw)
    version = parse_fireversion(sections.get("VER", ""))
    processes = parse_ps(sections.get("PS", ""))
    applets = parse_busybox_list(sections.get("BUSYBOX", ""))
    standalone = parse_tool_paths(sections.get("BINS", ""))
    tool_names = ("wget", "hexdump", "tftp", "iw", "wpa_cli", "flash")
    tools = {name: bool(name in applets or name in standalone) for name in tool_names}
    listeners = parse_tcp_listeners(sections.get("TCP", ""), "tcp")
    listeners += parse_tcp_listeners(sections.get("TCP6", ""), "tcp6")
    available = set()
    ps_text = sections.get("PS", "")
    for spec in SERVICE_COMMANDS:
        if spec == "wisp-reconnect":
            if tools.get("wpa_cli"):
                available.add(spec)
        elif spec in tools or spec in ps_text:
            available.add(spec)
    return {
        "firmware": version["firmware"],
        "kernel": version["kernel"],
        "mtd": parse_mtd(sections.get("MTD", "")),
        "mem": parse_meminfo(sections.get("MEM", "")),
        "load": parse_loadavg(sections.get("LOAD", "")),
        "uptime_s": parse_uptime(sections.get("UP", "")),
        "processes": processes,
        "modules": parse_lsmod(sections.get("LSMOD", "")),
        "listeners": listeners,
        "services": service_list(available),
        "tools": tools,
    }


def scan_wifi(client, iface):
    iface = _text(iface).strip()
    if not iface or not IFACE_RE.match(iface):
        raise ValidationError("invalid interface name")
    discovery = discover_interfaces(client, _client_config(client))
    known = set(discovery["iw"]) | set(discovery["net"])
    if known and iface not in known:
        raise ValidationError(f"unknown interface: {iface}")
    raw = client.run(f"iw dev {iface} scan 2>&1", wait=5.0)
    error = ""
    lowered = raw.lower()
    if (
        "command failed" in lowered
        or "not supported" in lowered
        or "operation not permitted" in lowered
    ):
        error = "scan failed: " + " ".join(raw.split())[:300]
    networks = parse_iw_scan(raw) if not error else []
    return {"iface": iface, "networks": networks, "error": error}


def read_logs(client, limit=300):
    limit = int(limit)
    if not 1 <= limit <= 1000:
        raise ValidationError("limit must be between 1 and 1000")
    # This busybox has no `tail` applet (cat/sed/grep are available), so read
    # the whole small log and keep the last `limit` parsed entries here.
    raw = client.run("cat /var/logs.txt 2>/dev/null", wait=2.0)
    return {"lines": parse_logs(raw)[-limit:]}


def clear_logs(client):
    client.run(": > /var/logs.txt", wait=1.0)
    return {"ok": True}


def _read_mtd_span(client, number, offset, length):
    """Read an exact MTD span with direct hexdump -s/-n (no dd pipeline)."""
    command = f"hexdump -v -e '1/1 \"%02x\"' -s {offset} -n {length} /dev/mtd{number}"
    error = None
    try:
        chunk = parse_hexdump(client.run(command, wait=1.2))
    except ValidationError as exc:
        error = exc
        chunk = b""
    if len(chunk) != length:
        try:
            chunk = parse_hexdump(client.run(command, wait=3.0))
        except ValidationError as exc:
            error = exc
            chunk = b""
    if len(chunk) == length:
        return chunk
    if length > 16 * 1024:
        half = length // 2
        return _read_mtd_span(client, number, offset, half) + _read_mtd_span(
            client, number, offset + half, length - half
        )
    if error is not None:
        raise error
    raise RuntimeError(
        f"mtd{number} read at offset {offset} returned {len(chunk)} of {length} bytes"
    )


def mtd_backup(client, number, progress=None):
    number = int(number)
    if not 0 <= number <= 9:
        raise ValidationError("mtd number must be 0-9")
    size = None
    for entry in parse_mtd(client.run("cat /proc/mtd", wait=1.0)):
        if entry["dev"] == f"mtd{number}":
            size = entry["size"]
            break
    if size is None:
        raise ValidationError(f"mtd{number} not found in /proc/mtd")
    if size > MTD_MAX_BYTES:
        raise ValidationError(
            f"mtd{number} is {size} bytes; the dashboard caps dumps at {MTD_MAX_BYTES}"
        )
    chunks = (size + MTD_CHUNK - 1) // MTD_CHUNK
    out = bytearray()
    for index in range(chunks):
        expected = min(MTD_CHUNK, size - index * MTD_CHUNK)
        chunk = _read_mtd_span(client, number, index * MTD_CHUNK, expected)
        if len(chunk) != expected:
            raise RuntimeError(
                f"mtd{number} chunk {index + 1}/{chunks} returned "
                f"{len(chunk)} of {expected} bytes"
            )
        out.extend(chunk)
        if progress is not None:
            progress(len(out), size)
    if len(out) < size:
        raise RuntimeError(
            f"mtd{number} read {len(out)} of {size} bytes; aborting partial backup"
        )
    return bytes(out[:size])


def config_backup(client):
    raw = client.run('cfm Get ".*"', wait=3.0)
    return normalize_cfm_text(raw) + "\n"


# ------------------------------------------------------------------ firmware staging


def local_ip_for(host):
    """Best-effort laptop LAN address used to reach *host*."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, 9))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class OneShotFileServer:
    """Serve exactly one token-protected file to the router, then stop."""

    def __init__(self, path, bind_host="0.0.0.0", token=None, timeout=120):
        self.path = path
        self.bind_host = bind_host
        self.token = token or secrets.token_hex(16)
        self.timeout = timeout
        self.served = threading.Event()
        self.error = ""
        self.bytes_sent = 0
        self._server = None
        self._thread = None
        self._lock = threading.Lock()

    def _handler(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "tenda-fw"

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path != "/" + outer.token:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                try:
                    size = os.path.getsize(outer.path)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(size))
                    self.end_headers()
                    sent = 0
                    with open(outer.path, "rb") as handle:
                        while True:
                            chunk = handle.read(64 * 1024)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            sent += len(chunk)
                    outer.bytes_sent = sent
                    outer.served.set()
                except (BrokenPipeError, ConnectionResetError):
                    outer.error = "connection closed during transfer"
                except OSError as exc:
                    outer.error = str(exc)

        return Handler

    def start(self):
        server = ThreadingHTTPServer((self.bind_host, 0), self._handler())
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def port(self):
        return self._server.server_address[1] if self._server else 0

    def url(self, host):
        return f"http://{host}:{self.port}/{self.token}"

    def wait(self, timeout=None):
        return self.served.wait(self.timeout if timeout is None else timeout)

    def stop(self):
        with self._lock:
            server = self._server
            self._server = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


def _md5_file(path):
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def remote_file_size(client, path="/data/fw.bin"):
    """Return the router-side file size, or None if it cannot be parsed.

    Busybox here has no ``wc``; ``ls -l`` is the only size source.
    """
    quoted = shlex.quote(path)
    raw = client.run(f"ls -l {quoted} 2>/dev/null", wait=0.8)
    for line in (raw or "").splitlines():
        match = re.match(
            r"^[-dlbcps][rwxStTs-]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+",
            line.strip(),
        )
        if match:
            return int(match.group(1))
    return None


def stage_firmware(client, path, host=None, timeout=180, progress=None, bind_host=None):
    """Fail closed: this firmware has no md5sum/openssl verification tool.

    Uploading and flashing are disabled at the API layer (HTTP 501) until a
    TFTP pull-back verifier or a built-in hash tool is available.
    """
    raise RuntimeError(FIRMWARE_INTEGRITY_REASON)


def flash_firmware(client, timeout=60):
    output = client.run(
        "flash write firmware /data/fw.bin && echo FW_FLASH_OK",
        wait=timeout,
    )
    # The shell echoes the command line, which itself contains the sentinel.
    # Strip prompts and echoed commands, then require a standalone line.
    cleaned = []
    for raw in strip_ansi(output or "").splitlines():
        line = raw.strip()
        if not line or PROMPT_ONLY_RE.match(line):
            continue
        if line.startswith("flash write firmware") or (
            PROMPT_CMD_RE.match(line) and "flash write firmware" in line
        ):
            continue
        line = re.sub(r"\s*(?:~|/|[A-Za-z0-9_.-]+)?\s*#\s*$", "", line).strip()
        if line:
            cleaned.append(line)
    ok = "FW_FLASH_OK" in cleaned
    return {
        "ok": bool(ok),
        "output": output[-8192:],
        "detail": (
            "firmware write reported FW_FLASH_OK; reboot is never automatic"
            if ok
            else "flash did not report FW_FLASH_OK; result is unknown/failure and "
            "the dashboard will not claim success"
        ),
    }
