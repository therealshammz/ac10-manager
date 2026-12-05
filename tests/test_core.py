"""Offline unit tests for the tenda-ac10-manager tools.

No router, nmcli, or network access is used here.  Run from the repo
root with::

    python3 -m unittest discover -s tests -v
"""

import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import http.server
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

import dash  # noqa: E402
import tenda_ate  # noqa: E402
from tenda_ate import RootShell  # noqa: E402

HAVE_AES = hasattr(tenda_ate, "_AES") or shutil.which("openssl") is not None


class AesTests(unittest.TestCase):
    @unittest.skipUnless(HAVE_AES, "AES needs pycryptodome or the openssl CLI")
    def test_enc_dec_roundtrip_lengths_0_to_48(self):
        for length in range(49):
            plain = bytes((i * 7 + 3) % 256 for i in range(length))
            cipher = tenda_ate._enc(plain)
            self.assertEqual(len(cipher) % 16, 0, f"length {length}")
            out = tenda_ate._dec(cipher)
            self.assertEqual(out[:length], plain, f"length {length}")
            padding = len(cipher) - length
            self.assertEqual(
                out[length:], b"\x00" * padding, f"padding length {length}"
            )

    @unittest.skipUnless(HAVE_AES, "AES needs pycryptodome or the openssl CLI")
    def test_dec_empty(self):
        self.assertEqual(tenda_ate._dec(b""), b"")


class MacMathTests(unittest.TestCase):
    def test_mac_subtract(self):
        cases = [
            ("00:00:00:00:00:01", 1, "00:00:00:00:00:00"),
            ("00:00:00:00:01:00", 1, "00:00:00:00:00:ff"),
            ("02:00:00:00:00:bb", 3, "02:00:00:00:00:b8"),
            ("00:00:00:00:00:02", 3, "ff:ff:ff:ff:ff:ff"),
            ("00:00:00:00:00:00", 1, "ff:ff:ff:ff:ff:ff"),
        ]
        for mac, amount, expected in cases:
            with self.subTest(mac=mac, amount=amount):
                self.assertEqual(tenda_ate.mac_subtract(mac, amount), expected)

    def test_valid_mac_accepts(self):
        for mac in (
            "aa:bb:cc:dd:ee:ff",
            "AA:BB:CC:DD:EE:FF",
            "00:00:00:00:00:00",
            "02:00:00:00:00:bb",
        ):
            with self.subTest(mac=mac):
                self.assertTrue(tenda_ate.valid_mac(mac))

    def test_valid_mac_rejects(self):
        for mac in (
            "",
            None,
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "gg:bb:cc:dd:ee:ff",
            "aabbccddeeff",
            "aa-bb-cc-dd-ee-ff",
            " aa:bb:cc:dd:ee:ff",
            "aa:bb:cc:dd:ee:fff",
        ):
            with self.subTest(mac=mac):
                self.assertFalse(tenda_ate.valid_mac(mac))


class StaMacErrorTests(unittest.TestCase):
    def test_accepts_normal_unicast(self):
        for mac in ("02:00:00:00:00:bb", "00:00:00:00:00:03", "02:00:00:00:00:01"):
            with self.subTest(mac=mac):
                self.assertIsNone(tenda_ate.sta_mac_error(mac))

    def test_rejects_unsafe_or_malformed(self):
        for mac in (
            "00:00:00:00:00:00",  # all zero
            "01:00:00:00:00:00",  # multicast
            "ff:ff:ff:ff:ff:ff",  # broadcast
            "00:00:00:00:00:02",  # cfg would underflow
            "not-a-mac",
            "",
            None,
        ):
            with self.subTest(mac=mac):
                self.assertIsNotNone(tenda_ate.sta_mac_error(mac))


class RootShellStripTests(unittest.TestCase):
    def test_plain_text(self):
        self.assertEqual(RootShell._strip(b"hello world"), "hello world")

    def test_telnet_negotiation_removed(self):
        data = (
            b"\xff\xfb\x01"  # IAC WILL ECHO
            b"A"
            b"\xff\xfc\x01"  # IAC WONT ECHO
            b"B"
            b"\xff\xfd\x03"  # IAC DO SUPPRESS-GO-AHEAD
            b"C"
            b"\xff\xfe\x03"  # IAC DONT SUPPRESS-GO-AHEAD
            b"D"
        )
        self.assertEqual(RootShell._strip(data), "ABCD")

    def test_escaped_ff(self):
        replacement = b"\xff".decode("utf-8", "replace")
        self.assertEqual(RootShell._strip(b"\xff\xff"), replacement)
        self.assertEqual(RootShell._strip(b"A\xff\xffB"), "A" + replacement + "B")

    def test_subnegotiation_removed(self):
        data = b"A\xff\xfa\x18\x01\x02\xff\xf0B"  # IAC SB ... IAC SE
        self.assertEqual(RootShell._strip(data), "AB")

    def test_unterminated_subnegotiation_drops_tail(self):
        self.assertEqual(RootShell._strip(b"A\xff\xfa\x01\x02"), "A")


class HostAllowlistTests(unittest.TestCase):
    def test_loopback_hosts_accepted(self):
        for header in (
            "127.0.0.1:8090",
            "localhost:8090",
            "[::1]:8090",
            "127.0.0.1",
            "localhost",
            "[::1]",
        ):
            with self.subTest(header=header):
                self.assertTrue(dash.host_allowed(header, 8090))

    def test_non_loopback_hosts_rejected(self):
        for header in (
            "evil.example:8090",
            "evil.example",
            "127.0.0.1.evil.com",
            "127.0.0.1.evil.com:8090",
            "localhost.evil.com:8090",
            "",
            None,
        ):
            with self.subTest(header=header):
                self.assertFalse(dash.host_allowed(header, 8090))

    def test_wrong_or_invalid_port_rejected(self):
        self.assertFalse(dash.host_allowed("127.0.0.1:9999", 8090))
        self.assertFalse(dash.host_allowed("127.0.0.1:abc", 8090))


class BindGuardTests(unittest.TestCase):
    def test_loopback_binds_always_allowed(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            with self.subTest(host=host):
                self.assertTrue(dash.bind_allowed(host, False))
                self.assertTrue(dash.bind_allowed(host, True))

    def test_container_bind_requires_explicit_flag(self):
        self.assertFalse(dash.bind_allowed("0.0.0.0", False))
        self.assertFalse(dash.bind_allowed("::", False))
        self.assertTrue(dash.bind_allowed("0.0.0.0", True))
        self.assertTrue(dash.bind_allowed("::", True))

    def test_non_loopback_never_allowed(self):
        for host in ("192.168.0.1", "10.0.0.5", "example.com"):
            with self.subTest(host=host):
                self.assertFalse(dash.bind_allowed(host, True))


class MacStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_dir = dash.STATE_DIR
        dash.STATE_DIR = self.tmp.name

    def tearDown(self):
        dash.STATE_DIR = self.old_dir

    def test_roundtrip_and_mode(self):
        saved = dash.save_original("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FC")
        self.assertEqual(saved["original_sta"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(saved["original_cfg"], "AA:BB:CC:DD:EE:FC")
        self.assertTrue(saved["saved_at"])
        path = dash.state_path()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(dash.load_original(), saved)

    def test_invalid_state_is_ignored(self):
        os.makedirs(dash.STATE_DIR, exist_ok=True)
        with open(dash.state_path(), "w", encoding="utf-8") as handle:
            handle.write('{"original_sta": "not-a-mac"}')
        self.assertIsNone(dash.load_original())

    def test_missing_state_is_none(self):
        self.assertIsNone(dash.load_original())


class DashSetMacTests(unittest.TestCase):
    MAC = "02:00:00:00:00:bb"
    CFG = tenda_ate.mac_subtract(MAC, 3).upper()
    ORIGINAL = "02:00:00:00:00:1b"
    ORIGINAL_CFG = "02:00:00:00:00:18"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_dir = dash.STATE_DIR
        dash.STATE_DIR = self.tmp.name
        self.old_pending = dash._mac_pending
        dash._mac_pending = False

    def tearDown(self):
        dash.STATE_DIR = self.old_dir
        dash._mac_pending = self.old_pending

    @staticmethod
    def _fake_threading(started):
        class FakeThread:
            def __init__(self, target=None, daemon=None):
                self.target = target
                self.daemon = daemon

            def start(self):
                started.append(self)

        return types.SimpleNamespace(Thread=FakeThread)

    def _live(self, sta=None, cfg=None):
        return {
            "ate_ok": True,
            "macs": {
                "sta": sta or self.ORIGINAL,
                "cfg": cfg or self.ORIGINAL_CFG,
                "ap5": "",
                "ap24": "",
            },
        }

    def test_unconfirmed_write_does_not_schedule_reboot(self):
        started = []
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash, "status", return_value=self._live()),
            mock.patch.object(
                dash.CTL,
                "set",
                return_value={"key": "wlan1_mac", "ok": False, "error": "mismatch"},
            ),
            mock.patch.object(dash, "threading", self._fake_threading(started)),
        ):
            with self.assertRaises(dash.DeviceUnavailable):
                dash.set_mac(self.MAC)
        self.assertFalse(dash._mac_pending)
        self.assertEqual(started, [])
        # The first-use original is still the live MAC, never the spoofed one.
        saved = dash.load_original()
        self.assertEqual(saved["original_sta"], self.ORIGINAL)

    def test_confirmed_write_saves_first_use_original_and_schedules_reboot(self):
        started = []
        calls = []
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash, "status", return_value=self._live()),
            mock.patch.object(
                dash.CTL,
                "set",
                side_effect=lambda key, value: (
                    calls.append((key, value))
                    or {"key": key, "ok": True, "value": value, "error": ""}
                ),
            ),
            mock.patch.object(dash, "threading", self._fake_threading(started)),
        ):
            result = dash.set_mac(self.MAC)
        self.assertTrue(result["ok"])
        self.assertEqual(result["cfg_mac"], self.CFG)
        self.assertEqual(calls, [("wlan1_mac", self.CFG)])
        self.assertTrue(dash._mac_pending)
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0].target, dash._reboot_later)
        self.assertEqual(dash.load_original()["original_sta"], self.ORIGINAL)

    def test_second_change_keeps_the_saved_original(self):
        dash.save_original(self.ORIGINAL, self.ORIGINAL_CFG)
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash, "status", return_value=self._live()),
            mock.patch.object(
                dash.CTL,
                "set",
                return_value={"ok": True, "value": self.CFG, "error": ""},
            ),
            mock.patch.object(dash, "threading", self._fake_threading([])),
        ):
            dash.set_mac(self.MAC)
        self.assertEqual(dash.load_original()["original_sta"], self.ORIGINAL)

    def test_invalid_mac_is_rejected_before_any_state_change(self):
        for mac in (
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:02:03:04:05:06",
            "00:00:00:00:00:02",
            "nope",
        ):
            with self.subTest(mac=mac):
                with self.assertRaises(dash.BadRequest):
                    dash.set_mac(mac)
        self.assertIsNone(dash.load_original())

    def test_uncertain_live_mac_refuses_to_save(self):
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(
                dash, "status", return_value={"ate_ok": True, "macs": {"sta": ""}}
            ),
        ):
            with self.assertRaises(dash.DeviceUnavailable):
                dash.set_mac(self.MAC)
        self.assertIsNone(dash.load_original())


class DashRestoreMacTests(unittest.TestCase):
    ORIGINAL = "02:00:00:00:00:1b"
    ORIGINAL_CFG = "02:00:00:00:00:18"
    OTHER = "02:00:00:00:00:bb"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_dir = dash.STATE_DIR
        dash.STATE_DIR = self.tmp.name
        self.old_pending = dash._mac_pending
        dash._mac_pending = False

    def tearDown(self):
        dash.STATE_DIR = self.old_dir
        dash._mac_pending = self.old_pending

    def test_no_saved_and_no_explicit_mac_is_actionable_400(self):
        with self.assertRaises(dash.BadRequest) as caught:
            dash.restore_mac("")
        self.assertIn("no saved original", str(caught.exception))

    def test_restore_uses_saved_original(self):
        dash.save_original(self.ORIGINAL, self.ORIGINAL_CFG)
        calls = []
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(
                dash.CTL,
                "set",
                side_effect=lambda key, value: (
                    calls.append((key, value))
                    or {"ok": True, "value": value, "error": ""}
                ),
            ),
            mock.patch.object(
                dash,
                "threading",
                types.SimpleNamespace(
                    Thread=lambda target=None, daemon=None: types.SimpleNamespace(
                        start=lambda: None
                    )
                ),
            ),
        ):
            result = dash.restore_mac()
        self.assertTrue(result["ok"])
        self.assertEqual(calls, [("wlan1_mac", self.ORIGINAL_CFG)])
        self.assertEqual(dash.load_original()["original_sta"], self.ORIGINAL)

    def test_explicit_restore_on_empty_state_saves_original(self):
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(
                dash.CTL,
                "set",
                return_value={"ok": True, "value": "", "error": ""},
            ),
            mock.patch.object(
                dash,
                "threading",
                types.SimpleNamespace(
                    Thread=lambda target=None, daemon=None: types.SimpleNamespace(
                        start=lambda: None
                    )
                ),
            ),
        ):
            dash.restore_mac(self.ORIGINAL)
        saved = dash.load_original()
        self.assertEqual(saved["original_sta"], self.ORIGINAL)
        self.assertEqual(saved["original_cfg"], self.ORIGINAL_CFG)

    def test_explicit_restore_never_overwrites_saved_original(self):
        dash.save_original(self.ORIGINAL, self.ORIGINAL_CFG)
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(
                dash.CTL,
                "set",
                return_value={"ok": True, "value": "", "error": ""},
            ),
            mock.patch.object(
                dash,
                "threading",
                types.SimpleNamespace(
                    Thread=lambda target=None, daemon=None: types.SimpleNamespace(
                        start=lambda: None
                    )
                ),
            ),
        ):
            dash.restore_mac(self.OTHER)
        self.assertEqual(dash.load_original()["original_sta"], self.ORIGINAL)


class NoHardcodedNetworkTests(unittest.TestCase):
    BANNED = (
        "TENDA_GW",
        "/api/sweep",
        "/api/speed",
        "/api/logout",
        "wisp/macs",
        "tenda_macsweep",
    )

    def test_source_has_no_operator_network_literals(self):
        source = Path(__file__).resolve().parents[1] / "src"
        for path in source.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for needle in self.BANNED:
                with self.subTest(file=path.name, needle=needle):
                    self.assertNotIn(needle, text)


class DashCleanupTests(unittest.TestCase):
    def setUp(self):
        self.old = {
            "ate": dash._ate,
            "ate_started": dash._ate_started,
            "sh": dash._sh,
            "cleanup_done": dash._cleanup_done,
            "shutting_down": dash._shutting_down,
            "firmware_path": dash._firmware_path,
        }
        dash._cleanup_done = False
        dash._shutting_down = False
        dash._firmware_path = None

    def tearDown(self):
        dash._ate = self.old["ate"]
        dash._ate_started = self.old["ate_started"]
        dash._sh = self.old["sh"]
        dash._cleanup_done = self.old["cleanup_done"]
        dash._shutting_down = self.old["shutting_down"]
        dash._firmware_path = self.old["firmware_path"]

    def test_kill_shells_when_cached_shell_was_reset(self):
        fake = mock.Mock()
        fd, path = tempfile.mkstemp(prefix="tenda-fw-test-")
        os.close(fd)
        dash._ate = fake
        dash._ate_started = True
        dash._sh = None
        dash._firmware_path = path
        dash._cleanup_shell()
        fake.kill_shells.assert_called_once()
        self.assertFalse(os.path.exists(path))
        self.assertTrue(dash._cleanup_done)


class FiniteJsonTests(unittest.TestCase):
    def test_non_finite_nested(self):
        out = dash._finite_json(
            {
                "a": float("inf"),
                "b": [float("nan"), {"c": float("-inf")}],
                "d": 1.5,
            }
        )
        self.assertIsNone(out["a"])
        self.assertIsNone(out["b"][0])
        self.assertIsNone(out["b"][1]["c"])
        self.assertEqual(out["d"], 1.5)


class DashHttpTests(unittest.TestCase):
    """Loopback HTTP checks for guards, offline status and single-flight."""

    @classmethod
    def setUpClass(cls):
        import http.client

        cls.http_client = http.client
        cls.server = dash.DashServer(("127.0.0.1", 0), dash.DashHandler)
        cls.port = cls.server.server_address[1]
        cls.old_port = dash.PORT
        dash.PORT = cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        dash.PORT = cls.old_port

    def setUp(self):
        dash._shutting_down = False
        with dash._status_lock:
            dash._status_cache["at"] = 0.0
            dash._status_cache["value"] = None
        dash.CTL._probe_cache["up"] = None
        dash._probe_cache["up"] = None
        dash._firmware_path = None
        dash._mac_pending = False

    def request(self, method, path, body=None, host=None, dash_header=True):
        headers = {}
        if dash_header:
            headers["X-Tenda-Dash"] = "1"
        if host is not None:
            headers["Host"] = host
        data = None
        if body is not None:
            if isinstance(body, (dict, list)):
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            else:
                data = body
        conn = self.http_client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            payload = response.read()
            return response.status, payload, dict(response.getheaders())
        finally:
            conn.close()

    def offline(self):
        return (
            mock.patch.object(dash, "router_up", return_value=False),
            mock.patch.object(dash.CTL, "router_up", return_value=False),
        )

    def test_index_and_offline_status(self):
        status, payload, _headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<html", payload.lower())
        get, _ = self.offline()
        with get:
            status, payload, _headers = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertFalse(data["router_reachable"])
        self.assertFalse(data["ate_ok"])
        self.assertIn("mem", data)
        self.assertIn("radios", data)
        self.assertIn("aps", data)
        self.assertIn("capabilities", data)
        self.assertNotIn("sweep", data)
        self.assertNotIn("gateway", data)
        self.assertNotIn("gateway_ip", data)

    def test_guards(self):
        status, _payload, _headers = self.request(
            "GET", "/api/status", dash_header=False
        )
        self.assertEqual(status, 403)
        status, _payload, _headers = self.request(
            "GET", "/api/status", host="evil.example"
        )
        self.assertEqual(status, 403)
        status, _payload, _headers = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)

    def test_mac_get_and_post(self):
        original = "02:00:00:00:00:1b"
        target = "02:00:00:00:00:bb"
        live = {
            "ate_ok": True,
            "macs": {
                "sta": original,
                "cfg": "02:00:00:00:00:18",
                "ap5": "",
                "ap24": "",
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.object(dash, "STATE_DIR", tmpdir),
                mock.patch.object(dash, "router_up", return_value=True),
                mock.patch.object(dash, "status", return_value=live),
                mock.patch.object(
                    dash.CTL,
                    "set",
                    return_value={"ok": True, "value": "", "error": ""},
                ),
                mock.patch.object(dash, "_schedule_reboot") as schedule,
            ):
                status, payload, _headers = self.request("GET", "/api/mac")
                self.assertEqual(status, 200)
                data = json.loads(payload)
                self.assertEqual(data["current"]["sta"], original)
                self.assertIsNone(data["original"])

                status, payload, _headers = self.request(
                    "POST", "/api/mac", {"mac": target}
                )
                self.assertEqual(status, 400)
                self.assertIn("confirm", json.loads(payload)["error"])

                status, payload, _headers = self.request(
                    "POST", "/api/mac", {"mac": "ff:ff:ff:ff:ff:ff", "confirm": True}
                )
                self.assertEqual(status, 400)

                status, payload, _headers = self.request(
                    "POST", "/api/mac", {"mac": target, "confirm": True}
                )
                self.assertEqual(status, 200)
                data = json.loads(payload)
                self.assertTrue(data["ok"])
                self.assertEqual(data["original"]["original_sta"], original)
                schedule.assert_called_once()
                dash._mac_pending = False

    def test_mac_restore_explicit_via_http(self):
        original = "02:00:00:00:00:1b"
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.object(dash, "STATE_DIR", tmpdir),
                mock.patch.object(dash, "router_up", return_value=True),
                mock.patch.object(
                    dash.CTL,
                    "set",
                    return_value={"ok": True, "value": "", "error": ""},
                ),
                mock.patch.object(dash, "_schedule_reboot") as schedule,
            ):
                status, payload, _headers = self.request(
                    "POST",
                    "/api/mac/restore",
                    {"mac": original, "confirm": True},
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    json.loads(payload)["original"]["original_sta"], original
                )
                schedule.assert_called_once()
                dash._mac_pending = False

    def test_mac_restore_without_state_is_actionable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.object(dash, "STATE_DIR", tmpdir),
                mock.patch.object(dash, "router_up", return_value=True),
            ):
                status, payload, _headers = self.request(
                    "POST", "/api/mac/restore", {"confirm": True}
                )
        self.assertEqual(status, 400)
        self.assertIn("no saved original", json.loads(payload)["error"])

    def test_features_offline(self):
        get, _ = self.offline()
        with get:
            status, payload, _headers = self.request("GET", "/api/features")
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertEqual(len(data["sections"]), 11)
        self.assertIn("capabilities", data)

    def test_raw_disabled(self):
        with mock.patch.object(dash, "RAW_ENABLED", False):
            status, payload, _headers = self.request(
                "POST", "/api/raw", {"command": "id", "confirm": True}
            )
        self.assertEqual(status, 403)
        self.assertIn("disabled", json.loads(payload)["error"])

    def test_single_flight_returns_409(self):
        self.assertTrue(dash._mutation_lock.acquire(blocking=False))
        try:
            status, payload, _headers = self.request(
                "POST", "/api/actions/reboot", {"confirm": True}
            )
        finally:
            dash._mutation_lock.release()
        self.assertEqual(status, 409)
        self.assertIn("mutation", json.loads(payload)["error"])

    def test_pending_mac_blocks_other_mutations(self):
        dash._mac_pending = True
        try:
            status, payload, _headers = self.request(
                "POST", "/api/actions/reboot", {"confirm": True}
            )
        finally:
            dash._mac_pending = False
        self.assertEqual(status, 409)
        self.assertIn("MAC change", json.loads(payload)["error"])

    def test_offline_mutation_returns_502(self):
        get, _ = self.offline()
        with get:
            status, payload, _headers = self.request(
                "POST",
                "/api/config",
                {"key": "lan.ip", "value": "192.168.0.1", "confirm": True},
            )
        self.assertEqual(status, 502)
        self.assertIn("unreachable", json.loads(payload)["error"])

    def test_firmware_is_unavailable_and_fails_closed(self):
        self.assertFalse(dash.FIRMWARE_AVAILABLE)
        caps = dash.capabilities()
        self.assertFalse(caps["firmware"])
        self.assertIn("md5sum", caps["firmware_reason"])
        for path, body in (
            ("/api/firmware", b"firmware"),
            ("/api/firmware/flash", {"confirm": True}),
        ):
            status, payload, _headers = self.request("POST", path, body)
            self.assertEqual(status, 501)
            self.assertIn("md5sum", json.loads(payload)["error"])
        status, payload, _headers = self.request("GET", "/api/firmware/status")
        self.assertEqual(status, 200)
        state = json.loads(payload)
        self.assertFalse(state["available"])
        self.assertEqual(state["phase"], "disabled")
        self.assertIn("md5sum", state["reason"])

    def test_mtd_number_guard(self):
        status, _payload, _headers = self.request("GET", "/api/backup/mtd/10")
        self.assertEqual(status, 400)

    def test_short_request_body_is_400_and_no_temp(self):
        request = (
            "POST /api/config HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            "X-Tenda-Dash: 1\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 100\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + b"123456789"
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        self.assertIn(b" 400 ", data.split(b"\r\n", 1)[0])
        self.assertIn(b"short request body", data)
        self.assertIsNone(dash._firmware_path)

    def test_config_validation_errors_are_400(self):
        cases = [
            {"key": "bad key", "value": "x", "confirm": True},
            {"key": "lan.ip", "value": "a\nb", "confirm": True},
        ]
        for body in cases:
            with self.subTest(body=body):
                status, payload, _headers = self.request("POST", "/api/config", body)
                self.assertEqual(status, 400)
                self.assertIn("error", json.loads(payload))

    def test_save_upload_is_0600(self):
        path = dash._save_upload(b"firmware")
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)
        finally:
            os.unlink(path)

    def test_favicon_is_empty(self):
        status, payload, _headers = self.request("GET", "/favicon.ico")
        self.assertEqual(status, 204)
        self.assertEqual(payload, b"")

    def test_bulk_partial_failure_does_not_apply(self):
        config = {
            "wlan1.x_extend_ssid": "OLD",
            "wlan1.x_extend_wpapsk_key": "12345678",
        }
        results = [
            {"key": "wlan1.x_extend_ssid", "ok": True, "value": "NEW", "error": ""},
            {
                "key": "wlan1.x_extend_wpapsk_key",
                "ok": False,
                "value": "",
                "error": "read-back mismatch",
            },
        ]
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash.CTL, "dump_config", return_value=config),
            mock.patch.object(dash.CTL, "bulk_set", return_value=results),
            mock.patch.object(dash.CTL, "apply_wisp") as apply_wisp,
        ):
            status, payload, _headers = self.request(
                "POST",
                "/api/config/bulk",
                {
                    "values": {
                        "wlan1.x_extend_ssid": "NEW",
                        "wlan1.x_extend_wpapsk_key": "12345678",
                    },
                    "apply": "wisp",
                },
            )
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertFalse(data["ok"])
        self.assertFalse(data["applied"])
        self.assertIn("committed 1 key(s)", data["message"])
        self.assertIn("wlan1.x_extend_ssid", data["message"])
        self.assertIn("apply skipped", data["message"])
        apply_wisp.assert_not_called()

    def test_list_partial_failure_message_and_no_apply(self):
        results = [
            {"key": "adv.virtualser.list1", "ok": True, "value": "x", "error": ""},
            {
                "key": "adv.virtualser.listnum",
                "ok": False,
                "value": "",
                "error": "read-back mismatch",
            },
        ]
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash.CTL, "dump_config", return_value={}),
            mock.patch.object(dash.CTL, "bulk_set", return_value=results),
            mock.patch.object(dash.CTL, "reboot") as reboot,
        ):
            status, payload, _headers = self.request(
                "POST",
                "/api/virtual-server",
                {
                    "items": [
                        {
                            "ip": "192.168.0.10",
                            "in_port": 80,
                            "out_port": 8080,
                            "protocol": 0,
                        }
                    ],
                    "apply": "reboot",
                    "confirm": True,
                },
            )
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertFalse(data["ok"])
        self.assertFalse(data["applied"])
        self.assertIn("committed 1 key(s)", data["message"])
        self.assertIn("apply skipped", data["message"])
        reboot.assert_not_called()

    def test_ipbind_endpoint_uses_dedicated_writer(self):
        result = {
            "ok": False,
            "applied": False,
            "results": [
                {
                    "key": "security.ipbind.list1",
                    "ok": True,
                    "value": "x",
                    "error": "",
                }
            ],
            "committed": ["security.ipbind.list1"],
            "message": "row 2 failed; listnum was not updated; apply skipped",
        }
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash.CTL, "dump_config", return_value={}),
            mock.patch.object(dash.CTL, "write_ipbind", return_value=result) as writer,
        ):
            status, payload, _headers = self.request(
                "POST",
                "/api/ipbind",
                {"items": [], "enabled": True, "mode": 1, "apply": "none"},
            )
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertFalse(data["ok"])
        self.assertIn("listnum was not updated", data["message"])
        writer.assert_called_once()

    def test_mtd_validation_error_is_400(self):
        with (
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(
                dash.tenda_ctl,
                "mtd_backup",
                side_effect=dash.tenda_ctl.ValidationError("mtd4 too large"),
            ),
        ):
            status, payload, _headers = self.request("GET", "/api/backup/mtd/4")
        self.assertEqual(status, 400)
        self.assertIn("too large", json.loads(payload)["error"])

    def test_raw_enabled_runs_and_returns_output(self):
        with (
            mock.patch.object(dash, "RAW_ENABLED", True),
            mock.patch.object(dash, "router_up", return_value=True),
            mock.patch.object(dash.CTL, "run", return_value="uid=0(root)\n"),
        ):
            status, payload, _headers = self.request(
                "POST", "/api/raw", {"command": "id", "confirm": True}
            )
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertTrue(data["ok"])
        self.assertIn("uid=0", data["output"])


if __name__ == "__main__":
    unittest.main()
