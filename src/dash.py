#!/usr/bin/env python3
"""
tenda-dash — loopback control panel for the Tenda AC10 v6 WISP relay.

Serves ``src/index.html`` and the root-driven JSON API documented in
``docs/11-ui-api-contract.md``.  All router interaction goes through the ATE
root shell (``tenda_ctl.TendaClient``): ``cfm`` for config, ``/proc``/``iw`` for
state, and a small allowlisted set of service restarts.  The stock web UI,
goform and AES are not used by this server.

Run:  python3 src/dash.py [port]
Open: http://127.0.0.1:8090

Env:  TENDA_ROUTER             router LAN address      (default 192.168.0.1)
      TENDA_STATE_DIR          state directory         (default <repo>/state)
      TENDA_DASH_HOST          loopback bind address   (default 127.0.0.1)
      TENDA_DASH_PORT          bind port               (default 8090)
      TENDA_DASH_ALLOW_RAW=1   enable POST /api/raw    (default off)
      TENDA_DASH_ALLOW_CONTAINER=1
                               allow 0.0.0.0/:: bind inside a container;
                               publish the Docker port on 127.0.0.1 only
"""

from __future__ import annotations

import atexit
import hashlib
import json
import math
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import tenda_ctl
from tenda_ate import AteClient, mac_subtract, sta_mac_error, valid_mac

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
INDEX = os.path.join(HERE, "index.html")

ROUTER = os.environ.get("TENDA_ROUTER", "192.168.0.1").strip() or "192.168.0.1"
STATE_DIR = os.environ.get("TENDA_STATE_DIR", "").strip() or os.path.join(REPO, "state")
STATE_FILE = "device.json"
HOST = os.environ.get("TENDA_DASH_HOST", "127.0.0.1").strip() or "127.0.0.1"
try:
    PORT = int(os.environ.get("TENDA_DASH_PORT", "8090"))
except ValueError:
    PORT = 8090

RAW_ENABLED = os.environ.get("TENDA_DASH_ALLOW_RAW", "").strip() == "1"
FIRMWARE_AVAILABLE = False
FIRMWARE_REASON = tenda_ctl.FIRMWARE_INTEGRITY_REASON

MAX_BODY = 64 * 1024
MAX_FW_BODY = 16 * 1024 * 1024
MAX_RAW_OUTPUT = 256 * 1024
STATUS_TTL = 5.0
APPLY_MODES = ("none", "wisp", "dns", "reboot")
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
CONTAINER_BIND_HOSTS = {"0.0.0.0", "::"}


def bind_allowed(host, allow_container=False):
    """Return True if the server may bind *host*.

    Normal installs are loopback-only.  A container may bind all interfaces
    when TENDA_DASH_ALLOW_CONTAINER=1, but the published Docker port must stay
    on the host loopback; the Host allowlist and X-Tenda-Dash guard still apply
    to every API request.
    """
    if host in ALLOWED_HOSTS:
        return True
    return bool(allow_container and host in CONTAINER_BIND_HOSTS)


_ate = AteClient(ROUTER)
_sh = None
_ate_started = False
_shell_lock = threading.Lock()  # guards creation of the cached shell
_cmd_lock = threading.Lock()  # serialises commands on that shell
_mac_pending = False  # true from cfm Set until the scheduled reboot is sent

_probe_lock = threading.Lock()
_probe_cache = {"at": 0.0, "up": None}
_cleanup_done = False
_shutting_down = False

_status_lock = threading.Lock()
_status_cache = {"at": 0.0, "value": None, "ttl": STATUS_TTL}

_mutation_lock = threading.Lock()

_firmware_lock = threading.Lock()
_firmware = {
    "job": None,
    "phase": "idle",
    "bytes": 0,
    "sent": 0,
    "md5": "",
    "error": "",
    "message": "",
    "started_at": None,
    "finished_at": None,
}
_firmware_path = None
_firmware_thread = None


class BadRequest(Exception):
    """A request the client can fix (400)."""


class TooLarge(BadRequest):
    """Body exceeded the endpoint's cap (413)."""


class Forbidden(Exception):
    """Raw commands are disabled or the action is not allowed (403)."""


class Busy(Exception):
    """A conflicting mutation is already running (409)."""


class DeviceUnavailable(Exception):
    """The router is not reachable (502)."""


class _MutationGuard:
    def __enter__(self):
        if not _mutation_lock.acquire(blocking=False):
            raise Busy("another mutation is already in progress")
        if _mac_pending:
            _mutation_lock.release()
            raise Busy("a MAC change is waiting for reboot")
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        try:
            _mutation_lock.release()
        except RuntimeError:
            pass
        return False


mutation = _MutationGuard()


def _acquire_mutation(message="another mutation is already in progress"):
    if not _mutation_lock.acquire(blocking=False):
        raise Busy(message)


def _release_mutation():
    try:
        _mutation_lock.release()
    except RuntimeError:
        pass


# ------------------------------------------------------------------ MAC state
def state_path():
    """Absolute path of the saved-original state file."""
    return os.path.join(STATE_DIR, STATE_FILE)


def _valid_state(value):
    """Validate a parsed state object; return a clean dict or None."""
    if not isinstance(value, dict):
        return None
    sta = str(value.get("original_sta") or "").strip().lower()
    cfg = str(value.get("original_cfg") or "").strip().upper()
    if sta_mac_error(sta) is not None or not valid_mac(cfg):
        return None
    saved_at = str(value.get("saved_at") or "").strip()
    return {"original_sta": sta, "original_cfg": cfg, "saved_at": saved_at}


def load_original(path=None):
    """Return ``{original_sta, original_cfg, saved_at}`` or None."""
    path = path or state_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return _valid_state(json.load(handle))
    except (OSError, ValueError, TypeError):
        return None


def save_original(original_sta, original_cfg, saved_at=None, path=None):
    """Atomically persist the first-seen original MAC with mode 0600."""
    path = path or state_path()
    record = _valid_state(
        {
            "original_sta": original_sta,
            "original_cfg": original_cfg,
            "saved_at": saved_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    )
    if record is None:
        raise ValueError("invalid original MAC state")
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".device-", suffix=".json", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return record


def clear_original(path=None):
    """Remove the state file (used only by tests/operator reset)."""
    try:
        os.unlink(path or state_path())
    except OSError:
        pass


def _mac_state_payload():
    """Build the ``GET /api/mac`` payload from config/status plus saved state."""
    current = {"sta": "", "cfg": "", "ap5": "", "ap24": ""}
    if router_up():
        try:
            current["cfg"] = CTL.dump_config().get("wlan1_mac", "")
        except Exception:
            traceback.print_exc()
        try:
            state = status()
            for key, value in (state.get("macs") or {}).items():
                if value:
                    current[key] = value
        except Exception:
            traceback.print_exc()
    return {"current": current, "original": load_original()}


# ------------------------------------------------------------------ helpers
def host_allowed(host_header, port):
    """Return True if *host_header* names this local dashboard.

    Only loopback names are accepted.  A port is optional, but when present it
    must match the dashboard's port.  Pure function so it is unit-testable.
    """
    if not host_header:
        return False
    header = str(host_header).strip()
    if not header:
        return False
    try:
        parts = urlsplit("//" + header)
        host = (parts.hostname or "").lower()
        header_port = parts.port
    except ValueError:
        return False
    if parts.username or parts.password:
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return False
    if host not in ALLOWED_HOSTS:
        return False
    if header_port is not None and port is not None:
        try:
            if int(header_port) != int(port):
                return False
        except (TypeError, ValueError):
            return False
    return True


def _shell():
    """Return the one cached root shell, creating it under a lock."""
    global _sh, _ate_started
    with _shell_lock:
        if _shutting_down:
            raise RuntimeError("dashboard is shutting down")
        if _sh is None:
            _ate.start()
            _ate_started = True
            _sh = _ate.shell()
        return _sh


def run(cmd, wait=1.5):
    """Run a command on the cached shell; reset it and retry once on failure."""
    global _sh
    with _cmd_lock:
        for _ in range(2):
            try:
                return _shell().run(cmd, wait=wait)
            except Exception:
                if _shutting_down:
                    return ""
                try:
                    _ate.kill_shells()
                except Exception:
                    pass
                with _shell_lock:
                    _sh = None
                time.sleep(0.4)
        return ""


def router_up(timeout=1.2, ttl=2.0):
    """Fast cached TCP probe of the router's web port (positive and negative)."""
    if _shutting_down:
        return False
    now = time.monotonic()
    with _probe_lock:
        cached = _probe_cache["up"]
        if cached is not None and now - _probe_cache["at"] < ttl:
            return cached
    up = False
    try:
        sock = socket.create_connection((ROUTER, 80), timeout=timeout)
        sock.close()
        up = True
    except OSError:
        up = False
    with _probe_lock:
        _probe_cache["at"] = time.monotonic()
        _probe_cache["up"] = up
    return up


def _finite_json(value):
    """Recursively replace non-finite floats with None for JSON safety."""
    if isinstance(value, dict):
        return {key: _finite_json(val) for key, val in value.items()}
    if isinstance(value, list):
        return [_finite_json(val) for val in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


CTL = tenda_ctl.TendaClient(
    router=ROUTER,
    runner=lambda cmd, wait=1.5: run(cmd, wait=wait),
    probe=lambda: router_up(),
)


def capabilities():
    return {
        "raw": RAW_ENABLED,
        "firmware": FIRMWARE_AVAILABLE,
        "firmware_reason": "" if FIRMWARE_AVAILABLE else FIRMWARE_REASON,
        "config_browser": True,
        "mtd": True,
    }


def _empty_status():
    payload = tenda_ctl.empty_status()
    payload.update({"router": ROUTER, "capabilities": capabilities()})
    return payload


def status(force=False):
    """Collect router state; cached briefly and fast when offline."""
    now = time.monotonic()
    if not force:
        with _status_lock:
            cached = _status_cache["value"]
            if cached is not None and now - _status_cache["at"] < _status_cache["ttl"]:
                return cached
    try:
        payload = tenda_ctl.collect_status(CTL)
    except Exception:
        traceback.print_exc()
        payload = tenda_ctl.empty_status()
        payload["router_reachable"] = router_up()
        payload["router"] = ROUTER
    payload["router"] = ROUTER
    payload["capabilities"] = capabilities()
    payload = _finite_json(payload)
    # Do not cache an incomplete shell read for the full window: the first
    # poll after startup can race the ATE shell.  Offline results are cheap and
    # may use the normal TTL.
    if not payload.get("router_reachable"):
        ttl = 2.0
    elif not payload.get("ate_ok"):
        ttl = 0.5
    else:
        ttl = STATUS_TTL
    with _status_lock:
        _status_cache["at"] = time.monotonic()
        _status_cache["value"] = payload
        _status_cache["ttl"] = ttl
    return payload


def _invalidate_status():
    with _status_lock:
        _status_cache["at"] = 0.0
        _status_cache["value"] = None
        _status_cache["ttl"] = STATUS_TTL


def _require_live_mac(state, label):
    """Extract a validated MAC from a status snapshot or fail closed."""
    mac = ((state or {}).get("macs") or {}).get(label, "")
    if not valid_mac(mac) or sta_mac_error(mac) is not None:
        raise DeviceUnavailable(
            "cannot read the current STA MAC; refusing to touch the saved original"
        )
    return mac.lower()


def set_mac(mac):
    """Persist a new WISP STA MAC and schedule the reboot that applies it."""
    global _mac_pending
    mac = (mac or "").strip().lower()
    error = sta_mac_error(mac)
    if error:
        raise BadRequest(error)
    with mutation:
        if _mac_pending:
            raise Busy("a MAC change is already waiting for reboot")
        if not router_up():
            raise DeviceUnavailable("router unreachable")
        original = load_original()
        if original is None:
            state = status(force=True)
            if not state.get("ate_ok"):
                raise DeviceUnavailable(
                    "cannot read the current STA MAC; router shell did not answer"
                )
            live = _require_live_mac(state, "sta")
            cfg = (state.get("macs") or {}).get("cfg") or mac_subtract(live, 3)
            original = save_original(live, cfg.upper())
        cfg = mac_subtract(mac, 3).upper()
        _mac_pending = True
        try:
            result = CTL.set("wlan1_mac", cfg)
            if not result["ok"]:
                raise DeviceUnavailable(
                    "MAC write was not confirmed by the router: "
                    + (result.get("error") or "read-back mismatch")
                )
            _invalidate_status()
            _schedule_reboot()
        except Exception:
            _mac_pending = False
            raise
    return {
        "ok": True,
        "sta_mac": mac,
        "cfg_mac": cfg,
        "original": original,
        "message": f"WISP STA set to {mac} (wlan1_mac {cfg}); router rebooting (~90 s)",
    }


def restore_mac(mac=None):
    """Restore the saved (or explicitly supplied) original WISP STA MAC."""
    global _mac_pending
    mac = (mac or "").strip().lower()
    saved = load_original()
    target = mac or (saved or {}).get("original_sta", "")
    if not target:
        raise BadRequest(
            'no saved original MAC; pass {"mac": "aa:bb:cc:dd:ee:ff"} '
            "or change a MAC first so the original is saved"
        )
    error = sta_mac_error(target)
    if error:
        raise BadRequest(error)
    with mutation:
        if _mac_pending:
            raise Busy("a MAC change is already waiting for reboot")
        if not router_up():
            raise DeviceUnavailable("router unreachable")
        cfg = mac_subtract(target, 3).upper()
        _mac_pending = True
        try:
            result = CTL.set("wlan1_mac", cfg)
            if not result["ok"]:
                raise DeviceUnavailable(
                    "MAC write was not confirmed by the router: "
                    + (result.get("error") or "read-back mismatch")
                )
            if mac and saved is None:
                saved = save_original(target, cfg)
            _invalidate_status()
            _schedule_reboot()
        except Exception:
            _mac_pending = False
            raise
    source = "saved original" if not mac else "explicit MAC"
    return {
        "ok": True,
        "sta_mac": target,
        "cfg_mac": cfg,
        "original": saved,
        "message": f"restored WISP STA to {target} ({source}); router rebooting (~90 s)",
    }


def _schedule_reboot():
    threading.Thread(target=_reboot_later, daemon=True).start()


def _reboot_later():
    global _mac_pending
    time.sleep(2.0)
    try:
        run("reboot", wait=0.5)
    finally:
        _mac_pending = False


def _as_int(value, name, default, lo, hi):
    if value is None:
        return default
    if isinstance(value, bool):
        raise BadRequest(f"{name} must be an integer")
    if isinstance(value, float) and not value.is_integer():
        raise BadRequest(f"{name} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise BadRequest(f"{name} must be an integer")
    if not lo <= number <= hi:
        raise BadRequest(f"{name} must be between {lo} and {hi}")
    return number


def _as_bool(value, name, default):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("1", "true", "yes", "on"):
            return True
        if v in ("0", "false", "no", "off"):
            return False
    raise BadRequest(f"{name} must be a boolean")


# ------------------------------------------------------------------ firmware jobs
def _firmware_snapshot():
    with _firmware_lock:
        state = dict(_firmware)
    state["available"] = FIRMWARE_AVAILABLE
    state["reason"] = "" if FIRMWARE_AVAILABLE else FIRMWARE_REASON
    if not FIRMWARE_AVAILABLE and state.get("phase") == "idle":
        state["phase"] = "disabled"
    return state


def _firmware_update(**values):
    with _firmware_lock:
        _firmware.update(values)
        return dict(_firmware)


def _firmware_stage_worker(path):
    global _firmware_path
    try:

        def progress(phase, sent, total, url):
            _firmware_update(phase=phase, sent=sent, bytes=total, message=url)

        result = tenda_ctl.stage_firmware(CTL, path, progress=progress, timeout=180)
        if not result.get("md5_verified"):
            raise RuntimeError("staging finished without md5 verification")
        _firmware_update(
            phase="staged",
            bytes=result["bytes"],
            sent=result["bytes"],
            md5=result["md5"],
            message="staged at /data/fw.bin (size + md5 verified)",
            error="",
            finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
    except Exception as exc:
        traceback.print_exc()
        _firmware_update(
            phase="error",
            error=f"{type(exc).__name__}: {exc}",
            message="staging failed; nothing was flashed",
            finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
        try:
            os.unlink(path)
        except OSError:
            pass
        _firmware_path = None
    finally:
        _release_mutation()


def _firmware_flash_worker():
    try:
        _firmware_update(phase="flashing", message="writing /data/fw.bin to firmware")
        result = tenda_ctl.flash_firmware(CTL)
        _firmware_update(
            phase="done" if result["ok"] else "error",
            error="" if result["ok"] else "flash command did not report success",
            message=result["detail"],
            finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
    except Exception as exc:
        traceback.print_exc()
        _firmware_update(
            phase="error",
            error=f"{type(exc).__name__}: {exc}",
            message="flash failed; the device was not rebooted",
            finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
    finally:
        global _firmware_path
        path = _firmware_path
        _firmware_path = None
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
        _release_mutation()


# ------------------------------------------------------------------ request helpers
def _json_body(body):
    if not body:
        return {}
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BadRequest("invalid JSON body")
    if obj is None:
        return {}
    if not isinstance(obj, dict):
        raise BadRequest("JSON body must be an object")
    return obj


def _confirm(obj):
    if obj.get("confirm") is not True:
        raise BadRequest('this action requires "confirm": true')


def _require_mac_field(obj, required):
    value = obj.get("mac")
    if value is None or value == "":
        if required:
            raise BadRequest("mac is required")
        return ""
    if not isinstance(value, str):
        raise BadRequest("mac must be a string")
    return value.strip()


def _require_router():
    if not router_up():
        raise DeviceUnavailable("router unreachable")


def _apply_mode(obj, default="none"):
    value = obj.get("apply", default)
    if value not in APPLY_MODES:
        raise BadRequest("apply must be none, wisp, dns or reboot")
    return value


def _run_apply(mode):
    if mode == "none":
        return True, ""
    if mode == "reboot":
        CTL.reboot()
        _invalidate_status()
        return True, "router rebooting"
    if mode == "wisp":
        detail = CTL.apply_wisp()
        _invalidate_status()
        return detail["ok"], detail.get("detail", "")
    detail = CTL.apply_dns()
    _invalidate_status()
    return detail["ok"], f"service {detail.get('name')} restarted"


def _list_read(parser):
    _require_router()
    try:
        return parser(CTL.dump_config())
    except tenda_ctl.ValidationError as exc:
        raise BadRequest(str(exc))


def _list_write(obj, serialize, parser, default_apply="reboot"):
    _require_router()
    items = obj.get("items")
    if items is None:
        items = []
    if not isinstance(items, list):
        raise BadRequest("items must be a list")
    apply_mode = _apply_mode(obj, default_apply)
    if apply_mode == "reboot":
        _confirm(obj)
    config = CTL.dump_config()
    try:
        old_items = parser(config)
        old_count = (
            len(old_items.get("items", []))
            if isinstance(old_items, dict)
            else len(old_items)
        )
        pairs = serialize(items, old_count=old_count)
    except tenda_ctl.ValidationError as exc:
        raise BadRequest(str(exc))
    with mutation:
        _require_router()
        results = CTL.bulk_set(pairs)
        committed = [row["key"] for row in results if row["ok"]]
        ok = len(results) == len(pairs) and all(row["ok"] for row in results)
        applied = False
        message = ""
        if ok and apply_mode == "none":
            message = "written and verified; no apply requested"
        elif ok:
            applied, apply_message = _run_apply(apply_mode)
            ok = applied
            message = apply_message or "written and verified"
            if not applied:
                message = (
                    f"committed {len(committed)} key(s): "
                    f"{', '.join(committed) or 'none'}; apply failed: {apply_message}"
                )
        else:
            failed = next((row for row in results if not row["ok"]), None)
            failed_key = failed["key"] if failed else "?"
            failed_error = failed["error"] if failed else "write failed"
            message = (
                f"committed {len(committed)} key(s): "
                f"{', '.join(committed) or 'none'}; "
                f"failed {failed_key}: {failed_error}; apply skipped"
            )
            applied = False
    return {
        "ok": ok,
        "applied": applied,
        "results": results,
        "committed": committed,
        "message": message,
    }


def _confirm_and_reboot(obj):
    _confirm(obj)
    with mutation:
        _require_router()
        CTL.reboot()
        _invalidate_status()
    return {"ok": True, "message": "reboot command sent"}


def _save_upload(data):
    """Write an upload to a 0600 temp file; remove it on any failure."""
    handle = tempfile.NamedTemporaryFile(
        prefix="tenda-fw-", suffix=".bin", delete=False
    )
    path = handle.name
    try:
        os.chmod(path, 0o600)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
        return path
    except OSError:
        try:
            handle.close()
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    finally:
        try:
            handle.close()
        except OSError:
            pass


def _cleanup_firmware_file():
    global _firmware_path
    with _firmware_lock:
        path = _firmware_path
        _firmware_path = None
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def _firmware_upload(body):
    global _firmware_path
    if not body:
        raise BadRequest("empty firmware body")
    if len(body) > MAX_FW_BODY:
        raise TooLarge(f"firmware too large (max {MAX_FW_BODY} bytes)")
    if _shutting_down:
        raise DeviceUnavailable("dashboard is shutting down")
    _acquire_mutation("firmware staging or another mutation is already running")
    started = False
    try:
        _require_router()
        with _firmware_lock:
            if _firmware["phase"] in ("fetching", "flashing"):
                raise Busy("a firmware job is already running")
            previous = _firmware_path
            _firmware.update(
                {
                    "job": uuid.uuid4().hex[:10],
                    "phase": "fetching",
                    "bytes": len(body),
                    "sent": 0,
                    "md5": hashlib.md5(body).hexdigest(),
                    "error": "",
                    "message": "saving upload",
                    "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "finished_at": None,
                }
            )
        try:
            path = _save_upload(body)
        except OSError as exc:
            _firmware_update(
                phase="error",
                error=f"could not save upload: {exc}",
                message="upload was not staged",
                finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
            raise DeviceUnavailable("could not save the firmware upload")
        if previous:
            try:
                os.unlink(previous)
            except OSError:
                pass
        _firmware_path = path
        global _firmware_thread
        thread = threading.Thread(
            target=_firmware_stage_worker, args=(path,), daemon=True
        )
        _firmware_thread = thread
        try:
            thread.start()
            started = True
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            _firmware_path = None
            _firmware_update(
                phase="error",
                error="could not start the staging thread",
                message="upload was saved but not staged",
                finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
            raise
        return {
            "ok": True,
            "job": _firmware_snapshot()["job"],
            "bytes": len(body),
            "md5": hashlib.md5(body).hexdigest(),
        }
    finally:
        if not started:
            _release_mutation()


def _firmware_flash(obj):
    global _firmware_thread
    _confirm(obj)
    _require_router()
    state = _firmware_snapshot()
    if state["phase"] != "staged":
        raise BadRequest("no staged firmware; upload one first")
    _acquire_mutation(
        "firmware is already being written or another mutation is running"
    )
    started = False
    try:
        _firmware_update(
            phase="flashing",
            error="",
            message="writing /data/fw.bin to firmware",
        )
        thread = threading.Thread(target=_firmware_flash_worker, daemon=True)
        _firmware_thread = thread
        try:
            thread.start()
            started = True
        except Exception:
            _firmware_update(
                phase="error",
                error="could not start the flash thread",
                message="flash did not start",
            )
            raise
        return {
            "ok": True,
            "job": _firmware_snapshot()["job"],
            "message": "flash started",
        }
    finally:
        if not started:
            _release_mutation()


# ------------------------------------------------------------------ HTTP
class DashHandler(BaseHTTPRequestHandler):
    server_version = "tenda-dash"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        """Stdlib error response plus Cache-Control/nosniff hardening headers."""
        try:
            short, long = self.responses[code]
        except KeyError:
            short, long = "???", "???"
        if message is None:
            message = short
        if explain is None:
            explain = long
        body = (f"{code} {message}\n{explain}\n").encode("utf-8", "replace")
        self.send_response(code, message)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and code >= 200 and code not in (204, 304):
            self.wfile.write(body)
        self.close_connection = True

    def _send(
        self, code, body=b"", ctype="application/json; charset=utf-8", extra=None
    ):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        try:
            body = json.dumps(obj, allow_nan=False)
        except (TypeError, ValueError):
            body = json.dumps({"error": "response encoding error"})
        self._send(code, body, "application/json; charset=utf-8", extra)

    def _method_not_allowed(self, allow):
        self._json(405, {"error": "method not allowed"}, {"Allow": allow})

    def _read_body(self, max_bytes=None):
        if (self.headers.get("Transfer-Encoding") or "").strip():
            raise BadRequest("chunked request bodies are not supported")
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except ValueError:
            raise BadRequest("invalid Content-Length")
        if length < 0:
            raise BadRequest("invalid Content-Length")
        cap = MAX_BODY if max_bytes is None else max_bytes
        if length > cap:
            raise TooLarge(f"request body too large (max {cap} bytes)")
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            raise BadRequest(
                f"short request body: declared {length} bytes, received {len(body)}"
            )
        return body

    def _serve_index(self):
        try:
            with open(INDEX, "rb") as f:
                data = f.read()
        except OSError:
            return self._send(
                500,
                f"dashboard UI not found: {INDEX}\n",
                "text/plain; charset=utf-8",
            )
        return self._send(200, data, "text/html; charset=utf-8")

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def _dispatch(self, method):
        try:
            path = urlsplit(self.path).path
            if path.startswith("/api/"):
                if not host_allowed(self.headers.get("Host"), PORT):
                    return self._json(403, {"error": "host not allowed"})
                if (self.headers.get("X-Tenda-Dash") or "").strip() != "1":
                    return self._json(403, {"error": "missing X-Tenda-Dash: 1 header"})
                if (
                    path in ("/api/firmware", "/api/firmware/flash")
                    and not FIRMWARE_AVAILABLE
                ):
                    self.close_connection = True
                    return self._json(
                        501,
                        {"error": FIRMWARE_REASON, "available": False},
                    )
            body = b""
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                cap = MAX_FW_BODY if path == "/api/firmware" else MAX_BODY
                body = self._read_body(cap)
            self._route(method, path, body)
        except TooLarge as exc:
            self.close_connection = True
            self._json(413, {"error": str(exc)})
        except Forbidden as exc:
            self._json(403, {"error": str(exc)})
        except tenda_ctl.ValidationError as exc:
            self._json(400, {"error": str(exc)})
        except BadRequest as exc:
            self._json(400, {"error": str(exc)})
        except Busy as exc:
            self._json(409, {"error": str(exc)})
        except DeviceUnavailable as exc:
            self._json(502, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            try:
                self._json(500, {"error": "internal server error"})
            except Exception:
                pass

    def _route(self, method, path, body):
        if path in ("/", "/index.html"):
            if method != "GET":
                return self._method_not_allowed("GET")
            return self._serve_index()

        if path == "/favicon.ico":
            if method != "GET":
                return self._method_not_allowed("GET")
            return self._send(204, b"")

        if path == "/api/status":
            if method != "GET":
                return self._method_not_allowed("GET")
            try:
                payload = status()
            except Exception:
                traceback.print_exc()
                payload = _empty_status()
            return self._json(200, payload)

        if path == "/api/features":
            if method != "GET":
                return self._method_not_allowed("GET")
            config = {}
            if router_up():
                try:
                    config = CTL.dump_config()
                except Exception:
                    traceback.print_exc()
            return self._json(
                200,
                {
                    "sections": tenda_ctl.feature_sections(config),
                    "capabilities": capabilities(),
                },
            )

        if path == "/api/config":
            if method == "GET":
                _require_router()
                values = CTL.dump_config(force=True)
                return self._json(200, {"values": values, "keys": sorted(values)})
            if method == "POST":
                obj = _json_body(body)
                _confirm(obj)
                key = tenda_ctl.validate_key(obj.get("key"))
                value = tenda_ctl.validate_raw_value(obj.get("value"))
                with mutation:
                    _require_router()
                    result = CTL.set(key, value)
                    _invalidate_status()
                if not result["ok"]:
                    return self._json(
                        502, {"error": "config write was not confirmed by the router"}
                    )
                return self._json(
                    200,
                    {
                        "ok": True,
                        "key": key,
                        "value": result["value"],
                        "reboot_required": True,
                        "message": "written and read back; reboot or service restart required",
                    },
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/config/bulk":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._bulk_config(_json_body(body))

        if path == "/api/clients":
            if method != "GET":
                return self._method_not_allowed("GET")
            _require_router()
            return self._json(200, tenda_ctl.collect_clients(CTL))

        if path == "/api/wifi/scan":
            if method != "GET":
                return self._method_not_allowed("GET")
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            iface = (query.get("iface") or ["wlan0"])[0]
            _require_router()
            try:
                payload = tenda_ctl.scan_wifi(CTL, iface)
            except tenda_ctl.ValidationError as exc:
                raise BadRequest(str(exc))
            return self._json(200, payload)

        if path == "/api/system":
            if method != "GET":
                return self._method_not_allowed("GET")
            _require_router()
            return self._json(200, tenda_ctl.collect_system(CTL))

        if path == "/api/logs":
            if method != "GET":
                return self._method_not_allowed("GET")
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            limit = _as_int((query.get("limit") or ["300"])[0], "limit", 300, 1, 1000)
            _require_router()
            return self._json(200, tenda_ctl.read_logs(CTL, limit))

        if path == "/api/logs/clear":
            if method != "POST":
                return self._method_not_allowed("POST")
            _confirm(_json_body(body))
            with mutation:
                _require_router()
                tenda_ctl.clear_logs(CTL)
            return self._json(200, {"ok": True})

        if path.startswith("/api/backup/mtd/"):
            if method != "GET":
                return self._method_not_allowed("GET")
            number = path.rsplit("/", 1)[-1]
            if not re.match(r"^[0-9]$", number):
                raise BadRequest("mtd number must be 0-9")
            _require_router()
            state = {"chunk": 0}

            def progress(done, total, _number=number, _state=state):
                chunk = done // tenda_ctl.MTD_CHUNK
                if chunk - _state["chunk"] >= 8 or done >= total:
                    _state["chunk"] = chunk
                    print(
                        f"[*] mtd{_number} backup {done}/{total} bytes",
                        file=sys.stderr,
                        flush=True,
                    )

            # MTD reads are not mutations: run them in the request thread so a
            # long mtd4 dump does not block config writes or other actions.
            try:
                data = tenda_ctl.mtd_backup(CTL, int(number), progress=progress)
            except tenda_ctl.ValidationError as exc:
                raise BadRequest(str(exc))
            extra = {
                "Content-Disposition": f'attachment; filename="mtd{number}.bin"',
            }
            if int(number) in tenda_ctl.MTD_WARNINGS:
                extra["X-Tenda-Warning"] = tenda_ctl.MTD_WARNINGS[int(number)]
            return self._send(200, data, "application/octet-stream", extra)

        if path == "/api/backup/config":
            if method != "GET":
                return self._method_not_allowed("GET")
            _require_router()
            text = tenda_ctl.config_backup(CTL)
            return self._send(
                200,
                text,
                "text/plain; charset=utf-8",
                {"Content-Disposition": 'attachment; filename="tenda-config.txt"'},
            )

        if path == "/api/actions/service":
            if method != "POST":
                return self._method_not_allowed("POST")
            obj = _json_body(body)
            name = str(obj.get("name") or "")
            if obj.get("action", "restart") != "restart":
                raise BadRequest("only action=restart is supported")
            if name not in tenda_ctl.SERVICE_COMMANDS:
                raise BadRequest("service is not on the restart allowlist")
            with mutation:
                _require_router()
                result = CTL.restart_service(name)
                _invalidate_status()
            return self._json(200, result)

        if path == "/api/actions/reboot":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._json(200, _confirm_and_reboot(_json_body(body)))

        if path == "/api/raw":
            if method != "POST":
                return self._method_not_allowed("POST")
            if not RAW_ENABLED:
                raise Forbidden(
                    "raw commands are disabled (set TENDA_DASH_ALLOW_RAW=1)"
                )
            obj = _json_body(body)
            _confirm(obj)
            command = obj.get("command")
            if not isinstance(command, str) or not command.strip():
                raise BadRequest("command must be a non-empty string")
            if len(command.encode("utf-8")) > 4096:
                raise BadRequest("command is too long (max 4096 bytes)")
            if "\x00" in command:
                raise BadRequest("command must not contain NUL")
            timeout = _as_int(obj.get("timeout"), "timeout", 3, 1, 30)
            with mutation:
                _require_router()
                output = CTL.run(command, wait=timeout)
            truncated = len(output.encode("utf-8", "replace")) > MAX_RAW_OUTPUT
            if truncated:
                output = output.encode("utf-8", "replace")[:MAX_RAW_OUTPUT].decode(
                    "utf-8", "replace"
                )
            return self._json(
                200,
                {"ok": True, "output": output, "truncated": truncated},
            )

        if path == "/api/firmware":
            if method != "POST":
                return self._method_not_allowed("POST")
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/octet-stream" not in ctype:
                raise BadRequest("Content-Type must be application/octet-stream")
            return self._json(200, _firmware_upload(body))

        if path == "/api/firmware/status":
            if method != "GET":
                return self._method_not_allowed("GET")
            return self._json(200, _firmware_snapshot())

        if path == "/api/firmware/flash":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._json(200, _firmware_flash(_json_body(body)))

        if path == "/api/virtual-server":
            if method == "GET":
                items = _list_read(tenda_ctl.parse_virtual_servers)
                return self._json(200, {"items": items, "max": tenda_ctl.MAX_VIRTUAL})
            if method == "POST":
                return self._json(
                    200,
                    _list_write(
                        _json_body(body),
                        tenda_ctl.serialize_virtual_servers,
                        tenda_ctl.parse_virtual_servers,
                    ),
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/static-routes":
            if method == "GET":
                items = _list_read(tenda_ctl.parse_static_routes)
                return self._json(
                    200, {"items": items, "max": tenda_ctl.MAX_STATIC_ROUTES}
                )
            if method == "POST":
                return self._json(
                    200,
                    _list_write(
                        _json_body(body),
                        tenda_ctl.serialize_static_routes,
                        tenda_ctl.parse_static_routes,
                    ),
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/dhcp/static":
            if method == "GET":
                items = _list_read(tenda_ctl.parse_dhcp_static)
                return self._json(
                    200, {"items": items, "max": tenda_ctl.MAX_DHCP_STATIC}
                )
            if method == "POST":
                return self._json(
                    200,
                    _list_write(
                        _json_body(body),
                        tenda_ctl.serialize_dhcp_static,
                        tenda_ctl.parse_dhcp_static,
                    ),
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/ipbind":
            if method == "GET":
                _require_router()
                return self._json(200, tenda_ctl.parse_ipbind(CTL.dump_config()))
            if method == "POST":
                obj = _json_body(body)
                apply_mode = _apply_mode(obj, "reboot")
                if apply_mode == "reboot":
                    _confirm(obj)
                _require_router()
                config = CTL.dump_config()
                current = tenda_ctl.parse_ipbind(config)
                with mutation:
                    _require_router()
                    try:
                        result = CTL.write_ipbind(
                            obj.get("items") or [],
                            enabled=obj.get("enabled", current["enabled"]),
                            mode=obj.get("mode", current["mode"]),
                            old_count=len(current["items"]),
                        )
                    except tenda_ctl.ValidationError as exc:
                        raise BadRequest(str(exc))
                    ok = result["ok"]
                    applied = False
                    message = result["message"]
                    if ok:
                        applied, apply_message = _run_apply(apply_mode)
                        ok = applied
                        if apply_message:
                            message = f"{message}; {apply_message}"
                        if not applied:
                            message = f"{message}; apply failed after committed writes"
                return self._json(
                    200,
                    {
                        "ok": ok,
                        "applied": applied,
                        "results": result["results"],
                        "committed": result.get("committed", []),
                        "message": message,
                    },
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/mac-filter":
            if method == "GET":
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                iface = (query.get("iface") or ["wlan0"])[0]
                _require_router()
                try:
                    payload = tenda_ctl.parse_mac_filter(CTL.dump_config(), iface)
                except tenda_ctl.ValidationError as exc:
                    raise BadRequest(str(exc))
                return self._json(200, payload)
            if method == "POST":
                obj = _json_body(body)
                iface = str(obj.get("iface") or "wlan0")
                if iface not in ("wlan0", "wlan1"):
                    raise BadRequest("iface must be wlan0 or wlan1")
                apply_mode = _apply_mode(obj, "reboot")
                if apply_mode == "reboot":
                    _confirm(obj)
                _require_router()
                current = tenda_ctl.parse_mac_filter(CTL.dump_config(), iface)
                try:
                    pairs = tenda_ctl.serialize_mac_filter(
                        obj.get("items") or [],
                        mode=obj.get("mode", current["mode"]),
                        iface=iface,
                        old_count=len(current["items"]),
                    )
                except tenda_ctl.ValidationError as exc:
                    raise BadRequest(str(exc))
                with mutation:
                    _require_router()
                    results = CTL.bulk_set(pairs)
                    ok = len(results) == len(pairs) and all(
                        row["ok"] for row in results
                    )
                    applied = False
                    message = ""
                    if ok:
                        applied, message = _run_apply(apply_mode)
                        ok = applied
                return self._json(
                    200,
                    {
                        "ok": ok,
                        "applied": applied,
                        "results": results,
                        "message": message,
                    },
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/parental":
            if method == "GET":
                _require_router()
                config = CTL.dump_config()
                return self._json(
                    200,
                    {
                        "enabled": config.get("parent.global.en", "0").strip() == "1",
                        "supported": False,
                        "reason": "Rule list format is not documented on this firmware",
                        "rules": [],
                        "max": 0,
                    },
                )
            if method == "POST":
                obj = _json_body(body)
                enabled = _as_bool(obj.get("enabled"), "enabled", False)
                apply_mode = _apply_mode(obj, "none")
                if apply_mode == "reboot":
                    _confirm(obj)
                with mutation:
                    _require_router()
                    result = CTL.set("parent.global.en", "1" if enabled else "0")
                    if not result["ok"]:
                        return self._json(
                            502,
                            {"error": "config write was not confirmed by the router"},
                        )
                    applied = False
                    message = ""
                    if apply_mode != "none":
                        applied, message = _run_apply(apply_mode)
                return self._json(
                    200,
                    {
                        "ok": True,
                        "enabled": enabled,
                        "applied": applied,
                        "message": message,
                    },
                )
            return self._method_not_allowed("GET, POST")

        if path == "/api/mac":
            if method == "GET":
                return self._json(200, _mac_state_payload())
            if method == "POST":
                obj = _json_body(body)
                _confirm(obj)
                return self._json(200, set_mac(_require_mac_field(obj, True)))
            return self._method_not_allowed("GET, POST")

        if path == "/api/mac/restore":
            if method != "POST":
                return self._method_not_allowed("POST")
            obj = _json_body(body)
            _confirm(obj)
            return self._json(200, restore_mac(_require_mac_field(obj, False)))

        if path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        return self._send(404, "not found\n", "text/plain; charset=utf-8")

    def _bulk_config(self, obj):
        values = obj.get("values")
        if not isinstance(values, dict) or not values:
            raise BadRequest("values must be a non-empty object")
        if len(values) > 256:
            raise BadRequest("at most 256 keys can be written at once")
        apply_mode = _apply_mode(obj, "none")
        if apply_mode == "reboot":
            _confirm(obj)
        _require_router()
        config = CTL.dump_config()
        mapping = tenda_ctl.feature_field_map(tenda_ctl.feature_sections(config))
        pairs = {}
        display_keys = {}
        for key, raw in values.items():
            if key not in mapping:
                raise BadRequest(f"key is not in the feature schema: {key}")
            _section, field = mapping[key]
            if field.get("readonly") or field.get("type") in ("readonly", "info"):
                raise BadRequest(f"{key} is read-only")
            if not field.get("supported", True):
                raise BadRequest(field.get("reason") or f"{key} is not supported")
            try:
                value = tenda_ctl.validate_config_value(key, raw, field)
            except tenda_ctl.ValidationError as exc:
                raise BadRequest(str(exc))
            write_key = "sys.userpass" if key == "sys.admin_password" else key
            if key == "sys.admin_password":
                value = hashlib.md5(value.encode("utf-8")).hexdigest()
            pairs[write_key] = value
            display_keys[write_key] = key

        with mutation:
            _require_router()
            results = CTL.bulk_set(pairs)
            for row in results:
                row["key"] = display_keys.get(row["key"], row["key"])
            committed = [row["key"] for row in results if row["ok"]]
            writes_ok = len(results) == len(pairs) and all(row["ok"] for row in results)
            applied = False
            message = ""
            if writes_ok and apply_mode != "none":
                applied, apply_message = _run_apply(apply_mode)
                message = apply_message or "writes committed and apply ran"
                if not applied:
                    message = (
                        f"committed {len(committed)} key(s): "
                        f"{', '.join(committed) or 'none'}; "
                        f"apply failed: {apply_message}"
                    )
            elif writes_ok:
                message = "written and verified; no apply requested"
            else:
                failed = next((row for row in results if not row["ok"]), None)
                failed_key = failed["key"] if failed else "?"
                failed_error = failed["error"] if failed else "read-back failed"
                message = (
                    f"committed {len(committed)} key(s): "
                    f"{', '.join(committed) or 'none'}; "
                    f"failed {failed_key}: {failed_error}; apply skipped"
                )
            ok = writes_ok and (apply_mode == "none" or applied)
        return self._json(
            200,
            {
                "ok": bool(ok),
                "applied": bool(applied),
                "results": results,
                "committed": committed,
                "message": message,
            },
        )


class DashServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _cleanup_shell():
    """Close the cached root shell and kill router-side telnetd (best effort)."""
    global _sh, _cleanup_done, _shutting_down, _ate_started
    _shutting_down = True
    if _cleanup_done:
        return
    _cleanup_firmware_file()
    shell = None
    try:
        with _shell_lock:
            shell = _sh
            _sh = None
    except Exception:
        pass
    if shell is not None:
        try:
            shell.close()
        except Exception:
            pass
    if shell is None and not _ate_started:
        # No ATE shell was ever created; never kill unrelated telnetd.
        _cleanup_done = True
        return
    try:
        _ate.kill_shells()
    except Exception:
        pass
    _cleanup_done = True


def _handle_sigterm(_signum, _frame):
    raise SystemExit(0)


def main(argv=None):
    global PORT
    argv = sys.argv[1:] if argv is None else argv
    allow_container = os.environ.get("TENDA_DASH_ALLOW_CONTAINER", "").strip() == "1"
    if not bind_allowed(HOST, allow_container):
        print(
            f"tenda-dash: refusing to bind to {HOST!r}: this is an unauthenticated "
            "local tool. Set TENDA_DASH_HOST to 127.0.0.1, localhost or ::1 "
            "(or set TENDA_DASH_ALLOW_CONTAINER=1 for a loopback-published "
            "container and bind 0.0.0.0).",
            file=sys.stderr,
            flush=True,
        )
        return 2
    if len(argv) > 1:
        print("usage: python3 src/dash.py [port]", file=sys.stderr)
        return 2
    if argv:
        try:
            port = int(argv[0])
        except ValueError:
            print(f"invalid port: {argv[0]!r}", file=sys.stderr)
            return 2
        if not 0 <= port <= 65535:
            print(f"port out of range: {port}", file=sys.stderr)
            return 2
        PORT = port

    if ":" in HOST:
        DashServer.address_family = socket.AF_INET6
    else:
        DashServer.address_family = socket.AF_INET
    try:
        httpd = DashServer((HOST, PORT), DashHandler)
    except OSError as exc:
        print(
            f"tenda-dash: cannot bind {HOST}:{PORT}: {exc}", file=sys.stderr, flush=True
        )
        return 1
    PORT = httpd.server_address[1]

    atexit.register(_cleanup_shell)
    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except (ValueError, OSError):
        pass

    shown_host = f"[{HOST}]" if ":" in HOST else HOST
    print(
        f"tenda-dash listening on http://{shown_host}:{PORT} "
        f"(router {ROUTER}, state {STATE_DIR}, "
        f"raw={'on' if RAW_ENABLED else 'off'})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _cleanup_shell()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
