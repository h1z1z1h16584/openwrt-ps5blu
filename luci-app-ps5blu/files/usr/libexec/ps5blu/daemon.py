#!/usr/bin/env python3
"""PS5 Blu-Point controller daemon for OpenWrt.

The daemon is started by /etc/init.d/ps5blu only after the LuCI page has set
the UCI option ``enabled``.  It resolves the configured target PS5, runs the
upstream DHCPv6 exploit, withdraws the fake router advertisement and restores
odhcpd, then sends the configured payloads to elfldr.

Without standby mode the armed flag is cleared right after the exploit process
exits so a reboot cannot leave the rogue RA/DHCPv6 server running by accident.
With standby mode the daemon stays armed and only runs the exploit when both
pldmgr (TCP 8084) and elfldr (TCP 9021) are closed on the target.  Either open
port means the PS5 is already jailbroken, so the daemon stays quiet and keeps
monitoring; when the ports disappear (for example after a PS5 reboot) it waits
for the target to come online and injects again.

A configurable delay before payload delivery gives the PS5 user time to log in
first.  PLDMGR starts its autoload immediately when launched, so sending it at
the user selection screen would start payloads before the home screen exists.
The LuCI page can end the wait early with a manual trigger.  An optional
minimum total startup time is measured from the start of the exploit (the
upstream `Exploit time` line), so faster upstream exploit releases do not
shorten the total time the PS5 has to reach its home screen.
"""

import glob
import gzip
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

BASE_DIR = "/usr/libexec/ps5blu"
EXPLOIT_PATH = os.path.join(BASE_DIR, "exploit.py")
FIRMWARES_PATH = os.path.join(BASE_DIR, "firmwares.json")
PAYLOAD_DIR = "/etc/ps5-blu-point/payloads"
STATE_DIR = "/tmp/ps5blu"
STATE_PATH = os.path.join(STATE_DIR, "state.json")
LOG_PATH = os.path.join(STATE_DIR, "run.log")
LOG_MAX_BYTES = 512 * 1024
PID_PATH = os.path.join(STATE_DIR, "pid")
CONFIG_NAME = "ps5blu"
ELFLOADER_PORT = 9021
PLDMGR_PORT = 8084
PAYLOAD_NOW_PATH = os.path.join(STATE_DIR, "payload_now")
STANDBY_POLL_INTERVAL = 5.0
STANDBY_FAILURE_COOLDOWN = 15.0
STANDBY_SUCCESS_COOLDOWN = 15.0
PORT_PROBE_TIMEOUT = 0.8
# A console waking from rest mode answers ARP/ICMP and DDP before the system
# UI, DHCPv6 client and payload ports are ready.  Injecting during that window
# made the exploit retry ASLR for ~66s and could freeze the console, and a
# resumed console may bring pldmgr/elfldr back a few seconds after wake.  After
# a standby -> awake transition wait this long, re-checking ports and DDP every
# WAKE_SETTLE_POLL seconds, before injecting.  The wait also counts toward
# payload_min_total, so the post-exploit payload wait is not added on top.
WAKE_SETTLE_SECONDS = 10.0
WAKE_SETTLE_POLL = 2.0
WAIT_TARGET_LOG_INTERVAL = 60.0
# PS5 device-discovery protocol (DDP, UDP 9302).  A console in rest mode with
# "Stay Connected to the Internet" enabled still answers ARP/ICMP while its
# payload ports are closed; injecting it is what froze the PS5 in issue #2.
# A plain SRCH gets "HTTP/1.1 620 Server Standby" from such a console, which
# lets the standby loop tell "rest mode" apart from "awake, not yet exploited".
# The probe is read-only and never wakes the console (WAKEUP needs the Remote
# Play user-credential and is not used here).
DDP_PORT = 9302
DDP_PROBE_TIMEOUT = 1.0
DDP_PROBE_RETRIES = 2
DDP_SRCH_PACKET = (
    b"SRCH * HTTP/1.1\n"
    b"device-discovery-protocol-version:00030010\n\x00"
)
DDP_STATE_TEXT = {
    "awake": "awake",
    "standby": "standby",
    "not_ready": "not_ready",
    "unknown": "unknown",
}
WAIT_TARGET_LOG_INTERVAL = 60.0
# Failure handling: early failures (Solicit/ASLR/GOT leak) may be retried a
# couple of times quickly; once the Relapse kernel stage has been reached a
# failure is treated as "needs a cold boot" and no further injection is
# attempted until the PS5 has been power-cycled (or the user confirms it).
STANDBY_EARLY_RETRY_LIMIT = 2
STANDBY_EARLY_RETRY_COOLDOWN = 5.0
COLD_BOOT_MARKER_PATH = os.path.join(STATE_DIR, "needs_cold_boot.json")
LATE_STAGE_MARKERS = (
    "sending rop overwrite",
    "kernel_base",
    "tcp pivot",
    "relapse bootstrap",
    "mega shellcode",
    "relapse: done",
    "kernel exploit",
)

PAYLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.elf$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
EXPLOIT_TIME_RE = re.compile(r"Exploit time:\s*([0-9]+(?:\.[0-9]+)?)s")

log = logging.getLogger("ps5blu")
STOP = threading.Event()
_state = {}
_state_lock = threading.Lock()


class ConfigError(Exception):
    """The user-supplied configuration is not usable."""


class TargetError(Exception):
    """The target identity cannot be determined safely."""


class StopRequested(Exception):
    """The daemon received SIGTERM/SIGINT while waiting for the target."""


# ---------------------------------------------------------------------------
# Logging and state
# ---------------------------------------------------------------------------

def setup_logging(verbose=False):
    os.makedirs(STATE_DIR, exist_ok=True)
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S")
    for old_path in (LOG_PATH, LOG_PATH + ".1"):
        try:
            os.unlink(old_path)
        except OSError:
            pass
    try:
        file_handler = RotatingFileHandler(
            LOG_PATH, mode="a", maxBytes=LOG_MAX_BYTES, backupCount=1,
            encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
    except OSError:
        pass
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(fmt)
    root.addHandler(stream_handler)


def set_verbose(verbose):
    logging.getLogger().setLevel(logging.DEBUG if verbose else logging.INFO)


def effective_capabilities():
    try:
        with open("/proc/self/status", "r", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def raw_socket_permission_error():
    """Return a user-facing reason when the daemon cannot use raw sockets."""
    euid = os.geteuid()
    if euid != 0:
        return (
            "The daemon is not running as root (euid=%d). Please start it via "
            "the LuCI toggle or /etc/init.d/ps5blu start, not manually as a "
            "regular user." % euid
        )
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                             socket.IPPROTO_ICMPV6)
        sock.close()
    except PermissionError:
        return (
            "raw socket denied: the process lacks CAP_NET_RAW (uid=0, CapEff=%s). "
            "A real OpenWrt running as root normally works; in restricted "
            "environments such as Docker/LXC/proot, grant NET_RAW or use a real "
            "router." % effective_capabilities()
        )
    except OSError as exc:
        return "Unable to create raw socket: %s" % exc
    return None


def _write_state_locked():
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp_path = STATE_PATH + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(_state, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_path, STATE_PATH)
    except OSError as exc:
        log.warning("Failed to write state file: %s", exc)


def initialize_state():
    global _state
    now = int(time.time())
    _state = {
        "phase": "starting",
        "status": "running",
        "message": "Starting...",
        "detail": "",
        "target_ip": "",
        "target_mac": "",
        "firmware": "",
        "iface": "",
        "timeout": 0,
        "payloads": [],
        "exploit_rc": None,
        "started": now,
        "updated": now,
        "ended": 0,
        "pid": os.getpid(),
        "auto_disable_failed": False,
        "needs_cold_boot": False,
        "failure_stage": "",
    }
    with _state_lock:
        _write_state_locked()


def update_state(**fields):
    with _state_lock:
        _state.update(fields)
        _state["updated"] = int(time.time())
        _write_state_locked()


def update_state_if_changed(**fields):
    """Update state only when a value actually changes.

    Standby mode polls the target continuously; avoiding a state-file write on
    every poll keeps flash wear down.  Returns True when something was written.
    """
    with _state_lock:
        changes = {
            key: value for key, value in fields.items()
            if _state.get(key) != value
        }
    if not changes:
        return False
    update_state(**changes)
    return True


def finalize(phase, status, message, **fields):
    fields.setdefault("ended", int(time.time()))
    update_state(phase=phase, status=status, message=message, **fields)


def write_pid():
    try:
        with open(PID_PATH, "w", encoding="ascii") as f:
            f.write("%d\n" % os.getpid())
    except OSError as exc:
        log.warning("Failed to write pid file: %s", exc)


def remove_pid():
    try:
        os.unlink(PID_PATH)
    except OSError:
        pass


def stop_signal(_signum, _frame):
    STOP.set()


# ---------------------------------------------------------------------------
# Cold-boot requirement after a failed kernel-stage (Relapse) injection
# ---------------------------------------------------------------------------

def read_cold_boot_marker():
    """Return the cold-boot requirement record, or None when none is pending."""
    try:
        with open(COLD_BOOT_MARKER_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else {}


def write_cold_boot_marker(stage, reason, target=None):
    record = {
        "since": int(time.time()),
        "stage": stage,
        "reason": (reason or "").strip()[:300],
        "target_ip": (target or {}).get("ip", ""),
        "target_mac": (target or {}).get("mac", ""),
    }
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp_path = COLD_BOOT_MARKER_PATH + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_path, COLD_BOOT_MARKER_PATH)
    except OSError as exc:
        log.warning("Failed to write cold-boot marker: %s", exc)
    update_state(needs_cold_boot=True, failure_stage=stage)
    return record


def clear_cold_boot_marker():
    try:
        os.unlink(COLD_BOOT_MARKER_PATH)
    except OSError:
        pass
    update_state(needs_cold_boot=False)


def cold_boot_message(marker=None):
    marker = marker if isinstance(marker, dict) else {}
    stage = marker.get("stage") or ""
    reason = (marker.get("reason") or "").strip()
    if stage == "relapse":
        text = (
            "Kernel-stage (Relapse) injection failed; injection has stopped. "
            "Please fully reboot the PS5 (cold boot) to recover automatically, "
            "or click the \"Rebooted\" button to continue."
        )
    else:
        text = (
            "Multiple injection attempts failed; injection has stopped. "
            "Please reboot the PS5 to recover automatically, "
            "or click the \"Rebooted\" button to continue."
        )
    if reason:
        text += " (%s)" % reason[:200]
    return text


def cold_boot_gate(cfg):
    """One-shot mode: block until a pending cold-boot requirement is satisfied.

    A failure in the kernel stage (Relapse) can leave the PS5 in a state where
    another attempt during the same boot is likely to fail again, so the daemon
    waits for the PS5 to go offline (reboot) and come back, or for the user to
    confirm the reboot from LuCI (which removes the marker file).
    """
    marker = read_cold_boot_marker()
    if marker is None:
        return True
    log.info("Pending cold-boot requirement (stage=%s); waiting for PS5 cold boot or user confirmation",
             marker.get("stage") or "?")
    update_state(
        phase="needs_cold_boot",
        message=cold_boot_message(marker),
        needs_cold_boot=True,
    )
    seen_offline = False
    while not STOP.is_set():
        marker = read_cold_boot_marker()
        if marker is None:
            log.info("Cold-boot requirement confirmed by user; continuing")
            clear_cold_boot_marker()
            return True
        try:
            target, _unused = resolve_target(cfg)
        except TargetError:
            target = None
        online = bool(target is not None and ping_host(target["ip"]))
        if not online:
            if not seen_offline:
                log.info("PS5 is offline; waiting for it to come back online to confirm cold boot")
            seen_offline = True
            update_state_if_changed(
                message="%s (PS5 currently offline)" % cold_boot_message(marker)
            )
        elif seen_offline:
            log.info("Detected PS5 went offline and came back online; cold boot complete, clearing cold-boot requirement")
            clear_cold_boot_marker()
            return True
        else:
            update_state_if_changed(
                message="%s (waiting for PS5 full reboot: offline then back online)"
                % cold_boot_message(marker)
            )
        interruptible_sleep(2.0)
    return False


# ---------------------------------------------------------------------------
# UCI helpers
# ---------------------------------------------------------------------------

def ubus_call(method, payload):
    ubus = shutil.which("ubus") or "/bin/ubus"
    command = [ubus, "call", "uci", method, json.dumps(payload, ensure_ascii=False)]
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError("Unable to call ubus/uci: %s" % exc)
    stderr = proc.stderr.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise ConfigError("UCI %s failed: %s" % (method, stderr or "ubus returned non-zero"))
    stdout = proc.stdout.decode("utf-8", "replace").strip()
    if not stdout:
        return None
    try:
        return json.loads(stdout)
    except ValueError:
        return None


UCI_MAIN_KEYS = (
    "iface", "firmware", "target_ip", "target_mac", "timeout",
    "payload_wait", "payload_delay", "payload_start_delay",
    "payload_min_total", "pause_odhcpd", "standby", "ddp_gate",
    "verbose", "payloads",
)


def uci_cli_config():
    """Read ps5blu.main.* through the uci CLI (no ubus/ubusd dependency)."""
    uci = shutil.which("uci") or "/sbin/uci"
    if not uci or not os.path.exists(uci):
        return None
    values = {}
    for key in UCI_MAIN_KEYS:
        try:
            proc = subprocess.run(
                [uci, "-q", "get", "%s.main.%s" % (CONFIG_NAME, key)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            continue
        text = proc.stdout.decode("utf-8", "replace").strip()
        if not text:
            continue
        values[key] = text.split() if key == "payloads" else text
    return values or None


def load_config(prefer_cli=False):
    """Read the ps5blu UCI config.

    The daemon normally asks ubus (``ubus call uci get``), which is the
    authoritative view.  When daemon.py is started from inside an rpcd ucode
    handler (``--preflight`` / ``--diagnostics``), rpcd itself serves the uci
    ubus object and cannot answer a nested call, so those modes read the same
    values through the ``uci`` CLI instead.
    """
    main = None
    if prefer_cli:
        main = uci_cli_config()
        if main is not None:
            return _build_config(main)
    try:
        raw = ubus_call("get", {"config": CONFIG_NAME})
    except ConfigError:
        raw = None
    if isinstance(raw, dict) and isinstance(raw.get("values"), dict):
        candidate = raw["values"].get("main")
        if isinstance(candidate, dict):
            main = candidate
    if main is None:
        main = uci_cli_config()
    if main is None:
        raise ConfigError("Unable to read UCI config ps5blu")
    if not isinstance(main, dict):
        raise ConfigError("UCI config ps5blu is missing the main section")
    return _build_config(main)


def _build_config(main):

    def text(name, default=""):
        value = main.get(name, default)
        if value is None:
            return ""
        if isinstance(value, list):
            return " ".join(str(item) for item in value)
        return str(value)

    def integer(name, default, low, high):
        value = main.get(name, default)
        if isinstance(value, list):
            raise ConfigError("Config option %s is not an integer" % name)
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError):
            raise ConfigError("Config option %s is not an integer" % name)
        if not low <= number <= high:
            raise ConfigError("Config option %s must be between %d-%d" % (name, low, high))
        return number

    def boolean(name, default):
        value = main.get(name, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on", "enabled")
        return bool(value)

    raw_payloads = main.get("payloads", [])
    if isinstance(raw_payloads, list):
        payloads = [str(item) for item in raw_payloads if str(item)]
    elif isinstance(raw_payloads, str) and raw_payloads:
        payloads = [raw_payloads]
    else:
        payloads = []

    return {
        "iface": text("iface", "br-lan").strip(),
        "firmware": text("firmware", "13.20").strip(),
        "target_ip": text("target_ip", "").strip(),
        "target_mac": text("target_mac", "").strip(),
        "timeout": integer("timeout", 900, 30, 86400),
        "payload_wait": integer("payload_wait", 45, 1, 600),
        "payload_delay": integer("payload_delay", 2, 0, 100),
        "payload_start_delay": integer("payload_start_delay", 20, 0, 600),
        "payload_min_total": integer("payload_min_total", 15, 0, 600),
        "pause_odhcpd": boolean("pause_odhcpd", True),
        "standby": boolean("standby", True),
        "ddp_gate": boolean("ddp_gate", False),
        "verbose": boolean("verbose", False),
        "payloads": payloads,
    }


# ---------------------------------------------------------------------------
# Configuration validation and target resolution
# ---------------------------------------------------------------------------

def normalize_mac(value):
    hex_digits = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(hex_digits) != 12:
        raise ValueError("Invalid MAC address length")
    packed = bytes.fromhex(hex_digits)
    if packed == b"\x00" * 6 or (packed[0] & 1):
        raise ValueError("MAC address is not a usable unicast address")
    return ":".join("%02x" % byte for byte in packed)


def load_firmwares():
    try:
        with open(FIRMWARES_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise ConfigError("Unable to read firmware list: %s" % exc)
    if isinstance(data, dict):
        data = data.get("firmwares", [])
    if not isinstance(data, list) or not data:
        raise ConfigError("Firmware list is empty")
    return [str(item) for item in data]


def validate_payload_name(name):
    if not isinstance(name, str) or not PAYLOAD_NAME_RE.fullmatch(name):
        raise ConfigError("Invalid payload name: %s" % name)


def link_local_address(ifname):
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6 or parts[5] != ifname:
                    continue
                try:
                    address = ipaddress.IPv6Address(int(parts[0], 16))
                except ValueError:
                    continue
                if address.is_link_local:
                    return str(address)
    except OSError:
        pass
    return None


def validate_config(cfg):
    if not cfg["iface"] or not IFACE_RE.fullmatch(cfg["iface"]):
        raise ConfigError("Invalid network interface name")
    if not os.path.isdir("/sys/class/net/" + cfg["iface"]):
        raise ConfigError("Network interface %s does not exist" % cfg["iface"])
    if not link_local_address(cfg["iface"]):
        raise ConfigError(
            "Interface %s has no IPv6 link-local address (fe80::), cannot send RA/DHCPv6; "
            "please confirm the LAN has at least IPv6 link-local enabled" % cfg["iface"]
        )

    firmwares = load_firmwares()
    if cfg["firmware"] not in firmwares:
        raise ConfigError("Firmware version %s is not in the supported full jailbreak list" % cfg["firmware"])

    if cfg["target_ip"]:
        try:
            address = ipaddress.IPv4Address(cfg["target_ip"])
        except ValueError:
            raise ConfigError("Invalid target IPv4 address format")
        if (address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_unspecified):
            raise ConfigError("Target IPv4 address must be a LAN unicast address")

    if cfg["target_mac"]:
        try:
            cfg["target_mac"] = normalize_mac(cfg["target_mac"])
        except ValueError:
            raise ConfigError("Invalid target MAC address (must be unicast MAC, e.g. AA:BB:CC:DD:EE:FF)")

    if not cfg["target_ip"] and not cfg["target_mac"]:
        raise ConfigError("At least target IP or target MAC must be filled in")

    seen = set()
    for name in cfg["payloads"]:
        validate_payload_name(name)
        if name in seen:
            raise ConfigError("Duplicate entry in payload list: %s" % name)
        seen.add(name)
        path = os.path.join(PAYLOAD_DIR, name)
        try:
            stat = os.stat(path)
        except OSError:
            raise ConfigError("Payload file does not exist: %s" % name)
        if not os.path.isfile(path) or stat.st_size <= 0:
            raise ConfigError("Payload file is not a valid non-empty file: %s" % name)


def read_arp(ifname):
    entries = []
    try:
        with open("/proc/net/arp", "r", encoding="ascii", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return entries
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip_text, _hwtype, flags_text, mac_text, _mask, device = parts[:6]
        if device != ifname:
            continue
        try:
            if not (int(flags_text, 16) & 0x2):
                continue
        except ValueError:
            continue
        try:
            mac = normalize_mac(mac_text)
        except ValueError:
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip_text))
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac})
    return entries


def read_leases():
    now = time.time()
    entries = []
    for path in sorted(glob.glob("/tmp/dhcp.leases*")):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 5:
                continue
            try:
                expiry = int(parts[0])
            except ValueError:
                continue
            if expiry != 0 and expiry < now:
                continue
            try:
                mac = normalize_mac(parts[1])
                ip = str(ipaddress.IPv4Address(parts[2]))
            except ValueError:
                continue
            entries.append({"ip": ip, "mac": mac})
    return entries


def resolve_target(cfg):
    """Return ({"ip", "mac"}, None), (None, None) while waiting, or raise a conflict.

    ``target_ip``/``target_mac`` in the UCI configuration are the identity the
    user armed.  When both are supplied they must agree with the kernel ARP
    table.  When only one is supplied the missing half is learned from ARP;
    DHCP leases are only used as a hint for which IP to probe.  The target
    must have a complete ARP entry on the selected interface so that we do not
    start the rogue RA/DHCPv6 server for an offline or routed host.
    """
    explicit_ip = bool(cfg["target_ip"])
    explicit_mac = bool(cfg["target_mac"])
    ip = cfg["target_ip"]
    mac = cfg["target_mac"]
    arp = read_arp(cfg["iface"])
    leases = read_leases()

    if explicit_ip and explicit_mac:
        for entry in arp:
            if entry["ip"] == ip and entry["mac"] != mac:
                raise TargetError(
                    "ARP entry for IP %s belongs to another MAC %s, does not match target MAC %s"
                    % (ip, entry["mac"], mac)
                )
            if entry["mac"] == mac and entry["ip"] != ip:
                raise TargetError(
                    "ARP entry for MAC %s is IP %s, does not match configured target IP %s"
                    % (mac, entry["ip"], ip)
                )
        if not any(entry["ip"] == ip and entry["mac"] == mac for entry in arp):
            return None, None
        for lease in leases:
            if lease["ip"] == ip and lease["mac"] != mac:
                raise TargetError(
                    "DHCP lease shows IP %s belongs to another MAC %s, does not match target MAC %s"
                    % (ip, lease["mac"], mac)
                )
        return {"ip": ip, "mac": mac}, None

    if explicit_ip:
        matches = {entry["mac"] for entry in arp if entry["ip"] == ip}
        if not matches:
            return None, None
        if len(matches) > 1:
            raise TargetError("IP %s has multiple MACs in ARP; please also fill in target MAC" % ip)
        actual_mac = next(iter(matches))
        for lease in leases:
            if lease["ip"] == ip and lease["mac"] != actual_mac:
                log.warning(
                    "DHCP lease disagrees with ARP: lease MAC for %s is %s, ARP is %s; continuing with ARP",
                    ip, lease["mac"], actual_mac,
                )
        return {"ip": ip, "mac": actual_mac}, None

    if explicit_mac:
        matches = [entry for entry in arp if entry["mac"] == mac]
        if not matches:
            return None, None
        ips = {entry["ip"] for entry in matches}
        if len(ips) > 1:
            lease_ips = {lease["ip"] for lease in leases if lease["mac"] == mac}
            preferred = [entry for entry in matches if entry["ip"] in lease_ips]
            if len({entry["ip"] for entry in preferred}) == 1:
                return {"ip": preferred[0]["ip"], "mac": mac}, None
            raise TargetError(
                "MAC %s has multiple IPs in ARP (%s); please also fill in target IP"
                % (mac, ", ".join(sorted(ips)))
            )
        return {"ip": matches[0]["ip"], "mac": mac}, None

    return None, None


def ping_host(ip):
    """Return True when the target answers a single ICMP echo request.

    The caller does not require ping for target *discovery* (ARP is used for
    that), but the standby loop uses it as a cheap liveness check before it
    starts the exploit.
    """
    ping = shutil.which("ping") or "ping"
    try:
        proc = subprocess.run(
            [ping, "-c", "1", "-W", "1", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def probe_tcp_port(ip, port, timeout=PORT_PROBE_TIMEOUT):
    """Check whether ``ip:port`` accepts a TCP connection.

    Connect by numeric address without getaddrinfo(); python3-light on OpenWrt
    can lack the idna codec and fail getaddrinfo even for IPv4 literals.
    The socket is closed immediately.  This is only a port-presence check; no
    data is sent.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_standby_ports(ip):
    """Return (pldmgr_open, elfldr_open).

    pldmgr is checked first: when its HTTP port is open the PS5 is already
    jailbroken and there is no need to touch elfldr, whose server logs a short
    receive error for every zero-byte probe connection.
    """
    pldmgr_open = probe_tcp_port(ip, PLDMGR_PORT)
    elfldr_open = False
    if not pldmgr_open:
        elfldr_open = probe_tcp_port(ip, ELFLOADER_PORT)
    return pldmgr_open, elfldr_open

def probe_ddp_status(ip, port=DDP_PORT, timeout=DDP_PROBE_TIMEOUT,
                     retries=DDP_PROBE_RETRIES):
    """Query the PS5 device-discovery protocol (DDP, UDP 9302).
    Returns {"state", "code", "detail"} where state is one of:
      "awake"     HTTP 200 Ok -- the console is up and reachable;
      "standby"   HTTP 620 Server Standby -- rest mode while still on the
                  network (the state that must never be injected);
      "not_ready" a short non-HTTP reply, e.g. the 3-byte 70 d8 13 sent when
                  the console sits on the "not turned off properly" screen;
      "unknown"   no reply or an unrecognised reply.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        for _attempt in range(max(1, retries)):
            try:
                sock.send(DDP_SRCH_PACKET)
                data = sock.recv(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", "replace")
            match = re.search(r"HTTP/1\.[01]\s+(\d{3})", text)
            code = int(match.group(1)) if match else None
            if code == 200:
                return {"state": "awake", "code": 200, "detail": "HTTP 200 Ok"}
            if code == 620:
                return {"state": "standby", "code": 620,
                        "detail": "HTTP 620 Server Standby"}
            if code is None and len(data) <= 8:
                return {"state": "not_ready", "code": None,
                        "detail": ""
                        % data.hex()}
            first = (text.strip().splitlines() or ["Unparseable DDP response"])[0]
            return {"state": "unknown", "code": code, "detail": first[:120]}
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return {"state": "unknown", "code": None, "detail": "No response (timed out)"}


def wait_for_target(cfg):
    last_ping = 0.0
    last_log = time.monotonic()
    while True:
        if STOP.is_set():
            raise StopRequested()
        result, _unused = resolve_target(cfg)
        if result is not None:
            return result

        now = time.monotonic()
        if now - last_ping >= 2:
            leases = read_leases()
            arp = read_arp(cfg["iface"])
            ping_ip = cfg["target_ip"]
            if not ping_ip and cfg["target_mac"]:
                for entry in arp:
                    if entry["mac"] == cfg["target_mac"]:
                        ping_ip = entry["ip"]
                        break
                if not ping_ip:
                    for lease in leases:
                        if lease["mac"] == cfg["target_mac"]:
                            ping_ip = lease["ip"]
                            break
            if ping_ip:
                ping_host(ping_ip)
            last_ping = time.monotonic()

        if now - last_log >= WAIT_TARGET_LOG_INTERVAL:
            log.info("Waiting for target PS5 to come online...")
            last_log = now

        time.sleep(1)


# ---------------------------------------------------------------------------
# odhcpd and RA housekeeping
# ---------------------------------------------------------------------------

def service_running(name):
    pidof = shutil.which("pidof") or "pidof"
    try:
        proc = subprocess.run(
            [pidof, name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def pause_odhcpd():
    init_script = "/etc/init.d/odhcpd"
    if not os.path.exists(init_script) or not service_running("odhcpd"):
        return False
    log.info("Pausing odhcpd to avoid competing with RA/DHCPv6 during injection...")
    try:
        subprocess.run(
            [init_script, "stop"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Failed to stop odhcpd: %s", exc)
    for _ in range(30):
        if not service_running("odhcpd"):
            break
        time.sleep(0.1)
    if service_running("odhcpd"):
        log.warning("odhcpd is still running; it may compete during injection")
        return False
    log.info("odhcpd paused")
    return True


def restore_odhcpd():
    init_script = "/etc/init.d/odhcpd"
    if not os.path.exists(init_script):
        return
    log.info("Restoring odhcpd...")
    try:
        proc = subprocess.run(
            [init_script, "start"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            log.warning("Restoring odhcpd returned %s; please check /etc/init.d/odhcpd", proc.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Failed to restore odhcpd: %s", exc)


def _child_env():
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def cleanup_ra(ifname):
    log.info("Sending RA withdrawal advertisement (clearing temporary route/prefix)...")
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-u",
                EXPLOIT_PATH,
                "--iface",
                ifname,
                "--cleanup-ra",
            ],
            cwd=BASE_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=20,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_child_env(),
            check=False,
        )
        if proc.stdout:
            for line in proc.stdout.splitlines():
                if line.strip():
                    log.info("[cleanup] %s", line)
        if proc.returncode != 0:
            log.warning("RA withdrawal command exited with code %s", proc.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Failed to send RA withdrawal: %s", exc)


# ---------------------------------------------------------------------------
# Exploit process
# ---------------------------------------------------------------------------

def exploit_command(cfg, target):
    command = [
        sys.executable,
        "-u",
        EXPLOIT_PATH,
        "--iface", cfg["iface"],
        "--firmware", cfg["firmware"],
        "--target-mac", target["mac"],
        "--transport", "raw",
        "--ra-profile", "auto",
        "--payload", "relapse",
    ]
    if cfg["verbose"]:
        command.append("-v")
    return command


def spawn_exploit(cfg, target):
    return subprocess.Popen(
        exploit_command(cfg, target),
        cwd=BASE_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=1,
        universal_newlines=True,
        start_new_session=True,
        env=_child_env(),
    )


def terminate_process_group(proc):
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass


def milestone_message(line):
    low = line.strip().lower()
    if "solicit from" in low:
        return "Received DHCPv6 Solicit from target PS5"
    if "aslr" in low and ("bypass" in low or "leak" in low):
        return "Probing KASLR..."
    if "sending rop overwrite" in low:
        return "Sending ROP overwrite..."
    if "kernel_base" in low:
        return "Obtained kernel base, building kernel payload..."
    if "tcp pivot" in low:
        return "TCP pivot established"
    if "relapse bootstrap" in low:
        return "Sending relapse bootstrap..."
    if "kernel exploit" in low:
        return "Kernel exploit succeeded, waiting for elfldr..."
    if "exploit failed" in low:
        return "Exploit failed"
    return None


def run_exploit(proc, timeout_seconds):
    result = {
        "rc": None,
        "success": False,
        "stopped": False,
        "timed_out": False,
        "error": None,
        "last_line": "",
        "exploit_elapsed": None,
        "reached_relapse": False,
        "failure_stage": "",
    }

    def reader():
        try:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                log.info("[exploit] %s", line)
                result["last_line"] = line
                match = EXPLOIT_TIME_RE.search(line)
                if match:
                    result["exploit_elapsed"] = float(match.group(1))
                low = line.strip().lower()
                if any(marker in low for marker in LATE_STAGE_MARKERS):
                    result["reached_relapse"] = True
                stage = milestone_message(line)
                if stage:
                    update_state(message=stage)
        except (OSError, ValueError) as exc:
            log.debug("Failed to read exploit output: %s", exc)

    thread = threading.Thread(target=reader, name="exploit-output", daemon=True)
    thread.start()

    deadline = time.monotonic() + timeout_seconds
    while True:
        rc = proc.poll()
        if rc is not None:
            break
        if STOP.is_set():
            result["stopped"] = True
            terminate_process_group(proc)
            break
        if time.monotonic() >= deadline:
            result["timed_out"] = True
            terminate_process_group(proc)
            break
        time.sleep(0.2)

    rc = proc.wait()
    thread.join(timeout=5)
    if thread.is_alive():
        log.warning("Exploit output reader thread did not exit in time")
    result["rc"] = rc
    result["success"] = (
        rc == 0 and not result["timed_out"] and not result["stopped"]
    )
    if result["success"] or result["stopped"]:
        result["failure_stage"] = ""
    else:
        result["failure_stage"] = (
            "relapse" if result["reached_relapse"] else "early"
        )
    if result["timed_out"]:
        result["error"] = "Injection timed out (%d seconds)" % timeout_seconds
    elif result["stopped"]:
        result["error"] = "Injection stopped"
    elif not result["success"]:
        last = (result["last_line"] or "no output").strip()
        result["error"] = "Injection process exit code %s; last output: %s" % (rc, last[:300])
    return result


def disable_service():
    try:
        ubus_call(
            "set",
            {
                "config": CONFIG_NAME,
                "section": "main",
                "values": {"enabled": "0"},
            },
        )
        ubus_call("commit", {"config": CONFIG_NAME})
        log.info("Auto-disabled injection (UCI enabled=0)")
        return True
    except (ConfigError, OSError, subprocess.SubprocessError) as exc:
        log.warning("Failed to auto-disable injection (UCI enabled=0): %s", exc)
        return False


def inject(cfg, target, auto_disable=True):
    result = {
        "success": False,
        "stopped": False,
        "timed_out": False,
        "rc": None,
        "error": None,
        "last_line": "",
        "exploit_elapsed": None,
        "auto_disable_failed": False,
        "failure_stage": "",
    }
    proc = None
    paused = False

    def maybe_disable():
        if not auto_disable:
            return False
        failed = not disable_service()
        if failed:
            update_state(auto_disable_failed=True)
        return failed

    try:
        if STOP.is_set():
            result["stopped"] = True
            return result

        if cfg["pause_odhcpd"]:
            paused = pause_odhcpd()
        if STOP.is_set():
            result["stopped"] = True
            return result

        update_state(phase="injecting", message="Injecting PS5...")
        try:
            proc = spawn_exploit(cfg, target)
        except Exception as exc:  # noqa: BLE001 - report any launch failure
            log.exception("Unable to start injection process")
            result["error"] = "Unable to start injection process: %s" % exc
            result["auto_disable_failed"] = maybe_disable()
            return result

        try:
            outcome = run_exploit(proc, cfg["timeout"])
        except Exception as exc:  # noqa: BLE001 - do not leave the exploit alive
            log.exception("Exception while running injection process")
            result["error"] = "Failed to run injection process: %s" % exc
            terminate_process_group(proc)
            result["auto_disable_failed"] = maybe_disable()
            return result

        result.update(outcome)
        if not result["stopped"]:
            result["auto_disable_failed"] = maybe_disable()
        return result
    finally:
        if proc is not None:
            if proc.poll() is None:
                terminate_process_group(proc)
            update_state(phase="cleanup", message="Withdrawing RA and restoring odhcpd...")
            cleanup_ra(cfg["iface"])
        if paused:
            restore_odhcpd()


# ---------------------------------------------------------------------------
# Payload delivery via elfldr (TCP 9021)
# ---------------------------------------------------------------------------

def interruptible_sleep(seconds):
    deadline = time.monotonic() + max(0.0, seconds)
    while time.monotonic() < deadline:
        if STOP.is_set():
            return
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))


def send_payload(name, ip, window):
    """Send one ELF to elfldr.

    Returns (ok, error_message, connected).  The connection is only attempted
    within ``window`` seconds; the payload is streamed as-is (gzip-compressed
    built-ins are decompressed on the fly) and terminated with a TCP half-close,
    which is what `nc -q0` does in the upstream docs.
    """
    path = os.path.join(PAYLOAD_DIR, name)
    deadline = time.monotonic() + max(0.0, window)
    sock = None
    last_error = None

    while sock is None:
        if STOP.is_set():
            return False, "Stopped (not yet connected to elfldr)", False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            # Connect by numeric IPv4 address without getaddrinfo(): OpenWrt's
            # python3-light may lack the idna codec, which makes getaddrinfo
            # fail even for literals (and consequently socket.create_connection).
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(min(1.0, max(0.1, remaining)))
            sock.connect((ip, ELFLOADER_PORT))
        except OSError as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                sock = None
            last_error = exc
            time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))

    if sock is None:
        message = "Connection to elfldr %s:%d timed out (%d seconds)" % (ip, ELFLOADER_PORT, window)
        if last_error is not None:
            message += ": %s" % last_error
        return False, message, False

    log.info("Connected to elfldr, starting to send payload %s", name)
    f = None
    stream = None
    try:
        sock.settimeout(20)
        f = open(path, "rb")
        magic = f.read(2)
        f.seek(0)
        stream = (gzip.GzipFile(fileobj=f, mode="rb")
                  if magic == b"\x1f\x8b" else f)
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            sock.sendall(chunk)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    except FileNotFoundError:
        return False, "Payload file does not exist: %s" % name, True
    except OSError as exc:
        return False, "Failed to send payload to elfldr: %s" % exc, True
    finally:
        if stream is not None and stream is not f:
            try:
                stream.close()
            except OSError:
                pass
        if f is not None:
            try:
                f.close()
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
    return True, "", True


def send_payloads(cfg, target, keep_armed=False):
    names = list(cfg["payloads"])
    results = []
    suffix = "Returning to standby monitoring." if keep_armed else "Injection disabled."
    if not names:
        return results, "success", "Jailbreak succeeded; no autoload payloads configured." + suffix

    update_state(phase="sending_payloads", message="Jailbreak succeeded, waiting for elfldr and sending payloads...")
    for index, name in enumerate(names):
        if STOP.is_set():
            results.append({"name": name, "ok": False, "error": "Stopped, not sent"})
            for rest in names[index + 1:]:
                results.append({"name": rest, "ok": False, "error": "Stopped, not sent"})
            return results, "partial", "Stopped: not all payloads sent." + suffix

        window = cfg["payload_wait"] if index == 0 else 5
        update_state(
            message="Sending payload (%d/%d): %s" % (index + 1, len(names), name)
        )
        log.info("Sending payload %d/%d: %s", index + 1, len(names), name)
        ok, error, _connected = send_payload(name, target["ip"], window)
        results.append({"name": name, "ok": ok, "error": error or ""})
        if not ok:
            log.warning("Failed to send payload %s: %s", name, error)
            for rest in names[index + 1:]:
                results.append({"name": rest, "ok": False, "error": "Previous payload failed, not sent"})
            success_count = sum(1 for item in results if item["ok"])
            return (
                results,
                "partial",
                "Payload send failed (%d/%d succeeded). %s"
                % (success_count, len(names), suffix),
            )
        if index < len(names) - 1:
            interruptible_sleep(cfg["payload_delay"])

    if all(item["ok"] for item in results) and len(results) == len(names):
        return (
            results,
            "success",
            "Jailbreak succeeded, sent %d payloads. %s" % (len(names), suffix),
        )
    return results, "partial", "Some payloads were not sent." + suffix


def compute_payload_wait_seconds(cfg, exploit_elapsed=None, pre_elapsed=0.0):
    """Return the post-exploit wait, honoring the minimum total startup time.
    pre_elapsed is time the console was already given before this injection
    (the rest-mode wake settle window).  It counts toward payload_min_total so
    the settle wait and the payload wait are not added on top of each other.
    """
    configured = max(0.0, float(cfg.get("payload_start_delay", 0) or 0))
    minimum_total = max(0.0, float(cfg.get("payload_min_total", 0) or 0))
    if minimum_total <= 0:
        return configured
    elapsed = max(0.0, float(exploit_elapsed or 0.0)) + max(
        0.0, float(pre_elapsed or 0.0)
    )
    return max(configured, minimum_total - elapsed)


def wait_before_payloads(cfg, exploit_elapsed=None, pre_elapsed=0.0):
    """Give the PS5 user time to log in before an ELF can start its autoload.

    PLDMGR starts its autoload sequence as soon as it is launched.  On a cold
    boot the exploit can finish while the console is still on the user
    selection screen, so an ELF chain that needs the home screen is started too
    early.  Wait a configurable amount of time; the LuCI page can trigger the
    wait to end immediately.  Returns False when the service was stopped.
    """
    delay = compute_payload_wait_seconds(cfg, exploit_elapsed, pre_elapsed)
    if delay <= 0:
        return True

    try:
        os.unlink(PAYLOAD_NOW_PATH)
    except OSError:
        pass

    deadline = time.monotonic() + delay
    last_remaining = None
    if exploit_elapsed is None:
        timing = "exploit duration unknown"
    else:
        timing = "exploit took %.1f seconds" % exploit_elapsed
    if pre_elapsed and pre_elapsed > 0:
        timing += " + Waiting %.0f seconds to wake from standby" % pre_elapsed
    log.info(
        "Waiting %.1f seconds before starting payloads (%s; minimum total startup time %.0f seconds). "
        "Please log in on the PS5 first; you can also click \"Send Payload Now\" in LuCI.",
        delay, timing, float(cfg.get("payload_min_total", 0) or 0),
    )

    while True:
        if STOP.is_set():
            return False

        if os.path.exists(PAYLOAD_NOW_PATH):
            try:
                os.unlink(PAYLOAD_NOW_PATH)
            except OSError:
                pass
            log.info("Manual send-payload request received; skipping remaining wait")
            return True

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        display = int(remaining + 0.999)
        if display != last_remaining:
            update_state(
                phase="payload_wait",
                message=(
                    "Jailbreak succeeded, waiting %d seconds before sending payloads: "
                    "please press the PS button on the PS5 to log in and reach the home screen first; "
                    "you can click \"Send Payload Now\" during the wait to skip." % display
                ),
            )
            last_remaining = display

        interruptible_sleep(min(1.0, remaining))

    log.info("Wait before starting payloads ended, starting to send payloads")
    return True


# ---------------------------------------------------------------------------
# Standby monitoring
# ---------------------------------------------------------------------------

def run_standby(cfg):
    """Keep the service armed and only inject while the PS5 ports are closed.

    The loop is deliberately one-directional: an open pldmgr/elfldr port means
    "jailbroken, do nothing"; a closed port falls through to the ordinary
    online check and injection.  It never sends RAs while simply monitoring.
    """
    log.info(
        "Standby monitoring mode: pldmgr=%d elfldr=%d poll=%.0fs",
        PLDMGR_PORT, ELFLOADER_PORT, STANDBY_POLL_INTERVAL,
    )
    next_inject = 0.0
    last_visible = None
    early_failures = 0
    cold_boot_pending = False
    seen_offline = False
    standby_seen = False
    wake_settle_until = 0.0
    wake_settle_elapsed = 0.0
    cold_boot_offline_logged = False

    def show(phase, message, **fields):
        nonlocal last_visible
        visible = (phase, message)
        changed = update_state_if_changed(
            phase=phase, message=message, **fields
        )
        if changed and visible != last_visible:
            log.info("%s", message)
        if visible != last_visible:
            last_visible = visible

    show("waiting_target", "Standby monitoring: waiting for target PS5 to come online...")

    while not STOP.is_set():
        # Cold-boot gate: after a kernel-stage (Relapse) failure, or after
        # repeated early failures, do not inject again until the PS5 has been
        # power-cycled (offline -> online) or the user confirmed the reboot
        # from LuCI (which removes the marker file).
        marker = read_cold_boot_marker()
        if marker is not None:
            cold_boot_pending = True
            try:
                probe_target, _unused = resolve_target(cfg)
            except TargetError:
                probe_target = None
            online = bool(
                probe_target is not None and ping_host(probe_target["ip"])
            )
            if not online:
                seen_offline = True
                if not cold_boot_offline_logged:
                    log.info("Standby monitoring: PS5 is offline, waiting for it to come back online to confirm cold boot")
                    cold_boot_offline_logged = True
                show(
                    "needs_cold_boot",
                    "Standby monitoring: %s (PS5 currently offline)" % cold_boot_message(marker),
                    needs_cold_boot=True,
                )
                interruptible_sleep(2.0)
                continue
            if not seen_offline:
                show(
                    "needs_cold_boot",
                    "Standby monitoring: %s (waiting for PS5 full reboot: offline then back online)"
                    % cold_boot_message(marker),
                    needs_cold_boot=True,
                )
                interruptible_sleep(2.0)
                continue
            log.info("Standby monitoring: detected PS5 went offline and came back online; cold boot complete, clearing cold-boot requirement")
            clear_cold_boot_marker()
            cold_boot_pending = False
            seen_offline = False
            cold_boot_offline_logged = False
            early_failures = 0
            next_inject = 0.0
        elif cold_boot_pending:
            log.info("Standby monitoring: cold-boot requirement confirmed by user; continuing monitoring")
            update_state_if_changed(needs_cold_boot=False, failure_stage="")
            cold_boot_pending = False
            seen_offline = False
            cold_boot_offline_logged = False
            early_failures = 0
            next_inject = 0.0

        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            log.error("Target resolution failed: %s", exc)
            show(
                "standby",
                "Standby monitoring: target resolution failed, will retry: %s" % exc,
                target_ip="", target_mac="",
            )
            interruptible_sleep(10.0)
            continue

        if target is None:
            show("waiting_target", "Standby monitoring: waiting for target PS5 to come online...")
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            try:
                target = wait_for_target(cfg)
            except StopRequested:
                finalize("stopped", "stopped", "Manually stopped (during standby monitoring).")
                log.info("Stop signal received during standby monitoring")
                return 0
            except TargetError as exc:
                log.error("Target resolution failed: %s", exc)
                show(
                    "standby",
                    "Standby monitoring: target resolution failed, will retry: %s" % exc,
                    target_ip="", target_mac="",
                )
                interruptible_sleep(10.0)
                continue

        update_state_if_changed(target_ip=target["ip"], target_mac=target["mac"])

        if STOP.is_set():
            break

        # Port presence is the primary standby signal.  This works even when
        # the PS5's IPv4 stack does not answer ICMP, and it never sends RA or
        # DHCPv6 traffic: a plain TCP connect-and-close is enough.
        pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
        if pldmgr_open or elfldr_open:
            port_text = (
                "pldmgr port %d" % PLDMGR_PORT if pldmgr_open
                else "elfldr port %d" % ELFLOADER_PORT
            )
            show("standby", "Standby monitoring: %s online, pausing injection" % port_text)
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            interruptible_sleep(STANDBY_POLL_INTERVAL)
            continue

        if not ping_host(target["ip"]):
            show("waiting_target", "Standby monitoring: waiting for target PS5 to come online...")
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            interruptible_sleep(2.0)
            continue
        # Rest-mode gate (issue #2), opt-in via ddp_gate.  A console in rest
        # mode with "Stay Connected to the Internet" enabled answers ARP/ICMP
        # with its ports closed, so ping alone cannot tell it from a
        # booted-but-unexploited PS5.  DDP can: 620 Server Standby (or a
        # not-ready reply) means the console must not be injected.  "awake"
        # proceeds, and "unknown" (DDP/Remote Play unavailable) keeps the
        # legacy port/ping behaviour so a disabled discovery service never
        # blocks normal use.  When ddp_gate is off the probe is skipped
        # entirely and the original fast port/ping path is used.
        if cfg.get("ddp_gate"):
            ddp = probe_ddp_status(target["ip"])
        else:
            ddp = {"state": "disabled", "detail": "DDP standby detection not enabled"}
        if ddp["state"] in ("standby", "not_ready"):
            standby_seen = True
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            show(
                "standby",
                "Standby monitoring: PS5 is in %s (DDP %s), injection paused"
                % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"]),
            )
            interruptible_sleep(STANDBY_POLL_INTERVAL)
            continue
        
        now = time.monotonic()
        if standby_seen:
            # PS5 just left rest mode.  Wait for the system to settle and
            # re-check pldmgr/elfldr + DDP on every loop iteration (ports open
            # or DDP back to 620/not_ready keeps it in standby); only inject
            # once the settle window has passed with both ports still closed.
            if wake_settle_until <= 0.0:
                wake_settle_until = now + WAKE_SETTLE_SECONDS
                log.info(
                    "Standby monitoring: PS5 has awakened from standby; waiting %.0f seconds for the system to become ready, then re-checking ports/DDP.",
                    WAKE_SETTLE_SECONDS,
                )
            if now < wake_settle_until:
                remaining = int(wake_settle_until - now + 0.999)
                show(
                    "standby",
                    "Standby monitoring: PS5 has awakened from standby; waiting for the system to be ready (%d seconds remaining),"
                    "Once ready, re-check the ports before deciding whether to proceed with the injection..." % remaining,
                )
                interruptible_sleep(
                    min(WAKE_SETTLE_POLL, max(0.5, wake_settle_until - now))
                )
                continue
            standby_seen = False
            wake_settle_until = 0.0
            wake_settle_elapsed = WAKE_SETTLE_SECONDS
            log.info("Standby monitoring: After a stable wait for standby to end, the port is still not listening; injection begins.")
        if now < next_inject:
            interruptible_sleep(min(1.0, max(0.0, next_inject - now)))
            continue

        if STOP.is_set():
            break
        show(
            "preparing",
            "Ports %d/%d are not listening, preparing injection..."
            % (PLDMGR_PORT, ELFLOADER_PORT),
        )
        log.info("Standby monitoring: target online and ports closed, starting injection")
        result = inject(cfg, target, auto_disable=False)
        if result["stopped"]:
            finalize(
                "stopped", "stopped", "Manually stopped (during injection phase).",
                exploit_rc=result.get("rc"),
            )
            log.info("Standby monitoring: stop signal received during injection phase")
            return 0

        if not result["success"]:
            message = result.get("error") or "Injection failed (exit code %s)" % result.get("rc")
            stage = result.get("failure_stage") or "early"
            if stage == "relapse":
                marker = write_cold_boot_marker("relapse", message, target)
                log.error("Standby monitoring: injection failed (kernel stage Relapse): %s", message)
                show(
                    "needs_cold_boot",
                    "Injection failed (kernel stage), injection stopped; %s"
                    % cold_boot_message(marker),
                    exploit_rc=result.get("rc"),
                    failure_stage=stage,
                )
                seen_offline = False
                cold_boot_offline_logged = False
                cold_boot_pending = True
                interruptible_sleep(1.0)
                continue
            early_failures += 1
            if early_failures >= STANDBY_EARLY_RETRY_LIMIT:
                marker = write_cold_boot_marker(
                    "early",
                    "Early stage injection failed %d consecutive times: %s" % (early_failures, message),
                    target,
                )
                log.error(
                    "Standby monitoring: injection failed %d consecutive times, stopping automatic retry: %s",
                    early_failures, message,
                )
                show(
                    "needs_cold_boot",
                    "Injection failed %d consecutive times, injection stopped; %s"
                    % (early_failures, cold_boot_message(marker)),
                    exploit_rc=result.get("rc"),
                    failure_stage=stage,
                )
                seen_offline = False
                cold_boot_offline_logged = False
                cold_boot_pending = True
                interruptible_sleep(1.0)
                continue
            log.error(
                "Standby monitoring: injection failed (early stage, attempt %d/%d): %s",
                early_failures, STANDBY_EARLY_RETRY_LIMIT, message,
            )
            show(
                "cooldown",
                "Injection failed (early stage, attempt %d/%d), will retry later: %s"
                % (early_failures, STANDBY_EARLY_RETRY_LIMIT, message),
                exploit_rc=result.get("rc"),
                failure_stage=stage,
            )
            next_inject = time.monotonic() + STANDBY_EARLY_RETRY_COOLDOWN
            interruptible_sleep(1.0)
            continue

        log.info("Standby monitoring: injection succeeded")
        early_failures = 0
        settle_elapsed = wake_settle_elapsed
        wake_settle_elapsed = 0.0
        if STOP.is_set():
            finalize(
                "stopped", "stopped",
                "Jailbreak succeeded, but stop was requested; payloads not sent.",
                exploit_rc=0,
            )
            return 0

        if cfg["payloads"]:
            if not wait_before_payloads(
                cfg, result.get("exploit_elapsed"), settle_elapsed
            ):
                finalize(
                    "stopped", "stopped",
                    "Manually stopped (during payload wait phase).",
                    exploit_rc=0, payloads=[],
                )
                log.info("Standby monitoring: stop signal received during payload wait phase")
                return 0
            payload_results, status, message = send_payloads(
                cfg, target, keep_armed=True
            )
            if STOP.is_set():
                finalize(
                    "stopped", "stopped", message,
                    exploit_rc=0, payloads=payload_results,
                )
                log.info("Standby monitoring: stop signal received during payload phase")
                return 0
            if status != "success":
                log.warning("Standby monitoring: payload phase was not fully successful: %s", message)
            show(
                "standby", message,
                exploit_rc=0, payloads=payload_results,
                needs_cold_boot=False, failure_stage="",
            )
        else:
            show(
                "standby", "Jailbreak succeeded; no autoload payloads configured. Returning to standby monitoring.",
                exploit_rc=0, payloads=[],
                needs_cold_boot=False, failure_stage="",
            )

        next_inject = time.monotonic() + STANDBY_SUCCESS_COOLDOWN
        interruptible_sleep(1.0)

    finalize("stopped", "stopped", "Standby monitoring stopped.")
    log.info("Standby monitoring ended")
    return 0


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def run_daemon(cfg):
    update_state(
        iface=cfg["iface"],
        firmware=cfg["firmware"],
        target_ip=cfg["target_ip"],
        target_mac=cfg["target_mac"],
        timeout=cfg["timeout"],
        payloads=[],
    )
    log.info(
        "Config: iface=%s firmware=%s target_ip=%s target_mac=%s payloads=%s "
        "timeout=%s payload_start_delay=%s payload_min_total=%s "
        "pause_odhcpd=%s standby=%s ddp_gate=%s",
        cfg["iface"], cfg["firmware"], cfg["target_ip"] or "(auto)",
        cfg["target_mac"] or "(auto)", ", ".join(cfg["payloads"]) or "(none)",
        cfg["timeout"], cfg["payload_start_delay"], cfg["payload_min_total"],
        "yes" if cfg["pause_odhcpd"] else "no",
        "yes" if cfg["standby"] else "no",
        "yes" if cfg["ddp_gate"] else "no",
    )

    if cfg["standby"]:
        return run_standby(cfg)

    if not cold_boot_gate(cfg):
        finalize("stopped", "stopped", "Manually stopped (during cold-boot wait phase).")
        log.info("Stop signal received during cold-boot wait phase")
        return 0

    update_state(phase="waiting_target", message="Waiting for target PS5 to come online...")
    try:
        target = wait_for_target(cfg)
    except StopRequested:
        finalize("stopped", "stopped", "Manually stopped (waiting for target phase, injection not started)")
        log.info("Stop signal received during target wait phase")
        return 0
    except TargetError as exc:
        log.error("Target resolution failed: %s", exc)
        failed_to_disable = not disable_service()
        if failed_to_disable:
            update_state(auto_disable_failed=True)
        finalize(
            "failed", "failed", "Target resolution failed: %s" % exc,
            auto_disable_failed=failed_to_disable,
        )
        return 1

    update_state(
        target_ip=target["ip"],
        target_mac=target["mac"],
        phase="preparing",
        message="Locked target IP %s / MAC %s, preparing injection..." % (target["ip"], target["mac"]),
    )
    log.info("Target locked: IP=%s MAC=%s", target["ip"], target["mac"])

    result = inject(cfg, target)
    auto_disable_failed = bool(result.get("auto_disable_failed"))

    if result["stopped"]:
        message = "Manually stopped (injection process terminated)."
        if auto_disable_failed:
            message += " Warning: failed to auto-disable UCI enabled."
        finalize(
            "stopped", "stopped", message,
            exploit_rc=result.get("rc"),
            auto_disable_failed=auto_disable_failed,
        )
        log.info("Stop signal received during injection phase")
        return 0

    if not result["success"]:
        message = result.get("error") or "Injection failed (exit code %s)" % result.get("rc")
        stage = result.get("failure_stage") or "early"
        if stage == "relapse":
            marker = write_cold_boot_marker("relapse", message, target)
            message += "; " + cold_boot_message(marker)
        if auto_disable_failed:
            message += "; Warning: failed to auto-disable UCI enabled, please turn off manually"
        finalize(
            "failed", "failed", message,
            exploit_rc=result.get("rc"),
            auto_disable_failed=auto_disable_failed,
            failure_stage=stage,
        )
        log.error("Injection failed: %s", message)
        return 1

    if STOP.is_set():
        message = "Jailbreak succeeded, but stop was requested: payloads not sent. Injection disabled."
        if auto_disable_failed:
            message += " Warning: failed to auto-disable UCI enabled, please turn off manually."
        finalize(
            "stopped", "stopped", message,
            exploit_rc=0,
            auto_disable_failed=auto_disable_failed,
        )
        log.info("Jailbreak succeeded but stop requested, skipping payloads")
        return 0

    if not cfg["payloads"]:
        message = "Jailbreak succeeded; no autoload payloads configured. Injection disabled."
        if auto_disable_failed:
            message += " Warning: failed to auto-disable UCI enabled, please turn off manually."
        finalize(
            "success", "success", message,
            exploit_rc=0,
            payloads=[],
            auto_disable_failed=auto_disable_failed,
            needs_cold_boot=False, failure_stage="",
        )
        log.info("Jailbreak succeeded, no payloads configured")
        return 0

    if not wait_before_payloads(cfg, result.get("exploit_elapsed")):
        message = "Jailbreak succeeded, but stop was requested: payloads not sent. Injection disabled."
        if auto_disable_failed:
            message += " Warning: failed to auto-disable UCI enabled, please turn off manually."
        finalize(
            "stopped", "stopped", message,
            exploit_rc=0,
            auto_disable_failed=auto_disable_failed,
            payloads=[],
        )
        log.info("Stop signal received during payload wait phase")
        return 0

    payload_results, status, message = send_payloads(cfg, target)
    if auto_disable_failed:
        message += " Warning: failed to auto-disable UCI enabled, please turn off manually."
    finalize(
        status, status, message,
        exploit_rc=0,
        payloads=payload_results,
        auto_disable_failed=auto_disable_failed,
        needs_cold_boot=False, failure_stage="",
    )
    log.info("Payload phase ended: status=%s", status)
    return 0 if status == "success" else 1


# ---------------------------------------------------------------------------
# Preflight check and diagnostic bundle (never performs an injection)
# ---------------------------------------------------------------------------

def _preflight_add(checks, name, ok, detail="", hint=""):
    checks.append({
        "name": name,
        "ok": bool(ok),
        "detail": detail,
        "hint": hint,
    })


def _daemon_pid_alive(pid_path):
    try:
        with open(pid_path, "r", encoding="ascii") as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def _read_text(path, limit=200000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _run_capture(command, timeout=10):
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return "(execution failed: %s)" % exc
    return proc.stdout.decode("utf-8", "replace").strip()


def run_preflight():
    """Check router-side prerequisites without starting an injection."""
    checks = []
    now = int(time.time())

    error = raw_socket_permission_error()
    _preflight_add(
        checks, "raw socket (CAP_NET_RAW)", error is None,
        error or "available",
        "" if error is None else "Must run as root; in restricted environments grant NET_RAW",
    )

    cfg = None
    try:
        cfg = load_config(prefer_cli=True)
        validate_config(cfg)
        _preflight_add(
            checks, "UCI config", True,
            "iface=%s firmware=%s target_ip=%s target_mac=%s standby=%s ddp_gate=%s"
            % (cfg["iface"], cfg["firmware"], cfg["target_ip"] or "(auto)",
                cfg["target_mac"] or "(自动)", "yes" if cfg["standby"] else "no",
               "yes" if cfg["ddp_gate"] else "no"),
        )
    except ConfigError as exc:
        _preflight_add(checks, "UCI config", False, str(exc), "Fix the configuration on the page and try again")

    if cfg is not None:
        link_local = link_local_address(cfg["iface"])
        _preflight_add(
            checks, "Interface %s IPv6 link-local" % cfg["iface"], bool(link_local),
            link_local or "No link-local address found",
            "" if link_local else "Confirm the interface exists and IPv6 is enabled",
        )
        for tool in ("ubus", "uci", "ping", "curl"):
            path = shutil.which(tool)
            _preflight_add(
                checks, "Dependency %s" % tool, bool(path), path or "not found",
                "" if path else "Install the missing dependency",
            )
        odhcpd_running = service_running("odhcpd")
        conflict = odhcpd_running and not cfg["pause_odhcpd"]
        _preflight_add(
            checks, "odhcpd conflict", not conflict,
            "odhcpd %s, pause_odhcpd=%s"
            % ("running" if odhcpd_running else "not running",
               "1" if cfg["pause_odhcpd"] else "0"),
            "It is recommended to enable \"Pause odhcpd during injection\", otherwise RA/DHCPv6 will compete"
            if conflict else "",
        )
        missing = [
            name for name in cfg["payloads"]
            if not os.path.isfile(os.path.join(PAYLOAD_DIR, name))
        ]
        _preflight_add(
            checks, "Autoload payloads", not missing,
            ("missing: %s" % ", ".join(missing)) if missing
            else (", ".join(cfg["payloads"]) or "(none)"),
            "Re-upload the missing payload files" if missing else "",
        )
        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            target = None
            _preflight_add(
                checks, "Target resolution", False, str(exc),
                "Check whether the target IP/MAC match",
            )
        else:
            if target is None:
                _preflight_add(
                    checks, "Target resolution", False,
                    "Target %s / %s not found in ARP/leases"
                    % (cfg["target_ip"] or "(auto)", cfg["target_mac"] or "(auto)"),
                    "Confirm the PS5 is powered on and on the same Layer 2 network as the router",
                )
            else:
                _preflight_add(
                    checks, "Target resolution", True,
                    "IP %s / MAC %s" % (target["ip"], target["mac"]),
                )
                online = ping_host(target["ip"])
                _preflight_add(
                    checks, "Target reachable (ping)", online,
                    "online" if online else "no ping response",
                )
                pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
                busy = pldmgr_open or elfldr_open
                _preflight_add(
                    checks, "PS5 ports %d/%d" % (PLDMGR_PORT, ELFLOADER_PORT),
                    True,
                    "pldmgr=%s elfldr=%s%s"
                    % ("open" if pldmgr_open else "closed",
                       "open" if elfldr_open else "closed",
                       " (PS5 already jailbroken, standby mode will pause injection)" if busy else ""),
                )
                if cfg["ddp_gate"]:
                    ddp = probe_ddp_status(target["ip"])
                    ddp_ok = ddp["state"] in ("awake", "unknown")
                    if ddp["state"] == "standby":
                        ddp_hint = (
                            "The PS5 is in standby mode (it will still respond to pings while maintaining a network connection);"
                            "The injection process will pause during standby monitoring and will automatically resume upon power-on."
                        )
                    elif ddp["state"] == "not_ready":
                        ddp_hint = "PS5 is not ready (it may be stuck on the Last power off not properly screen). Please troubleshoot on your PS5 and restart it."
                    elif ddp["state"] == "unknown":
                        ddp_hint = (
                            "No DDP response: The device may be powered off, in standby mode and not maintaining a network connection, or the DDP service may be unavailable."
                            "Standby monitoring will continue to use the same port."
                        )
                    else:
                        ddp_hint = ""
                    _preflight_add(
                        checks, "DDP Status (UDP %d)" % DDP_PORT, ddp_ok,
                        "%s · %s" % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"]),
                        ddp_hint,
                    )
                else:
                    _preflight_add(
                        checks, "DDP Standby Detection (UDP %d)" % DDP_PORT, True,
                        "Disabled (follows legacy behavior; does not probe for DDP)",
                        "It is recommended to enable *Keep Network Connected* on the PS5 to prevent accidental injection while the device is in standby mode.",
                    )
        marker = read_cold_boot_marker()
        _preflight_add(
            checks, "Cold-boot requirement", marker is None,
            cold_boot_message(marker) if marker is not None else "none",
            "Reboot the PS5, or click the \"Rebooted\" button on the page"
            if marker is not None else "",
        )
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            probe = os.path.join(STATE_DIR, ".preflight")
            with open(probe, "w", encoding="ascii") as f:
                f.write("ok\n")
            os.unlink(probe)
            _preflight_add(checks, "State directory %s" % STATE_DIR, True, "writable")
        except OSError as exc:
            _preflight_add(checks, "State directory %s" % STATE_DIR, False, str(exc))

    other_pid = _daemon_pid_alive("/tmp/ps5blu-test/pid")
    if other_pid:
        _preflight_add(
            checks, "Test daemon", False,
            "ps5blu-test is running (pid %d)" % other_pid,
            "Turn off the test version toggle before enabling the production version",
        )
    else:
        _preflight_add(checks, "Test daemon", True, "not running")

    return {
        "ok": all(item["ok"] for item in checks),
        "checks": checks,
        "timestamp": now,
        "plugin_version": _read_text(os.path.join(BASE_DIR, "version")).strip(),
    }


def _sanitize_macs(text):
    def _mask(match):
        parts = match.group(0).replace("-", ":").split(":")
        return ":".join(parts[:3] + ["xx", "xx", "xx"])
    return re.sub(r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b", _mask, text)


def run_diagnostics():
    """Write a sanitized diagnostic bundle to /www and return its URL."""
    ts = int(time.time())
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(ts))
    lines = []

    def section(title, body=""):
        lines.append("")
        lines.append("===== %s =====" % title)
        if body:
            lines.append(str(body).rstrip())

    version = _read_text(os.path.join(BASE_DIR, "version")).strip()
    upstream_raw = _read_text(os.path.join(BASE_DIR, "upstream.json"))
    try:
        upstream = json.loads(upstream_raw) if upstream_raw else {}
    except ValueError:
        upstream = {}
    pid = _daemon_pid_alive(PID_PATH)

    section("Generated at", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
    section("Plugin version", version or "(unknown)")
    section(
        "Bundled upstream snapshot",
        "%s @ %s (%s)"
        % (upstream.get("repo", "?"), upstream.get("commit", "?"),
           upstream.get("tag") or "no tag"),
    )
    section("Kernel", _run_capture(["uname", "-a"]))
    section("System version", _read_text("/etc/openwrt_release").strip())
    section("Daemon", ("running (pid %d)" % pid) if pid else "not running")
    section("State file", _read_text(STATE_PATH).strip() or "(none)")
    section("Cold-boot marker", _read_text(COLD_BOOT_MARKER_PATH).strip() or "(none)")
    section("UCI config ps5blu", _run_capture(["uci", "show", "ps5blu"]))

    try:
        cfg = load_config(prefer_cli=True)
    except ConfigError as exc:
        cfg = None
        section("UCI config parsing", "failed: %s" % exc)
    if cfg is not None:
        iface = cfg["iface"]
        section(
            "Interface %s IPv6 addresses" % iface,
            _run_capture(["ip", "-6", "addr", "show", "dev", iface])
            or _read_text("/proc/net/if_inet6").strip(),
        )
        section(
            "Neighbor table",
            _run_capture(["ip", "neigh", "show"])
            or _read_text("/proc/net/arp").strip(),
        )
        section("Interface link", _run_capture(["ip", "link", "show", "dev", iface]))
        odhcpd_pid = _run_capture(["pidof", "odhcpd"])
        section("odhcpd", ("running (pid %s)" % odhcpd_pid) if odhcpd_pid else "not running")
        section("Firewall nftables", _run_capture(["nft", "list", "ruleset"])[:6000])
        section("Firewall uci", _run_capture(["uci", "show", "firewall"])[:4000])
        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            target = None
            section("Target resolution", "failed: %s" % exc)
        if target:
            section("Target resolution", "IP %s / MAC %s" % (target["ip"], target["mac"]))
            section("Target ping", "online" if ping_host(target["ip"]) else "no response")
            pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
            section(
                "Target ports",
                "pldmgr=%d %s, elfldr=%d %s"
                % (PLDMGR_PORT, "open" if pldmgr_open else "closed",
                   ELFLOADER_PORT, "open" if elfldr_open else "closed"),
            )
            ddp = probe_ddp_status(target["ip"])
            section(
                "DDP Status (UDP %d)" % DDP_PORT,
                "%s · %s%s"
                % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"],
                   "" if cfg.get("ddp_gate") else "（DDP standby detection is not enabled）"),
            )
        elif target is None:
            section("Target resolution", "target not found")
        section("Log (last 32KB)", _read_text(LOG_PATH)[-32768:])

    text = _sanitize_macs("\n".join(lines) + "\n")
    filename = "ps5blu-diag-%s.txt" % stamp
    written = None
    for path in (os.path.join("/www", filename),
                 os.path.join(STATE_DIR, filename)):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            written = path
            break
        except OSError:
            continue
    if written is None:
        return {"ok": False, "error": "Unable to write diagnostic file"}
    if written.startswith("/www/"):
        try:
            names = sorted(
                name for name in os.listdir("/www")
                if name.startswith("ps5blu-diag-") and name.endswith(".txt")
            )
            for name in names[:-2]:
                try:
                    os.unlink(os.path.join("/www", name))
                except OSError:
                    pass
        except OSError:
            pass
    url = ("/" + filename) if written.startswith("/www/") else ""
    return {
        "ok": True,
        "file": written,
        "url": url,
        "size": len(text.encode("utf-8")),
        "sections": [line for line in lines if line.startswith("=====")],
        "preview": text[:1500],
    }


def main():
    if "--preflight" in sys.argv[1:]:
        logging.getLogger().addHandler(logging.NullHandler())
        os.makedirs(STATE_DIR, exist_ok=True)
        print(json.dumps(run_preflight(), ensure_ascii=False, indent=2))
        return 0
    if "--diagnostics" in sys.argv[1:]:
        logging.getLogger().addHandler(logging.NullHandler())
        os.makedirs(STATE_DIR, exist_ok=True)
        print(json.dumps(run_diagnostics(), ensure_ascii=False, indent=2))
        return 0
    os.makedirs(STATE_DIR, exist_ok=True)
    setup_logging()
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    try:
        os.chdir(BASE_DIR)
    except OSError as exc:
        log.error("Unable to enter %s: %s", BASE_DIR, exc)
        return 1
    write_pid()
    initialize_state()
    permission_error = raw_socket_permission_error()
    if permission_error:
        log.error("Permission check failed: %s", permission_error)
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "Unable to use raw socket, please see details.",
            detail=permission_error,
            auto_disable_failed=failed_to_disable,
        )
        return 1
    try:
        cfg = load_config()
        set_verbose(cfg["verbose"])
        validate_config(cfg)
        return run_daemon(cfg)
    except ConfigError as exc:
        log.error("Configuration error: %s", exc)
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "Configuration error: %s" % exc,
            detail=str(exc),
            auto_disable_failed=failed_to_disable,
        )
        return 2
    except StopRequested:
        finalize("stopped", "stopped", "Manually stopped.")
        return 0
    except Exception as exc:  # noqa: BLE001 - keep the service from hanging armed
        log.exception("Unhandled exception in daemon")
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "Internal error: %s" % exc,
            detail=str(exc),
            auto_disable_failed=failed_to_disable,
        )
        return 1
    finally:
        remove_pid()
        log.info("PS5 Blu-Point daemon exiting")


if __name__ == "__main__":
    sys.exit(main())
