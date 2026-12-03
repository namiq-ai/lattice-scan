# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""What a Mac exposes and how it is set up, as a normal user: macOS release, Gatekeeper, System Integrity Protection, firewall, listening ports, remote access,
FileVault, automatic login and administrator use. Read only; no sudo, and nothing that opens a permission dialog. Every program is run by its full system path.
What cannot be read is listed under NOT READ and is never turned into an all-clear.

The release table holds the newest security release Apple's security-releases page (support.apple.com/en-us/100100) listed per macOS version when it was read.
Apple states no end-of-support dates, so only the versions that were still getting releases are called supported."""
from __future__ import annotations

import datetime as dt
import os
import plistlib
import re
import subprocess
from pathlib import Path

from . import hardening, macos, posture

TABLE_DATE = "2026-12-02"
STALE_AFTER = 45
LATEST = {27: ("27.2.1", "2026-11-09"), 26: ("26.7.3", "2026-11-09"), 15: ("15.8.3", "2026-11-09"), 14: ("14.8.9", "2026-08-06"), 13: ("13.7.8", "2025-08-20")}
SUPPORTED = (27, 26, 15)    # each had a security release on the newest release day in the table
UNSURE = (14,)              # its releases stopped a few months before the table was read, and Apple says nothing either way
CHECK = "Install the update in System Settings > General > Software Update."
NETSTAT, SPCTL, CSRUTIL, FDESETUP = "/usr/sbin/netstat", "/usr/sbin/spctl", "/usr/bin/csrutil", "/usr/bin/fdesetup"
FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
LOGIN_WINDOW = "/Library/Preferences/com.apple.loginwindow.plist"
ADMIN_GROUP = 80


def run(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, env={**os.environ, "LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return p.returncode, p.stdout


def _numbers(v: str) -> tuple[int, ...] | None:
    parts = v.split(".")
    if not parts or not all(x.isdigit() for x in parts):
        return None
    return tuple(int(x) for x in parts) + (0,) * (3 - len(parts))


def release(version: str, today: str) -> dict:
    """{'behind', 'supported' (True | False | None), 'lines'}."""
    v = _numbers(version)
    if v is None:
        return {"behind": None, "supported": None, "lines": ["The macOS version could not be read."]}
    line = v[0]
    if line == 10 and v[1] >= 16:
        return {"behind": None, "supported": None, "lines": [f"macOS reports the compatibility version {version}: the real release was not read."]}
    age = (dt.date.fromisoformat(today) - dt.date.fromisoformat(TABLE_DATE)).days
    stale = age > STALE_AFTER
    lines, behind = [], None
    known = LATEST.get(line)
    if known:
        behind = v < _numbers(known[0])
        lines.append(f"THIS MAC IS BEHIND ON UPDATES: macOS {version} is older than {known[0]}, the security release of {known[1]}. {CHECK}" if behind else
                     f"macOS {version} is not older than the newest security release this version of lattice-scan knows for it ({known[0]}, {known[1]}). That does not show it is up to date.")
    else:
        lines.append(f"This version of lattice-scan has no release data for macOS {line}.")
    if line in SUPPORTED:
        supported = True
        lines.append(f"macOS {line} was still getting security releases on {TABLE_DATE}.")
    elif line in UNSURE:
        supported = None
        lines.append(f"The last security release listed for macOS {line} is from {LATEST[line][1]}; whether more will come is not stated. Plan to move to a newer macOS.")
    elif line < min(LATEST) or line in LATEST:
        supported = False
        lines.append(f"macOS {line} has had no recent security release: move to a newer macOS.")
    else:
        supported = None
    if supported is not True and behind is False:
        behind = None      # nothing shows newer releases are still made for it: that is not "current"
    if stale:
        lines.append(f"The release table in this version is {age} days old: upgrade lattice-scan.")
        behind = None if behind is False else behind
        supported = None if supported is True else supported
    return {"behind": behind, "supported": supported, "lines": lines}


def parse_netstat(text: str) -> list[dict]:
    """Listening TCP sockets from `netstat -an -p tcp`."""
    rows, seen = [], set()
    for line in text.splitlines():
        f = line.split()
        if len(f) < 6 or not f[0].startswith("tcp") or f[-1] != "LISTEN":
            continue
        host, _, port = f[3].rpartition(".")
        if not port.isdigit() or not host:
            continue
        addr = "0.0.0.0" if host == "*" else host.split("%")[0]
        try:
            bind = posture.bind_class(addr)
        except ValueError:
            continue
        if (addr, int(port)) not in seen:
            seen.add((addr, int(port)))
            rows.append({"proto": "tcp", "addr": addr, "port": int(port), "bind": bind, "package": None, "where": ""})
    return sorted(rows, key=lambda r: (r["bind"] != "all interfaces", r["port"]))


def _says(runner, cmd: list[str], on: str, off: str) -> bool | None:
    rc, out = runner(cmd)
    low = out.lower()
    if off in low:
        return False
    return True if rc == 0 and on in low else None


def disk_encryption(runner) -> bool | None:
    """FileVault on and finished. Encrypting, decrypting or waiting for a restart is neither on nor off."""
    rc, out = runner([FDESETUP, "status"])
    low = out.lower()
    if re.search(r"in progress|restart|deferred", low):
        return None
    if "filevault is off" in low:
        return False
    return True if rc == 0 and "filevault is on" in low else None


def auto_login(root: str = "") -> bool | None:
    path = Path(root + LOGIN_WINDOW) if root else Path(LOGIN_WINDOW)
    try:
        data = plistlib.loads(path.read_bytes())
    except FileNotFoundError:
        return None
    except Exception:  # noqa: BLE001 - unreadable or not a property list: not known
        return None
    return bool(data.get("autoLoginUser")) if isinstance(data, dict) else None


def is_admin() -> bool | None:
    try:
        import pwd
        me = pwd.getpwuid(os.getuid())
        return ADMIN_GROUP in os.getgrouplist(me.pw_name, me.pw_gid)
    except (ImportError, KeyError, OSError, AttributeError):
        return None


def collect(runner=run, root: str = "", today: str = "", progress=lambda s: None, admin=is_admin) -> dict:
    today = today or dt.date.today().isoformat()
    version = str(macos.read_os(root).get("version", ""))
    rel = release(version, today)
    rc, text = runner([NETSTAT, "-an", "-p", "tcp"])
    ports = parse_netstat(text) if rc == 0 else []
    ports_read = bool(ports)       # a Mac always listens on something: nothing parsed means the output was not understood
    gatekeeper = _says(runner, [SPCTL, "--status"], "assessments enabled", "assessments disabled")
    sip = _says(runner, [CSRUTIL, "status"], "status: enabled.", "status: disabled")
    firewall = _says(runner, [FIREWALL, "--getglobalstate"], "firewall is enabled", "firewall is disabled")
    filevault = disk_encryption(runner)
    login, administrator = auto_login(root), admin()
    startup = hardening.mac_startup(root, os.path.expanduser("~") if not root else "/Users/me")
    wide = {p["port"] for p in ports if p["bind"] == "all interfaces"}
    reachable_remote = {p["port"] for p in ports if p["bind"] != "loopback only"} & {22, 5900}
    obs: list[dict] = []

    def add(level: str, topic: str, text: str, nxt: str) -> None:
        obs.append({"level": level, "topic": topic, "text": text, "code": "", "next": nxt})
    if rel["behind"] or rel["supported"] is False:
        add("attention", "updates", " ".join(rel["lines"]).replace(" " + CHECK, ""), CHECK if rel["behind"] else "Move to a newer macOS.")
    if gatekeeper is False:
        add("attention", "gatekeeper", "Gatekeeper is off: apps are not checked before they run.", "System Settings > Privacy & Security: allow only App Store and identified developers.")
    if sip is False:
        add("attention", "sip", "System Integrity Protection is off.", "Turn it on from macOS Recovery with `csrutil enable`.")
    if firewall is False:
        add("note", "firewall", "The macOS application firewall is off.", "System Settings > Network > Firewall: turn it on.")
    if filevault is False:
        add("attention", "filevault", "FileVault is off: the data on the disk is not protected by your password.", "System Settings > Privacy & Security > FileVault: turn it on.")
    if login:
        add("attention", "login", "Automatic login is on: starting the Mac gives access without a password.", "System Settings > Users & Groups: turn automatic login off.")
    for port in sorted(wide & set(posture.SENSITIVE_PORTS) | reachable_remote):
        name = "Remote Login (SSH)" if port == 22 else posture.SENSITIVE_PORTS[port]
        add("note", "ports", f"tcp/{port} ({name}, judged by the port number) listens {'on all interfaces' if port in wide else 'for other computers on one address'}.", "If no other computer needs it, turn it off in System Settings > General > Sharing.")
    unread = [what for what, v in (("whether Gatekeeper is on", gatekeeper), ("whether System Integrity Protection is on", sip), ("the firewall state", firewall),
                                   ("whether FileVault is on", filevault), ("whether automatic login is on", login), ("whether this account is an administrator", administrator)) if v is None]
    if not ports_read:
        unread.append("listening ports (netstat did not run, or its output was not understood)")
    if startup is None:
        unread.append("launch agents and daemons")
    unread += ["the programs behind the ports, and login items added in System Settings (not built for macOS yet)", "whether a restart is pending"]
    progress(f"[posture] macOS {version or '?'}: {len(ports)} listening TCP sockets read")
    return posture.scrub({"platform": "macos", "scope": "user", "level": "quick", "version": version, "ports": ports, "portsRead": ports_read,
                          "updates": rel["lines"], "updateStatus": {"behind": rel["behind"], "support": rel["supported"]}, "gatekeeper": gatekeeper, "sip": sip,
                          "firewall": {"readable": True, "managers": [{"name": "macOS application firewall", "enabled": firewall}]}, "filevault": filevault,
                          "autoLogin": login, "administrator": administrator, "startup": startup, "ssh": {"installed": False, "settings": {}}, "services": {"available": False, "units": []},
                          "observations": obs, "unreadable": unread})


def render(d: dict) -> str:
    word = lambda v, on="on", off="off": on if v else off if v is False else "not read"   # noqa: E731
    L = ["posture (macOS, quick; read only, nothing is sent anywhere)", "", "MACOS UPDATES"] + [f"  {x}" for x in d["updates"]]
    ports = d["ports"]
    if d["portsRead"]:
        wide = [p for p in ports if p["bind"] == "all interfaces"]
        L += ["", f"LISTENING TCP PORTS  {len(ports)} sockets; on all interfaces: " + (", ".join(str(p["port"]) for p in wide[:40]) or "none") + (" ..." if len(wide) > 40 else "")]
    else:
        L += ["", "LISTENING TCP PORTS  not read"]
    L += ["", f"FIREWALL  {word(d['firewall']['managers'][0]['enabled'])}", f"GATEKEEPER  {word(d['gatekeeper'])}", f"SYSTEM INTEGRITY PROTECTION  {word(d['sip'])}",
          f"FILEVAULT  {word(d['filevault'])}", f"AUTOMATIC LOGIN  {word(d['autoLogin'])}", f"THIS ACCOUNT IS AN ADMINISTRATOR  {word(d['administrator'], 'yes', 'no')}",
          "", "LAUNCH AGENTS AND DAEMONS ADDED HERE  " + ("not read" if d.get("startup") is None else str(len(d["startup"])))] + [f"  {e}" for e in (d.get("startup") or [])[:30]] + ["", "FOR A PERSON TO READ  (signals, not verdicts: each can be harmless)"]
    if not d["observations"]:
        L.append("  nothing stood out in what could be read")
    for o in d["observations"]:
        L += [f"  [{o['level']}] {o['topic']}: {o['text']}", f"      next: {o['next']}"]
    L += ["", "NOT READ: " + "; ".join(d["unreadable"]) + "."]
    return "\n".join(L)
