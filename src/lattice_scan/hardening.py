# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Readings for the score's hardening checks, and the record of what a person has reviewed. Read only, as the person running it; nothing is sent.

A list of startup entries or unfamiliar listeners cannot be judged by a tool: any of them may be wanted. A person reads it and accepts it (`score --accept`),
and the points are earned while nothing is in the list that was not accepted. Reading failed is None, never an empty list."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

ACCEPTED = "accepted.json"
WINDOWS_OWN = ("system", "svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe")
VPN_PROGRAMS = ("tailscaled", "zerotier", "openvpn", "wireguard", "nordvpn", "expressvpn", "protonvpn", "softether")
RUN_KEYS = (("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"), ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"), ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"))


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


# ---------------------------------------------------------------- what a person accepted

def accepted(folder: Path, key: str) -> set[str] | None:
    """The items accepted for this check, or None when nothing was accepted yet (or the record cannot be read)."""
    try:
        items = json.loads((folder / ACCEPTED).read_text(encoding="utf-8")).get(key)
    except (OSError, ValueError, AttributeError):
        return None
    return {str(i) for i in items} if isinstance(items, list) else None


def record(folder: Path, key: str, items: list[str], writer) -> None:
    try:
        data = json.loads((folder / ACCEPTED).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    data[key] = sorted(items)
    writer(folder / ACCEPTED, json.dumps(data, indent=1))


def reviewed(items: list[str] | None, kept: set[str] | None) -> tuple[bool | None, list[str]]:
    """(True: nothing unaccepted. False: something new since the person accepted. None: not read, or never reviewed), and the items still to look at."""
    if items is None:
        return None, []
    if not items:
        return True, []
    if kept is None:
        return None, items
    new = [i for i in items if i not in kept]
    return (False, new) if new else (True, [])


# ---------------------------------------------------------------- Windows

def windows_startup(reg, folders: list[str] | None = None) -> list[str] | None:
    """Run keys and Startup folders. Each item carries a digest of its command, so a changed command is a new item."""
    out: list[str] = []
    for hive, path in RUN_KEYS:
        values = reg.values(hive, path)
        if values is None:
            return None
        out += [f"{hive} {path.rsplit(chr(92), 1)[-1]}: {name} [{digest(str(value))}]" for name, value in values]
    if folders is None:
        folders = [os.path.join(os.environ[v], r"Microsoft\Windows\Start Menu\Programs\StartUp") for v in ("APPDATA", "ProgramData") if os.environ.get(v)]
    for folder in folders:
        try:
            out += [f"Startup folder: {n}" for n in os.listdir(folder) if n.lower() != "desktop.ini"]
        except FileNotFoundError:
            continue
        except OSError:
            return None
    return sorted(out)


def windows_listeners(ports: list[dict], read: bool) -> list[str] | None:
    """Programs that are not part of Windows and listen on all interfaces (TCP), and VPN programs on any protocol, judged by program name."""
    if not read:
        return None
    out = set()
    for p in ports:
        name = str(p.get("process") or "")
        if p.get("bind") == "loopback only":
            continue
        vpn = any(v in name.lower() for v in VPN_PROGRAMS)
        if str(p.get("proto", "")).startswith("tcp"):
            if not name:
                return None
            if name.lower() not in WINDOWS_OWN:
                out.add(f"{name} tcp/{p['port']}" if p["port"] < 49152 else f"{name} tcp (a temporary port)")
        elif vpn:
            out.add(f"{name} udp")
    return sorted(out)


# ---------------------------------------------------------------- Linux and macOS

def _files(folder: Path, pattern: str) -> list[Path] | None:
    try:
        if not folder.exists():
            return []
        os.listdir(folder)
    except OSError:
        return None
    return sorted(p for p in folder.glob(pattern) if not p.is_symlink() and p.is_file())


def _described(p: Path, shown: str) -> str:
    try:
        return f"{shown} [{digest(p.read_text(errors='replace'))}]"
    except OSError:
        return f"{shown} [unreadable]"


def linux_startup(base: str, home: str, unowned_cron: list[str] | None, crontab: tuple[int, str]) -> list[str] | None:
    """What starts by itself and was put there on this machine: local service units, cron files no package owns, this account's autostart entries, units and crontab."""
    root = Path(base)
    places = [(root / "etc/systemd/system", "*.service", "/etc/systemd/system"), (root / "etc/systemd/system", "*.timer", "/etc/systemd/system")]
    if home:
        h = root / home.lstrip("/")
        places += [(h / ".config/systemd/user", "*.service", "~/.config/systemd/user"), (h / ".config/systemd/user", "*.timer", "~/.config/systemd/user"),
                   (h / ".config/autostart", "*.desktop", "~/.config/autostart")]
    out: list[str] = []
    for folder, pattern, shown in places:
        found = _files(folder, pattern)
        if found is None:
            return None
        out += [_described(p, f"{shown}/{p.name}") for p in found]
    if unowned_cron is None:
        return None
    out += [_described(root / f.lstrip("/"), f) for f in unowned_cron]
    rc, text = crontab
    if rc == 0:
        out += [f"crontab: {line.split()[-1][:40]} [{digest(line)}]" for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    elif rc < 0:
        return None
    return sorted(out)


def mac_startup(root: str, home: str) -> list[str] | None:
    """Launch agents and daemons added on this Mac. Login items added in System Settings are not read."""
    base = Path(root or "/")
    places = [(base / "Library/LaunchAgents", "/Library/LaunchAgents"), (base / "Library/LaunchDaemons", "/Library/LaunchDaemons")]
    if home:
        places.append((base / home.lstrip("/") / "Library/LaunchAgents", "~/Library/LaunchAgents"))
    out: list[str] = []
    for folder, shown in places:
        found = _files(folder, "*.plist")
        if found is None:
            return None
        for p in found:
            try:
                out.append(f"{shown}/{p.name} [{hashlib.sha256(p.read_bytes()).hexdigest()[:12]}]")
            except OSError:
                out.append(f"{shown}/{p.name} [unreadable]")
    return sorted(out)


def docker_access(groups: tuple[int, str], root: bool) -> bool | None:
    """True when this account can act as root through Docker or LXD (member of the group). None for root itself, or when the groups cannot be read."""
    rc, text = groups
    if root or rc != 0:
        return None
    return bool({"docker", "lxd"} & set(text.split()))
