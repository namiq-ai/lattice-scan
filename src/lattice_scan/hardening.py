# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Readings for the score's hardening checks, and the record of what a person has reviewed. Read only, as the person running it; nothing is sent.

A list of startup entries or unfamiliar listeners cannot be judged by a tool: any of them may be wanted. A person reads it and accepts it (`score --accept`),
and the points are earned while nothing is in the list that was not accepted. Reading failed is None, never an empty list."""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
from pathlib import Path

ACCEPTED = "accepted.json"
WINDOWS_OWN = ("system", "svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe")
VPN_PROGRAMS = ("tailscaled", "zerotier", "openvpn", "wireguard", "nordvpn", "expressvpn", "protonvpn", "softether")
_CURRENT = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
_WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
RUN_KEYS = tuple((hive, base + "\\" + key, label) for hive, base, label in (("HKLM", _CURRENT, "HKLM"), ("HKLM", _WOW, "HKLM 32-bit"), ("HKCU", _CURRENT, "HKCU"))
                 for key in ("Run", "RunOnce", r"Policies\Explorer\Run"))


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

def windows_startup(reg, folders: list[tuple[str, str]] | None = None) -> list[str] | None:
    """Run keys and Startup folders (scheduled tasks are not read). Each item carries a digest of its command or file, so a changed one is a new item."""
    out: list[str] = []
    for hive, path, label in RUN_KEYS:
        values = reg.values(hive, path)
        if values is None:
            return None
        out += [f"{label} {path.split('CurrentVersion' + chr(92), 1)[-1]}: {name} [{digest(str(value))}]" for name, value in values]
    if folders is None:
        folders = [(label, os.path.join(os.environ[v], r"Microsoft\Windows\Start Menu\Programs\StartUp")) for v, label in (("APPDATA", "this user"), ("ProgramData", "all users"))
                   if os.environ.get(v)]
    for label, folder in folders:
        try:
            for n in os.listdir(folder):
                if n.lower() == "desktop.ini":
                    continue
                item = Path(folder, n)
                data = "\n".join(sorted(os.listdir(item))).encode() if item.is_dir() else item.read_bytes()
                out.append(f"Startup folder ({label}): {n}{' (a folder)' if item.is_dir() else ''} [{hashlib.sha256(data).hexdigest()[:12]}]")
        except FileNotFoundError:
            continue
        except OSError:
            return None      # a folder or file that cannot be read cannot be reviewed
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

PACKAGED_UNITS = ("/usr/lib/systemd/", "/lib/systemd/", "/snap/")


def _found(root: Path, folder: str, pattern: str, shown: str) -> list[str] | None:
    """One item per file or link in a folder, each with a digest of what it holds. [] when the folder is not there; None when anything in it cannot be read."""
    where = root / folder.lstrip("/")
    try:
        os.stat(where)
        names = os.listdir(where)
    except FileNotFoundError:
        return []
    except OSError:
        return None
    out = []
    if "/" in pattern:      # drop-in folders: each is listed by hand, because a pattern passes silently over one that cannot be opened
        inner, leaf = pattern.split("/", 1)
        found = []
        for n in names:
            if fnmatch.fnmatch(n, inner) and (where / n).is_dir():
                try:
                    found += [where / n / f for f in os.listdir(where / n) if fnmatch.fnmatch(f, leaf)]
                except OSError:
                    return None
    else:
        found = [where / n for n in names if fnmatch.fnmatchcase(n, pattern)]
    for p in sorted(found):
        name, target = f"{shown}/{p.relative_to(where)}", ""
        try:
            if p.is_symlink():
                target = os.readlink(p)
                if target == "/dev/null" or target.startswith(PACKAGED_UNITS):
                    continue      # a masked unit, or an alias of a unit a package ships
                real = root / target.lstrip("/") if os.path.isabs(target) else p.parent / target
                try:
                    data = real.read_bytes()
                except FileNotFoundError:
                    out.append(f"{name} -> {target} [missing]")      # a leftover link: reviewable, and a new item once its target appears
                    continue
            elif p.is_file():
                data = p.read_bytes()
            else:
                continue
        except OSError:
            return None      # it cannot be reviewed, and a change in it could not be seen
        out.append(f"{name}{' -> ' + target if target else ''} [{hashlib.sha256(data).hexdigest()[:12]}]")
    return out


def linux_startup(base: str, home: str, unowned_cron: list[str] | None, crontab: tuple[int, str]) -> list[str] | None:
    """What starts by itself and was set up on this machine: local units, their drop-ins, sockets and paths, /etc/crontab, cron files no package owns, and this
    account's autostart entries, units and crontab. A crontab line is shown only as a digest: it can hold secrets."""
    if not home or unowned_cron is None:
        return None
    root = Path(base)
    places = [("/etc/systemd/system", pattern, "/etc/systemd/system") for pattern in ("*.service", "*.timer", "*.socket", "*.path", "*.service.d/*.conf")]
    places += [("/etc", "crontab", "/etc")]
    places += [(f"{home}/.config/systemd/user", pattern, "~/.config/systemd/user") for pattern in ("*.service", "*.timer", "*.socket", "*.path", "*.service.d/*.conf")]
    places += [(f"{home}/.config/autostart", "*.desktop", "~/.config/autostart")]
    out: list[str] = []
    for folder, pattern, shown in places:
        found = _found(root, folder, pattern, shown)
        if found is None:
            return None
        out += found
    for f in unowned_cron:
        found = _found(root, os.path.dirname(f), glob.escape(os.path.basename(f)), os.path.dirname(f))
        if found is None:
            return None
        out += found
    rc, text = crontab
    if rc == 0:
        out += [f"this account's crontab: an entry [{digest(line)}] (see `crontab -l`)" for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    elif not ("no crontab for" in text or "not found" in text):
        return None
    return sorted(out)


def mac_startup(root: str, home: str) -> list[str] | None:
    """Launch agents and daemons added on this Mac. Login items added in System Settings are not read."""
    base = Path(root or "/")
    places = [("/Library/LaunchAgents", "/Library/LaunchAgents"), ("/Library/LaunchDaemons", "/Library/LaunchDaemons")]
    if not home:
        return None
    places.append((f"{home}/Library/LaunchAgents", "~/Library/LaunchAgents"))
    out: list[str] = []
    for folder, shown in places:
        found = _found(base, folder, "*.plist", shown)
        if found is None:
            return None
        out += found
    return sorted(out)


def docker_access(groups: tuple[int, str], root: bool) -> bool | None:
    """True when this account can act as root through Docker or LXD (member of the group). None for root itself, or when the groups cannot be read."""
    rc, text = groups
    if root or rc != 0:
        return None
    return bool({"docker", "lxd"} & set(text.split()))
