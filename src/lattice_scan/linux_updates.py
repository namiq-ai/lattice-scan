# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Is this Linux release supported, are security updates waiting, do they install by themselves, and is mandatory access control on? Read only, without sudo.

Support dates come from the distribution's own table on the machine (distro-info-data). Pending updates come from apt's simulation over the package lists already
on the machine: they are never refreshed here, so a count of none is believed only when the lists are recent, include a security source and nothing is held back."""
from __future__ import annotations

import csv
import datetime as dt
import io
import re

FRESH_DAYS = 7
DISTRO_INFO = "/usr/share/distro-info/{}.csv"
STAMP = "/var/lib/apt/periodic/update-success-stamp"
LISTS = "/var/lib/apt/lists"


def os_release(h) -> dict:
    out = {}
    for line in h.read("/etc/os-release").splitlines():
        k, _, v = line.partition("=")
        out[k] = v.strip().strip('"')
    return out


def release(h, today: str) -> dict:
    """{'label', 'supported': True | False | None, 'note'}."""
    o = os_release(h)
    ident, version = o.get("ID", ""), o.get("VERSION_ID", "")
    label = o.get("PRETTY_NAME") or f"{ident} {version}".strip() or "this release"

    def said(supported: bool | None, note: str) -> dict:
        return {"label": label, "supported": supported, "note": note}
    if ident not in ("ubuntu", "debian") or not version:
        return said(None, "support dates are read only for Ubuntu and Debian releases")
    table = h.read(DISTRO_INFO.format(ident))
    row = next((r for r in csv.DictReader(io.StringIO(table)) if (r.get("version") or "").split(" ")[0] == version), None) if table else None
    if not row or not row.get("eol"):
        return said(None, "the distribution's support table on this machine does not give a date for it (package distro-info-data)")
    if today <= row["eol"]:
        return said(True, f"standard support until {row['eol']}")
    if ident == "debian" and row.get("eol-lts"):
        return said(today <= row["eol-lts"], f"long-term support {'until' if today <= row['eol-lts'] else 'ended on'} {row['eol-lts']}")
    if row.get("eol-esm") and today <= row["eol-esm"]:
        return said(None, f"standard support ended on {row['eol']}; later fixes need Ubuntu Pro, and whether this machine has it was not established")
    return said(False, f"support ended on {row.get('eol-esm') or row['eol']}")


def lists_age(h, now: float) -> int | None:
    times = []
    for p in [h.p(STAMP)] + sorted(h.p(LISTS).glob("*Release")):
        try:
            times.append(p.stat().st_mtime)
        except OSError:
            continue
    return max(0, int((now - max(times)) // 86400)) if times else None


def pending(h, now: float) -> dict:
    """{'security': count or None, 'names': [...], 'listsAgeDays', 'why'} from apt's simulation (nothing is installed, no lock is taken)."""
    age = lists_age(h, now)
    rc, out = h.run(["apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"])
    base = {"security": None, "names": [], "listsAgeDays": age, "why": ""}
    if rc != 0:
        return {**base, "why": "apt could not simulate an upgrade"}
    names = sorted({l.split()[1] for l in out.splitlines() if l.startswith("Inst ") and re.search(r"-security\b|Debian-Security", l.partition("(")[2], re.I)})
    if names:
        return {**base, "security": len(names), "names": names}
    if age is None or age > FRESH_DAYS:
        return {**base, "why": "the package lists are old or their age is unknown (run `apt update`)"}
    if not any("security" in p.name.lower() for p in h.p(LISTS).glob("*Release")):
        return {**base, "why": "no security update source is among the package lists"}
    if re.search(r"kept back|deferred due to phasing", out):
        return {**base, "why": "some upgrades are held back, so security updates among them are not ruled out"}
    return {**base, "security": 0}


def automatic(h) -> bool | None:
    """Do security updates install by themselves (unattended-upgrades, its periodic setting and its timer)?"""
    rc, out = h.run(["apt-config", "dump", "APT::Periodic::Unattended-Upgrade", "APT::Periodic::Update-Package-Lists"])
    if rc != 0:
        return None
    value = dict(re.findall(r'APT::Periodic::([\w-]+) "([^"]*)";', out))
    if not h.p("/usr/bin/unattended-upgrade").exists() or value.get("Unattended-Upgrade", "0") in ("", "0") or value.get("Update-Package-Lists", "0") in ("", "0"):
        return False
    rc, state = h.run(["systemctl", "is-enabled", "apt-daily-upgrade.timer"])
    if state.strip() in ("masked", "disabled"):
        return False
    return True if state.strip() in ("enabled", "static") else None


def access_control(h) -> tuple[bool | None, str]:
    """AppArmor enabled in the kernel, or SELinux enforcing."""
    enforce = h.read("/sys/fs/selinux/enforce").strip()
    if enforce == "1":
        return True, "SELinux is enforcing"
    if h.read("/sys/module/apparmor/parameters/enabled").strip() == "Y":
        return True, "AppArmor is enabled in the kernel (which programs it confines was not read)"
    if enforce == "0":
        return False, "SELinux is not enforcing"
    if h.p("/sys/module").is_dir():
        return False, "neither AppArmor nor SELinux is on"
    return None, "the kernel's settings could not be read"


def collect(h, today: str, now: float) -> dict:
    apt = h.p("/var/lib/dpkg").is_dir()
    mac, said = access_control(h)
    return {"manager": "apt" if apt else None, "release": release(h, today), "pending": pending(h, now) if apt else None,
            "automatic": automatic(h) if apt else None, "accessControl": mac, "accessControlNote": said}


def lines(u: dict) -> list[str]:
    """For the posture text."""
    r = u["release"]
    out = [f"  {r['label']}: " + {True: "supported", False: "NOT SUPPORTED", None: "support not established"}[r["supported"]] + f" ({r['note']})"]
    p = u.get("pending")
    if p is None:
        out.append("  pending security updates: not read on this system (only apt is read)")
    elif p["security"] is None:
        out.append(f"  pending security updates: not established ({p['why']})")
    else:
        out.append(f"  pending security updates: {p['security']}" + (f" ({', '.join(p['names'][:6])}{' ...' if len(p['names']) > 6 else ''})" if p["names"] else "")
                   + (f"; package lists {p['listsAgeDays']} day(s) old" if p["listsAgeDays"] is not None else ""))
    if u.get("manager"):
        out.append("  automatic security updates: " + {True: "on", False: "off", None: "not established"}[u["automatic"]])
    out.append(f"  access control: {u['accessControlNote']}")
    return out


def today_and_now() -> tuple[str, float]:
    n = dt.datetime.now()
    return n.date().isoformat(), n.timestamp()
