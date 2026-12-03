# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Is this Linux release supported, are security updates waiting, do they install by themselves, and is mandatory access control on? Read only, without sudo.

Support dates come from the distribution's own table on the machine (distro-info-data). Pending updates come from apt's simulation over the package lists already
on the machine: they are never refreshed here. A count of none is believed only on a release shown as supported, with recent lists holding its own security
source, no pin that lowers a source, and no upgrade from the distribution left or held back."""
from __future__ import annotations

import csv
import datetime as dt
import io
import re

FRESH_DAYS = 7
SECURITY_LIST_DAYS = 45     # a supported release's security list that has not changed for longer is not believed to be the current one
LTS_ARCH = ("amd64",)       # Debian long-term support covers only some architectures; others are not claimed
STAMPS = ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/periodic/update-stamp")
DISTRO_INFO = "/usr/share/distro-info/{}.csv"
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
        if today <= row["eol-lts"]:
            arch = h.run(["dpkg", "--print-architecture"])[1].strip()
            return said(True if arch in LTS_ARCH else None, f"long-term support until {row['eol-lts']}" + ("" if arch in LTS_ARCH else ", which covers only some architectures: not established for this one"))
        if row.get("eol-elts") and today <= row["eol-elts"]:
            return said(None, f"long-term support ended on {row['eol-lts']}; whether this machine has paid extended support was not established")
        return said(False, f"long-term support ended on {row['eol-lts']}")
    for column, paid in (("eol-esm", "Ubuntu Pro"), ("eol-legacy", "the Ubuntu Pro Legacy add-on")):
        if row.get(column) and today <= row[column]:
            return said(None, f"standard support ended on {row['eol']}; later fixes need {paid}, and whether this machine has it was not established")
    return said(False, f"support ended on {row.get('eol-legacy') or row.get('eol-esm') or row['eol']}")


def security_lists(h) -> list:
    """The package lists of this release's own security suite. A third-party source with "security" in its address is not one."""
    codename = os_release(h).get("VERSION_CODENAME", "")
    return [p for p in h.p(LISTS).glob("*Release") if codename and f"_dists_{codename}-security_" in p.name]


def lists_age(h, now: float) -> int | None:
    """Days since the lists were last refreshed: apt's own stamps, else the security suite's list. A time in the future is not believed."""
    def times(paths) -> list[float]:
        out = []
        for p in paths:
            try:
                t = p.stat().st_mtime
            except OSError:
                continue
            if t <= now + 86400:
                out.append(t)
        return out
    found = times([h.p(x) for x in STAMPS]) or times(security_lists(h))
    return max(0, int((now - max(found)) // 86400)) if found else None


def lowered_sources(h) -> bool:
    """A default release, or any pin of the person's own (a high one on another source holds security versions back as surely as a low one): apt may then leave a
    security update out of what it would install. Ubuntu Pro's shipped pins (510 on its own sources) are the one known harmless case."""
    rc, dump = h.run(["apt-config", "dump", "APT::Default-Release"])
    if rc != 0 or re.search(r'APT::Default-Release "[^"]+"', dump):
        return True
    folder = h.p("/etc/apt/preferences.d")
    files = [h.p("/etc/apt/preferences")] + (sorted(folder.glob("*")) if folder.is_dir() else [])
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except FileNotFoundError:
            continue
        except OSError:
            return True
        usual = (500, 510) if f.name.startswith("ubuntu-pro-esm-") else (500,)
        if any(int(v) not in usual for v in re.findall(r"(?mi)^Pin-Priority:\s*(-?\d+)", text)):
            return True
    return False


def phased(out: str) -> list[str]:
    """The upgrades apt's simulation says Ubuntu has not offered this machine yet (a phased rollout)."""
    names, inside = [], False
    for line in out.splitlines():
        if line.startswith("The following upgrades have been deferred due to phasing"):
            inside = True
        elif inside and line.startswith("  "):
            names += line.split()
        else:
            inside = False
    return names


def security_newer(h, name: str) -> bool | None:
    """Does a security suite hold a version of this package newer than the installed one? None when apt's answer could not be read."""
    rc, out = h.run(["apt-cache", "policy", name])
    have = re.search(r"(?m)^  Installed: (\S+)$", out)
    if rc != 0 or not have or have.group(1) == "(none)":
        return None
    version, offered, rows = "", [], 0
    for line in out.partition("Version table:")[2].splitlines():
        v = re.match(r"^(?: \*\*\* | {5})(\S+) -?\d+(?: \(phased \d+%\))?$", line)
        if v:
            version, rows = v.group(1), rows + 1
            continue
        source = re.match(r"^ {8}-?\d+ \S+ (\S+) \S+ Packages$", line)
        if source and version and source.group(1).split("/")[0].endswith("-security"):
            offered.append(version)
    if not rows:
        return None
    for v in offered:
        rc = h.run(["dpkg", "--compare-versions", v, "gt", have.group(1)])[0]
        if rc == 0:
            return True
        if rc != 1:
            return None
    return False


def pending(h, now: float, supported: bool | None = True) -> dict:
    """{'security': count or None, 'names': [...], 'listsAgeDays', 'why'} from apt's simulation (nothing is installed, no lock is taken)."""
    age = lists_age(h, now)
    rc, out = h.run(["apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"])
    base = {"security": None, "names": [], "listsAgeDays": age, "why": ""}
    if rc != 0:
        return {**base, "why": "apt could not simulate an upgrade"}
    upgrades = [(l.split()[1], l.partition("(")[2].partition(")")[0]) for l in out.splitlines() if l.startswith("Inst ") and len(l.split()) > 1]
    names = sorted({n for n, origin in upgrades if re.search(r"-security\b|Debian-Security", origin, re.I)})
    waiting = phased(out) if os_release(h).get("ID") == "ubuntu" else []
    newer = {n: security_newer(h, n) for n in waiting} if not names else {}
    names = names or sorted(n for n, v in newer.items() if v)      # a phased version can stand in front of a security one
    if names:
        return {**base, "security": len(names), "names": names}
    left = re.search(r"(\d+) upgraded, \d+ newly installed, \d+ to remove and (\d+) not upgraded", out)
    why = ("the release is not shown as supported, so no waiting update proves nothing" if supported is not True else
           "the package lists are old or their age is unknown (run `apt update`)" if age is None or age > FRESH_DAYS else
           "this release's security update source is not among the package lists" if not security_lists(h) else
           f"the security list itself is more than {SECURITY_LIST_DAYS} days old" if not any(0 <= now - p.stat().st_mtime + 86400 and now - p.stat().st_mtime <= SECURITY_LIST_DAYS * 86400 for p in security_lists(h)) else
           "a default release or a pin may keep security updates out of what apt would install" if lowered_sources(h) else
           "apt's summary could not be read" if not left else
           "some upgrades are held back, so security updates among them are not ruled out" if int(left.group(2)) != len(waiting) else
           "upgrades are deferred by phasing and apt's record of their sources could not be read" if None in newer.values() else
           "upgrades from the distribution are waiting, and a newer one can carry a security fix without saying so" if any(re.search(r"\b(Ubuntu\w*|Debian[\w-]*):", o) for _, o in upgrades) else "")
    return {**base, "why": why} if why else {**base, "security": 0, "phased": len(waiting)}


def distro_security(origin: str) -> bool:
    """The distribution's own security source in unattended-upgrades' settings. Ubuntu Pro's ESM lines and other makers' sources do not count."""
    return bool(re.fullmatch(r"(\$\{distro_id\}|Ubuntu|Debian):(\$\{distro_codename\}|[a-z]+)-security", origin)
                or (re.search(r"\b(origin|o)=(Debian|Ubuntu|\$\{distro_id\})\b", origin) and re.search(r"-security\b|label=Debian-Security", origin)))


def automatic(h, supported: bool | None = True) -> bool | None:
    """Do security updates install by themselves: the periodic settings, an allowed security source, no all-matching blacklist, and both apt timers."""
    rc, out = h.run(["apt-config", "dump"])
    if rc != 0:
        return None
    values = re.findall(r'(?m)^([\w:-]+?)(?:::)? "([^"]*)";', out)
    one = {k: v for k, v in values}
    if not h.p("/usr/bin/unattended-upgrade").exists() or one.get("APT::Periodic::Enable") == "0" \
            or any(one.get(f"APT::Periodic::{k}", "0") in ("", "0") for k in ("Unattended-Upgrade", "Update-Package-Lists")):
        return False
    origins = [v for k, v in values if re.match(r"Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)", k) and v]
    if any(k.startswith("Unattended-Upgrade::Package-Blacklist") and v == ".*" for k, v in values):
        return False
    if not origins:
        return None
    if not any(distro_security(o) for o in origins):
        return False
    states = [h.run(["systemctl", "is-enabled", t])[1].strip() for t in ("apt-daily.timer", "apt-daily-upgrade.timer")]
    if any(s in ("masked", "disabled") for s in states):
        return False
    if not all(s in ("enabled", "static") for s in states):
        return None
    return True if supported is True else None   # nothing shows security updates are still published for it


def in_container(h) -> bool:
    if any(h.p(x).exists() for x in ("/.dockerenv", "/run/.containerenv", "/run/systemd/container", "/run/host/container-manager")):
        return True
    return "container=" in h.read("/proc/1/environ") or bool(re.search(r"lxc|docker|kubepods", h.read("/proc/1/cgroup")))


def access_control(h) -> tuple[bool | None, str]:
    """AppArmor enabled in the kernel, or SELinux enforcing."""
    if in_container(h):
        return None, "inside a container: the host kernel's setting says nothing about this container"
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
    rel = release(h, today)
    return {"manager": "apt" if apt else None, "release": rel, "pending": pending(h, now, rel["supported"]) if apt else None,
            "automatic": automatic(h, rel["supported"]) if apt else None, "accessControl": mac, "accessControlNote": said}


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
                   + (f"; package lists {p['listsAgeDays']} day(s) old" if p["listsAgeDays"] is not None else "")
                   + (f"; {p['phased']} upgrade(s) Ubuntu is rolling out in phases are not offered to this machine yet, none with a newer version in the security source" if p.get("phased") else ""))
    if u.get("manager"):
        out.append("  automatic security updates: " + {True: "on", False: "off", None: "not established"}[u["automatic"]])
    out.append(f"  access control: {u['accessControlNote']}")
    return out


def today_and_now() -> tuple[str, float]:
    n = dt.datetime.now()
    return n.date().isoformat(), n.timestamp()
