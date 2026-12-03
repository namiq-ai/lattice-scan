# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""What a Windows PC exposes: update state, antivirus, remote desktop, firewall profiles, listening ports, Defender real-time protection, SMB 1 and a pending restart. Read only.

Settings come from the registry. Listening sockets come from netstat, program names from tasklist, group membership from whoami, and the antivirus products and
connected network type from two fixed queries through PowerShell; all are run by their full path in System32: a bare name would let a file in the current folder run in their place. What cannot be read is listed under NOT READ and is never turned into an all-clear."""
from __future__ import annotations

import csv
import datetime as dt
import io
import ntpath
import os
import re
import subprocess

from . import hardening, posture, windows, windows_updates
from .windows import HKLM

FIREWALL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_POLICY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
# (shown name, key of the local setting, keys group policy may use: current templates write PrivateProfile, older ones StandardProfile)
PROFILES = (("domain", "DomainProfile", ("DomainProfile",)), ("private", "StandardProfile", ("PrivateProfile", "StandardProfile")), ("public", "PublicProfile", ("PublicProfile",)))
TS = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
TS_POLICY = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
REALTIME = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
REALTIME_POLICY = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
SMB = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"


def system32(name: str) -> str | None:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return ntpath.join(root, "System32", name) if ntpath.isabs(root) else None


def run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return p.returncode, p.stdout


def split_address(a: str) -> tuple[str, int] | None:
    host, _, port = a.rpartition(":")
    host = host.strip("[]").split("%")[0]
    return (host, int(port)) if host and port.isdigit() else None


def parse_netstat(text: str) -> list[dict]:
    """Listening TCP and bound UDP sockets from `netstat -ano`. The state word is translated on some systems, so a listener is told by its empty far end."""
    rows, seen = [], set()
    for line in text.splitlines():
        f = line.split()
        if len(f) < 4 or f[0] not in ("TCP", "UDP") or not f[-1].isdigit():
            continue
        if f[0] == "TCP" and f[2] not in ("0.0.0.0:0", "[::]:0"):
            continue
        local = split_address(f[1])
        if not local:
            continue
        try:
            bind = posture.bind_class(local[0])
        except ValueError:
            continue
        key = (f[0].lower(), local[0], local[1])
        if key not in seen:
            seen.add(key)
            rows.append({"proto": f[0].lower(), "addr": local[0], "port": local[1], "bind": bind, "pid": int(f[-1]), "package": None, "where": ""})
    return sorted(rows, key=lambda r: (r["bind"] != "all interfaces", r["port"], r["proto"]))


def parse_tasklist(text: str) -> dict[int, str]:
    return {int(r[1]): r[0] for r in csv.reader(io.StringIO(text)) if len(r) > 1 and r[1].isdigit()}


AV_QUERY = "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { '{0}|{1}' -f $_.displayName, $_.productState }"
UAC = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
FIREWALL_RULES = FIREWALL + r"\FirewallRules"
PROFILE_QUERY = "Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory }"
ADMINS = "S-1-5-32-544"
AV_STATE = {0: "off", 1: "on", 2: "snoozed", 3: "expired"}


def parse_antivirus(text: str) -> list[dict]:
    """Rows of `name|productState`. Bits 12 to 15 of the state say whether the product is on; 0x10 that its definitions are out of date."""
    out = []
    for line in text.splitlines():
        name, _, state = line.strip().rpartition("|")
        if windows.text(name) and state.isdigit():
            n = int(state)
            out.append({"name": windows.text(name), "state": AV_STATE.get((n >> 12) & 0xF, "unknown"), "outOfDate": bool(n & 0x10)})
    return out


def antivirus(runner) -> list[dict] | None:
    """The antivirus products Windows Security knows, or None when the list cannot be read (a server has none to ask)."""
    shell = system32(r"WindowsPowerShell\v1.0\powershell.exe")
    rc, text = runner([shell, "-NoProfile", "-NonInteractive", "-Command", AV_QUERY]) if shell else (-1, "")
    return (parse_antivirus(text) or None) if rc == 0 else None


def administrator(runner) -> bool | None:
    """Is this account a member of Administrators (elevated or not)? None when whoami cannot be read."""
    exe = system32("whoami.exe")
    rc, text = runner([exe, "/groups", "/fo", "csv", "/nh"]) if exe else (-1, "")
    return ADMINS in text if rc == 0 and "S-1-" in text else None


def active_networks(runner) -> list[str] | None:
    """The kind of each connected network (Public, Private, DomainAuthenticated), or None."""
    shell = system32(r"WindowsPowerShell\v1.0\powershell.exe")
    rc, text = runner([shell, "-NoProfile", "-NonInteractive", "-Command", PROFILE_QUERY]) if shell else (-1, "")
    found = [l.strip() for l in text.splitlines() if l.strip() in ("Public", "Private", "DomainAuthenticated")]
    return found if rc == 0 and found else None


def allow_rules(reg) -> list[dict] | None:
    """Enabled inbound allow rules of the local firewall store: {'name','port','app'}. None when the rules cannot be read; rules set by group policy are not here."""
    values = reg.values(HKLM, FIREWALL_RULES)
    if not values:
        return None
    out = []
    for _, v in values:
        pairs = [x.split("=", 1) for x in str(v).split("|") if "=" in x]
        f = dict(pairs)
        if f.get("Action") == "Allow" and f.get("Active") == "TRUE" and f.get("Dir") == "In":
            out.append({"name": windows.text(f.get("Name", "")), "ports": [v2 for k, v2 in pairs if k.startswith("LPort")], "protocol": f.get("Protocol", ""),
                        "app": ntpath.basename(f.get("App", "")).lower()})
    return out


def rules_for(rules: list[dict] | None, port: int, program: str) -> str:
    """One sentence on the allow rules that name this port or program."""
    if rules is None:
        return " Inbound firewall rules were not read."
    def names(r: dict) -> bool:
        for spec in r["ports"]:
            for part in spec.split(","):
                lo, _, hi = part.strip().partition("-")
                if lo.isdigit() and int(lo) <= port <= int(hi if hi.isdigit() else lo):
                    return True
        return False
    hit = [r for r in rules if r["protocol"] in ("", "6") and (names(r) or program and r["app"] == program.lower())]   # these sentences are about TCP ports
    named = ", ".join(sorted({r["name"] for r in hit if r["name"] and not r["name"].startswith("@")})[:3])
    return f" {len(hit)} inbound allow rule(s) name it" + (f" ({named})." if named else ".") if hit else " No local inbound allow rule names it (group policy rules are not read)."


def setting(reg, policy_path: str, path: str, name: str) -> tuple[int | None, bool]:
    """(value, read). A group policy wins over the local setting."""
    v = reg.value(HKLM, policy_path, name)
    if isinstance(v, int):
        return v, True
    v = reg.value(HKLM, path, name)
    return (v, True) if isinstance(v, int) else (None, False)


def collect(reg=None, runner=run, progress=lambda s: None, today: str = "") -> dict:
    reg = reg or windows.Registry()
    today = today or dt.date.today().isoformat()
    unread: list[str] = []
    obs: list[dict] = []

    def add(level: str, topic: str, text: str, nxt: str) -> None:
        obs.append({"level": level, "topic": topic, "text": text, "code": "", "next": nxt})

    managers = []
    for label, key, policies in PROFILES:
        ruled = [x for x in (reg.value(HKLM, f"{FIREWALL_POLICY}\\{n}", "EnableFirewall") for n in policies) if isinstance(x, int)]
        local = reg.value(HKLM, f"{FIREWALL}\\{key}", "EnableFirewall")
        v, read = (min(ruled), True) if ruled else (local, isinstance(local, int))
        managers.append({"name": f"Windows Firewall, {label} network", "enabled": bool(v) if read else None})
        if not read:
            unread.append(f"the firewall setting for {label} networks")
    off = [m["name"].split(", ")[1] for m in managers if m["enabled"] is False]
    if off:
        add("attention", "firewall", f"Windows Firewall is off for: {', '.join(off)}. (Another security product may have its own firewall.)",
            "Open Windows Security > Firewall & network protection and turn it on.")
    ports: list[dict] = []
    netstat, tasklist = system32("netstat.exe"), system32("tasklist.exe")
    rc, text = runner([netstat, "-ano"]) if netstat else (-1, "")
    ports = parse_netstat(text) if rc == 0 else []
    ports_read = bool(ports)   # Windows always listens on something: nothing parsed means the output was not understood
    if ports_read:
        rc, listing = runner([tasklist, "/fo", "csv", "/nh"])
        names = parse_tasklist(listing) if rc == 0 else {}
        for p in ports:
            p["process"] = names.get(p["pid"], "")
        if not names:
            unread.append("the names of the programs behind the ports")
    else:
        unread.append("listening ports (netstat did not run, or its output was not understood)")
    fw_open = bool(off) or any(m["enabled"] is None for m in managers)

    deny, read = setting(reg, TS_POLICY, TS, "fDenyTSConnections")
    rdp = None if not read else deny == 0
    if rdp is None:
        unread.append("whether Remote Desktop is enabled")
    elif rdp:
        nla, got = setting(reg, TS_POLICY, TS + r"\WinStations\RDP-Tcp", "UserAuthentication")
        if got and nla == 0:
            add("attention", "remote desktop", "Remote Desktop is on and does not require sign-in before a connection is set up (Network Level Authentication is off).",
                "Settings > System > Remote Desktop: require Network Level Authentication, or turn Remote Desktop off.")
        else:
            add("note", "remote desktop", "Remote Desktop is on" + ("." if got else "; whether it requires sign-in first could not be read.") + " It is a common way in when reachable from the internet.",
                "If you do not use it, turn it off in Settings > System > Remote Desktop. Never forward its port on your router.")
    v, read = setting(reg, REALTIME_POLICY, REALTIME, "DisableRealtimeMonitoring")
    realtime = "off" if read and v == 1 else "on" if read else "unknown"
    products = antivirus(runner)
    active = [p for p in products or [] if p["state"] == "on"]
    others = [p["name"] for p in active if not re.search(r"\b(microsoft|windows) defender\b", p["name"], re.I)]   # "Bitdefender" is another product
    turn_on = "Open Windows Security > Virus & threat protection and make sure one antivirus is on and current."
    if products is None:
        unread.append("which antivirus is active (the Windows Security list could not be read)")
        if realtime == "off":
            add("attention", "antivirus", "Microsoft Defender real-time protection is turned off, and no other antivirus could be confirmed.", turn_on)
    elif not active:
        add("attention", "antivirus", "Windows Security reports no antivirus as on" + (", and Defender real-time protection is turned off." if realtime == "off" else "."), turn_on)
    elif realtime == "off":
        if others:
            add("note", "antivirus", f"Microsoft Defender real-time protection is turned off; Windows Security reports {', '.join(others)} as on.", "Check that it is the product you mean to use.")
        else:
            add("attention", "antivirus", "A setting says Defender real-time protection is turned off, while Windows Security lists it as on: check which is true.", turn_on)
    if realtime == "unknown":
        unread.append("whether Defender real-time protection is on (no setting says so; check Windows Security)")
    stale = [p["name"] for p in active if p["outOfDate"]]
    if stale:
        add("attention", "antivirus", f"Out-of-date definitions are reported for: {', '.join(stale)}.", "Update the antivirus.")
    osr = windows.read_os(reg)
    updates = windows_updates.status(osr, today)
    installed = windows_updates.last_installed(reg, HKLM)
    if updates["attention"]:
        add("attention", "updates", " ".join(updates["lines"]).replace(" " + windows_updates.CHECK, ""), windows_updates.CHECK)
    if not installed:
        unread.append("the day the last cumulative update was installed")
    unread.append("whether this PC is enrolled in Extended Security Updates")
    smb, smb_read = setting(reg, SMB, SMB, "SMB1")
    if not smb_read:
        unread.append("whether the old SMB 1 protocol is on (its setting was not found on this PC; check Windows Features)")
    elif smb == 1:
        add("attention", "smb", "The old SMB 1 file-sharing protocol is switched on for this PC.", "Turn off 'SMB 1.0/CIFS File Sharing Support' in Windows Features.")
    rules = allow_rules(reg)
    networks = active_networks(runner)
    if networks is None:
        unread.append("which kind of network this PC is connected to")
    if rules is None:
        unread.append("inbound firewall rules")
    strangers = hardening.windows_listeners(ports, ports_read)
    if strangers:
        add("note", "programs", "Programs that are not part of Windows listen for other computers (judged by name): " + ", ".join(strangers[:8]) + (" ..." if len(strangers) > 8 else "") + ".",
            "Check you know each one and need it; a VPN program makes this PC reachable from its other networks. Then record it with `score --accept listeners`.")
    uac = reg.value(HKLM, UAC, "EnableLUA")
    uac = bool(uac) if isinstance(uac, int) else None
    if uac is False:
        add("attention", "uac", "User Account Control is off.", "Turn it on in Control Panel > User Accounts > Change User Account Control settings.")
    admin = administrator(runner)
    startup = hardening.windows_startup(reg)
    if startup is None:
        unread.append("startup entries")
    if uac is None:
        unread.append("whether User Account Control is on")
    if admin is None:
        unread.append("whether this account is an administrator")
    wide = {p["port"] for p in ports if p["proto"] == "tcp" and p["bind"] == "all interfaces"}
    for port in sorted(wide & set(posture.SENSITIVE_PORTS)):
        add("attention" if off else "note", "ports", f"tcp/{port} ({posture.SENSITIVE_PORTS[port]}, judged by the port number) listens on all interfaces"
            + ("." if fw_open else "; the firewall is on and may limit who connects.") + rules_for(rules, port, ""), "If no other computer needs it, turn the feature off or block the port in the firewall.")
    restart = windows.reboot_pending(reg)
    if restart:
        add("attention", "updates", "A restart is pending: installed updates may not protect this PC until then.", "Restart the PC.")
    unread.append("running processes beyond the listeners, and scheduled tasks (there is no deep scan on Windows yet)")
    progress(f"[posture] {len(ports)} listening sockets read")
    return posture.scrub({"platform": "windows", "scope": "user", "level": "quick", "ports": ports, "portsRead": ports_read,
                          "firewall": {"readable": True, "managers": managers}, "remoteDesktop": rdp, "defenderRealtime": realtime, "restartPending": restart, "restartRead": windows.reboot_read(reg),
                          "antivirus": products, "uac": uac, "administrator": admin, "startup": startup, "strangers": strangers, "networks": networks, "updates": updates["lines"], "updateStatus": {"behind": updates["behind"], "support": updates["support"]}, "smb1": smb if smb_read else None, "lastUpdateInstalled": installed,
                          "ssh": {"installed": False, "settings": {}}, "services": {"available": False, "units": []}, "observations": obs, "unreadable": unread})


def render(d: dict) -> str:
    L = ["posture (Windows, quick; read only, nothing is sent anywhere)", ""]
    ports = d["ports"]
    wide = [p for p in ports if p["bind"] == "all interfaces" and not (p["proto"] == "udp" and p["port"] >= 49152)]
    if d["portsRead"]:
        L.append(f"LISTENING PORTS  {len(ports)} sockets; on all interfaces:")
        L.append(f"  {'PROTO':<5} {'PORT':<6} PROGRAM")
        shown = sorted({(p["proto"], p["port"], p.get("process") or "(name not read)") for p in wide}, key=lambda x: (x[1], x[0]))
        L += [f"  {a:<5} {b:<6} {c}" for a, b, c in shown[:40]]
        if len(shown) > 40:
            L.append(f"  ... {len(shown) - 40} more (--format json lists all)")
    else:
        L.append("LISTENING PORTS  not read")
    L += ["", "FIREWALL  (as set; whether the service is running is not checked)"]
    L += [f"  {m['name']}: " + ("on" if m["enabled"] else "off" if m["enabled"] is False else "not read") for m in d["firewall"]["managers"]]
    word = {True: "on", False: "off", None: "not read"}
    L += ["", f"REMOTE DESKTOP  {word[d['remoteDesktop']]}", f"DEFENDER REAL-TIME PROTECTION  {d['defenderRealtime']} (as set; the service itself is not checked)",
          f"RESTART PENDING  {'yes' if d['restartPending'] else 'no sign of one'}", "", "ANTIVIRUS  (as Windows Security reports it)"]
    products = d.get("antivirus")
    L += [f"  {p['name']}: {p['state']}" + (", definitions out of date" if p["outOfDate"] else "") for p in products] if products else ["  not read"]
    L += ["", "WINDOWS UPDATES", f"  last cumulative update installed: {d.get('lastUpdateInstalled') or 'not read'}"] + [f"  {x}" for x in d.get("updates") or []]
    word2 = lambda v, a, b: a if v else b if v is False else "not read"   # noqa: E731
    L += ["", f"NETWORKS CONNECTED  {', '.join(d.get('networks') or []) or 'not read'}", f"USER ACCOUNT CONTROL  {word2(d.get('uac'), 'on', 'off')}",
          f"THIS ACCOUNT IS AN ADMINISTRATOR  {word2(d.get('administrator'), 'yes', 'no')}"]
    entries = d.get("startup")
    L += ["", "STARTUP ENTRIES  (Run keys and Startup folders; scheduled tasks are not read)  " + ("not read" if entries is None else str(len(entries)))] + [f"  {e}" for e in entries or []]
    outside = d.get("strangers")
    L += ["", "PROGRAMS OUTSIDE WINDOWS LISTENING FOR OTHERS  " + ("not read" if outside is None else str(len(outside)))] + [f"  {e}" for e in outside or []]
    L += ["", "FOR A PERSON TO READ  (signals, not verdicts: each can be harmless)"]
    if not d["observations"]:
        L.append("  nothing stood out in what could be read")
    for o in d["observations"]:
        L += [f"  [{o['level']}] {o['topic']}: {o['text']}", f"      next: {o['next']}"]
    L += ["", "NOT READ: " + "; ".join(d["unreadable"]) + "."]
    return "\n".join(L)
