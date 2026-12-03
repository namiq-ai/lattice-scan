# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""One score out of 100 for how this machine stands, from the scan and posture readings, with the actions that raise it. Computed here; nothing is sent.

Rules that keep it honest:
- a check that could not be read on this machine ('unknown') earns nothing, and what it could add is shown separately;
- a check this version has not built for this system ('unbuilt') is left out of the checkable points, and then no good or bad label is given;
- some findings cap the score whatever else passes;
- the score is not proof that a machine cannot be attacked, and is never worded so."""
from __future__ import annotations

from . import posture

AREAS = (("updates", "Updates and support", 30), ("exploited", "Known exploited flaws", 25), ("protection", "Platform protection", 15),
         ("exposure", "Exposure", 15), ("hardening", "Hardening", 15))
PER_AFFECTED, PER_UNDETERMINED = 10, 3
CAP_NO_ANTIVIRUS, CAP_UPDATES, CAP_OVERDUE = 40, 50, 60
LABELS = ((85, "good"), (65, "fair"), (40, "needs action"), (0, "act now"))
NOT_PROOF = "A score is not proof that this machine cannot be attacked. It covers only the checks listed."


def check(area: str, key: str, points: int, state: str, why: str, action: str = "", got: int | None = None) -> dict:
    """state: pass | fail | unknown | unbuilt. `got` is given only where a check earns part of its points."""
    if got is None:
        got = points if state == "pass" else 0
    return {"area": area, "key": key, "points": points, "state": state, "got": got, "why": why, "action": action if state in ("fail", "unknown") else ""}


def unbuilt(area: str, key: str, points: int, what: str) -> dict:
    return check(area, key, points, "unbuilt", f"{what}: not built for this system yet")


def judged(area: str, key: str, points: int, value: bool | None, good: str, bad: str, unread: str, action: str) -> dict:
    """value True passes, False fails, None was not read."""
    return check(area, key, points, "pass" if value else "unknown" if value is None else "fail", good if value else unread if value is None else bad, action)


# ---------------------------------------------------------------- known exploited flaws (all systems)

def exploited(findings: list[dict] | None, not_checked: int = 0) -> tuple[list[dict], list[tuple[int, str]]]:
    """findings: open candidates, each {'cve', 'verdict', 'overdue'}; None when the scan did not finish."""
    if findings is None:
        return [check("exploited", "exploited", 25, "unknown", "the scan did not finish", "Run the scan again with a connection")], []
    hit = [f for f in findings if f["verdict"] == "in-range"]
    unsure = [f for f in findings if f["verdict"] == "undetermined"]
    lost = min(25, PER_AFFECTED * len(hit) + PER_UNDETERMINED * len(unsure))
    said = f"{len(hit)} affected and {len(unsure)} undetermined of the recent known-exploited list" + (f"; {not_checked} entries could not be compared" if not_checked else "")
    action = ""
    if hit:
        action = "Update the affected software (" + ", ".join(f["cve"] for f in hit[:4]) + (" ..." if len(hit) > 4 else "") + ")"
    if unsure:
        action += ("; then " if action else "") + "check the undetermined ones against the vendor's advisory and record the result with `resolve` (" + ", ".join(f["cve"] for f in unsure[:4]) + (" ..." if len(unsure) > 4 else "") + ")"
    caps = [(CAP_OVERDUE, "an affected version is past CISA's patch date")] if any(f.get("overdue") for f in hit) else []
    return [check("exploited", "exploited", 25, "pass" if not lost else "fail", said, action, got=25 - lost)], caps


# ---------------------------------------------------------------- Windows

def windows(post: dict) -> tuple[list[dict], list[tuple[int, str]]]:
    c: list[dict] = []
    caps: list[tuple[int, str]] = []
    up = post.get("updateStatus") or {}
    behind, support = up.get("behind"), up.get("support")
    c.append(judged("updates", "support", 10, {"ok": True, "ended": False}.get(support), "the Windows release is supported (or receives extended updates)",
                    "the Windows release is no longer supported", "support or ESU enrollment could not be established", "Move to a supported release, or enroll in Extended Security Updates"))
    c.append(judged("updates", "current", 15, None if behind is None else not behind, "the build is not older than the newest update this version knows",
                    "the build is behind on updates", "the build could not be compared", "Run Windows Update until nothing is left"))
    c.append(judged("updates", "restart", 5, not post.get("restartPending"), "no sign of a pending restart", "a restart is pending", "", "Restart the PC"))
    if behind or support == "ended":
        caps.append((CAP_UPDATES, "behind on updates or on an unsupported release"))
    products = post.get("antivirus")
    active = None if products is None else [p for p in products if p["state"] == "on"]
    c.append(judged("protection", "antivirus", 10, None if active is None else bool(active), "an antivirus is reported as on", "no antivirus is reported as on",
                    "the antivirus list could not be read", "Turn on Defender, or another antivirus, in Windows Security"))
    c.append(judged("protection", "definitions", 5, None if not active else any(not p["outOfDate"] for p in active), "its definitions are reported current",
                    "its definitions are out of date", "definitions could not be judged", "Update the antivirus definitions"))
    if active == []:
        caps.append((CAP_NO_ANTIVIRUS, "no antivirus is on"))
    on = [m.get("enabled") for m in (post.get("firewall") or {}).get("managers", [])]
    c.append(judged("exposure", "firewall", 7, False if False in on else True if on and all(v is True for v in on) else None, "the firewall is set on for every network type",
                    "the firewall is off for a network type", "a firewall setting could not be read", "Turn Windows Firewall on for all networks"))
    rdp = post.get("remoteDesktop")
    c.append(judged("exposure", "remote", 4, None if rdp is None else not rdp, "Remote Desktop is off", "Remote Desktop is on", "Remote Desktop could not be read",
                    "Turn Remote Desktop off if you do not use it"))
    c.append(risky_ports(post, bool(post.get("portsRead"))))
    c.append(unbuilt("exposure", "listeners", 2, "unfamiliar listening programs"))
    smb = post.get("smb1")
    c.append(judged("hardening", "smb1", 4, None if smb is None else smb == 0, "SMB 1 is set off", "SMB 1 is on", "no SMB 1 setting was found",
                    "Check Windows Features and turn off 'SMB 1.0/CIFS File Sharing Support'"))
    c.append(unbuilt("hardening", "uac", 4, "User Account Control"))
    c.append(unbuilt("hardening", "admin", 4, "daily use of an administrator account"))
    c.append(unbuilt("hardening", "startup", 3, "startup entries"))
    return c, caps


def risky_ports(post: dict, read: bool) -> dict:
    wide = {p["port"] for p in post.get("ports") or [] if p.get("bind") == "all interfaces" and str(p.get("proto", "")).startswith("tcp")}
    wide |= {p["port"] for p in post.get("published") or [] if not p.get("loopbackOnly") and p.get("proto") == "tcp"}
    risky = sorted(wide & set(posture.SENSITIVE_PORTS))
    return judged("exposure", "ports", 2, None if not read else not risky, "no sensitive service port listens on all interfaces",
                  "listening on all interfaces: " + ", ".join(f"tcp/{p} ({posture.SENSITIVE_PORTS[p]})" for p in risky[:6]), "listening ports could not be read",
                  "Turn the service off, bind it to this machine, or block the port in the firewall")


# ---------------------------------------------------------------- Linux

def linux(post: dict, restart: bool | None) -> tuple[list[dict], list[tuple[int, str]]]:
    c = [unbuilt("updates", "support", 10, "distribution release support"), unbuilt("updates", "current", 15, "pending security updates")]
    c.append(unbuilt("updates", "restart", 5, "pending restart") if restart is None else
             judged("updates", "restart", 5, not restart, "no restart is pending", "a restart is pending", "", "Restart the machine"))
    c += [unbuilt("protection", "autoupdates", 10, "automatic security updates"), unbuilt("protection", "mac", 5, "AppArmor or SELinux")]
    fw = post.get("firewall") or {}
    states = [m.get("enabled") for m in fw.get("managers", [])]
    on = True if True in states else False if states and all(v is False for v in states) else None
    c.append(judged("exposure", "firewall", 7, on, "a host firewall is on", "the host firewall is off", "no firewall state could be read (rules need root)",
                    "Turn on a host firewall (for example `sudo ufw enable`, after allowing what you need)"))
    ssh = post.get("ssh") or {}
    settings = ssh.get("settings") or {}
    read = None if ssh.get("error") or "installed" not in ssh else True
    password = settings.get("passwordauthentication", "").lower() == "yes"
    root = settings.get("permitrootlogin", "").lower() == "yes"
    c.append(judged("exposure", "remote", 4, None if not read else not (ssh["installed"] and password), "SSH is absent or does not accept passwords", "SSH accepts password logins",
                    "the SSH settings could not be read", "Set `PasswordAuthentication no` once key login works"))
    ports_read = bool(post.get("ports")) and not any(str(e).startswith("ports") for e in post.get("errors") or [])
    c.append(risky_ports(post, ports_read))
    wide = [p for p in post.get("ports") or [] if p.get("bind") == "all interfaces" and p.get("proto") == "tcp"]
    strays = sorted({f"{p.get('process', '?')} tcp/{p['port']}" for p in wide if p.get("exe") and not p.get("package") and not p.get("where")})
    hidden = any(not p.get("exe") for p in wide)
    owners = post.get("packageManager") not in (None, "", "none found")
    value = False if strays and owners else None if hidden or not owners or not ports_read else True
    c.append(judged("exposure", "listeners", 2, value, "every listener on all interfaces belongs to a package or container", "no package owns: " + ", ".join(strays[:5]),
                    "the program behind some listeners could not be read as this user", "Find out what each program is; stop it if it is not needed"))
    c.append(judged("hardening", "rootlogin", 4, None if not read else not (ssh["installed"] and root), "root cannot log in over SSH with a password", "SSH lets root log in with a password",
                    "the SSH settings could not be read", "Set `PermitRootLogin no`"))
    c += [unbuilt("hardening", "docker", 4, "accounts with root through Docker"), unbuilt("hardening", "unowned", 4, "running programs no package owns"),
          unbuilt("hardening", "startup", 3, "startup entries")]
    return c, []


def other_system(name: str) -> tuple[list[dict], list[tuple[int, str]]]:
    return [unbuilt(area, area, points, f"{title.lower()} on {name}") for area, title, points in AREAS if area != "exploited"], []


# ---------------------------------------------------------------- the score

def total(checks: list[dict], caps: list[tuple[int, str]]) -> dict:
    checkable = sum(c["points"] for c in checks if c["state"] != "unbuilt")
    confirmed = sum(c["got"] for c in checks)
    possible = confirmed + sum(c["points"] for c in checks if c["state"] == "unknown")
    cap = min([c[0] for c in caps], default=100)
    score = min(confirmed, cap)
    complete = checkable == 100
    areas = [{"area": a, "title": t, "points": p, "got": sum(c["got"] for c in checks if c["area"] == a),
              "checkable": sum(c["points"] for c in checks if c["area"] == a and c["state"] != "unbuilt")} for a, t, p in AREAS]
    actions = [{"gain": c["points"] - c["got"], "action": c["action"], "why": c["why"], "unchecked": c["state"] == "unknown"} for c in checks if c["action"]]
    capped_by = {"updates": ("current", "support"), "protection": ("antivirus",), "exploited": ("exploited",)}
    lifting = {k for lim, why in caps for k in (capped_by["protection"] if lim == CAP_NO_ANTIVIRUS else capped_by["updates"] if lim == CAP_UPDATES else capped_by["exploited"])}
    keys = [c["key"] for c in checks if c["action"]]
    order = sorted(range(len(actions)), key=lambda i: (keys[i] not in lifting, actions[i]["unchecked"], -actions[i]["gain"]))
    return {"score": score, "confirmed": confirmed, "upTo": min(possible, cap), "checkable": checkable, "complete": complete,
            "label": next(w for floor, w in LABELS if score >= floor) if complete else "", "caps": [{"limit": a, "why": b} for a, b in sorted(caps)],
            "areas": areas, "checks": checks, "actions": [actions[i] for i in order]}


def render(r: dict) -> str:
    if r["complete"]:
        head = f"LATTICE SCORE  {r['score']} of 100: {r['label']}"
    else:
        head = f"PARTIAL SCORE  {r['score']} of {r['checkable']} checkable points (the full model has 100; {100 - r['checkable']} are not built for this system). No good or bad label."
    L = [head]
    if r["upTo"] > r["score"]:
        L.append(f"  up to {r['upTo']} if what could not be read passes")
    for c in r["caps"]:
        L.append(f"  held at {c['limit']} or less: {c['why']}")
    L += ["", f"  {'AREA':<24}{'POINTS':<10}NOTE"]
    for a in r["areas"]:
        L.append(f"  {a['title']:<24}{str(a['got']) + '/' + str(a['checkable']):<10}" + ("" if a["checkable"] == a["points"] else f"{a['points'] - a['checkable']} not built"))
    marks = {"pass": "ok", "fail": "LOST", "unknown": "NOT READ"}
    L += ["", "  CHECKS"]
    L += [f"  [{marks[c['state']]}] {c['got']}/{c['points']}  {c['why']}" for c in r["checks"] if c["state"] != "unbuilt"]
    skipped = [c["why"].split(": not built")[0] for c in r["checks"] if c["state"] == "unbuilt"]
    if skipped:
        L.append("  not built for this system yet: " + "; ".join(skipped))
    L += ["", "WHAT TO DO, in order"]
    L += [f"  {i}. (+{a['gain']}{', once confirmed' if a['unchecked'] else ''}) {a['action']}\n       because: {a['why']}" for i, a in enumerate(r["actions"], 1)] or ["  nothing among the checks made"]
    L += ["", NOT_PROOF]
    return "\n".join(L)
