# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""One score out of 100 for how this machine stands, from the scan and posture readings, with the actions that raise it. Computed here; nothing is sent.

Rules that keep it honest:
- a check that could not be read on this machine ('unknown') earns nothing, and what it could add is shown separately;
- a check this version has not built for this system ('unbuilt') is left out of the checkable points, and then no good or bad label is given;
- some findings cap the score whatever else passes;
- the score is not proof that a machine cannot be attacked, and is never worded so."""
from __future__ import annotations

from . import hardening, posture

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
    return {"area": area, "key": key, "points": points, "state": state, "got": got, "pending": points - got if state == "unknown" else 0, "why": why,
            "action": action if state in ("fail", "unknown") else ""}


def review(area: str, key: str, points: int, what: str, items: list[str] | None, kept: set[str] | None) -> dict:
    """A list a person judges: earned while nothing in it is unaccepted."""
    value, open_ = hardening.reviewed(items, kept)
    listed = ", ".join(i.split(" [")[0] for i in open_[:4]) + (" ..." if len(open_) > 4 else "")
    return judged(area, key, points, value, f"{what}: nothing that you have not accepted", f"{what}: new since you accepted: {listed}",
                  f"{what}: " + ("not read" if items is None else f"{len(open_)} not yet reviewed: {listed}"),
                  f"Look at each in `posture`; remove what you do not need, then run `score --accept {key}`" if items is not None else f"Look at why {what} could not be read")


def unbuilt(area: str, key: str, points: int, what: str) -> dict:
    return check(area, key, points, "unbuilt", f"{what}: not built for this system yet")


def judged(area: str, key: str, points: int, value: bool | None, good: str, bad: str, unread: str, action: str) -> dict:
    """value True passes, False fails, None was not read."""
    return check(area, key, points, "pass" if value else "unknown" if value is None else "fail", good if value else unread if value is None else bad, action)


# ---------------------------------------------------------------- known exploited flaws (all systems)

def exploited(findings: list[dict] | None, not_compared: int = 0, unread: int = 0, stale: str = "") -> tuple[list[dict], list[tuple[int, str]]]:
    """findings: open candidates, each {'cve', 'verdict', 'overdue'}; None when the scan did not finish. Entries that could not be compared hold points back;
    matches that were not read, or saved or old data, mean nothing is earned: neither shows the machine is clear of them."""
    if findings is None:
        return [check("exploited", "exploited", 25, "unknown", "the scan did not finish", "Run the scan again with a connection")], []
    hit = [f for f in findings if f["verdict"] == "in-range"]
    unsure = [f for f in findings if f["verdict"] == "undetermined"]
    lost = min(25, PER_AFFECTED * len(hit) + PER_UNDETERMINED * len(unsure))
    held = 25 - lost if unread or stale else min(25 - lost, PER_UNDETERMINED * not_compared)
    old = sum(1 for f in hit if f.get("recorded"))
    said = f"{len(hit)} affected" + (f" ({old} as recorded earlier, not rechecked in this run)" if old else "") + f" and {len(unsure)} undetermined among the open findings and the recent known-exploited list"
    said += f"; {not_compared} entries could not be compared" if not_compared else ""
    said += f"; {unread} possible matches were not read" if unread else ""
    said += f"; {stale}" if stale else ""
    acts = []
    if hit:
        acts.append("Update the affected software (" + ", ".join(f["cve"] for f in hit[:4]) + (" ..." if len(hit) > 4 else "") + ")")
    if unsure:
        acts.append("check the undetermined ones against the vendor's advisory and record the result with `resolve` (" + ", ".join(f["cve"] for f in unsure[:4]) + (" ..." if len(unsure) > 4 else "") + ")")
    if unread:
        acts.append("read every match (`recent --max-read 200`, which needs a key above 20)")
    if stale:
        acts.append("run the scan again with a connection")
    if not_compared and not unread and not stale:
        acts.append("read the advisories of the entries listed as NOT CHECKED")
    caps = [(CAP_OVERDUE, "an affected version is past CISA's patch date")] if any(f.get("overdue") for f in hit) else []
    c = check("exploited", "exploited", 25, "fail" if lost else "unknown" if held else "pass", said, "; then ".join(acts), got=25 - lost - held)
    c["pending"] = held
    return [c], caps


# ---------------------------------------------------------------- Windows

def windows(post: dict, accepted: dict | None = None) -> tuple[list[dict], list[tuple[int, str]]]:
    c: list[dict] = []
    caps: list[tuple[int, str]] = []
    up = post.get("updateStatus") or {}
    behind, support = up.get("behind"), up.get("support")
    if support == "ended" and behind is False:
        behind = None      # nothing newer exists for a release that gets no updates: that is not "current"
    c.append(judged("updates", "support", 10, {"ok": True, "ended": False}.get(support), "the Windows release is supported (or receives extended updates)",
                    "the Windows release is no longer supported", "support or ESU enrollment could not be established", "Move to a supported release, or enroll in Extended Security Updates"))
    c.append(judged("updates", "current", 15, None if behind is None else not behind, "the build is not older than the newest update this version knows",
                    "the build is behind on updates", "the build could not be compared", "Run Windows Update until nothing is left"))
    pending = post.get("restartPending")
    c.append(judged("updates", "restart", 5, False if pending else True if pending is False and post.get("restartRead", True) else None, "no sign of a pending restart",
                    "a restart is pending", "whether a restart is pending could not be read", "Restart the PC"))
    if behind or support == "ended":
        caps.append((CAP_UPDATES, "behind on updates or on an unsupported release"))
    products = post.get("antivirus")
    active = None if products is None else [p for p in products if p["state"] == "on"]
    if active == [] and any(p["state"] == "unknown" for p in products):
        active = None   # a state this tool cannot decode is not "off"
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
    kept = accepted or {}
    c.append(review("exposure", "listeners", 2, "programs outside Windows listening", post.get("strangers"), kept.get("listeners")))
    smb = post.get("smb1")
    c.append(judged("hardening", "smb1", 4, None if smb is None else smb == 0, "SMB 1 is set off", "SMB 1 is on", "no SMB 1 setting was found",
                    "Check Windows Features and turn off 'SMB 1.0/CIFS File Sharing Support'"))
    c.append(judged("hardening", "uac", 4, post.get("uac"), "User Account Control is on", "User Account Control is off", "User Account Control could not be read", "Turn User Account Control on"))
    admin = post.get("administrator")
    c.append(judged("hardening", "admin", 4, None if admin is None else not admin, "this account is not an administrator", "this account is an administrator",
                    "whether this account is an administrator was not read", "Use a standard account day to day"))
    c.append(review("hardening", "startup", 3, "startup entries (scheduled tasks are not read)", post.get("startup"), kept.get("startup")))
    return c, caps


def risky_ports(post: dict, read: bool) -> dict:
    wide = {p["port"] for p in post.get("ports") or [] if p.get("bind") == "all interfaces" and str(p.get("proto", "")).startswith("tcp")}
    wide |= {p["port"] for p in post.get("published") or [] if not p.get("loopbackOnly") and p.get("proto") == "tcp"}
    risky = sorted(wide & set(posture.SENSITIVE_PORTS))
    docker_unread = any("published by containers" in str(u) for u in post.get("unreadable") or [])
    docker_unread = docker_unread or any(str(e).startswith("published") for e in post.get("errors") or [])
    value = False if risky else None if not read or docker_unread else True
    return judged("exposure", "ports", 2, value, "no sensitive service port listens on all interfaces",
                  "listening on all interfaces: " + ", ".join(f"tcp/{p} ({posture.SENSITIVE_PORTS[p]})" for p in risky[:6]),
                  "listening ports, or the ports containers publish, could not be read", "Turn the service off, bind it to this machine, or block the port in the firewall")


# ---------------------------------------------------------------- Linux

def linux_firewall(fw: dict) -> bool | None:
    """True: a firewall that filters incoming connections is on. False: every manager found is off, or lets everything in. None: not established."""
    seen: list[bool | None] = []
    for m in fw.get("managers", []):
        on = m.get("enabled")
        if on is False:
            seen.append(False)
        elif on and m.get("name") == "ufw":
            policy = m.get("defaultIncoming")
            seen.append(True if policy in ("deny", "reject") else False if policy == "allow" else None)
        elif on and m.get("name") == "firewalld":
            seen.append(True)
        else:
            seen.append(None)   # an active nftables service can hold an empty rule set
    if True in seen:
        return True
    if (fw.get("iptables") or {}).get("rules") or (fw.get("nftables") or {}).get("ruleset"):
        return None   # rules are loaded outside the managers: what they let in was not judged
    return False if seen and all(v is False for v in seen) else None


def linux(post: dict, restart: bool | None, restart_built: bool = True, accepted: dict | None = None) -> tuple[list[dict], list[tuple[int, str]]]:
    u = post.get("updates")
    caps: list[tuple[int, str]] = []
    rel = (u or {}).get("release") or {}
    c = [judged("updates", "support", 10, rel.get("supported"), f"the release is supported ({rel.get('note', '')})", f"the release is no longer supported ({rel.get('note', '')})",
                "release support was not established" + (f": {rel['note']}" if rel.get("note") else ""), "Move to a supported release, or confirm its extended support")]
    p = (u or {}).get("pending")
    if u is not None and u.get("manager") != "apt":
        c.append(unbuilt("updates", "current", 15, "pending security updates without apt"))
    else:
        n = (p or {}).get("security")
        c.append(judged("updates", "current", 15, None if n is None else n == 0, "no security update is waiting", f"{n} security update(s) are waiting",
                        "pending security updates were not established" + (f": {p['why']}" if p and p.get("why") else ""), "Refresh the package lists and install the security updates"))
        if n:
            caps.append((CAP_UPDATES, "behind on updates or on an unsupported release"))
    if rel.get("supported") is False and not caps:
        caps.append((CAP_UPDATES, "behind on updates or on an unsupported release"))
    c.append(judged("updates", "restart", 5, None if restart is None else not restart, "no restart is pending", "a restart is pending",
                    "whether a restart is pending could not be established", "Restart the machine") if restart_built else unbuilt("updates", "restart", 5, "pending restart"))
    if u is not None and u.get("manager") != "apt":
        c.append(unbuilt("protection", "autoupdates", 10, "automatic security updates without apt"))
    else:
        c.append(judged("protection", "autoupdates", 10, (u or {}).get("automatic"), "security updates install by themselves", "security updates do not install by themselves",
                        "whether security updates install by themselves was not established", "Turn on unattended upgrades (`sudo dpkg-reconfigure unattended-upgrades`)"))
    note = (u or {}).get("accessControlNote", "")
    c.append(judged("protection", "mac", 5, (u or {}).get("accessControl"), note, note, "AppArmor or SELinux could not be read", "Turn on AppArmor or set SELinux to enforcing"))
    c.append(judged("exposure", "firewall", 7, linux_firewall(post.get("firewall") or {}), "a host firewall that filters incoming connections is on",
                    "the host firewall is off, or lets every incoming connection in", "no firewall rules could be established (they need root)",
                    "Turn on a host firewall that denies incoming by default (for example `sudo ufw enable`, after allowing what you need)"))
    ssh = post.get("ssh") or {}
    settings = ssh.get("settings") or {}
    read = None if ssh.get("error") or "installed" not in ssh else True
    explicit = {str(k).lower() for k in ssh.get("setExplicitly") or []}

    def allows(key: str) -> bool | None:
        """Does SSH allow this? True when a file that was read says yes (or the default does and every file was read); None when something unread could say otherwise."""
        if not read:
            return None
        if not ssh["installed"]:
            return False
        yes = settings.get(key, "").lower() == "yes"
        if yes and (key in explicit or not ssh.get("unread")):
            return True
        return None if ssh.get("unread") or key in (ssh.get("loosened") or []) else False
    password, root = allows("passwordauthentication"), allows("permitrootlogin")
    c.append(judged("exposure", "remote", 4, None if password is None else not password, "SSH is absent or does not accept passwords", "SSH accepts password logins",
                    "the SSH settings could not all be read, or a Match block allows passwords", "Set `PasswordAuthentication no` once key login works"))
    ports_read = bool(post.get("ports")) and not any(str(e).startswith("ports") for e in post.get("errors") or [])
    c.append(risky_ports(post, ports_read))
    wide = [p for p in post.get("ports") or [] if p.get("bind") == "all interfaces" and not (p.get("proto") == "udp" and p.get("port", 0) >= 32768)]
    strays = sorted({f"{p.get('process', '?')} {p.get('proto')}/{p['port']}" for p in wide if p.get("exe") and not p.get("package") and not p.get("where")})
    hidden = any(not p.get("exe") for p in wide)
    owners = post.get("packageManager") not in (None, "", "none found")
    value = False if strays and owners else None if hidden or not owners or not ports_read else True
    c.append(judged("exposure", "listeners", 2, value, "every listener on all interfaces belongs to a package or container", "no package owns: " + ", ".join(strays[:5]),
                    "the program behind some listeners could not be read as this user", "Find out what each program is; stop it if it is not needed"))
    c.append(judged("hardening", "rootlogin", 4, None if root is None else not root, "root cannot log in over SSH with a password", "SSH lets root log in with a password",
                    "the SSH settings could not all be read, or a Match block allows it", "Set `PermitRootLogin no`"))
    hard = post.get("hardening") or {}
    access = hard.get("dockerAccess")
    c.append(judged("hardening", "docker", 4, None if access is None else not access, "this account cannot act as root through Docker or LXD", "this account can act as root through Docker or LXD",
                    "group membership was not judged (running as root, or not read)", "Remove the account from the docker and lxd groups if it does not need them"))
    unowned = hard.get("unowned")
    value = False if unowned else None if unowned is None or hard.get("processesUnread") else True
    c.append(judged("hardening", "unowned", 4, value, "every running program belongs to a package", "no package owns: " + ", ".join((unowned or [])[:4]),
                    "not every running program could be read as this user", "Find out what each is (see `posture --deep`)"))
    c.append(review("hardening", "startup", 3, "things set to start by themselves", hard.get("startup"), (accepted or {}).get("startup")))
    return c, caps


# ---------------------------------------------------------------- macOS

def macos(post: dict, accepted: dict | None = None) -> tuple[list[dict], list[tuple[int, str]]]:
    up = post.get("updateStatus") or {}
    behind, support = up.get("behind"), up.get("support")
    if support is False and behind is False:
        behind = None      # nothing newer exists for a release that gets no updates: that is not "current"
    c = [judged("updates", "support", 10, support, "this macOS version still gets security releases", "this macOS version no longer gets security releases",
                "whether this macOS version still gets security releases was not established", "Move to a newer macOS"),
         judged("updates", "current", 15, None if behind is None else not behind, "macOS is not older than the newest security release this version knows", "macOS is behind on updates",
                "the macOS release could not be compared", "Install the update in Software Update"),
         unbuilt("updates", "restart", 5, "pending restart")]
    caps = [(CAP_UPDATES, "behind on updates or on an unsupported release")] if behind or support is False else []
    c.append(judged("protection", "gatekeeper", 7, post.get("gatekeeper"), "Gatekeeper is on", "Gatekeeper is off", "Gatekeeper could not be read", "Turn Gatekeeper on in Privacy & Security"))
    c.append(judged("protection", "sip", 8, post.get("sip"), "System Integrity Protection is on", "System Integrity Protection is off", "System Integrity Protection could not be read",
                    "Turn it on from macOS Recovery with `csrutil enable`"))
    on = [m.get("enabled") for m in (post.get("firewall") or {}).get("managers", [])]
    c.append(judged("exposure", "firewall", 7, on[0] if on else None, "the application firewall is on", "the application firewall is off", "the firewall state could not be read", "Turn the firewall on"))
    read = bool(post.get("portsRead"))
    wide = {p["port"] for p in post.get("ports") or [] if p.get("bind") == "all interfaces"}
    remote = sorted({p["port"] for p in post.get("ports") or [] if p.get("bind") != "loopback only"} & {22, 5900})
    c.append(judged("exposure", "remote", 4, None if not read else not remote, "nothing listens for Remote Login or Screen Sharing", "Remote Login or Screen Sharing is on",
                    "listening ports could not be read", "Turn them off in General > Sharing if you do not use them"))
    c.append(risky_ports(post, read))
    c.append(unbuilt("exposure", "listeners", 2, "unfamiliar listening programs"))
    c.append(judged("hardening", "filevault", 4, post.get("filevault"), "FileVault is on", "FileVault is off", "FileVault could not be read", "Turn FileVault on"))
    login, admin = post.get("autoLogin"), post.get("administrator")
    c.append(judged("hardening", "autologin", 4, None if login is None else not login, "automatic login is off", "automatic login is on", "automatic login could not be read", "Turn automatic login off"))
    c.append(judged("hardening", "admin", 4, None if admin is None else not admin, "this account is not an administrator", "this account is an administrator",
                    "whether this account is an administrator was not read", "Use a standard account day to day"))
    c.append(review("hardening", "startup", 3, "launch agents and daemons (login items are not read)", post.get("startup"), (accepted or {}).get("startup")))
    return c, caps


def other_system(name: str) -> tuple[list[dict], list[tuple[int, str]]]:
    return [unbuilt(area, area, points, f"{title.lower()} on {name}") for area, title, points in AREAS if area != "exploited"], []


# ---------------------------------------------------------------- the score

def total(checks: list[dict], caps: list[tuple[int, str]]) -> dict:
    checkable = sum(c["points"] for c in checks if c["state"] != "unbuilt")
    confirmed = sum(c["got"] for c in checks)
    possible = confirmed + sum(c["pending"] for c in checks)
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
    word = lambda n: next(w for floor, w in LABELS if n >= floor)   # noqa: E731
    top = min(possible, cap)
    return {"score": score, "confirmed": confirmed, "upTo": top, "checkable": checkable, "complete": complete,
            "label": word(score) if complete and word(score) == word(top) else "", "caps": [{"limit": a, "why": b} for a, b in sorted(caps)],
            "areas": areas, "checks": checks, "actions": [actions[i] for i in order]}


def signals(system: str, post: dict | None) -> tuple[list[dict] | None, list[str]]:
    """(signals a person should look at that no check counts in points, what was not read for them). None: nothing of this kind is built for the system."""
    if not system.startswith("linux"):
        return None, []
    post = post or {}
    found = [{"code": o["code"], "text": o["text"], "next": o.get("next", "")} for o in post.get("observations") or [] if o.get("code") in ("ssh.empty-passwords", "secret.local")]
    missed: list[str] = []
    hard = post.get("hardening")
    if not hard or "signals" not in hard:
        missed.append("running programs and persistence points")
    else:
        found = list(hard["signals"]) + found
        missed += hard.get("signalsNotRead") or []
    if "ssh" not in post or post["ssh"].get("unread") or post["ssh"].get("error"):
        missed.append("some SSH settings")
    if "localSecrets" not in post:
        missed.append("secret-looking values in command lines and shell history")
    else:
        missed.append("secret-looking values in command lines and history files this account cannot open, or past the first 4 MB of a history file")
    return found, missed


def with_review(result: dict, found: list[dict] | None, missed: list[str]) -> dict:
    """The signals travel with the score. They change no points; a score with something to look at is given no good or bad label."""
    return {**result, "label": "" if found else result["label"], "review": found, "reviewNotRead": missed}


def render(r: dict) -> str:
    if r["complete"]:
        why = "there are signals to review below" if r.get("review") else "what could not be read would change it"
        head = f"LATTICE SCORE  {r['score']} of 100" + (f": {r['label']}" if r["label"] else f". No label: {why}.")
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
    L += [f"  [{'PARTLY' if c['state'] == 'unknown' and c['got'] else marks[c['state']]}] {c['got']}/{c['points']}  {c['why']}" for c in r["checks"] if c["state"] != "unbuilt"]
    skipped = [c["why"].split(": not built")[0] for c in r["checks"] if c["state"] == "unbuilt"]
    if skipped:
        L.append("  not built for this system yet: " + "; ".join(skipped))
    if r.get("review") is not None:
        L += ["", "SIGNALS TO REVIEW  (not counted in points; each can be harmless)"]
        for s in r["review"]:
            L.append(f"  - {s['text']}")
            if s.get("next"):
                L.append(f"      next: {s['next']}")
        if not r["review"]:
            L.append("  none seen in what was read")
        if r.get("reviewNotRead"):
            L.append("  not read for this list: " + "; ".join(r["reviewNotRead"]))
    L += ["", "WHAT TO DO, in order"]
    L += [f"  {i}. (+{a['gain']}{', once confirmed' if a['unchecked'] else ''}) {a['action']}\n       because: {a['why']}" for i, a in enumerate(r["actions"], 1)] or ["  nothing among the checks made"]
    L += ["", NOT_PROOF]
    return "\n".join(L)
