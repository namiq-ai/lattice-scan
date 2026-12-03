# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Is this Windows build behind, and is its release still supported? Judged on the PC from a table shipped with this version; nothing is asked or sent.

The table holds, per build, the monthly security update Microsoft's release-health pages listed when it was taken. It only ever shows that a PC is BEHIND: a build
older than a published update stays older for ever. A build that is not older is never called up to date, because newer updates may exist than the table knows.
Sources: learn.microsoft.com/windows/release-health (release-information, windows11-release-information, windows-server-release-info)."""
from __future__ import annotations

import datetime as dt

TABLE_DATE = "2026-12-02"   # when the figures below were read; a release of this tool refreshes them
STALE_AFTER = 45            # days: a month's update has certainly come out since
# (server, build) -> (update revision, release date of that security update)
LATEST = {
    (False, 14393): (9688, "2026-11-10"), (False, 17763): (9487, "2026-11-10"), (False, 19044): (7846, "2026-11-10"), (False, 19045): (7846, "2026-11-10"),
    (False, 22621): (6060, "2025-10-14"), (False, 22631): (7711, "2026-11-10"), (False, 26100): (9974, "2026-11-10"), (False, 26200): (9974, "2026-11-10"),
    (False, 26300): (9974, "2026-11-10"), (False, 28000): (3501, "2026-11-10"),
    (True, 14393): (9688, "2026-11-10"), (True, 17763): (9487, "2026-11-10"), (True, 20348): (5870, "2026-11-10"), (True, 26100): (33822, "2026-11-10"),
}
HOTPATCHED = {(True, 20348), (True, 26100), (False, 26100), (False, 26200)}   # a hot-patched system reports a lower revision than it is fixed to
HOME_PRO = ("core", "professional")                 # EditionID prefixes: Home, Pro and their variants
ENTERPRISE = ("enterprise", "education", "serverrdsh", "iotenterprise")
LTSC = ("enterprises", "iotenterprises")            # EnterpriseS and IoTEnterpriseS (and their N forms)
# client build -> (end of updates for Home and Pro, for Enterprise and Education)
CLIENT_END = {26100: ("2026-10-13", "2027-10-12"), 26200: ("2027-10-12", "2028-10-10"), 28000: ("2028-03-14", "2029-03-13")}
SERVER_END = {14393: "2027-01-12", 17763: "2029-01-09", 20348: "2031-10-14", 26100: "2034-11-14"}
CHECK = "Run Windows Update (Settings > Windows Update, or Update & Security on Windows 10)."


def _support(server: bool, build: int, edition: str, today: str) -> tuple[str, bool]:
    """(what to say about the release's support, whether it needs attention); ("", False) where this table does not know."""
    e = edition.lower().replace("eval", "")      # EnterpriseSEval is the long-term edition on trial
    if e.endswith("n") and not e.endswith("ion"):   # the N editions; "Education" and "ProfessionalEducation" end in n by themselves
        e = e[:-1]
    if e == "iotenterprisesk":
        return ("", False)   # a subscription variant whose dates this table does not hold
    ltsc = e in LTSC

    def until(day: str) -> tuple[str, bool]:
        return (f"support for this Windows release ended on {day}", True) if today > day else (f"this Windows release is supported until {day}", False)
    if server:
        return until(SERVER_END[build]) if build in SERVER_END else ("", False)
    if build == 19045:
        return ("standard support for Windows 10 ended on 2025-10-14: later fixes reach only PCs enrolled in Extended Security Updates (ESU)", True)
    if build in (22621, 22631) and not ltsc:
        return ("this Windows 11 release no longer receives updates: move to a newer release", True)
    if build == 26100 and ltsc:
        return until("2034-10-10" if e.startswith("iot") else "2029-10-09")
    if build in CLIENT_END and e and not ltsc:
        home, ent = CLIENT_END[build]
        if e.startswith(HOME_PRO):
            return until(home)
        if e.startswith(ENTERPRISE):
            return until(ent)
    return ("", False)


def status(osr: dict, today: str) -> dict:
    """{'behind': True | False | None, 'attention': bool, 'lines': [...]} for the Windows inventory's osInfo."""
    parts = str(osr.get("version", "")).split(".")
    if len(parts) != 4 or not (parts[2].isdigit() and parts[3].isdigit()):
        return {"behind": None, "attention": False, "support": None, "lines": ["The Windows build could not be read, so nothing is said about updates."]}
    server, build, ubr = bool(osr.get("server")), int(parts[2]), int(parts[3])
    lines: list[str] = []
    behind = None
    known = LATEST.get((server, build))
    if known:
        latest, day = known
        behind = ubr < latest
        if behind:
            lines.append(f"THIS PC IS BEHIND ON UPDATES: build {build}.{ubr} is older than {build}.{latest}, the security update of {day}. {CHECK}"
                         + (" (A hot-patched system can report a lower number.)" if (server, build) in HOTPATCHED else ""))
        else:
            lines.append(f"Build {build}.{ubr} is not older than the newest security update this version of lattice-scan knows ({build}.{latest}, {day}). "
                         "That does not show it is up to date: check Windows Update.")
    else:
        lines.append(f"This version of lattice-scan has no update data for Windows build {build}: check Windows Update.")
    said, bad = _support(server, build, str(osr.get("edition", "")), today)
    if said:
        lines.append(said[0].upper() + said[1:] + ".")
    try:
        age = (dt.date.fromisoformat(today) - dt.date.fromisoformat(TABLE_DATE)).days
    except ValueError:
        age = 0
    if age > STALE_AFTER:
        lines.append(f"The update table in this version is {age} days old: upgrade lattice-scan to judge newer updates.")
    stale = age > STALE_AFTER
    if stale and behind is False:
        behind = None        # an old table cannot show that a build is not behind
    if build == 19045 and not server:   # standard support is over: a build shown not behind has had extended updates; otherwise enrollment is not established
        support = "ok" if behind is False else None
    else:
        support = None if not said else "ended" if bad else "ok"
    return {"behind": behind, "attention": bool(behind) or bad, "lines": lines, "support": support}


def last_installed(reg, hive: str) -> str:
    """The day the newest installed cumulative update was put in, from Windows' own servicing records; "" when they cannot be read."""
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"
    newest = 0
    try:
        names = [n for n in reg.subkeys(hive, base) if n.startswith("Package_for_RollupFix~")]
    except OSError:
        return ""
    for n in names:
        path = base + "\\" + n
        high, low = reg.value(hive, path, "InstallTimeHigh"), reg.value(hive, path, "InstallTimeLow")
        if reg.value(hive, path, "CurrentState") == 112 and isinstance(high, int) and isinstance(low, int):   # 112: installed
            newest = max(newest, (high & 0xFFFFFFFF) << 32 | (low & 0xFFFFFFFF))
    if not newest:
        return ""
    try:
        return (dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=newest // 10)).date().isoformat()
    except OverflowError:
        return ""
