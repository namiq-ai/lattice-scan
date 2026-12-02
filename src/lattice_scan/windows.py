# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Reading a Windows PC, from the registry only. Nothing here runs a program, writes anything or reads a user's files. The sources are the Windows version key,
the installed-programs (Uninstall) keys, Microsoft Defender's own version values and the Click-to-Run Office version.

Judging: NVD lists fixes for Windows as build numbers per release (microsoft/windows_11_24h2, before 10.0.26100.7781). A release NVD names no range for is
'undetermined', never 'outside': it may be unaffected, or out of support."""
from __future__ import annotations

import ntpath
import re

HKLM, HKCU = "HKLM", "HKCU"
VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
UNINSTALL = ((HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"), (HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
             (HKCU, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
OFFICE_KEY = r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration"
DEFENDER_KEY = r"SOFTWARE\Microsoft\Windows Defender"
REBOOT_KEYS = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
               r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
CLIENT = {14393: "1607", 17763: "1809", 19044: "21h2", 19045: "22h2", 22000: "11_21h2", 22621: "11_22h2", 22631: "11_23h2", 26100: "11_24h2", 26200: "11_25h2",
          28000: "11_26h1", 26300: "11_26h2"}
SERVER = {14393: "2016", 17763: "2019", 20348: "2022", 25398: "2022_23h2", 26100: "2025"}
# installed program name -> the names it is matched by. The key is what the program calls itself in the registry.
APPS = (
    ("google chrome", r"^google chrome\b"), ("microsoft edge", r"^microsoft edge(?! webview| update)\b"), ("mozilla firefox esr", r"^mozilla firefox.*\besr\b"),
    ("mozilla firefox", r"^mozilla firefox\b"), ("winrar", r"^winrar\b"), ("7-zip", r"^7-zip\b"), ("notepad++", r"^notepad\+\+"),
    ("adobe acrobat reader", r"^adobe (acrobat )?reader\b|^adobe acrobat reader\b"), ("adobe acrobat", r"^adobe acrobat\b"),
)
NOT_READ = "programs from the Microsoft Store, portable programs, programs installed only for other users, and drivers or firmware"


class Registry:
    """The real registry, 64-bit view. Tests pass an object with the same three methods."""

    def __init__(self):
        import winreg
        self.w = winreg
        self.hives = {HKLM: winreg.HKEY_LOCAL_MACHINE, HKCU: winreg.HKEY_CURRENT_USER}

    def _open(self, hive: str, path: str):
        return self.w.OpenKey(self.hives[hive], path, 0, self.w.KEY_READ | self.w.KEY_WOW64_64KEY)

    def exists(self, hive: str, path: str) -> bool | None:
        """True, False, or None when it may exist but this user cannot open it."""
        try:
            with self._open(hive, path):
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return None

    def value(self, hive: str, path: str, name: str):
        try:
            with self._open(hive, path) as k:
                return self.w.QueryValueEx(k, name)[0]
        except OSError:
            return None

    def subkeys(self, hive: str, path: str) -> list[str]:
        out: list[str] = []
        try:
            with self._open(hive, path) as k:
                for i in range(self.w.QueryInfoKey(k)[0]):
                    out.append(self.w.EnumKey(k, i))
        except OSError:
            pass
        return out


def text(v) -> str:
    """A registry value as plain text: control characters removed, bounded."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", str(v if v is not None else "")).strip()[:200]


def read_os(reg) -> dict:
    """{'family','version' (10.0.build.ubr),'release' (NVD's product name),'label','server'}; {} when the build cannot be read."""
    build = text(reg.value(HKLM, VERSION_KEY, "CurrentBuildNumber"))
    ubr = reg.value(HKLM, VERSION_KEY, "UBR")
    if not build.isdigit() or not isinstance(ubr, int):
        return {}
    server = text(reg.value(HKLM, VERSION_KEY, "InstallationType")).lower().startswith("server")
    short = (SERVER if server else CLIENT).get(int(build), "")
    release = "" if not short else f"windows_server_{short}" if server else f"windows_{short}" if short.startswith("11_") else f"windows_10_{short}"
    name = text(reg.value(HKLM, VERSION_KEY, "ProductName")) or "Windows"
    if not server and int(build) >= 22000:   # the registry still calls Windows 11 "Windows 10"
        name = name.replace("Windows 10", "Windows 11")
    shown = text(reg.value(HKLM, VERSION_KEY, "DisplayVersion")) or text(reg.value(HKLM, VERSION_KEY, "ReleaseId"))
    version = f"10.0.{build}.{ubr}"
    return {"family": "windows", "version": version, "release": release, "server": server, "label": " ".join(x for x in (name, shown) if x)}


def app_name(display: str) -> str:
    low = display.lower()
    for name, rx in APPS:
        if re.search(rx, low):
            return name
    low = re.sub(r"\([^)]*\)", " ", low)
    low = re.sub(r"\b(version )?v?\d+(\.\d+)+\S*", " ", low)
    return " ".join(low.split()).strip(" -")


def newer(a: str, b: str) -> bool:
    key = lambda v: tuple(int(x) for x in re.findall(r"\d+", v)[:6])   # noqa: E731
    return key(a) > key(b)


def read_apps(reg) -> tuple[dict[str, str], int]:
    """({name: version}, programs with a name and no version). Where two copies share a name the OLDEST version is kept: that copy can still be run."""
    out: dict[str, str] = {}
    unread = 0
    for hive, base in UNINSTALL:
        for sub in reg.subkeys(hive, base):
            path = base + "\\" + sub
            display = text(reg.value(hive, path, "DisplayName"))
            if not display or reg.value(hive, path, "SystemComponent") == 1 or reg.value(hive, path, "ParentKeyName"):
                continue   # updates and hidden parts of other programs
            name, version = app_name(display), text(reg.value(hive, path, "DisplayVersion"))
            if not name:
                continue
            if not version:
                unread += 1
                continue
            if name not in out or newer(out[name], version):
                out[name] = version
    return out, unread


def read_defender(reg) -> dict:
    """{'engine': ..., 'platform': ...}, only what can be read."""
    out: dict = {}
    engine = text(reg.value(HKLM, DEFENDER_KEY + r"\Signature Updates", "EngineVersion"))
    if re.fullmatch(r"\d+(\.\d+){3}", engine):
        out["engine"] = engine
    where = text(reg.value(HKLM, DEFENDER_KEY, "InstallLocation"))
    m = re.fullmatch(r"(\d+(\.\d+){3})(-\d+)?", ntpath.basename(where.rstrip("\\")))
    if m:
        out["platform"] = m.group(1)
    return out


def read_office(reg) -> str:
    v = text(reg.value(HKLM, OFFICE_KEY, "VersionToReport"))
    return v if re.fullmatch(r"\d+(\.\d+){3}", v) else ""


def reboot_pending(reg) -> bool:
    return any(reg.exists(HKLM, k) is True for k in REBOOT_KEYS)


def collect(reg=None, progress=lambda s: None) -> dict:
    """The inventory of this PC in the shape the matcher already reads (see cli.inventory); {} when the Windows build cannot be read."""
    reg = reg or Registry()
    osr = read_os(reg)
    if not osr:
        return {}
    apps, unread = read_apps(reg)
    defender, office = read_defender(reg), read_office(reg)
    if office:
        apps.setdefault("microsoft office", office)
    if "engine" in defender or "platform" in defender:
        apps.setdefault("microsoft defender", defender.get("platform") or defender["engine"])
    progress(f"[host] {osr['label']} build {osr['version']}, {len(apps)} programs read" + (f" ({unread} without a version)" if unread else "")
             + (", a restart is pending" if reboot_pending(reg) else ""))
    return {"kernel": "", "os": f"{osr['label']} build {osr['version']}", "family": "windows", "osInfo": osr, "manager": "windows", "host": {}, "packages": apps,
            "snaps": {}, "images": [], "imageDetails": {}, "node": "", "restartRequired": reboot_pending(reg), "appsUnread": unread, "defender": defender}


# ---------------------------------------------------------------- what a CVE is about on this PC

OS_PRODUCT = re.compile(r"windows(_server)?(_\w+)?")
SERVER_PRODUCTS = re.compile(r"exchange|sharepoint|sql server|configuration manager|update service|active directory")


def _is_os_name(product: str) -> bool:
    return bool(OS_PRODUCT.fullmatch(product)) and "defender" not in product and "subsystem" not in product


def parts(entry: dict, inv: dict) -> list[dict]:
    """What on this PC a CVE is about: NVD's own product names where the answer carries ranges, CISA's vendor and product (the recent list) where it does not.
    Each part: {'label', 'version', 'ranges', 'kind'}. An empty list means nothing here is recognised, and the ordinary name rules go on."""
    o, pk, de = inv.get("osInfo") or {}, inv.get("packages") or {}, inv.get("defender") or {}
    ranges: dict[str, list[dict]] = {}
    for r in entry.get("ranges") or []:
        ranges.setdefault(str(r.get("product", "")).lower().replace("\\", ""), []).append(r)
    slugs = set(ranges) | {str(s).lower().replace("\\", "") for s in entry.get("affected") or []}
    vendor, product = str(entry.get("vendor", "")).lower(), str(entry.get("product", "")).lower()
    ms = vendor == "microsoft" and not SERVER_PRODUCTS.search(product)
    out: list[dict] = []

    def add(label: str, version: str, rs: list[dict], kind: str) -> None:
        out.append({"label": label, "version": version, "ranges": rs, "kind": kind})
    os_slugs = {s for s in slugs if s.startswith("microsoft/") and _is_os_name(s[10:])}
    cisa_os = ms and bool(re.search(r"windows|win32k|directx|internet explorer|^microsoft$", product)) and "defender" not in product
    if o and (os_slugs or (cisa_os and not slugs)):
        add(f"{o['label']} build {o['version']}", o["version"], ranges.get("microsoft/" + o["release"], []) if o.get("release") else [], "os")
    if "microsoft/malware_protection_engine" in slugs or (not slugs and ms and "defender" in product):
        if de.get("engine"):
            add(f"Microsoft Defender engine {de['engine']}", de["engine"], ranges.get("microsoft/malware_protection_engine", []), "app")
    if "microsoft/defender_antimalware_platform" in slugs and de.get("platform"):
        add(f"Microsoft Defender platform {de['platform']}", de["platform"], ranges.get("microsoft/defender_antimalware_platform", []), "app")
    office_slugs = [s for s in slugs if re.fullmatch(r"microsoft/(365_apps|office(_\d{4}|_long_term_servicing_channel)?|word|excel|outlook|powerpoint)", s)]
    if "microsoft office" in pk and (office_slugs or (not slugs and ms and re.search(r"office|word|excel|outlook|powerpoint", product))):
        add(f"Microsoft Office {pk['microsoft office']}", pk["microsoft office"], [r for s in office_slugs for r in ranges.get(s, [])], "office")
    chromium = "google/chrome" in slugs or (not slugs and vendor == "google" and "chrom" in product)
    if chromium and "google chrome" in pk:
        add(f"Google Chrome {pk['google chrome']}", pk["google chrome"], ranges.get("google/chrome", []), "app")
    if (chromium or "microsoft/edge_chromium" in slugs) and "microsoft edge" in pk:   # Edge has its own version numbers: Chrome's range says nothing about them
        add(f"Microsoft Edge {pk['microsoft edge']}", pk["microsoft edge"], ranges.get("microsoft/edge_chromium", []), "app")
    for name, nvd, cisa in (("mozilla firefox", ("mozilla/firefox",), "firefox"), ("mozilla firefox esr", ("mozilla/firefox_esr", "mozilla/firefox"), "firefox"),
                            ("winrar", ("rarlab/winrar",), "winrar"), ("7-zip", ("7-zip/7-zip",), "7-zip"),
                            ("notepad++", ("notepad-plus-plus/notepad++",), "notepad++"),
                            ("adobe acrobat reader", ("adobe/acrobat_reader_dc", "adobe/acrobat_reader"), "reader"), ("adobe acrobat", ("adobe/acrobat_dc", "adobe/acrobat"), "acrobat")):
        if name not in pk:
            continue
        mine = [s for s in nvd if s in slugs]
        if mine or (not slugs and cisa in product):
            if name.startswith("adobe") and re.fullmatch(r"\d+\.\d+\.3\d{4}", pk[name]):   # the classic (2020, 2024) track: its builds start with 3
                mine = [s for s in mine if s in ("adobe/acrobat", "adobe/acrobat_reader")]
            elif name.startswith("adobe"):
                mine = [s for s in mine if s.endswith("_dc")]
            add(f"{name} {pk[name]}", pk[name], [r for s in mine for r in ranges.get(s, [])], "app")
    return out


def numbers(v) -> tuple[int, ...] | None:
    s = str(v)
    return tuple(int(x) for x in s.split(".")) if re.fullmatch(r"\d+(\.\d+)*", s) else None


def inside(version: str, r: dict) -> bool | None:
    v = numbers(version)
    if v is None:
        return None
    seen = False
    for key, ok in (("start_including", lambda a, b: a >= b), ("start_excluding", lambda a, b: a > b), ("end_including", lambda a, b: a <= b), ("end_excluding", lambda a, b: a < b)):
        if r.get(key):
            b = numbers(r[key])
            if b is None:
                return None
            width = max(len(v), len(b))
            if not ok(v + (0,) * (width - len(v)), b + (0,) * (width - len(b))):
                return False
            seen = seen or key.startswith("end")
    return True if seen else None   # a range with no upper bound names no fix: not judged


def judge(part: dict) -> dict:
    if not part["ranges"]:
        why = {"os": "NVD lists no build range for this Windows release; it may be unaffected or out of support, and that is not shown as fixed",
               "office": "NVD gives no Office build range for this CVE; compare File > Account with Microsoft's advisory"}.get(part["kind"], "no version range names this program")
        return {"verdict": "undetermined", "why": f"{part['label']}: {why}"}
    res = [inside(part["version"], r) for r in part["ranges"]]
    shown = ", ".join(f"{r.get('product')} before {r.get('end_excluding') or r.get('end_including') or '?'}" for r in part["ranges"][:4])
    if any(res):
        note = " (a hot-patched system can report a lower build: check Windows Update)" if part["kind"] == "os" else ""
        return {"verdict": "in-range", "why": f"{part['label']} is inside {shown}{note}"}
    if any(x is None for x in res):
        return {"verdict": "undetermined", "why": f"{part['label']}: a range could not be compared ({shown})"}
    return {"verdict": "outside-range", "why": f"{part['label']} is outside {shown}"}


def check(entry: dict, inv: dict) -> dict:
    """One verdict for the entry: in-range if any part is, else undetermined if any is, else outside-range."""
    results = [judge(p) for p in parts(entry, inv)]
    if not results:
        return {"verdict": "undetermined", "why": "no version of what this CVE names was read here"}
    for want in ("in-range", "undetermined"):
        hits = [r for r in results if r["verdict"] == want]
        if hits:
            return {"verdict": want, "why": "; ".join(r["why"] for r in hits)}
    return {"verdict": "outside-range", "why": "; ".join(r["why"] for r in results)}
