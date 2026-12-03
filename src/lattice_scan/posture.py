# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""What a host exposes and what runs on it, beyond what is installed: listening ports, firewall, SSH settings, services, and (deep) processes that no package owns.

Read only. It changes, kills and installs nothing, and nothing it finds leaves the machine. It reports signals for a person to read; a signal is not a verdict, and
each one says why it can be harmless. Everything is read under `base` (default /) so that tests can use a fake tree; commands go through `run`, which tests replace.
Scope follows the effective user: as root it reads firewall rules and every process, as anyone else it reads what it may and lists what it could not.
"""
from __future__ import annotations
import glob, ipaddress, json, os, re, shutil, subprocess
from pathlib import Path

CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
CONTAINER_ID = re.compile(r"(?:docker[-/]|libpod[-/]|crio-|containerd[-/])([0-9a-f]{12,64})")
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")
SSH_DEFAULTS = {"port": "22", "permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "pubkeyauthentication": "yes", "permitemptypasswords": "no",
                "kbdinteractiveauthentication": "no", "x11forwarding": "no", "maxauthtries": "6", "usepam": "yes"}
SSH_KEYS = tuple(SSH_DEFAULTS) + ("allowusers", "allowgroups", "denyusers", "denygroups", "authenticationmethods", "listenaddress")


def clean(v):
    return CTRL.sub("?", v) if isinstance(v, str) else v


def scrub(v):
    if isinstance(v, str):
        return clean(v)
    if isinstance(v, dict):
        return {scrub(k): scrub(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [scrub(x) for x in v]
    return v


def run(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    """(exit code, stdout) or (-1, '') when the command is missing or fails to start; never raises."""
    if not shutil.which(cmd[0]):
        return -1, ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": "C"})   # outputs are read, so never translated
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return p.returncode, p.stdout


class Host:
    """Where to read from (base), who is asking (root or not) and how to run a command, in one object a test can build."""

    def __init__(self, base: str = "/", euid: int | None = None, runner=None):
        self.base = Path(base)
        self.euid = os.geteuid() if euid is None else euid
        self.run = runner or run
        self.unreadable: set[str] = set()   # what could not be read, for the report to say so

    @property
    def is_root(self) -> bool:
        return self.euid == 0

    def p(self, path: str) -> Path:
        return self.base / path.lstrip("/")

    def read(self, path: str, limit: int = 4_000_000) -> str:
        try:
            with open(self.p(path), "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except OSError:
            return ""

    def link(self, path: str) -> str | None:
        try:
            return os.readlink(self.p(path))
        except OSError:
            return None


# ---------------------------------------------------------------- who owns a file

class Owners:
    """Which package owns a path: dpkg file lists, an apk database or `rpm -qf`. Built lazily; one dictionary for the whole run."""

    def __init__(self, host: Host):
        self.h, self.dpkg, self.apk, self.loaded = host, {}, {}, False
        self.rpm_cache: dict[str, str | None] = {}
        self.manager = ""

    def load(self) -> None:
        if self.loaded:
            return
        self.loaded = True
        for f in glob.glob(str(self.h.p("/var/lib/dpkg/info/*.list"))):
            pkg = os.path.basename(f)[:-5].split(":")[0]
            try:
                with open(f, errors="replace") as fh:
                    for line in fh:
                        self.dpkg[line.rstrip("\n")] = pkg
            except OSError:
                continue
        if self.dpkg:
            self.manager = "dpkg"
            return
        db = self.h.read("/lib/apk/db/installed", 60_000_000)
        if db:
            self.manager = "apk"
            for block in db.split("\n\n"):
                pkg, d = "", ""
                for l in block.splitlines():
                    if l.startswith("P:"):
                        pkg = l[2:]
                    elif l.startswith("F:"):
                        d = l[2:]
                    elif l.startswith("R:") and pkg:
                        self.apk["/" + (d + "/" if d else "") + l[2:]] = pkg
            return
        if shutil.which("rpm"):
            self.manager = "rpm"

    def owner(self, path: str) -> str | None:
        self.load()
        cands = {path, os.path.realpath(self.h.p(path)).replace(str(self.h.base).rstrip("/"), "", 1) or path}
        for c in list(cands):   # merged /usr: /bin/ls and /usr/bin/ls are one file
            for a, b in (("/usr/bin/", "/bin/"), ("/usr/sbin/", "/sbin/"), ("/usr/lib/", "/lib/")):
                if c.startswith(a):
                    cands.add(b + c[len(a):])
                elif c.startswith(b):
                    cands.add(a + c[len(b):])
        for c in cands:
            if c in self.dpkg:
                return self.dpkg[c]
            if c in self.apk:
                return self.apk[c]
        if self.manager == "rpm":
            if path not in self.rpm_cache:
                rc, out = self.h.run(["rpm", "-qf", "--qf", "%{NAME}\n", path])
                self.rpm_cache[path] = out.strip().splitlines()[0] if rc == 0 and out.strip() else None
            return self.rpm_cache[path]
        return None


# ---------------------------------------------------------------- ports

def hex_addr(h: str) -> str:
    raw = bytes.fromhex(h)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
    a = ipaddress.IPv6Address(b"".join(words))
    return str(a.ipv4_mapped) if a.ipv4_mapped else str(a)


def bind_class(addr: str) -> str:
    a = ipaddress.ip_address(addr)
    if a.is_unspecified:
        return "all interfaces"
    if a.is_loopback:
        return "loopback only"
    return "one address"


def parse_net(text: str, proto: str, listening: bool) -> list[dict]:
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        state = f[3]
        if listening and not ((proto.startswith("tcp") and state == "0A") or (proto.startswith("udp") and state == "07")):
            continue
        if not listening and not (proto.startswith("tcp") and state == "01"):
            continue
        try:
            la, lp = f[1].rsplit(":", 1)
            ra, rp = f[2].rsplit(":", 1)
            out.append({"proto": proto, "addr": hex_addr(la), "port": int(lp, 16), "remote": hex_addr(ra), "rport": int(rp, 16), "inode": f[9], "uid": f[7]})
        except ValueError:
            continue
    return out


def pid_list(h: Host) -> list[str]:
    try:
        return sorted((p for p in os.listdir(h.p("/proc")) if p.isdigit()), key=int)
    except OSError:
        return []


def socket_pids(h: Host) -> dict[str, str]:
    """socket inode -> pid, from /proc/PID/fd. Another user's processes cannot be read without root; they are counted, not guessed."""
    if getattr(h, "_sockets", None) is not None:
        return h._sockets   # read once per run
    m: dict[str, str] = {}
    h._sockets = m
    denied = 0
    for pid in pid_list(h):
        d = h.p(f"/proc/{pid}/fd")
        try:
            names = os.listdir(d)
        except OSError:
            denied += 1
            continue
        for n in names:
            t = h.link(f"/proc/{pid}/fd/{n}") or ""
            if t.startswith("socket:["):
                m.setdefault(t[8:-1], pid)
    if denied:
        h.unreadable.add(f"the open sockets of {denied} process(es) of other users")
    return m


def container_of(h: Host, pid: str, images: dict[str, str]) -> str:
    m = CONTAINER_ID.search(h.read(f"/proc/{pid}/cgroup", 20000))
    if not m:
        return ""
    cid = m.group(1)
    for full, img in images.items():
        if full.startswith(cid[:12]):
            return f"container {img}"
    return f"container {cid[:12]}"


PUBLISHED = re.compile(r"(\[[0-9a-fA-F:.]*\]|[0-9a-fA-F.:]*?):(\d+)(?:-(\d+))?->[\d-]+/(tcp|udp|sctp)")


def parse_published(text: str) -> list[dict]:
    """Ports that containers publish on the host, from `docker ps --format '{{.Image}}\t{{.Ports}}'`. A port that is only exposed inside Docker has no '->' and is left out."""
    out: dict[tuple, dict] = {}
    for line in text.splitlines():
        image, _, ports = line.partition("\t")
        for addr, lo, hi, proto in PUBLISHED.findall(ports):
            a = addr.strip("[]") or "::"
            loop = a == "::1" or a.startswith("127.")
            for port in range(int(lo), min(int(hi or lo), int(lo) + 99) + 1):
                key = (proto, port, image)
                row = out.setdefault(key, {"proto": proto, "port": port, "image": image, "loopbackOnly": True})
                row["loopbackOnly"] = row["loopbackOnly"] and loop
    return sorted(out.values(), key=lambda r: (r["port"], r["proto"], r["image"]))


def published_ports(h: Host) -> list[dict]:
    rc, out = h.run(["docker", "ps", "--format", "{{.Image}}\t{{.Ports}}"])
    if rc == 0:
        return parse_published(out)
    if rc > 0 or shutil.which("docker"):   # docker is installed and refused, timed out or is not answering: say so, an empty list would read as "none published"
        h.unreadable.add("ports published by containers (docker did not answer this user)")
    return []


def docker_images(h: Host) -> dict[str, str]:
    rc, out = h.run(["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Image}}"])
    return dict(l.split(" ", 1) for l in out.splitlines() if " " in l) if rc == 0 else {}


def proc_info(h: Host, pid: str, owners: Owners, images: dict[str, str]) -> dict:
    exe = h.link(f"/proc/{pid}/exe")
    comm = h.read(f"/proc/{pid}/comm", 100).strip()
    info = {"pid": int(pid), "name": comm or "?", "exe": None, "package": None, "where": ""}
    if exe is None:
        return info
    deleted = exe.endswith(" (deleted)")
    path = exe[:-10] if deleted else exe
    info["exe"], info["deleted"] = path, deleted
    cont = container_of(h, pid, images)
    if cont:
        info["where"] = cont
    elif path.startswith("/snap/"):
        info["where"] = "snap"
    elif path.startswith(("/var/lib/flatpak/", "/app/")):
        info["where"] = "flatpak"
    else:
        info["package"] = owners.owner(path)
    return info


def listening(h: Host, owners: Owners, images: dict[str, str]) -> list[dict]:
    socks = []
    for proto, f in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"), ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")):
        socks += parse_net(h.read(f), proto, True)
    by_inode = socket_pids(h)
    rows, seen = [], set()
    for s in socks:
        key = (s["proto"][:3], s["addr"], s["port"])
        if key in seen:
            continue
        seen.add(key)
        row = {"proto": s["proto"][:3], "addr": s["addr"], "port": s["port"], "bind": bind_class(s["addr"])}
        pid = by_inode.get(s["inode"])
        if pid:
            p = proc_info(h, pid, owners, images)
            row.update({"process": p["name"], "pid": p["pid"], "package": p["package"], "where": p["where"], "exe": p["exe"]})
        rows.append(row)
    return sorted(rows, key=lambda r: (r["bind"] != "all interfaces", r["port"], r["proto"]))


# ---------------------------------------------------------------- firewall

UFW_POLICY = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}
# services that give data or control to whoever reaches them, when set up loosely: each is worth its own line when it listens on every interface
SENSITIVE_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB file sharing", 1433: "SQL Server", 2375: "Docker control without TLS", 3306: "MySQL or MariaDB", 3389: "Remote Desktop",
                   5432: "PostgreSQL", 5900: "VNC screen sharing", 6379: "Redis", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"}

def firewall(h: Host) -> dict:
    """Which host firewall is on and its default for incoming traffic. Rules need root; as anyone else the manager's own service state and config are read."""
    out: dict = {"readable": h.is_root, "managers": []}
    ufw_conf = h.read("/etc/ufw/ufw.conf")
    if h.read("/etc/ufw/ufw.conf") or shutil.which("ufw"):
        m = {"name": "ufw", "enabled": None}
        if re.search(r"^ENABLED=yes", ufw_conf, re.M):
            m["enabled"] = True
        elif re.search(r"^ENABLED=no", ufw_conf, re.M):
            m["enabled"] = False
        policy = re.search(r'^DEFAULT_INPUT_POLICY="?(\w+)', h.read("/etc/default/ufw"), re.M)   # world readable: the default is known without root
        if policy and policy.group(1).upper() in UFW_POLICY:
            m["defaultIncoming"] = UFW_POLICY[policy.group(1).upper()]
        if h.is_root:
            rc, txt = h.run(["ufw", "status", "verbose"])
            if rc == 0:
                m["enabled"] = "Status: active" in txt
                d = re.search(r"Default:\s*(\w+) \(incoming\)", txt)
                m["defaultIncoming"] = d.group(1) if d else ""
                m["rules"] = len([l for l in txt.splitlines() if re.search(r"\b(ALLOW|DENY|REJECT|LIMIT)\b", l) and "Default" not in l])
        out["managers"].append(m)
    for svc in ("firewalld", "nftables"):
        if not h.run(["systemctl", "list-unit-files", f"{svc}.service", "--no-legend", "--no-pager"])[1].strip():
            continue   # the service is not installed: say nothing about it
        rc, txt = h.run(["systemctl", "is-active", svc])
        out["managers"].append({"name": svc, "enabled": txt.strip() == "active" if rc >= 0 else None})
    if h.is_root:
        rc, txt = h.run(["nft", "list", "ruleset"])
        if rc == 0:
            pol = re.findall(r"hook input.*?policy (\w+)", txt, re.S)
            out["nftables"] = {"rules": txt.count("\n\t\t") , "inputPolicy": pol[0] if pol else "", "ruleset": bool(txt.strip())}
        rc, txt = h.run(["iptables", "-S"])
        if rc == 0:
            pol = re.search(r"^-P INPUT (\w+)", txt, re.M)
            out["iptables"] = {"rules": len([l for l in txt.splitlines() if l.startswith("-A")]), "inputPolicy": pol.group(1) if pol else ""}
    else:
        h.unreadable.add("firewall rules (ufw, nft, iptables need root)")
        names = h.read("/proc/net/ip_tables_names").split()
        if names:
            out["kernelTables"] = names
    return out


# ---------------------------------------------------------------- ssh

def addr_port(o: dict) -> str:
    return f"[{o['remote']}]:{o['port']}" if ":" in o["remote"] else f"{o['remote']}:{o['port']}"


def sshd_config(h: Host) -> dict:
    """Effective-looking sshd settings from the config files: the first value of a keyword wins (Include is followed), unset keywords take OpenSSH's default."""
    seen: dict[str, str] = {}
    files: list[str] = []
    unread: list[str] = []      # files that exist and this user cannot read: what they set is unknown, and it is not "OpenSSH's default"
    loosened: set[str] = set()  # settings a Match block turns on for some connections

    def blocked(path: str) -> bool:
        try:
            with open(h.p(path), "rb"):
                return False
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def matched_file(path: str) -> None:
        if blocked(path):
            unread.append(path)
        for line in h.read(path).splitlines():
            m = re.match(r"(?i)\s*(passwordauthentication|permitrootlogin)(?:\s*=\s*|\s+)\"?yes\b", line)
            if m:
                loosened.add(m.group(1).lower())

    def load(path: str, depth: int = 0) -> None:
        if depth > 4:
            return
        if blocked(path):
            unread.append(path)
            return
        text = h.read(path)
        if not text:
            return
        files.append(path)
        stop = False
        for raw in text.splitlines():
            m = re.match(r"([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)", raw.split("#", 1)[0].strip())
            if not m:
                continue
            k, v = m.group(1).lower(), m.group(2).strip().strip('"')
            if k == "match":
                stop = True   # settings under Match apply to some connections only: they are not the global values
                continue
            if stop:
                if k == "include":
                    for pat in v.split():
                        for f in sorted(glob.glob(str(h.p(pat if pat.startswith("/") else "/etc/ssh/" + pat)))):
                            matched_file("/" + os.path.relpath(f, str(h.base)))
                elif k in ("passwordauthentication", "permitrootlogin") and v.lower() == "yes":
                    loosened.add(k)
                continue
            if k == "include":
                for pat in v.split():
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    folder = h.p(os.path.dirname(pat))
                    if folder.is_dir() and not os.access(folder, os.R_OK | os.X_OK):
                        unread.append(os.path.dirname(pat))
                    for f in sorted(glob.glob(str(h.p(pat)))):
                        load("/" + os.path.relpath(f, str(h.base)), depth + 1)
                continue
            if k in SSH_KEYS and k not in seen:
                seen[k] = v
    load("/etc/ssh/sshd_config")
    if not files and not unread:
        load("/usr/etc/ssh/sshd_config")   # openSUSE keeps the shipped file here
    if not files and not unread and any(h.p(b).exists() for b in ("/usr/sbin/sshd", "/usr/bin/sshd")):
        unread.append("the SSH server's configuration (the server is installed, no file of it was found)")
    if unread:
        h.unreadable.add("SSH settings in " + ", ".join(unread[:4]))
    if not files:
        return {"files": [], "settings": {}, "setExplicitly": [], "source": "none", "installed": bool(unread), "unread": unread}
    eff = {k: seen.get(k, SSH_DEFAULTS.get(k, "")) for k in SSH_KEYS if k in seen or k in SSH_DEFAULTS}
    out = {"files": files, "settings": eff, "setExplicitly": sorted(seen), "source": "config files", "installed": True, "unread": unread, "loosened": sorted(loosened)}
    if h.is_root:
        rc, txt = h.run(["sshd", "-T"])
        if rc == 0:
            real = {l.split(" ", 1)[0]: l.split(" ", 1)[1] for l in txt.splitlines() if " " in l}
            out["settings"] = {k: real.get(k, eff.get(k, "")) for k in eff}
            out["source"], out["unread"] = "sshd -T", []
    else:
        h.unreadable.add("sshd -T (the effective values, with Match blocks and defaults, need root)")
    return out


# ---------------------------------------------------------------- services

def services(h: Host, owners: Owners) -> dict:
    rc, txt = h.run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"])
    if rc != 0:
        return {"available": False, "units": []}
    units = [l.split()[0] for l in txt.splitlines() if l.split()]
    rc, show = h.run(["systemctl", "show", "--no-pager", "-p", "Id", "-p", "FragmentPath", "-p", "ExecStart", "-p", "MainPID", *units]) if units else (0, "")
    out = []
    for block in show.split("\n\n"):
        kv = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if not kv.get("Id"):
            continue
        m = re.search(r"path=(\S+)", kv.get("ExecStart", ""))
        prog = m.group(1) if m else ""
        frag = kv.get("FragmentPath", "")
        pkg = owners.owner(prog) if prog.startswith("/") else None
        out.append({"unit": kv["Id"], "program": prog, "package": pkg, "unitFile": frag, "unitIsLocal": frag.startswith("/etc/systemd/system/") and not os.path.islink(h.p(frag)),
                    "mainPid": int(kv["MainPID"]) if kv.get("MainPID", "0").isdigit() else 0})
    enabled = h.run(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain", "--no-pager"])[1]
    return {"available": True, "running": len(units), "enabled": len([l for l in enabled.splitlines() if l.strip()]), "units": out}


# ---------------------------------------------------------------- processes (deep)

def processes(h: Host, owners: Owners, images: dict[str, str]) -> dict:
    """Every readable process: where its executable lives and whether a package owns it. Command line arguments are never recorded (they carry passwords)."""
    est: dict[str, list[dict]] = {}
    by_inode = socket_pids(h)
    for proto, f in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6")):
        for s in parse_net(h.read(f), proto, False):
            pid = by_inode.get(s["inode"])
            if pid and not ipaddress.ip_address(s["remote"]).is_loopback:
                est.setdefault(pid, []).append({"remote": s["remote"], "port": s["rport"]})
    groups: dict[tuple, dict] = {}
    unreadable, total = 0, 0
    for pid in pid_list(h):
        if h.link(f"/proc/{pid}/exe") is None:
            if not (h.read(f"/proc/{pid}/cmdline", 10) or ""):
                continue   # a kernel thread has no executable and no command line
            unreadable += 1
            continue
        total += 1
        p = proc_info(h, pid, owners, images)
        exe = p["exe"] or ""
        reasons, kind = [], "note"
        if p.get("deleted"):
            if owners.owner(exe):
                reasons.append(f"a package update replaced its program ({owners.owner(exe)}) after it started: it still runs the old version until restarted")
                kind = "stale"
            else:
                reasons.append("its program was deleted from disk while it runs" + (" and no package owns that path" if owners.manager else ""))
                kind = "attention"
        if exe.lstrip("/").startswith("memfd:"):
            reasons.append("it runs from memory only (memfd)")
            kind = "attention"
        if exe.startswith(TMP_DIRS):
            reasons.append("it runs from a temporary folder")
            kind = "attention"
        if owners.manager and not p["where"] and not p["package"] and kind != "stale":
            where = " (under a home folder)" if exe.startswith(("/home/", "/root/")) else ""
            if not any("no package owns" in r for r in reasons):
                reasons.append("no package owns its program" + where)
            if any(part.startswith(".") and part not in (".local", ".cache", ".config", ".cargo", ".nvm", ".npm", ".pyenv", ".venv") for part in exe.split("/")[1:-1]):
                kind = "attention"   # a hidden folder is a favourite hiding place and rarely a package's
        if not reasons:
            continue
        key = (exe, tuple(reasons))
        g = groups.setdefault(key, {"name": p["name"], "exe": exe, "reasons": reasons, "kind": kind, "pids": [], "package": p["package"], "where": p["where"], "outbound": []})
        g["pids"].append(p["pid"])
        for o in est.get(pid, []):
            if o not in g["outbound"] and len(g["outbound"]) < 4:
                g["outbound"].append(o)
    if unreadable:
        h.unreadable.add(f"the executable of {unreadable} process(es) of other users")
    order = {"attention": 0, "note": 1, "stale": 2}
    rows = sorted(groups.values(), key=lambda g: (order[g["kind"]], not g["outbound"], g["exe"]))
    for g in rows:
        if g["outbound"] and g["kind"] == "attention":
            g["reasons"] = g["reasons"] + ["it has outbound connections"]
    return {"readable": total, "unreadable": unreadable, "flagged": rows}


def persistence(h: Host, owners: Owners) -> dict:
    out: dict = {} if owners.manager else {"ownershipRead": False}
    pre = h.read("/etc/ld.so.preload").strip()
    out["ldPreload"] = [l for l in pre.splitlines() if l.strip() and not l.startswith("#")]
    users = []
    for line in h.read("/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) > 3 and f[2] == "0" and f[0] != "root":
            users.append(f[0])
    out["extraUid0Users"] = users
    cron = sorted(set(glob.glob(str(h.p("/etc/cron.d/*"))) + glob.glob(str(h.p("/etc/cron.*/*")))))
    local_cron = []
    for f in cron:
        rel = "/" + os.path.relpath(f, str(h.base))
        if owners.manager and not owners.owner(rel):
            local_cron.append(rel)
    out["cronFilesNoPackage"] = sorted(local_cron)
    rc, timers = h.run(["systemctl", "list-timers", "--all", "--no-legend", "--plain", "--no-pager"])
    out["timers"] = len([l for l in timers.splitlines() if l.strip()]) if rc == 0 else None
    suid: list[str] = []
    if True:
        rc, txt = h.run(["find", "/usr", "/opt", "/home", "/tmp", "/var/tmp", "/srv", "-xdev", "-perm", "-4000", "-type", "f"], timeout=60)
        for path in txt.splitlines():
            if owners.manager and not owners.owner(path):
                suid.append(path)
    out["suidNoPackage"] = suid[:40]
    missed = ["the search for setuid files"] if rc == -1 else []
    for path, what in (("/etc/ld.so.preload", "/etc/ld.so.preload"), ("/etc/passwd", "the account list")):
        if (os.path.lexists(h.p(path)) or path == "/etc/passwd") and not os.access(h.p(path), os.R_OK):
            missed.append(what)
    out["notRead"] = missed
    return out


# ---------------------------------------------------------------- the report

# what a person can do about a signal; said beside it, never run by this tool
NEXT_STEP = {
    "listen.all-interfaces": "Check the list above: for each port you do not recognise, find its program (sudo ss -ltnup) and stop it or bind it to 127.0.0.1.",
    "firewall.none-active": "Turn on a host firewall (on Ubuntu: allow your SSH port first, then sudo ufw enable).",
    "firewall.default-allow": "Run: sudo ufw default deny incoming (allow your SSH port first).",
    "ssh.password-auth": "Once key login works, set PasswordAuthentication no in sshd_config and reload sshd.",
    "ssh.root-password-login": "Set PermitRootLogin prohibit-password (or no) in sshd_config and reload sshd.",
    "ssh.empty-passwords": "Set PermitEmptyPasswords no in sshd_config and reload sshd.",
    "service.local-unowned": "If you did not install it, read the unit file (systemctl cat NAME) before removing it.",
    "process.stale-binary": "Restart the listed programs, or reboot.",
    "process.unowned": "If you do not know the program, check where it came from before stopping it.",
    "persist.ld-preload": "Find out what installed each library listed in /etc/ld.so.preload.",
    "persist.extra-uid0": "Confirm who made the account; if nobody should have, treat the host as suspect and get help.",
    "persist.suid-unowned": "Confirm each file is something you installed; remove the setuid bit from ones that should not have it.",
    "persist.cron-unowned": "Read each file and confirm you or your software created it.",
    "secret.local": "If it is real, replace the secret first, then remove it from the file.",
}


def machine_signals(pr: dict | None, pe: dict | None, add) -> None:
    """What the running programs and the persistence points show; `add(level, topic, text, code)` records one signal."""
    if pr:
        stale = [g for g in pr["flagged"] if g["kind"] == "stale"]
        if stale:
            names = sorted({g["name"] for g in stale})
            pk = sorted({re.search(r"\((.+?)\)", g["reasons"][0]).group(1) for g in stale if re.search(r"\((.+?)\)", g["reasons"][0])})
            add("note", "restart", f"{len(stale)} running program(s) were replaced by a package update after they started and still run the old version: {', '.join(names[:8])}{' ...' if len(names) > 8 else ''} "
                f"(packages: {', '.join(pk[:6])}{' ...' if len(pk) > 6 else ''}). A restart or reboot loads the new version; until then a fix in the update does not protect them.", "process.stale-binary")
        for g in pr["flagged"]:
            if g["kind"] == "stale":
                continue
            pids = ",".join(str(x) for x in g["pids"][:4]) + (" ..." if len(g["pids"]) > 4 else "")
            many = f", {len(g['pids'])} processes" if len(g["pids"]) > 1 else ""
            where = f"{g['name']} ({g['exe']}, pid {pids}{many})"
            out = f" Outbound: {', '.join(addr_port(o) for o in g['outbound'][:2])}." if g["outbound"] else ""
            add("attention" if g["kind"] == "attention" else "note", "process", f"{where}: {'; '.join(g['reasons'])}.{out}", "process.unowned")
    if pe:
        if pe["ldPreload"]:
            add("attention", "persistence", f"/etc/ld.so.preload lists {len(pe['ldPreload'])} library(ies): {', '.join(pe['ldPreload'][:3])}. It loads into every program; some security tools do this, most hosts have none.", "persist.ld-preload")
        if pe["extraUid0Users"]:
            add("attention", "persistence", f"account(s) other than root with user id 0: {', '.join(pe['extraUid0Users'])}.", "persist.extra-uid0")
        if pe["suidNoPackage"]:
            add("note", "persistence", f"{len(pe['suidNoPackage'])} setuid file(s) that no package owns, for example {pe['suidNoPackage'][0]}.", "persist.suid-unowned")
        if pe["cronFilesNoPackage"]:
            add("note", "persistence", f"{len(pe['cronFilesNoPackage'])} scheduled-job file(s) that no package owns: {', '.join(pe['cronFilesNoPackage'][:4])}.", "persist.cron-unowned")


# the signals the score does not count in points but must not leave out
SCORE_SHOWS = ("persist.ld-preload", "persist.extra-uid0", "persist.suid-unowned", "process.unowned")


def review_signals(h: Host, owners: Owners, procs: dict, pe: dict) -> tuple[list[dict], list[str]]:
    """(signals for a person that no score check counts, what was not read for them). Unread is named: an empty list alone is not an all-clear."""
    found: list[dict] = []

    def add(level: str, topic: str, text: str, code: str = "", nxt: str = "") -> None:
        if code in SCORE_SHOWS and (level == "attention" or code == "persist.suid-unowned"):
            found.append({"code": code, "text": text, "next": nxt or NEXT_STEP.get(code, "")})
    machine_signals(procs, pe, add)
    missed = list(pe.get("notRead") or [])
    if not owners.manager:
        missed.append("which setuid files and running programs belong to no package (no package database)")
    if not procs.get("readable"):
        missed.append("running programs")
    elif procs.get("unreadable"):
        missed.append(f"{procs['unreadable']} running program(s) this account cannot read")
    if not h.is_root:
        missed.append("folders this account cannot open, in the search for setuid files")
    return found, missed


def observe(d: dict) -> list[dict]:
    """Signals for a person. Each says what was seen and why it can be harmless. None is a verdict."""
    obs: list[dict] = []

    def add(level: str, topic: str, text: str, code: str = "", nxt: str = "") -> None:
        nxt = nxt or NEXT_STEP.get(code, "")
        obs.append({"level": level, "topic": topic, "text": text, "code": code, **({"next": nxt} if nxt else {})})
    u = d.get("updates") or {}
    if (u.get("release") or {}).get("supported") is False:
        add("attention", "updates", f"{u['release']['label']} no longer receives updates: {u['release']['note']}.", "", "Move to a supported release.")
    n = (u.get("pending") or {}).get("security")
    if n:
        add("attention", "updates", f"{n} security update(s) are waiting to be installed.", "", "Install them (for example `sudo apt update && sudo apt upgrade`).")
    ports = d["ports"]
    wide = [p for p in ports if p["bind"] == "all interfaces"]
    fw = d["firewall"]
    active = [m["name"] for m in fw["managers"] if m.get("enabled")]
    if "nftables" in fw and fw["nftables"].get("ruleset"):
        active.append("nftables rules")
    if "iptables" in fw and fw["iptables"].get("rules"):
        active.append("iptables rules")
    for f in d.get("localSecrets") or []:
        add("attention", "secrets", f"{f['kind']} seen in {f['where']} ({f['count']}). The value is not shown, stored or sent. It may be a harmless test value; if it is real, rotate it and remove it from your history.", "secret.local")
    if wide:
        names = sorted({f"{p['proto']}/{p['port']}" for p in wide if not (p["proto"] == "udp" and p["port"] >= 32768)}, key=lambda x: (x.split("/")[0], int(x.split("/")[1])))
        add("note", "ports", f"{len(names)} port(s) listen on all interfaces: {', '.join(names[:12])}{' ...' if len(names) > 12 else ''}. That is normal for a server; it matters when the firewall does not limit who can connect.", "listen.all-interfaces")
    published = [p for p in d.get("published") or [] if not p["loopbackOnly"]]
    if published:
        names = sorted({f"{p['proto']}/{p['port']} ({p['image']})" for p in published})
        add("attention" if "ufw" in active else "note", "docker", f"{len(names)} port(s) are published by containers on more than this machine: {', '.join(names[:8])}{' ...' if len(names) > 8 else ''}. "
            "Docker writes its own firewall rules, so ufw rules usually do not block these. (It can be intended, and a network firewall may still protect them.)", "",
            "If only this machine needs one, publish it as 127.0.0.1:PORT:PORT; otherwise limit it in the DOCKER-USER firewall chain.")
    reachable = {p["port"] for p in wide if p["proto"] == "tcp"} | {p["port"] for p in published if p["proto"] == "tcp"}
    from_docker = {p["port"] for p in published if p["proto"] == "tcp"}
    for port in sorted(reachable & set(SENSITIVE_PORTS)):
        loose = port in from_docker or not active
        add("attention" if loose else "note", "ports", f"tcp/{port} ({SENSITIVE_PORTS[port]}, judged by the port number) is open beyond this machine"
            + (" and published by a container, past ufw's rules." if port in from_docker else "." if loose else "; a firewall is on and may limit who connects."), "",
            "If only this machine uses it, bind it to 127.0.0.1; if others need it, allow only their addresses in the firewall and require a password.")
    if not active:
        if d["scope"] == "root":
            add("attention", "firewall", "no host firewall is active (no ufw, firewalld or nftables service, and no nftables or iptables rules were found). A network firewall in front of this host may still protect it.", "firewall.none-active")
        else:
            add("note", "firewall", "no firewall manager reported active, but the rules could not be read without root; run as root for the answer.", "", "Run: sudo lattice-scan posture")
    else:
        for m in fw["managers"]:
            if m["name"] == "ufw" and m.get("enabled") and m.get("defaultIncoming") in ("allow",):
                add("attention", "firewall", "ufw is on but its default for incoming traffic is allow.", "firewall.default-allow")
    s = d["ssh"]["settings"]
    if not d["ssh"].get("installed", True) and not any(p.get("process") == "sshd" for p in ports):
        s = {}   # no sshd_config and no sshd listening: there is no SSH server to describe
    exposed_ssh = [p for p in wide if p.get("process") == "sshd" or (s and p["port"] == int(s.get("port", "22") or 22))]
    if s and s.get("passwordauthentication") == "yes":
        add("attention" if exposed_ssh else "note", "ssh", "SSH accepts passwords" + (" and listens on all interfaces" if exposed_ssh else "") + ". Keys only is safer; passwords can be guessed. (It can be a choice: check Match blocks and who may log in.)", "ssh.password-auth")
    if s.get("permitrootlogin") == "yes":
        add("attention", "ssh", "SSH allows root to log in with a password.", "ssh.root-password-login")
    elif s.get("permitrootlogin") in ("prohibit-password", "without-password"):
        add("note", "ssh", "SSH lets root log in with a key (the OpenSSH default).")
    if s.get("permitemptypasswords") == "yes":
        add("attention", "ssh", "SSH allows accounts with empty passwords.", "ssh.empty-passwords")
    for u in d["services"].get("units", []):
        if d.get("packageManager") != "none found" and not u["package"] and u["program"] and not u["program"].startswith(("/snap/", "/opt/")) and u["unitIsLocal"]:
            add("note", "services", f"service {u['unit']} was added locally and its program {u['program']} belongs to no package. Usual for software you installed yourself; confirm you did.", "service.local-unowned")
    machine_signals(d.get("processes"), d.get("persistence"), add)
    return obs


def linux_hardening(h: Host, d: dict, owners: Owners, images: dict[str, str]) -> dict:
    """The score's hardening readings: root through Docker, running programs no package owns, and what was set to start by itself."""
    from . import hardening
    procs = d.get("processes") or processes(h, owners, images)
    flagged = [r for r in procs.get("flagged") or [] if not r.get("package") and not r.get("where")]
    pe = d.get("persistence") or persistence(h, owners)
    cron = pe.get("cronFilesNoPackage") if owners.manager else None
    signals, signals_missed = review_signals(h, owners, procs, pe)
    home = ""
    for line in h.read("/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) > 5 and f[2] == str(h.euid):
            home = f[5]
    if not home and str(h.base) == "/":      # an account from a directory service is not in the file
        try:
            import pwd
            home = pwd.getpwuid(h.euid).pw_dir
        except (ImportError, KeyError):
            home = ""
    rc, text = h.run(["sh", "-c", "crontab -l 2>&1"])
    seen_all = bool(procs.get("readable")) and (h.is_root or h.p("/proc/1").exists())   # with nothing readable, or other users' processes hidden, "all belong" is not known
    return {"signals": signals, "signalsNotRead": signals_missed, "dockerAccess": hardening.docker_access(h.run(["id", "-nG"]), h.is_root),
            "unowned": sorted({str(r.get("exe") or r.get("name")) for r in flagged}) if owners.manager and (flagged or seen_all) else None,
            "processesUnread": procs.get("unreadable", 0),
            "startup": hardening.linux_startup(str(h.base), home, cron, (rc, text))}


def collect(deep: bool = False, base: str = "/", euid: int | None = None, runner=None, secrets: bool = False, updates: bool = False) -> dict:
    h = Host(base, euid, runner)
    owners = Owners(h)
    images = docker_images(h)
    d: dict = {"scope": "root" if h.is_root else "user", "level": "deep" if deep else "quick", "euid": h.euid}
    owners.load()
    d["packageManager"] = owners.manager or "none found"
    if not owners.manager:
        h.unreadable.add("which package owns each program (no dpkg, rpm or apk database), so nothing is flagged for belonging to no package")
    for name, fn in (("ports", lambda: listening(h, owners, images)), ("firewall", lambda: firewall(h)), ("ssh", lambda: sshd_config(h)),
                     ("services", lambda: services(h, owners)), ("published", lambda: published_ports(h))):
        try:
            d[name] = fn()
        except Exception as e:  # noqa: BLE001 - one unreadable part must not hide the others
            d[name] = {"error": f"{type(e).__name__}: {e}"} if name not in ("ports", "published") else []
            d.setdefault("errors", []).append(f"{name}: {type(e).__name__}")
    d["ssh"].setdefault("settings", {})
    d["firewall"].setdefault("managers", [])
    d["services"].setdefault("units", [])
    if deep:
        for name, fn in (("processes", lambda: processes(h, owners, images)), ("persistence", lambda: persistence(h, owners))):
            try:
                d[name] = fn()
            except Exception as e:  # noqa: BLE001
                d.setdefault("errors", []).append(f"{name}: {type(e).__name__}")
    if secrets and base == "/":                      # only the posture command asks for it: the exposure labels of a scan have no use for it
        try:
            from . import local_secrets
            d["localSecrets"] = local_secrets.find()      # kind, place and count only: the value is dropped when it is matched and is in no file, record or report
        except Exception as e:  # noqa: BLE001 - a missing check must not hide the posture
            d.setdefault("errors", []).append(f"local secrets: {type(e).__name__}")
    if updates:                                      # the posture and score commands ask for it: apt's simulation takes seconds, and a scan's labels have no use for it
        try:
            from . import linux_updates
            d["updates"] = linux_updates.collect(h, *linux_updates.today_and_now())
            d["hardening"] = linux_hardening(h, d, owners, images)
        except Exception as e:  # noqa: BLE001
            d.setdefault("errors", []).append(f"updates: {type(e).__name__}")
    d["unreadable"] = sorted(h.unreadable)
    d["observations"] = observe(d)
    return scrub(d)


def render(d: dict) -> str:
    L: list[str] = []
    who = "root" if d["scope"] == "root" else "a normal user"
    L.append(f"posture ({d['level']}, run as {who}; read only, nothing is sent anywhere)")
    L.append("")
    ports = d["ports"]
    wide = [p for p in ports if p["bind"] == "all interfaces"]
    eph = [p for p in wide if p["proto"] == "udp" and p["port"] >= 32768]   # clients (name lookups, media) bind a random high UDP port; they are not services
    shown, seen = [], {}
    for p in wide:
        if p in eph:
            continue
        k = (p["proto"], p["port"])
        if k in seen:   # the same port on IPv4 and IPv6 is one line
            seen[k]["addr"] = "0.0.0.0 and ::"
            continue
        q = dict(p)
        seen[k] = q
        shown.append(q)
    L.append(f"LISTENING PORTS  {len(ports)} sockets: {len(wide)} on all interfaces, {len([p for p in ports if p['bind'] == 'loopback only'])} on loopback only (not reachable from other machines), "
             f"{len([p for p in ports if p['bind'] == 'one address'])} on one address")
    L.append(f"  {'PROTO':<5} {'PORT':<6} {'ADDRESS':<16} {'PROCESS':<17} PACKAGE / WHERE")
    for p in shown[:40]:
        who_ = p.get("package") or p.get("where") or (("no package" if d.get("packageManager") != "none found" else "(ownership not read)") if p.get("exe") else "(owner not readable without root)")
        L.append(f"  {p['proto']:<5} {p['port']:<6} {p['addr']:<16} {str(p.get('process', '-')):<17} {who_}")
    if len(shown) > 40:
        L.append(f"  ... {len(shown) - 40} more ports on all interfaces (--format json lists all)")
    if eph:
        L.append(f"  ({len(eph)} UDP socket(s) on random ports from 32768 up are not listed: programs that look things up bind one of those)")
    L.append("")
    fw = d["firewall"]
    L.append("FIREWALL")
    if not fw["managers"] and "nftables" not in fw and "iptables" not in fw:
        L.append("  no ufw, firewalld or nftables found" + ("" if d["scope"] == "root" else " (rules need root to read)"))
    for m in fw["managers"]:
        L.append(f"  {m['name']}: " + ("on" if m.get("enabled") else "off" if m.get("enabled") is False else "unknown")
                 + (f", default incoming {m['defaultIncoming']}" if m.get("defaultIncoming") else "") + (f", {m['rules']} rule(s)" if "rules" in m else ""))
    if "nftables" in fw:
        L.append(f"  nftables ruleset: {'present' if fw['nftables']['ruleset'] else 'empty'}" + (f", input policy {fw['nftables']['inputPolicy']}" if fw["nftables"].get("inputPolicy") else ""))
    if "iptables" in fw:
        L.append(f"  iptables: {fw['iptables']['rules']} rule(s)" + (f", INPUT policy {fw['iptables']['inputPolicy']}" if fw["iptables"].get("inputPolicy") else ""))
    L.append("")
    if d.get("updates"):
        from . import linux_updates
        L += ["UPDATES AND ACCESS CONTROL"] + linux_updates.lines(d["updates"]) + [""]
    if d.get("hardening"):
        hard = d["hardening"]
        items = hard.get("startup")
        L.append("SET TO START BY ITSELF, ADDED ON THIS MACHINE  " + ("not read" if items is None else f"{len(items)} (read these before `score --accept startup`)"))
        L += [f"  {i}" for i in items or []]
        access = {True: "yes", False: "no", None: "not judged"}[hard.get("dockerAccess")]
        L += [f"THIS ACCOUNT CAN ACT AS ROOT THROUGH DOCKER OR LXD  {access}", ""]
    s = d["ssh"]
    if not s.get("installed", True):
        L.append("SSH  no sshd_config found: no SSH server is configured here")
    else:
        L.append(f"SSH  ({s.get('source', 'config files')}; {', '.join(s.get('files', []))})")
    for k in ("port", "permitrootlogin", "passwordauthentication", "pubkeyauthentication", "permitemptypasswords", "kbdinteractiveauthentication", "x11forwarding", "maxauthtries", "allowusers", "allowgroups"):
        if k in s.get("settings", {}):
            L.append(f"  {k:<30} {s['settings'][k]}" + ("" if k in s.get("setExplicitly", []) or s.get("source") == "sshd -T" else "  (OpenSSH default)"))
    L.append("")
    sv = d["services"]
    if sv.get("available"):
        known = d.get("packageManager") != "none found"
        loc = [u for u in sv["units"] if known and not u["package"] and u["program"]]
        L.append(f"SERVICES  {sv.get('running', 0)} running, {sv.get('enabled', 0)} enabled; " + (f"{len(loc)} run a program that no package owns" if known else "package ownership not read"))
        for u in loc[:15]:
            L.append(f"  {u['unit']:<34} {u['program']}" + ("  (unit file added locally)" if u["unitIsLocal"] else ""))
    else:
        L.append("SERVICES  systemctl is not available here")
    pr = d.get("processes")
    if pr:
        L.append("")
        L.append(f"PROCESSES  {pr['readable']} readable, {pr['unreadable']} not readable; {len(pr['flagged'])} flagged")
        for g in pr["flagged"][:30]:
            L.append(f"  {g['name']:<16} x{len(g['pids']):<3} {g['exe'] or '?'}  [{'; '.join(g['reasons'])}]" + (f"  outbound: {', '.join(addr_port(o) for o in g['outbound'][:3])}" if g["outbound"] else ""))
    pe = d.get("persistence")
    if pe:
        L.append("")
        owned = pe.get("ownershipRead", True)
        count = lambda k: str(len(pe[k])) if owned else "not read"   # noqa: E731
        L.append(f"PERSISTENCE  ld.so.preload: {len(pe['ldPreload'])}; extra uid 0 accounts: {len(pe['extraUid0Users'])}; setuid files no package owns: {count('suidNoPackage')}; "
                 f"job files no package owns: {count('cronFilesNoPackage')}; timers: {pe['timers'] if pe['timers'] is not None else '?'}")
    L.append("")
    L.append("FOR A PERSON TO READ  (signals, not verdicts: each can be harmless)")
    if not d["observations"]:
        L.append("  nothing stood out in what could be read")
    for o in d["observations"]:
        L.append(f"  [{o['level']}] {o['topic']}: {o['text']}")
        if o.get("next"):
            L.append(f"      next: {o['next']}")
        if o.get("techniques"):
            L.append(f"      ATT&CK, relates to: {', '.join(o['techniques'])}  (from namiq.io's observation table; a reason to read, not a sign that an attack happened)")
    if d["unreadable"]:
        L.append("")
        L.append(f"NOT READ ({d['scope']} scope): " + "; ".join(d["unreadable"]) + ("." if d["scope"] == "root" else ". Run as root to read them (sudo lattice-scan posture)."))
    if d["level"] == "quick":
        L.append("")
        L.append("Quick scan: processes, deleted or temporary executables and persistence points were not checked. `lattice-scan posture --deep` reads them (about a minute).")
    if d.get("errors"):
        L.append("")
        L.append("could not complete: " + ", ".join(d["errors"]))
    return "\n".join(L)


def dump(d: dict) -> str:
    return json.dumps(d, indent=1, sort_keys=True)
