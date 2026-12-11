#!/usr/bin/env python3
"""
netrecon.py - Network enumeration framework for AUTHORIZED testing only
(your own lab, HTB/THM/VulnHub, or a written pentest scope).

Pipeline
  1. Tool check      : verifies nmap / rustscan / smbclient / searchsploit and offers to
                       install anything that is missing (package manager, GitHub release,
                       cargo).
  2. Discovery       : RustScan full-range TCP sweep (fallback: nmap -p-), cross-checked
                       with an nmap top-1000 scan so a flaky sweep cannot silently miss ports.
  3. Verification    : every discovered port is re-tested with a real TCP connect; ports that
                       do not answer are dropped and counted in the summary.
  4. Fingerprinting  : nmap -sV -sC on the verified ports (+ UDP top-N; open|filtered is NOT
                       counted as open).
  5. Service scripts : a second nmap pass runs targeted NSE scripts chosen from the services
                       that were actually found (SMB, FTP, SSL/TLS, HTTP, SNMP, RDP, ...).
  6. Active checks   : anonymous FTP (real login attempt), SMB null session (smbclient),
                       HTTP title/server probe. A finding reported by nmap AND reproduced by
                       an independent check is marked CONFIRMED; one nmap reports but a direct
                       check cannot reproduce is downgraded to UNCONFIRMED.
  7. Findings engine : parsed with strict rules (no "NOT VULNERABLE" or
                       "Anonymous access: <none>" false positives), each finding carries a
                       severity and a confidence level.
  8. Reports         : console summary + summary.md, report.json, ports.csv, findings.csv,
                       raw nmap XML.

Usage
  python3 netrecon.py -t 10.10.10.10
  sudo python3 netrecon.py -t 10.10.10.10            # adds UDP scanning (needs root)
  python3 netrecon.py -t 10.10.10.0/24 --max-hosts 32
  python3 netrecon.py -iL targets.txt -o results/ --udp-top 200
  python3 netrecon.py -t 10.10.10.10 --vuln --searchsploit
  python3 netrecon.py --check-tools            # show what is installed / missing
  python3 netrecon.py -t host --auto-install   # install missing tools without prompting
"""

import argparse
import concurrent.futures
import csv
import ftplib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime

VERSION = "2.0"
AUTHOR = "MKone1996"

# Make user-level install locations visible to this process.
for _p in (os.path.expanduser("~/.local/bin"), os.path.expanduser("~/go/bin"),
           os.path.expanduser("~/.cargo/bin")):
    if os.path.isdir(_p) and _p not in os.environ.get("PATH", ""):
        os.environ["PATH"] = _p + os.pathsep + os.environ.get("PATH", "")


# ---------------------------------------------------------------------------
# Colours / logging / banner
# ---------------------------------------------------------------------------

class C:
    RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = BOLD = DIM = RESET = ""

    @classmethod
    def enable(cls):
        cls.RED, cls.GREEN, cls.YELLOW = "\033[91m", "\033[92m", "\033[93m"
        cls.BLUE, cls.MAGENTA, cls.CYAN = "\033[94m", "\033[95m", "\033[96m"
        cls.BOLD, cls.DIM, cls.RESET = "\033[1m", "\033[2m", "\033[0m"


ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def vlen(s):
    return len(ANSI_RE.sub("", s))


def pad(s, w):
    return s + " " * max(0, w - vlen(s))


def info(msg):
    print(f"{C.CYAN}[*]{C.RESET} {msg}")


def ok(msg):
    print(f"{C.GREEN}[+]{C.RESET} {msg}")


def warn(msg):
    print(f"{C.YELLOW}[!]{C.RESET} {msg}")


def err(msg):
    print(f"{C.RED}[-]{C.RESET} {msg}")


BANNER = r"""
    _   __     __  ____
   / | / /__  / /_/ __ \___  _________  ____
  /  |/ / _ \/ __/ /_/ / _ \/ ___/ __ \/ __ \
 / /|  /  __/ /_/ _, _/  __/ /__/ /_/ / / / /
/_/ |_/\___/\__/_/ |_|\___/\___/\____/_/ /_/
"""


def print_banner():
    print(C.CYAN + C.BOLD + BANNER + C.RESET)
    print(f"  {C.BOLD}Network Recon & Enumeration Framework{C.RESET}  v{VERSION}   "
          f"{C.DIM}by {AUTHOR}{C.RESET}")
    print(f"  {C.DIM}discover -> verify -> fingerprint -> validate -> report{C.RESET}")
    print(f"  {C.YELLOW}Authorized targets only. You are responsible for your scope.{C.RESET}\n")


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------

CMD_LOG = []   # every external command executed (goes into the report)


def which(tool):
    return shutil.which(tool)


def run(cmd, timeout=None, quiet=False):
    """Run a command, return (returncode, stdout, stderr)."""
    CMD_LOG.append(" ".join(cmd))
    if not quiet:
        info(f"Running: {C.DIM}{' '.join(cmd)}{C.RESET}")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        warn(f"Timed out after {timeout}s: {cmd[0]}")
        return -1, "", "timeout"
    except FileNotFoundError:
        err(f"Tool not found: {cmd[0]}")
        return -1, "", "not found"


def run_live(cmd):
    """Run a command with its output streamed (used by the installer)."""
    CMD_LOG.append(" ".join(cmd))
    print(f"{C.DIM}    $ {' '.join(cmd)}{C.RESET}")
    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        return 127


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ---------------------------------------------------------------------------
# Tool installer
# ---------------------------------------------------------------------------

# kind: required / recommended / optional
TOOLS = {
    "nmap": {
        "kind": "required", "why": "port/service scanning",
        "pkg": {"apt-get": "nmap", "dnf": "nmap", "yum": "nmap", "pacman": "nmap",
                "apk": "nmap", "brew": "nmap", "zypper": "nmap"},
    },
    "rustscan": {
        "kind": "recommended", "why": "fast full-range TCP discovery",
        "pkg": {"apt-get": "rustscan", "brew": "rustscan", "pacman": "rustscan"},
        "release": {"url": "https://github.com/RustScan/RustScan/releases/latest/download/"
                           "x86_64-linux-rustscan.tar.gz.zip", "binary": "rustscan"},
        "cargo": "rustscan",
    },
    "smbclient": {
        "kind": "recommended", "why": "SMB null-session validation",
        "pkg": {"apt-get": "smbclient", "dnf": "samba-client", "yum": "samba-client",
                "pacman": "smbclient", "apk": "samba-client", "brew": "samba",
                "zypper": "samba-client"},
    },
    "searchsploit": {
        "kind": "optional", "why": "public-exploit lookup (--searchsploit)",
        "pkg": {"apt-get": "exploitdb", "brew": "exploitdb", "pacman": "exploitdb"},
    },
}


def detect_pkg_manager():
    for pm in ("apt-get", "dnf", "yum", "pacman", "apk", "zypper", "brew"):
        if which(pm):
            return pm
    return None


def _sudo_prefix():
    if is_root() or platform.system() == "Darwin" or not which("sudo"):
        return []
    return ["sudo"]


def _pkg_install_cmds(pm, pkg):
    """Return (install_commands, pre_commands_to_try_if_install_fails)."""
    sudo = [] if pm == "brew" else _sudo_prefix()
    if pm == "apt-get":
        return [sudo + ["apt-get", "install", "-y", pkg]], [sudo + ["apt-get", "update"]]
    if pm in ("dnf", "yum"):
        return [sudo + [pm, "install", "-y", pkg]], []
    if pm == "pacman":
        return [sudo + ["pacman", "-S", "--noconfirm", pkg]], []
    if pm == "apk":
        return [sudo + ["apk", "add", pkg]], []
    if pm == "zypper":
        return [sudo + ["zypper", "--non-interactive", "install", pkg]], []
    if pm == "brew":
        return [["brew", "install", pkg]], []
    return [], []


def _download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "netrecon-installer"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)


def _install_release(spec):
    """Download a GitHub release archive (zip / tar.gz / nested) and drop the binary
    into ~/.local/bin. Linux x86_64 only."""
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        return False
    binname = spec["binary"]
    dest_dir = os.path.expanduser("~/.local/bin")
    os.makedirs(dest_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "dl")
        info(f"Downloading {spec['url']}")
        try:
            _download(spec["url"], archive)
        except Exception as e:  # noqa: BLE001
            warn(f"Download failed: {e}")
            return False
        # unwrap up to 3 nested archive layers (RustScan ships a .tar.gz inside a .zip)
        current = archive
        for layer in range(3):
            out = os.path.join(tmp, f"layer{layer}")
            if zipfile.is_zipfile(current):
                with zipfile.ZipFile(current) as z:
                    z.extractall(out)
            elif tarfile.is_tarfile(current):
                with tarfile.open(current) as t:
                    t.extractall(out)
            else:
                break
            files = [os.path.join(dp, f) for dp, _, fs in os.walk(out) for f in fs]
            hit = [f for f in files if os.path.basename(f) == binname]
            if hit:
                target = os.path.join(dest_dir, binname)
                shutil.copy2(hit[0], target)
                os.chmod(target, os.stat(target).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                ok(f"Installed {binname} -> {target}")
                return True
            nxt = [f for f in files if zipfile.is_zipfile(f) or tarfile.is_tarfile(f)]
            if not nxt:
                break
            current = nxt[0]
    return False


def install_tool(name, auto=False):
    spec = TOOLS[name]
    pm = detect_pkg_manager()
    plans = []   # (description, callable)
    if pm and pm in spec.get("pkg", {}):
        pkg = spec["pkg"][pm]

        def via_pkg(pm=pm, pkg=pkg):
            cmds, pre = _pkg_install_cmds(pm, pkg)
            for c in cmds:
                if run_live(c) == 0:
                    return True
                for p in pre:           # e.g. apt-get update, then retry once
                    run_live(p)
                if run_live(c) == 0:
                    return True
            return False
        plans.append((f"{pm} install {pkg}", via_pkg))
    if "release" in spec:
        plans.append(("GitHub release binary -> ~/.local/bin",
                      lambda s=spec["release"]: _install_release(s)))
    if "cargo" in spec and which("cargo"):
        plans.append((f"cargo install {spec['cargo']}",
                      lambda c=spec["cargo"]: run_live(["cargo", "install", c]) == 0))

    if not plans:
        warn(f"No automatic install method for '{name}' on this system.")
        return False

    if not auto:
        print(f"\n  {C.BOLD}{name}{C.RESET} is missing ({spec['why']}). Install methods, tried in order:")
        for i, (desc, _) in enumerate(plans, 1):
            print(f"    {i}. {desc}")
        try:
            ans = input(f"  Install {name} now? [Y/n] ").strip().lower()
        except EOFError:
            ans = "n"
        if ans not in ("", "y", "yes"):
            return False
    for desc, fn in plans:
        info(f"Trying: {desc}")
        try:
            if fn() and which(name):
                ok(f"{name} installed: {which(name)}")
                return True
        except Exception as e:  # noqa: BLE001
            warn(f"{desc} failed: {e}")
    err(f"Could not install {name}. Install it manually and re-run.")
    return False


def print_tool_table():
    print(f"  {C.BOLD}{'Tool':<14}{'Need':<13}{'Status':<10}Path / purpose{C.RESET}")
    for name, spec in TOOLS.items():
        path = which(name)
        st = f"{C.GREEN}found{C.RESET}" if path else f"{C.RED}missing{C.RESET}"
        print(f"  {name:<14}{spec['kind']:<13}{pad(st, 10)}{path or spec['why']}")
    print()


def ensure_tools(args):
    """Check tools, offer installs. Returns True if the scan can proceed."""
    needed = ["nmap"]
    if not args.skip_rustscan:
        needed.append("rustscan")
    needed.append("smbclient")
    if args.searchsploit:
        needed.append("searchsploit")
    for name in needed:
        if which(name):
            continue
        kind = TOOLS[name]["kind"]
        if args.no_install:
            warn(f"{name} is missing ({kind}) and --no-install was given.")
        else:
            install_tool(name, auto=args.auto_install)
        if not which(name):
            if kind == "required":
                err(f"Required tool '{name}' is not available. Cannot continue.")
                return False
            warn(f"Continuing without {name} ({TOOLS[name]['why']} will be skipped or degraded).")
    return True


# ---------------------------------------------------------------------------
# Target handling
# ---------------------------------------------------------------------------

def resolve_host(host):
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except socket.gaierror:
        try:
            return socket.getaddrinfo(host, None)[0][4][0]
        except socket.gaierror:
            return None


def expand_targets(raw_targets, outdir, max_hosts):
    """Turn IPs / hostnames / CIDRs into a list of (label, ip). CIDRs go through host discovery."""
    hosts = []
    for raw in raw_targets:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        if "/" in raw:
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                err(f"Invalid CIDR: {raw}")
                continue
            if net.num_addresses == 1:
                hosts.append((str(net.network_address), str(net.network_address)))
                continue
            info(f"Host discovery on {net} (nmap -sn)")
            xml_path = os.path.join(outdir, f"hostdiscovery_{str(net).replace('/', '_')}.xml")
            run(["nmap", "-sn", "-n", "-oX", xml_path, str(net)], timeout=1200)
            live = []
            if os.path.exists(xml_path):
                try:
                    for h in ET.parse(xml_path).findall("host"):
                        st, addr = h.find("status"), h.find("address")
                        if st is not None and st.get("state") == "up" and addr is not None:
                            live.append(addr.get("addr"))
                except ET.ParseError:
                    warn("Could not parse host discovery XML.")
            ok(f"{len(live)} live host(s) in {net}")
            hosts.extend((ip, ip) for ip in live)
        else:
            ip = resolve_host(raw)
            if not ip:
                err(f"Cannot resolve {raw} - skipped.")
                continue
            hosts.append((raw, ip))
    seen, uniq = set(), []
    for label, ip in hosts:
        if ip not in seen:
            seen.add(ip)
            uniq.append((label, ip))
    if len(uniq) > max_hosts:
        warn(f"{len(uniq)} hosts found, limiting to --max-hosts {max_hosts}.")
        uniq = uniq[:max_hosts]
    return uniq


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def rustscan_discover(target, outdir, ports="1-65535", ulimit=5000, batch=4500):
    raw_path = os.path.join(outdir, "rustscan_raw.txt")
    cmd = ["rustscan", "-a", target, "-r", ports, "--ulimit", str(ulimit), "-b", str(batch), "-g"]
    rc, out, errtxt = run(cmd, timeout=1200)
    with open(raw_path, "w") as f:
        f.write(out or "")
        if errtxt:
            f.write("\n--- stderr ---\n" + errtxt)
    found = set()
    for line in (out or "").splitlines():
        m = re.search(r"\[([0-9,\s]+)\]", line)
        if m and "->" in line:
            found.update(p.strip() for p in m.group(1).split(",") if p.strip().isdigit())
    return sorted(found, key=int)


def nmap_open_ports(target, xml_path, extra, timeout):
    cmd = ["nmap", "-Pn", "-n", "--open", "-oX", xml_path] + extra + [target]
    run(cmd, timeout=timeout)
    ports = set()
    if os.path.exists(xml_path):
        try:
            for p in ET.parse(xml_path).findall(".//port"):
                st = p.find("state")
                if st is not None and st.get("state") == "open" and p.get("protocol") == "tcp":
                    ports.add(p.get("portid"))
        except ET.ParseError:
            warn(f"Could not parse {xml_path}")
    return sorted(ports, key=int)


def tcp_connect_verify(ip, ports, timeout=3.0, attempts=2):
    """Real TCP connect check. Returns (verified, failed)."""
    def check(p):
        for _ in range(attempts):
            try:
                with socket.create_connection((ip, int(p)), timeout=timeout):
                    return p, True
            except OSError:
                time.sleep(0.3)
        return p, False

    verified, failed = [], []
    if not ports:
        return verified, failed
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for p, good in ex.map(check, ports):
            (verified if good else failed).append(p)
    return sorted(verified, key=int), sorted(failed, key=int)


# ---------------------------------------------------------------------------
# nmap scans + parsing
# ---------------------------------------------------------------------------

def nmap_tcp_scan(target, ports, outdir):
    if not ports:
        return None
    xml_path = os.path.join(outdir, "tcp_scan.xml")
    cmd = ["nmap", "-sV", "-sC", "-Pn", "-n", "--max-retries", "2", "-p", ",".join(ports),
           "-oX", xml_path, target]
    run(cmd, timeout=3000)
    return xml_path if os.path.exists(xml_path) else None


def nmap_udp_scan(target, outdir, top_ports):
    xml_path = os.path.join(outdir, "udp_scan.xml")
    cmd = ["nmap", "-sU", "-sV", "-Pn", "-n", "--top-ports", str(top_ports),
           "--version-intensity", "5", "--max-retries", "2", "-oX", xml_path, target]
    run(cmd, timeout=3600)
    return xml_path if os.path.exists(xml_path) else None


def parse_nmap_xml(xml_path, proto_label):
    """Return port entries. State 'open|filtered' is kept but flagged unconfirmed later."""
    results = []
    if not xml_path or not os.path.exists(xml_path):
        return results
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        warn(f"Could not parse {xml_path}")
        return results
    for host in tree.findall("host"):
        ip = "?"
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
                break
        for port in host.findall("./ports/port"):
            st = port.find("state")
            state = st.get("state") if st is not None else "unknown"
            if state not in ("open", "open|filtered"):
                continue
            svc = port.find("service")
            d = {"name": "", "product": "", "version": "", "extrainfo": "", "tunnel": "",
                 "method": "", "cpe": []}
            if svc is not None:
                for k in ("product", "version", "extrainfo", "tunnel", "method"):
                    d[k] = svc.get(k, "")
                d["name"] = svc.get("name", "")
                d["cpe"] = [c.text for c in svc.findall("cpe") if c.text]
            scripts = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
            results.append({
                "host": ip,
                "proto": (port.get("protocol") or proto_label).upper(),
                "port": port.get("portid"),
                "state": state,
                "reason": (st.get("reason") if st is not None else ""),
                "service": d["name"], "product": d["product"], "version": d["version"],
                "extrainfo": d["extrainfo"], "tunnel": d["tunnel"], "method": d["method"],
                "cpe": d["cpe"], "scripts": scripts,
                "confidence": "", "evidence": [],
            })
    return results


def classify_entry(e, tcp_verified):
    """Assign a confidence level to a port entry."""
    if e["proto"] == "TCP":
        if e["state"] == "open" and (not tcp_verified or e["port"] in tcp_verified):
            e["confidence"] = "confirmed"
            e["evidence"].append("nmap open + TCP connect OK")
        else:
            e["confidence"] = "probable"
            e["evidence"].append("nmap open, TCP connect not reproduced")
    else:  # UDP
        if e["state"] == "open" and e["reason"] == "udp-response":
            e["confidence"] = "confirmed"
            e["evidence"].append("UDP response received")
        elif e["state"] == "open":
            e["confidence"] = "probable"
            e["evidence"].append("nmap reports open (" + (e["reason"] or "no reason") + ")")
        else:
            e["confidence"] = "unconfirmed"
            e["evidence"].append("open|filtered: no reply; may be filtered or a silent service")


# Service-aware NSE script selection (second pass, after we know what is really there)
SERVICE_SCRIPTS = {
    "ftp": ["ftp-anon", "ftp-syst"],
    "ssh": ["ssh-auth-methods", "ssh2-enum-algos"],
    "telnet": ["telnet-encryption"],
    "smtp": ["smtp-commands", "smtp-open-relay"],
    "domain": ["dns-recursion", "dns-nsid"],
    "http": ["http-title", "http-methods", "http-robots.txt", "http-headers"],
    "ssl": ["ssl-cert", "ssl-enum-ciphers"],
    "smb": ["smb-os-discovery", "smb-protocols", "smb2-security-mode", "smb-security-mode",
            "smb-enum-shares", "smb-enum-users"],
    "snmp": ["snmp-info"],
    "ms-wbt-server": ["rdp-ntlm-info", "rdp-enum-encryption"],
    "mysql": ["mysql-info"],
    "ms-sql": ["ms-sql-info", "ms-sql-ntlm-info"],
    "redis": ["redis-info"],
    "mongodb": ["mongodb-info"],
    "ldap": ["ldap-rootdse"],
    "nfs": ["nfs-showmount"],
    "rpcbind": ["rpcinfo"],
    "vnc": ["vnc-info"],
}


def pick_followup_scripts(entries):
    scripts = set()
    for e in entries:
        s = e["service"].lower()
        if "http" in s:
            scripts.update(SERVICE_SCRIPTS["http"])
        if e["tunnel"] == "ssl" or s in ("https", "imaps", "pop3s", "ldaps", "ssl/http"):
            scripts.update(SERVICE_SCRIPTS["ssl"])
        if s in ("microsoft-ds", "netbios-ssn") or e["port"] in ("445", "139"):
            scripts.update(SERVICE_SCRIPTS["smb"])
        for key in ("ftp", "ssh", "telnet", "smtp", "domain", "snmp", "ms-wbt-server", "mysql",
                    "redis", "mongodb", "ldap", "nfs", "rpcbind", "vnc"):
            if s == key or s.startswith(key):
                scripts.update(SERVICE_SCRIPTS[key])
        if s.startswith("ms-sql"):
            scripts.update(SERVICE_SCRIPTS["ms-sql"])
    return sorted(scripts)


def nmap_followup(target, entries, outdir, vuln):
    tcp_ports = sorted({e["port"] for e in entries if e["proto"] == "TCP"}, key=int)
    udp_ports = sorted({e["port"] for e in entries if e["proto"] == "UDP" and e["state"] == "open"},
                       key=int) if is_root() else []
    scripts = pick_followup_scripts(entries)
    if vuln:
        scripts.append("vuln")
    if not scripts or not (tcp_ports or udp_ports):
        return []
    plist = []
    if tcp_ports:
        plist.append("T:" + ",".join(tcp_ports))
    if udp_ports:
        plist.append("U:" + ",".join(udp_ports))
    xml_path = os.path.join(outdir, "followup_scripts.xml")
    scan_type = ["-sS", "-sU"] if udp_ports else []
    cmd = ["nmap", "-Pn", "-n", "--max-retries", "2"] + scan_type + \
          ["-p", ",".join(plist), "--script", ",".join(scripts), "-oX", xml_path, target]
    run(cmd, timeout=3600)
    return parse_nmap_xml(xml_path, "tcp")


def merge_followup(entries, followup):
    idx = {(e["host"], e["proto"], e["port"]): e for e in entries}
    for f in followup:
        key = (f["host"], f["proto"], f["port"])
        if key in idx:
            idx[key]["scripts"].update(f["scripts"])


# ---------------------------------------------------------------------------
# Active validation checks (independent of nmap)
# ---------------------------------------------------------------------------

def check_ftp_anonymous(ip, port):
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, int(port), timeout=8)
        banner = ftp.getwelcome()
        ftp.login("anonymous", "anonymous@example.com")
        try:
            listing = ftp.nlst()
        except ftplib.all_errors:
            listing = []
        ftp.quit()
        return {"anonymous": True, "entries": len(listing), "sample": listing[:5], "banner": banner}
    except ftplib.error_perm as e:
        return {"anonymous": False, "error": str(e)}
    except (OSError, EOFError, ftplib.Error) as e:
        return {"anonymous": None, "error": str(e)}


def check_smb_null_session(ip, port):
    if not which("smbclient"):
        return {"null_session": None, "error": "smbclient not installed"}
    cmd = ["smbclient", "-L", f"//{ip}", "-N", "-g", "-p", str(port)]
    rc, out, errtxt = run(cmd, timeout=40, quiet=True)
    shares = []
    for line in (out or "").splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] in ("Disk", "Printer", "IPC"):
            shares.append({"type": parts[0], "name": parts[1], "comment": parts[2] if len(parts) > 2 else ""})
    if shares:
        return {"null_session": True, "shares": shares}
    blob = (out or "") + (errtxt or "")
    if any(x in blob for x in ("NT_STATUS_ACCESS_DENIED", "NT_STATUS_LOGON_FAILURE", "session setup failed")):
        return {"null_session": False, "error": "access denied"}
    return {"null_session": None, "error": (errtxt or "no usable response").strip()[:200]}


def http_probe(ip, port, use_ssl):
    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{ip}:{port}/"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (netrecon)"})
    try:
        try:
            r = opener.open(req, timeout=8)
        except urllib.error.HTTPError as he:
            r = he
        body = r.read(65536).decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {"url": url, "status": getattr(r, "status", None) or r.code,
                "server": r.headers.get("Server", ""),
                "title": (m.group(1).strip()[:100] if m else ""),
                "location": r.headers.get("Location", "")}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "error": str(e)[:120]}


def is_ssl_web(e):
    return e["tunnel"] == "ssl" or e["service"].lower() in ("https", "https-alt", "ssl/http")


# ---------------------------------------------------------------------------
# Findings engine
# ---------------------------------------------------------------------------

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONF_RANK = {"confirmed": 0, "probable": 1, "lead": 2, "unconfirmed": 3}


def sev_color(sev):
    return {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.YELLOW,
            "low": C.BLUE, "info": C.DIM}.get(sev, "")


class Findings:
    def __init__(self):
        self.items = []

    def add(self, sev, title, host, port, proto, evidence, confidence, source):
        for it in self.items:
            if (it["title"], it["host"], it["port"], it["proto"]) == (title, host, port, proto):
                if CONF_RANK.get(confidence, 9) < CONF_RANK.get(it["confidence"], 9):
                    it["confidence"] = confidence
                if evidence not in it["evidence"]:
                    it["evidence"] += " | " + evidence
                if source not in it["source"].split("+"):
                    it["source"] += "+" + source
                return
        self.items.append({"severity": sev, "title": title, "host": host, "port": port,
                           "proto": proto, "evidence": evidence, "confidence": confidence,
                           "source": source})

    def sorted(self):
        return sorted(self.items, key=lambda f: (SEV_ORDER[f["severity"]], f["host"],
                                                 int(f["port"]) if str(f["port"]).isdigit() else 0))


def first_line(text, n=160):
    for ln in text.splitlines():
        ln = ln.strip()
        if ln:
            return ln[:n]
    return ""


def parse_smb_shares(text):
    """Yield (share, anonymous_access) from smb-enum-shares output. Strict: '<none>' is not access."""
    share = None
    for line in text.splitlines():
        m = re.match(r"^\s*\\\\[^\\]+\\(.+?):\s*$", line)
        if m:
            share = m.group(1)
            continue
        m = re.match(r"^\s*Anonymous access:\s*(\S+)", line)
        if m and share:
            yield share, m.group(1)
            share = None


def analyze_scripts(entries, F):
    """Turn nmap script output into findings with strict, false-positive-averse rules."""
    for e in entries:
        host, port, proto = e["host"], e["port"], e["proto"]
        sc = e["scripts"]
        low = {k: v.lower() for k, v in sc.items()}

        # --- FTP ---
        if "ftp-anon" in sc and "anonymous ftp login allowed" in low["ftp-anon"]:
            F.add("high", "Anonymous FTP login allowed", host, port, proto,
                  "nmap ftp-anon: " + first_line(sc["ftp-anon"]), "probable", "nmap")

        # --- SMB ---
        if "smb2-security-mode" in sc:
            t = low["smb2-security-mode"]
            if "signing enabled but not required" in t:
                F.add("medium", "SMB signing not required (NTLM relay possible)", host, port, proto,
                      "smb2-security-mode: message signing enabled but not required", "confirmed", "nmap")
            elif "signing disabled" in t:
                F.add("high", "SMB signing disabled", host, port, proto,
                      "smb2-security-mode: signing disabled", "confirmed", "nmap")
        if "smb-security-mode" in sc:
            t = low["smb-security-mode"]
            if re.search(r"message_signing:\s*disabled", t):
                F.add("medium", "SMBv1 message signing disabled", host, port, proto,
                      "smb-security-mode: message_signing disabled", "confirmed", "nmap")
            if re.search(r"account_used:\s*guest", t):
                F.add("medium", "SMB guest account accepted", host, port, proto,
                      "smb-security-mode: account_used: guest", "probable", "nmap")
        if "smb-protocols" in sc and re.search(r"nt lm 0\.12|smbv1", low["smb-protocols"]):
            F.add("medium", "SMBv1 protocol enabled", host, port, proto,
                  "smb-protocols lists NT LM 0.12 (SMBv1)", "confirmed", "nmap")
        if "smb-enum-shares" in sc:
            for share, access in parse_smb_shares(sc["smb-enum-shares"]):
                if access.strip("<>").upper() == "NONE" or share.upper() == "IPC$":
                    continue
                sev = "high" if "WRITE" in access.upper() else "medium"
                F.add(sev, f"SMB share '{share}' accessible anonymously ({access})", host, port, proto,
                      "nmap smb-enum-shares: Anonymous access " + access, "probable", "nmap")
        if "smb-enum-users" in sc and re.search(r"\\[\w.$-]+\s*\(", sc["smb-enum-users"]):
            F.add("medium", "SMB user enumeration possible (null session)", host, port, proto,
                  "smb-enum-users returned accounts", "probable", "nmap")

        # --- TLS ---
        if "ssl-enum-ciphers" in sc:
            t = sc["ssl-enum-ciphers"]
            for pname in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                if re.search(rf"^\s*{re.escape(pname)}:", t, re.M):
                    F.add("medium", f"Deprecated protocol {pname} supported", host, port, proto,
                          "ssl-enum-ciphers lists " + pname, "confirmed", "nmap")
            if re.search(r"least strength:\s*[DEF]\b", t):
                F.add("medium", "Weak TLS cipher suites offered (grade D-F)", host, port, proto,
                      "ssl-enum-ciphers least strength D/E/F", "confirmed", "nmap")
            if "sweet32" in t.lower():
                F.add("low", "64-bit block cipher (SWEET32) offered", host, port, proto,
                      "ssl-enum-ciphers: SWEET32 warning", "confirmed", "nmap")
        if "ssl-cert" in sc:
            t = sc["ssl-cert"]
            m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", t)
            if m:
                try:
                    if datetime.strptime(m.group(1), "%Y-%m-%d") < datetime.now():
                        F.add("medium", "TLS certificate expired", host, port, proto,
                              f"ssl-cert not valid after {m.group(1)}", "confirmed", "nmap")
                except ValueError:
                    pass
            subj = re.search(r"Subject:\s*(.+)", t)
            issuer = re.search(r"Issuer:\s*(.+)", t)
            if subj and issuer and subj.group(1).strip() == issuer.group(1).strip():
                F.add("low", "Self-signed TLS certificate", host, port, proto,
                      "subject == issuer", "confirmed", "nmap")

        # --- HTTP ---
        if "http-methods" in sc:
            m = re.search(r"Potentially risky methods:\s*(.+)", sc["http-methods"])
            if m:
                F.add("low", f"Risky HTTP methods enabled: {m.group(1).strip()}", host, port, proto,
                      "http-methods", "probable", "nmap")

        # --- remote access / databases / misc ---
        if "ssh-auth-methods" in sc and "password" in low["ssh-auth-methods"]:
            F.add("info", "SSH password authentication enabled", host, port, proto,
                  "ssh-auth-methods lists password", "confirmed", "nmap")
        if "vnc-info" in sc:
            m = re.search(r"security types:(.*?)(?:\n\S|\Z)", low["vnc-info"], re.S)
            if m and re.search(r"\bnone\b", m.group(1)):
                F.add("critical", "VNC allows connections without authentication", host, port, proto,
                      "vnc-info security type: None", "probable", "nmap")
        if "redis-info" in sc and "redis_version" in low["redis-info"]:
            F.add("high", "Redis answers INFO without authentication", host, port, proto,
                  "redis-info returned server details", "confirmed", "nmap")
        if "mongodb-info" in sc and "version" in low["mongodb-info"] and "error" not in low["mongodb-info"][:40]:
            F.add("high", "MongoDB reachable without authentication", host, port, proto,
                  "mongodb-info returned server details", "probable", "nmap")
        if "nfs-showmount" in sc and sc["nfs-showmount"].strip():
            F.add("medium", "NFS exports visible to unauthenticated client", host, port, proto,
                  first_line(sc["nfs-showmount"]), "confirmed", "nmap")
        if "snmp-info" in sc and "error" not in low["snmp-info"][:30]:
            F.add("medium", "SNMP responds to default community string", host, port, proto,
                  "snmp-info returned system data (community 'public')", "confirmed", "nmap")
        if "dns-recursion" in sc and "recursion appears to be enabled" in low["dns-recursion"]:
            F.add("low", "DNS recursion enabled (open resolver)", host, port, proto,
                  "dns-recursion", "confirmed", "nmap")
        if "smtp-open-relay" in sc and re.search(r"server (appears to be|is) an open relay", low["smtp-open-relay"]):
            F.add("high", "SMTP open relay", host, port, proto, "smtp-open-relay", "probable", "nmap")
        if "rdp-enum-encryption" in sc and re.search(r"rdp security layer:\s*success", low["rdp-enum-encryption"]):
            F.add("low", "Legacy RDP security layer (non-NLA) accepted", host, port, proto,
                  "rdp-enum-encryption", "probable", "nmap")
        if e["service"] == "telnet":
            F.add("medium", "Cleartext remote login service (telnet) exposed", host, port, proto,
                  "service detected as telnet", "confirmed", "nmap")
        if e["service"] == "tftp":
            F.add("medium", "TFTP service exposed (no authentication by design)", host, port, proto,
                  "service detected as tftp", "probable", "nmap")

        # --- generic NSE vuln output (strict: 'NOT VULNERABLE' never matches) ---
        for sid, out in sc.items():
            if sid.startswith("_netrecon") or sid == "ssl-enum-ciphers":
                continue
            m = re.search(r"State:\s*(LIKELY VULNERABLE|VULNERABLE)\b", out)
            if m:
                title = first_line(out.replace("VULNERABLE:", "")) or sid
                cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", out)))
                label = f"[{sid}] {title}" + (f" ({', '.join(cves)})" if cves else "")
                state = m.group(1)
                F.add("high" if state == "VULNERABLE" else "medium", label, host, port, proto,
                      f"NSE {sid} reports State: {state}",
                      "probable" if state == "VULNERABLE" else "unconfirmed", "nmap")


def run_active_checks(entries, F):
    """Independent checks that validate (or refute) what nmap reported. Run AFTER analyze_scripts."""
    web_targets = []
    smb_done = set()
    for e in entries:
        host, port, proto = e["host"], e["port"], e["proto"]
        if proto != "TCP":
            continue
        s = e["service"].lower()

        if s == "ftp":
            res = check_ftp_anonymous(host, port)
            e["scripts"]["_netrecon_ftp_anon"] = json.dumps(res)
            if res.get("anonymous") is True:
                extra = f" ({res['entries']} entries visible)" if res["entries"] else ""
                F.add("high", "Anonymous FTP login allowed", host, port, proto,
                      "ftplib anonymous login succeeded" + extra, "confirmed", "active")
            elif res.get("anonymous") is False:
                for it in F.items:
                    if it["title"] == "Anonymous FTP login allowed" and it["host"] == host and it["port"] == port:
                        it["confidence"] = "unconfirmed"
                        it["evidence"] += " | NOT reproduced by direct login (" + res.get("error", "") + ")"

        if (s in ("microsoft-ds", "netbios-ssn") or port in ("445", "139")) and host not in smb_done:
            smb_done.add(host)
            res = check_smb_null_session(host, port)
            e["scripts"]["_netrecon_smb_null"] = json.dumps(res)
            if res.get("null_session") is True:
                names = ", ".join(x["name"] for x in res["shares"])
                F.add("medium", "SMB null session allowed (share listing without credentials)",
                      host, port, proto, f"smbclient -N listed: {names}", "confirmed", "active")

        if "http" in s:
            res = http_probe(host, port, is_ssl_web(e))
            e["scripts"]["_netrecon_http"] = json.dumps(res)
            if "error" not in res:
                web_targets.append({"host": host, "port": port, "ssl": is_ssl_web(e), **res})
    return web_targets


def run_searchsploit(entries, F):
    if not which("searchsploit"):
        return
    seen = set()
    for e in entries:
        prod, ver = e["product"].strip(), e["version"].strip()
        if not prod or not ver or (prod, ver) in seen:
            continue
        seen.add((prod, ver))
        m = re.match(r"(\d+(?:\.\d+)?)", ver)
        if not m:
            continue
        prefix = m.group(1)
        rc, out, _ = run(["searchsploit", "--json", f"{prod} {ver}"], timeout=60, quiet=True)
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            continue
        hits = []
        for r in data.get("RESULTS_EXPLOIT", []):
            title = r.get("Title", "")
            if prod.split()[0].lower() in title.lower() and prefix in title:
                hits.append(f"EDB-{r.get('EDB-ID')}: {title}")
        if hits:
            F.add("info", f"Public exploit references for {prod} {ver} (manual verification required)",
                  e["host"], e["port"], e["proto"], "; ".join(hits[:5]), "lead", "searchsploit")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def entry_version(e):
    return " ".join(x for x in (e["product"], e["version"], e["extrainfo"]) if x).strip()


CONF_COLOR = {"confirmed": "GREEN", "probable": "YELLOW", "unconfirmed": "RED", "lead": "BLUE"}


def conf_label(c):
    return f"{getattr(C, CONF_COLOR.get(c, 'RESET'), '')}{c}{C.RESET}"


def print_table(headers, rows):
    widths = [max(vlen(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    print("  " + " | ".join(pad(f"{C.BOLD}{h}{C.RESET}", widths[i]) for i, h in enumerate(headers)))
    print("  " + "-+-".join("-" * w for w in widths))
    for r in rows:
        print("  " + " | ".join(pad(str(c), widths[i]) for i, c in enumerate(r)))


def port_rows(entries):
    return [[e["host"], e["proto"], e["port"], e["state"], e["service"] or "-",
             entry_version(e) or "-", conf_label(e["confidence"])]
            for e in sorted(entries, key=lambda x: (x["host"], x["proto"], int(x["port"])))]


def web_hint_lines(web_targets):
    return [f"{'https' if w['ssl'] else 'http'}://{w['host']}:{w['port']}  status={w.get('status')}  "
            f"title='{w.get('title', '')}'  server='{w.get('server', '')}'" for w in web_targets]


def next_steps(entries):
    svcs = {e["service"].lower() for e in entries}
    steps = []
    if any("http" in s for s in svcs):
        steps.append("Web services found -> run WebRecon against them (directory + subdomain enumeration).")
    if svcs & {"microsoft-ds", "netbios-ssn"}:
        steps.append("SMB exposed -> follow up with enum4linux-ng / smbmap / netexec for shares and RID enumeration.")
    if "ftp" in svcs:
        steps.append("FTP exposed -> review readable content for credentials/config; check write access manually.")
    if "snmp" in svcs:
        steps.append("SNMP answering -> walk the MIB (snmpwalk -v2c -c public) and test other community strings.")
    if any(s.startswith("ldap") for s in svcs):
        steps.append("LDAP exposed -> query naming contexts / anonymous bind with ldapsearch.")
    if "domain" in svcs:
        steps.append("DNS exposed -> test zone transfer (dig axfr) for known domains.")
    if svcs & {"mysql", "ms-sql-s", "postgresql", "redis", "mongodb", "oracle-tns"}:
        steps.append("Database exposed -> check authentication requirements and version-specific issues.")
    return steps


def stats(entries, F):
    return {
        "tcp": sum(1 for e in entries if e["proto"] == "TCP" and e["confidence"] != "unconfirmed"),
        "udp_open": sum(1 for e in entries if e["proto"] == "UDP" and e["confidence"] in ("confirmed", "probable")),
        "udp_unconf": sum(1 for e in entries if e["proto"] == "UDP" and e["confidence"] == "unconfirmed"),
        "findings": len(F.items),
        "confirmed": sum(1 for f in F.items if f["confidence"] == "confirmed"),
        "unconfirmed": sum(1 for f in F.items if f["confidence"] == "unconfirmed"),
    }


def build_summary(ctx):
    entries, F = ctx["entries"], ctx["findings"]
    st = stats(entries, F)
    L = [f"# NetRecon summary - {ctx['label']}", "",
         f"- Scan started : {ctx['start'].isoformat(timespec='seconds')}",
         f"- Duration     : {ctx['elapsed']}",
         f"- Hosts scanned: {', '.join(ctx['hosts'])}",
         f"- Privileges   : {'root (SYN + UDP scans)' if is_root() else 'non-root (connect scans, no UDP)'}",
         "", "## Validation",
         f"- TCP ports verified open (nmap + TCP connect) : {st['tcp']}",
         f"- UDP ports open                               : {st['udp_open']}",
         f"- UDP open|filtered (NOT counted as open)      : {st['udp_unconf']}",
         f"- Discovery hits dropped (no TCP connect)      : {ctx['dropped']}",
         f"- Findings: {st['findings']} total, {st['confirmed']} confirmed, {st['unconfirmed']} unconfirmed",
         "", "## Open services",
         "| Host | Proto | Port | Service | Version | Confidence |", "|---|---|---|---|---|---|"]
    for e in sorted(entries, key=lambda x: (x["host"], x["proto"], int(x["port"]))):
        L.append(f"| {e['host']} | {e['proto']} | {e['port']} | {e['service'] or '-'} | "
                 f"{entry_version(e) or '-'} | {e['confidence']} |")
    L += ["", "## Findings"]
    if F.items:
        L += ["| Severity | Confidence | Host:Port | Finding | Evidence |", "|---|---|---|---|---|"]
        for f in F.sorted():
            ev = f["evidence"][:200].replace("|", "/")
            L.append(f"| {f['severity']} | {f['confidence']} | {f['host']}:{f['port']}/{f['proto']} | "
                     f"{f['title'].replace('|', '/')} | {ev} |")
    else:
        L.append("No findings from the checks that were run. This is not proof of absence.")
    if ctx["web"]:
        L += ["", "## Web endpoints"] + [f"- {x}" for x in web_hint_lines(ctx["web"])]
    steps = next_steps(entries)
    if steps:
        L += ["", "## Suggested next steps"] + [f"- {s}" for s in steps]
    L += ["", "## Commands executed"] + [f"- `{c}`" for c in ctx["commands"]]
    L += ["", "_Confidence: confirmed = reproduced by an independent check or direct protocol evidence; "
              "probable = reported by nmap only; unconfirmed = ambiguous or not reproducible "
              "(e.g. UDP open|filtered); lead = reference for manual verification._"]
    return L


def print_console_report(ctx):
    entries, F = ctx["entries"], ctx["findings"]
    st = stats(entries, F)
    print("\n" + "=" * 78)
    print(f" {C.BOLD}OPEN PORTS / SERVICES{C.RESET}")
    print("=" * 78)
    if entries:
        print_table(["Host", "Proto", "Port", "State", "Service", "Version / Banner", "Confidence"],
                    port_rows(entries))
    else:
        print("  none")
    print("\n" + "=" * 78)
    print(f" {C.BOLD}FINDINGS{C.RESET}")
    print("=" * 78)
    if F.items:
        print_table(["Severity", "Confidence", "Where", "Finding"],
                    [[f"{sev_color(f['severity'])}{f['severity'].upper()}{C.RESET}", conf_label(f["confidence"]),
                      f"{f['host']}:{f['port']}/{f['proto']}", f["title"][:70]] for f in F.sorted()])
    else:
        print("  No findings from the checks that were run (not proof of absence).")

    sev_counts = {}
    for f in F.items:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    print("\n" + "=" * 78)
    print(f" {C.BOLD}SUMMARY - {ctx['label']}{C.RESET}")
    print("=" * 78)
    print(f" Duration              : {ctx['elapsed']}")
    print(f" Hosts                 : {', '.join(ctx['hosts'])}")
    print(f" Verified TCP ports    : {st['tcp']}")
    print(f" Open UDP ports        : {st['udp_open']}   (open|filtered not counted: {st['udp_unconf']})")
    print(f" Discovery hits dropped: {ctx['dropped']}  (no TCP connect -> not reported as open)")
    svcs = sorted({e["service"] for e in entries if e["service"]})
    print(f" Distinct services     : {len(svcs)}" + (f"  -> {', '.join(svcs)}" if svcs else ""))
    sev_str = ", ".join(f"{sev_color(s)}{s}:{n}{C.RESET}" for s, n in
                        sorted(sev_counts.items(), key=lambda kv: SEV_ORDER[kv[0]])) or "none"
    print(f" Findings              : {st['findings']} ({sev_str}); {st['confirmed']} confirmed, "
          f"{st['unconfirmed']} unconfirmed")
    if ctx["web"]:
        print("\n Web endpoints:")
        for line in web_hint_lines(ctx["web"]):
            print(f"   - {line}")
    steps = next_steps(entries)
    if steps:
        print("\n Suggested next steps:")
        for s in steps:
            print(f"   - {s}")
    print("=" * 78 + "\n")


def save_reports(outdir, ctx):
    entries, F = ctx["entries"], ctx["findings"]
    paths = {}
    p = os.path.join(outdir, "ports.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Host", "Proto", "Port", "State", "Service", "Version", "Confidence", "Evidence"])
        for e in entries:
            w.writerow([e["host"], e["proto"], e["port"], e["state"], e["service"],
                        entry_version(e), e["confidence"], "; ".join(e["evidence"])])
    paths["ports.csv"] = p
    p = os.path.join(outdir, "findings.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Severity", "Confidence", "Host", "Port", "Proto", "Finding", "Evidence", "Source"])
        for x in F.sorted():
            w.writerow([x["severity"], x["confidence"], x["host"], x["port"], x["proto"],
                        x["title"], x["evidence"], x["source"]])
    paths["findings.csv"] = p
    p = os.path.join(outdir, "report.json")
    with open(p, "w") as f:
        json.dump({"tool": f"netrecon {VERSION}", "label": ctx["label"], "hosts": ctx["hosts"],
                   "started": ctx["start"].isoformat(), "duration": str(ctx["elapsed"]),
                   "root": is_root(), "dropped_discovery_hits": ctx["dropped"],
                   "stats": stats(entries, F), "ports": entries, "findings": F.sorted(),
                   "web_endpoints": ctx["web"], "commands": ctx["commands"]}, f, indent=2, default=str)
    paths["report.json"] = p
    p = os.path.join(outdir, "summary.md")
    with open(p, "w") as f:
        f.write("\n".join(build_summary(ctx)))
    paths["summary.md"] = p
    return paths


# ---------------------------------------------------------------------------
# Per-host pipeline
# ---------------------------------------------------------------------------

def scan_host(label, ip, args, base_out):
    host_out = base_out if args.single else os.path.join(base_out, ip.replace(":", "_"))
    os.makedirs(host_out, exist_ok=True)
    print(f"\n{C.BOLD}{C.MAGENTA}=== Target: {label} ({ip}) ==={C.RESET}")

    # 1) discovery
    if not args.skip_rustscan and which("rustscan"):
        discovered = rustscan_discover(ip, host_out, ports=args.ports)
        ok(f"RustScan: {len(discovered)} port(s)")
    else:
        info("Using nmap for discovery." if args.skip_rustscan else "RustScan unavailable; using nmap for discovery.")
        flag = ["-p-", "--min-rate", "3000", "-T4"] if args.ports == "1-65535" else ["-p", args.ports, "-T4"]
        discovered = nmap_open_ports(ip, os.path.join(host_out, "discovery.xml"), flag, 2400)
        ok(f"nmap discovery: {len(discovered)} port(s)")

    if not args.no_crosscheck:
        cc = nmap_open_ports(ip, os.path.join(host_out, "crosscheck_top1000.xml"),
                             ["--top-ports", "1000", "-T4"], 900)
        extra = sorted(set(cc) - set(discovered), key=int)
        if extra:
            warn(f"Cross-check found {len(extra)} port(s) the sweep missed: {', '.join(extra)}")
        discovered = sorted(set(discovered) | set(cc), key=int)

    # 2) verify
    verified, dropped = tcp_connect_verify(ip, discovered)
    if dropped:
        warn(f"{len(dropped)} discovered port(s) failed a TCP connect and were dropped: {', '.join(dropped)}")
    ok(f"{len(verified)} TCP port(s) verified open: {', '.join(verified) if verified else 'none'}")

    # 3) fingerprint
    entries = []
    if verified:
        entries += parse_nmap_xml(nmap_tcp_scan(ip, verified, host_out), "tcp")
    for e in entries:
        classify_entry(e, set(verified))

    if not args.skip_udp:
        if not is_root():
            warn("UDP scan needs root privileges - skipped (re-run with sudo to include UDP).")
        else:
            udp = parse_nmap_xml(nmap_udp_scan(ip, host_out, args.udp_top), "udp")
            for e in udp:
                classify_entry(e, None)
            entries += udp
    else:
        info("UDP scan skipped by request.")

    return {"label": label, "ip": ip, "entries": entries, "dropped": len(dropped), "out": host_out}


def finish_host(h, args):
    entries, F = h["entries"], Findings()
    h["web"] = []
    if entries:
        info("Running service-aware script pass...")
        merge_followup(entries, nmap_followup(h["ip"], entries, h["out"], args.vuln))
        analyze_scripts(entries, F)            # what nmap claims
        info("Running active validation checks...")
        h["web"] = run_active_checks(entries, F)   # independent confirmation / refutation
        if args.searchsploit:
            run_searchsploit(entries, F)
    h["findings"] = F
    return h


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def confirm_authorization(args):
    if args.yes:
        return True
    if not sys.stdin.isatty():
        err("Non-interactive session: pass --yes to confirm you are authorized to test the target(s).")
        return False
    print(f"  {C.YELLOW}Scanning systems without permission is illegal in most jurisdictions.{C.RESET}")
    return input("  Do you have authorization to test these target(s)? [y/N] ").strip().lower() in ("y", "yes")


def main():
    ap = argparse.ArgumentParser(
        description="NetRecon - verified network enumeration (rustscan + nmap + active checks).")
    ap.add_argument("-t", "--target", action="append", help="IP, hostname or CIDR (repeatable)")
    ap.add_argument("-iL", "--target-list", help="File with one target per line")
    ap.add_argument("-o", "--outdir", help="Output directory (default ./recon_<target>_<ts>)")
    ap.add_argument("--ports", default="1-65535", help="TCP range for discovery (default 1-65535)")
    ap.add_argument("--udp-top", type=int, default=100, help="Top UDP ports to scan (default 100)")
    ap.add_argument("--skip-rustscan", action="store_true", help="Use nmap for discovery")
    ap.add_argument("--skip-udp", action="store_true", help="Skip UDP scan")
    ap.add_argument("--no-crosscheck", action="store_true", help="Skip the nmap top-1000 cross-check")
    ap.add_argument("--vuln", action="store_true", help="Also run nmap 'vuln' category scripts (intrusive)")
    ap.add_argument("--searchsploit", action="store_true", help="Look up public exploit references")
    ap.add_argument("--max-hosts", type=int, default=64, help="Cap hosts when scanning CIDRs (default 64)")
    ap.add_argument("--check-tools", action="store_true", help="Show tool status and exit")
    ap.add_argument("--auto-install", action="store_true", help="Install missing tools without prompting")
    ap.add_argument("--no-install", action="store_true", help="Never offer to install tools")
    ap.add_argument("-y", "--yes", action="store_true", help="Confirm authorization (non-interactive)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--no-banner", action="store_true")
    args = ap.parse_args()

    if sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR"):
        C.enable()
    if not args.no_banner:
        print_banner()

    if platform.system() == "Windows":
        err("Windows is not supported natively. Use WSL, Linux or macOS.")
        return 1
    if args.check_tools:
        print_tool_table()
        return 0

    raw = list(args.target or [])
    if args.target_list:
        try:
            with open(args.target_list) as f:
                raw += [ln.strip() for ln in f if ln.strip()]
        except OSError as e:
            err(f"Cannot read {args.target_list}: {e}")
            return 1
    if not raw:
        ap.error("a target is required (-t or -iL)")

    print_tool_table()
    if not ensure_tools(args):
        return 1
    if not confirm_authorization(args):
        err("Authorization not confirmed - aborting.")
        return 1

    start = datetime.now()
    label = raw[0] if len(raw) == 1 else f"{len(raw)} targets"
    outdir = args.outdir or f"recon_{re.sub(r'[^A-Za-z0-9._-]', '_', label)}_{start.strftime('%Y%m%d_%H%M%S')}"
    os.makedirs(outdir, exist_ok=True)
    info(f"Output directory: {outdir}")

    hosts = expand_targets(raw, outdir, args.max_hosts)
    if not hosts:
        err("No valid / live targets to scan.")
        return 1
    args.single = len(hosts) == 1

    results = []
    try:
        for lbl, ip in hosts:
            results.append(finish_host(scan_host(lbl, ip, args, outdir), args))
    except KeyboardInterrupt:
        warn("Interrupted - writing report for what was collected so far.")

    entries, F_all, web, dropped = [], Findings(), [], 0
    for h in results:
        entries += h["entries"]
        F_all.items += h["findings"].items
        web += h.get("web", [])
        dropped += h["dropped"]
    if not entries:
        warn("No open ports/services found. Check reachability/firewalling, or run with sudo.")
    ctx = {"label": label, "hosts": [h["ip"] for h in results], "entries": entries,
           "findings": F_all, "web": web, "dropped": dropped, "start": start,
           "elapsed": datetime.now() - start, "commands": list(CMD_LOG)}
    print_console_report(ctx)
    paths = save_reports(outdir, ctx)
    ok("Reports saved:")
    for p in paths.values():
        print(f"    {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
