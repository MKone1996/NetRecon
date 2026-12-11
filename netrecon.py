#!/usr/bin/env python3
"""
netrecon.py - Practical enumeration tool for authorized lab / CTF / pentest use.

Only run this against hosts you own or are explicitly authorized to test
(HTB/THM/VulnHub labs, your own bug bounty scope, etc.).

Workflow:
  1. RustScan -> fast full TCP port discovery (1-65535)
  2. Nmap -sV -sC on discovered ports -> service/version ID + banner grabbing
     (default NSE scripts include ftp-anon, smb-enum-shares, http-title, etc.)
  3. Nmap -sU on top N UDP ports -> UDP service discovery
  4. Parse both XML outputs into one unified table
  5. Flag anonymous FTP login, SMB guest/anonymous access, SMB signing issues,
     and any other "VULNERABLE" / smb-vuln-* / ssl-* script hits
  6. Print a summary + save CSV/JSON/XML reports to an output folder

Usage:
  python3 netrecon.py -t 10.10.10.10
  python3 netrecon.py -t 10.10.10.10 -o results/ --udp-top 200
  python3 netrecon.py -t 10.10.10.10 --skip-rustscan --skip-udp
  python3 netrecon.py -t 10.10.10.10 --ports 1-10000

Requirements:
  - nmap (required)
  - rustscan (optional but recommended; falls back to `nmap -p-` if missing)
  - pip install tabulate (optional, for nicer table formatting)
"""

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

try:
    from tabulate import tabulate
    HAVE_TABULATE = True
except ImportError:
    HAVE_TABULATE = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def which(tool):
    return shutil.which(tool)


def run(cmd, timeout=None):
    """Run a command, return (returncode, stdout, stderr)."""
    print(f"[*] Running: {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        print(f"[!] Command timed out after {timeout}s: {' '.join(cmd)}")
        return -1, "", "timeout"
    except FileNotFoundError:
        print(f"[!] Tool not found: {cmd[0]}")
        return -1, "", "not found"


def ensure_outdir(path):
    os.makedirs(path, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# Step 1: RustScan (or nmap fallback) - fast full TCP port discovery
# ---------------------------------------------------------------------------

def rustscan_discover(target, outdir, ports="1-65535", ulimit=5000, batch_size=4500):
    if not which("rustscan"):
        print("[!] rustscan not found in PATH, falling back to `nmap -p-` for discovery.")
        return nmap_discover_fallback(target, outdir)

    raw_path = os.path.join(outdir, "rustscan_raw.txt")
    cmd = [
        "rustscan", "-a", target,
        "-r", ports,
        "--ulimit", str(ulimit),
        "-b", str(batch_size),
        "-g",  # greppable output only: "IP -> [port,port,...]"
    ]
    rc, out, err = run(cmd, timeout=900)
    with open(raw_path, "w") as f:
        f.write(out or "")
        if err:
            f.write("\n--- stderr ---\n" + err)

    ports_found = []
    for line in out.splitlines():
        if "->" in line and "[" in line:
            bracket = line.split("[", 1)[-1].rstrip("]\n")
            ports_found = [p.strip() for p in bracket.split(",") if p.strip().isdigit()]
            break
    return sorted(set(ports_found), key=int)


def nmap_discover_fallback(target, outdir):
    """If rustscan isn't installed, use nmap itself for full-range discovery."""
    xml_path = os.path.join(outdir, "discovery.xml")
    cmd = ["nmap", "-p-", "--min-rate", "3000", "-T4", "-Pn", "-oX", xml_path, target]
    run(cmd, timeout=2400)
    if not os.path.exists(xml_path):
        return []
    tree = ET.parse(xml_path)
    ports = []
    for port in tree.findall(".//port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open":
            ports.append(port.get("portid"))
    return sorted(set(ports), key=int)


# ---------------------------------------------------------------------------
# Step 2 & 3: Nmap deep scans (TCP on discovered ports, UDP on top-N)
# ---------------------------------------------------------------------------

def nmap_tcp_scan(target, ports, outdir):
    if not ports:
        print("[!] No open TCP ports to scan with nmap.")
        return None
    xml_path = os.path.join(outdir, "tcp_scan.xml")
    cmd = [
        "nmap", "-sV", "-sC", "-Pn",
        "-p", ",".join(ports),
        "-oX", xml_path,
        target,
    ]
    run(cmd, timeout=2400)
    return xml_path if os.path.exists(xml_path) else None


def nmap_udp_scan(target, outdir, top_ports=100):
    xml_path = os.path.join(outdir, "udp_scan.xml")
    cmd = [
        "nmap", "-sU", "-sV", "-Pn",
        "--top-ports", str(top_ports),
        "--version-intensity", "5",
        "-oX", xml_path,
        target,
    ]
    run(cmd, timeout=2400)
    return xml_path if os.path.exists(xml_path) else None


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_nmap_xml(xml_path, protocol_label):
    """Return list of dicts: proto, port, state, service, product, version, extrainfo, scripts{}"""
    results = []
    if not xml_path or not os.path.exists(xml_path):
        return results
    tree = ET.parse(xml_path)
    for host in tree.findall(".//host"):
        for port in host.findall(".//port"):
            state_el = port.find("state")
            state = state_el.get("state") if state_el is not None else "unknown"
            if state not in ("open", "open|filtered"):
                continue
            portid = port.get("portid")
            proto = port.get("protocol", protocol_label)
            service_el = port.find("service")
            service = product = version = extrainfo = ""
            if service_el is not None:
                service = service_el.get("name", "")
                product = service_el.get("product", "")
                version = service_el.get("version", "")
                extrainfo = service_el.get("extrainfo", "")

            scripts = {}
            for script in port.findall("script"):
                scripts[script.get("id")] = (script.get("output") or "").strip()

            results.append({
                "proto": proto.upper(),
                "port": portid,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "scripts": scripts,
            })
    return results


# ---------------------------------------------------------------------------
# Specific checks: anonymous FTP / SMB null session / notable script hits
# ---------------------------------------------------------------------------

def check_anonymous_ftp(entries):
    findings = []
    for e in entries:
        if e["service"] != "ftp":
            continue
        for script_id, output in e["scripts"].items():
            if script_id == "ftp-anon" and "Anonymous FTP login allowed" in output:
                findings.append(f"Port {e['port']}/{e['proto']}: Anonymous FTP login allowed")
    return findings


def check_smb_anonymous(entries):
    findings = []
    for e in entries:
        if e["service"] not in ("microsoft-ds", "netbios-ssn"):
            continue
        for script_id, output in e["scripts"].items():
            lower = output.lower()
            if script_id in ("smb-enum-shares", "smb-enum-users") and (
                "anonymous" in lower or "guest" in lower
            ):
                first_line = output.splitlines()[0] if output else ""
                findings.append(f"Port {e['port']}/{e['proto']}: {script_id} -> {first_line}")
            if script_id == "smb2-security-mode" and "message signing enabled but not required" in lower:
                findings.append(f"Port {e['port']}/{e['proto']}: SMB signing not required (relay risk)")
    return findings


def check_extra_scripts(entries):
    """Surface other notable script hits (vuln scripts, SSL issues, etc.)."""
    findings = []
    for e in entries:
        for script_id, output in e["scripts"].items():
            if script_id in ("ftp-anon",):
                continue
            if "VULNERABLE" in output or script_id.startswith("smb-vuln") or script_id.startswith("ssl-"):
                first_line = output.splitlines()[0] if output else ""
                findings.append(f"Port {e['port']}/{e['proto']} [{script_id}]: {first_line}")
    return findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def build_table_rows(entries):
    rows = []
    for e in entries:
        version_str = " ".join(x for x in [e["product"], e["version"], e["extrainfo"]] if x).strip()
        rows.append([e["proto"], e["port"], e["state"], e["service"] or "-", version_str or "-"])
    rows.sort(key=lambda r: (r[0], int(r[1])))
    return rows


def print_table(rows):
    headers = ["Proto", "Port", "State", "Service", "Version / Banner"]
    if HAVE_TABULATE:
        print(tabulate(rows, headers=headers, tablefmt="grid"))
        return
    widths = [max(len(str(r[i])) for r in ([headers] + rows)) for i in range(len(headers))]

    def fmt_row(row):
        return " | ".join(str(c).ljust(widths[i]) for i, c in enumerate(row))

    print(fmt_row(headers))
    print("-+-".join("-" * w for w in widths))
    for r in rows:
        print(fmt_row(r))


def save_csv(rows, path):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Proto", "Port", "State", "Service", "Version"])
        writer.writerows(rows)


def save_json(data, path):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def print_summary(target, tcp_entries, udp_entries, anon_ftp, smb_findings, vuln_findings, elapsed):
    all_entries = tcp_entries + udp_entries
    open_count = len(all_entries)
    tcp_count = len(tcp_entries)
    udp_count = len(udp_entries)
    services = sorted(set(e["service"] for e in all_entries if e["service"]))

    print("\n" + "=" * 72)
    print(f" SUMMARY - {target}")
    print("=" * 72)
    print(f" Scan duration        : {elapsed}")
    print(f" Total open ports     : {open_count}  (TCP: {tcp_count}, UDP: {udp_count})")
    print(f" Distinct services    : {len(services)}")
    if services:
        print(f"   -> {', '.join(services)}")

    print("\n [Anonymous / Weak Access Findings]")
    if anon_ftp or smb_findings:
        for f in anon_ftp:
            print(f"  [FTP] {f}")
        for f in smb_findings:
            print(f"  [SMB] {f}")
    else:
        print("  None detected by default scripts.")

    if vuln_findings:
        print("\n [Other Notable Script Findings]")
        for f in vuln_findings:
            print(f"  {f}")

    print("=" * 72 + "\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Practical enumeration tool (rustscan + nmap) for authorized lab/CTF use."
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP or hostname")
    parser.add_argument("-o", "--outdir", default=None,
                         help="Output directory (default: ./recon_<target>_<timestamp>)")
    parser.add_argument("--ports", default="1-65535",
                         help="Port range for rustscan discovery (default: 1-65535)")
    parser.add_argument("--udp-top", type=int, default=100,
                         help="Number of top UDP ports to scan (default: 100)")
    parser.add_argument("--skip-rustscan", action="store_true",
                         help="Skip rustscan, use `nmap -p-` for discovery instead")
    parser.add_argument("--skip-udp", action="store_true", help="Skip the UDP scan entirely")
    args = parser.parse_args()

    if not which("nmap"):
        print("[!] Required tool 'nmap' not found in PATH. Install it and re-run.")
        sys.exit(1)

    start = datetime.now()
    outdir = args.outdir or f"recon_{args.target.replace('/', '_')}_{start.strftime('%Y%m%d_%H%M%S')}"
    ensure_outdir(outdir)
    print(f"[*] Output directory: {outdir}")

    # Step 1: discover open TCP ports
    if args.skip_rustscan:
        print("[*] Skipping rustscan as requested, using `nmap -p-` for discovery...")
        open_ports = nmap_discover_fallback(args.target, outdir)
    else:
        open_ports = rustscan_discover(args.target, outdir, ports=args.ports)

    print(f"[+] Discovered {len(open_ports)} open TCP port(s): {', '.join(open_ports) if open_ports else 'none'}")

    # Step 2: nmap deep TCP scan (-sV -sC) on discovered ports
    tcp_xml = nmap_tcp_scan(args.target, open_ports, outdir)
    tcp_entries = parse_nmap_xml(tcp_xml, "tcp")

    # Step 3: nmap UDP scan
    udp_entries = []
    if not args.skip_udp:
        udp_xml = nmap_udp_scan(args.target, outdir, top_ports=args.udp_top)
        udp_entries = parse_nmap_xml(udp_xml, "udp")
    else:
        print("[*] Skipping UDP scan as requested.")

    all_entries = tcp_entries + udp_entries

    if not all_entries:
        print("[!] No open ports/services found. Check connectivity and target reachability.")
        sys.exit(0)

    # Checks
    anon_ftp = check_anonymous_ftp(all_entries)
    smb_findings = check_smb_anonymous(all_entries)
    vuln_findings = check_extra_scripts(all_entries)

    # Table
    rows = build_table_rows(all_entries)
    print("\n" + "=" * 72)
    print(f" OPEN PORTS / SERVICES - {args.target}")
    print("=" * 72)
    print_table(rows)

    # Save reports
    csv_path = os.path.join(outdir, "report.csv")
    json_path = os.path.join(outdir, "report.json")
    save_csv(rows, csv_path)
    save_json({
        "target": args.target,
        "scanned_at": start.isoformat(),
        "tcp": tcp_entries,
        "udp": udp_entries,
        "anonymous_ftp_findings": anon_ftp,
        "smb_findings": smb_findings,
        "other_findings": vuln_findings,
    }, json_path)

    elapsed = datetime.now() - start
    print_summary(args.target, tcp_entries, udp_entries, anon_ftp, smb_findings, vuln_findings, elapsed)

    print(f"[+] Reports saved to:\n"
          f"    {csv_path}\n"
          f"    {json_path}\n"
          f"    {os.path.join(outdir, 'tcp_scan.xml')}\n"
          f"    {os.path.join(outdir, 'udp_scan.xml') if not args.skip_udp else '(udp scan skipped)'}")


if __name__ == "__main__":
    main()
