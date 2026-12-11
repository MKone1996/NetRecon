# netrecon.py

Practical enumeration tool for lab / CTF use (HTB, THM, VulnHub, your own authorized
scope). Only run this against hosts you own or are explicitly authorized to test.

## What it does

1. **RustScan** — fast full TCP port discovery (1–65535). Falls back to `nmap -p-`
   if RustScan isn't installed.
2. **Nmap `-sV -sC`** on the discovered ports — service/version identification and
   banner grabbing via the default NSE script set (includes `ftp-anon`,
   `smb-enum-shares`, `http-title`, `ssl-cert`, etc.).
3. **Nmap `-sU -sV`** on the top N UDP ports (configurable; full UDP range is
   usually impractical time-wise).
4. Parses both XML results into one unified table: protocol, port, state,
   service, product/version/banner.
5. Flags:
   - Anonymous FTP login (`ftp-anon`)
   - SMB guest/anonymous share or user enumeration
   - SMB signing not required (relay risk)
   - Any other script output containing `VULNERABLE`, or `smb-vuln-*` / `ssl-*` hits
6. Prints a summary (open port count, service count, findings) and saves
   `report.csv`, `report.json`, and the raw `tcp_scan.xml` / `udp_scan.xml`.

## Requirements

- `nmap` (required) — must be in PATH
- `rustscan` (optional, recommended) — https://github.com/RustScan/RustScan
- Python 3.8+
- `pip install -r requirements.txt` (just `tabulate`, for a nicer table; script
  still works without it)

## Usage

```bash
# Basic run, all defaults
python3 netrecon.py -t 10.10.10.10

# Custom output folder and UDP top-port count
python3 netrecon.py -t 10.10.10.10 -o results/ --udp-top 200

# No rustscan installed / don't want to use it
python3 netrecon.py -t 10.10.10.10 --skip-rustscan

# Skip UDP entirely (faster, TCP-only labs)
python3 netrecon.py -t 10.10.10.10 --skip-udp

# Limit the discovery range (faster on labs where you know the range is small)
python3 netrecon.py -t 10.10.10.10 --ports 1-10000
```

## Output

```
recon_10.10.10.10_20261209_120000/
├── rustscan_raw.txt     # raw rustscan output (or discovery.xml if fallback used)
├── tcp_scan.xml         # full nmap TCP XML (for re-parsing / Metasploit import)
├── udp_scan.xml         # full nmap UDP XML
├── report.csv           # flat port/service table
└── report.json          # full structured data incl. script output + findings
```

## Notes / tuning

- Full UDP scanning (`-p- -sU`) can take hours; `--udp-top` defaults to 100,
  raise it if you have time or lower it for speed.
- `-Pn` is used throughout to skip host discovery (assumes the host is up —
  typical for lab environments behind VPNs where ICMP may be filtered).
- SMB/FTP checks rely entirely on nmap's default scripts; for deeper SMB
  enumeration (shares content, RID cycling, etc.) follow up manually with
  `smbclient`, `enum4linux-ng`, or `crackmapexec`.
- Feel free to extend `check_extra_scripts()` with more script IDs you
  commonly see flagged in your labs (e.g., `http-vuln-*`, `rdp-vuln-*`).
