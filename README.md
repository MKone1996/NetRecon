# NetRecon

Verified network enumeration for **authorized** targets only (your own lab, HTB/THM/VulnHub, or a
written pentest scope). It orchestrates RustScan and nmap, then *checks its own results* before
reporting them.

```
    _   __     __  ____
   / | / /__  / /_/ __ \___  _________  ____
  /  |/ / _ \/ __/ /_/ / _ \/ ___/ __ \/ __ \
 / /|  /  __/ /_/ _, _/  __/ /__/ /_/ / / / /
/_/ |_/\___/\__/_/ |_|\___/\___/\____/_/ /_/
```

## How it works

| Stage | What happens |
|---|---|
| Tool check | Verifies nmap / rustscan / smbclient / searchsploit; offers to install anything missing (package manager, GitHub release binary, cargo). |
| Discovery | RustScan full-range TCP sweep (falls back to `nmap -p-`), **cross-checked** with an nmap top-1000 scan so a flaky sweep can't silently miss ports. |
| Verification | Every discovered port gets a real TCP connect. Ports that don't answer are dropped and counted in the summary. |
| Fingerprint | `nmap -sV -sC` on verified ports, plus UDP top-N when run as root. UDP `open\|filtered` is **not** counted as open. |
| Service scripts | A second nmap pass runs NSE scripts chosen from the services actually found (SMB, FTP, TLS, HTTP, SNMP, RDP, Redis, NFS, VNC, ...). |
| Active checks | Anonymous FTP (real login), SMB null session (`smbclient -N`), HTTP title/server probe. nmap + independent check = **confirmed**; nmap claims something a direct check can't reproduce = **unconfirmed**. |
| Findings | Strict parsing (no `NOT VULNERABLE` or `Anonymous access: <none>` false positives); each finding has a severity and a confidence. |
| Reports | Console summary, `summary.md`, `report.json`, `ports.csv`, `findings.csv`, raw nmap XML. |

Confidence levels: **confirmed** (independent proof) / **probable** (single source) /
**unconfirmed** (ambiguous or not reproducible) / **lead** (reference for manual verification).

## Install & run

No Python dependencies (standard library only, Python 3.8+).

```bash
python3 netrecon.py --check-tools            # what's installed / missing
python3 netrecon.py -t 10.10.10.10           # prompts to install missing tools, then scans
sudo python3 netrecon.py -t 10.10.10.10      # root adds UDP scanning and SYN scans
```

## Usage

```bash
python3 netrecon.py -t 10.10.10.10 -o results/ --udp-top 200
python3 netrecon.py -t 10.10.10.0/24 --max-hosts 32          # CIDR: host discovery first
python3 netrecon.py -iL targets.txt                          # one IP / host / CIDR per line
python3 netrecon.py -t host --skip-rustscan --skip-udp
python3 netrecon.py -t host --vuln --searchsploit            # nmap 'vuln' scripts + exploit-db references
python3 netrecon.py -t host --auto-install -y                # unattended: install tools, confirm authorization
```

| Option | Purpose |
|---|---|
| `-t`, `-iL` | Targets: IP, hostname, CIDR (repeatable), or a file |
| `--ports` | TCP range for discovery (default 1-65535) |
| `--udp-top N` | Top UDP ports (default 100, needs root) |
| `--skip-rustscan` / `--skip-udp` / `--no-crosscheck` | Skip stages |
| `--vuln` | Add nmap `vuln` category scripts (intrusive, opt-in) |
| `--searchsploit` | Public exploit references as `lead` findings (never auto-verified) |
| `--check-tools`, `--auto-install`, `--no-install` | Tool management |
| `-y` | Confirm authorization non-interactively (otherwise you are asked) |

## Output

```
recon_<target>_<timestamp>/
├── summary.md          # validated summary: stats, services, findings, next steps, commands run
├── report.json         # everything, structured (ports, findings, evidence, commands)
├── ports.csv
├── findings.csv
├── tcp_scan.xml  udp_scan.xml  followup_scripts.xml  crosscheck_top1000.xml  rustscan_raw.txt
```

## Notes

- Only scan systems you own or are explicitly authorized to test.
- `-Pn` is used throughout (lab hosts often filter ICMP).
- Deeper SMB/LDAP/SNMP work is intentionally left to follow-up tools; the summary suggests which.
- Full UDP (`-p-`) is impractical; raise `--udp-top` only if you have the time.
