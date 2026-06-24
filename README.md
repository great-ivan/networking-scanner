# NetScanner 🔍
> **Packet Journey Project** — Building network security tools from the ground up.

A clean, threaded network scanner built in pure Python. Scans IP ranges, discovers active hosts, identifies open ports, grabs service banners, and exports results to JSON/CSV.

---

## Features
- **Host Discovery** — TCP-based ping across common ports (no root required)
- **Port Scanning** — Concurrent scanning of all 15 common ports (or custom ranges)
- **Banner Grabbing** — Pulls service version banners where available
- **DNS Lookup** — Reverse resolves hostnames for alive hosts
- **Live Progress** — Real-time progress bar with discovered hosts
- **Export** — JSON and CSV output with timestamps

## Quick Start

```bash
git clone https://github.com/great-ivan/packet-journey
cd packet-journey/tools/netscanner

# Scan your home network (common ports)
python netscanner.py -t 192.168.1.0/24

# Custom ports with export
python netscanner.py -t 192.168.1.0/24 -p 22 80 443 3389 --export json

# Port range scan
python netscanner.py -t 10.0.0.0/24 -p 1-1024 --export both --threads 30

# Verbose mode (shows dead hosts + banners)
python netscanner.py -t 192.168.1.0/24 --verbose
```

## Output

```
  ● 192.168.1.1  (router.local)  3.2ms
      ports: 80/HTTP  443/HTTPS  23/Telnet

  ● 192.168.1.105  4.8ms
      ports: 22/SSH  445/SMB
```

## Tech Stack
| Concept | Python Module |
|---------|--------------|
| TCP connection | `socket` |
| Concurrency | `threading` + `concurrent.futures` |
| IP math | Pure Python bitwise ops |
| Export | `json`, `csv` |

## What I Learned
- How TCP handshakes work at the socket level
- Why Telnet (port 23) is a critical finding — discovered in my home network pentest
- Threading vs async I/O trade-offs for I/O-bound tasks
- How CIDR notation maps to IP ranges with bitwise arithmetic

## Ethical Use
This tool is for **authorized testing only**. Always get written permission before scanning networks you don't own.

---
*Part of the [Packet Journey](https://github.com/great-ivan/packet-journey) learning project.*
