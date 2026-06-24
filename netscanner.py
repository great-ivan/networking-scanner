#!/usr/bin/env python3
"""
NetScanner CLI
==============
Usage:
    python netscanner.py -t 192.168.1.0/24
    python netscanner.py -t 10.0.0.0/24 -p 22 80 443 3389 --export json
    python netscanner.py -t 192.168.1.0/24 --export both --threads 30

Author: Ivan Kamotho | Packet Journey Project
GitHub: github.com/great-ivan/packet-journey
"""

import argparse
import sys
import os
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.scanner import (
    scan_network,
    export_json,
    export_csv,
    COMMON_PORTS,
    generate_ip_range,
    ScanResult,
)


# ── ANSI Colors ───────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    GRAY   = "\033[90m"
    WHITE  = "\033[97m"


def banner():
    print(f"""
{C.CYAN}{C.BOLD}
 ███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
 ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{C.RESET}
 {C.GRAY}Packet Journey | Network Scanner v1.0 | github.com/great-ivan{C.RESET}
""")


def print_result(result: ScanResult, verbose: bool = False):
    """Print a single host result to the terminal."""
    if not result.is_alive:
        if verbose:
            print(f"  {C.GRAY}○  {result.ip} — no response{C.RESET}")
        return

    port_summary = ""
    if result.open_ports:
        port_tags = [f"{C.YELLOW}{p['port']}/{p['service']}{C.RESET}" for p in result.open_ports]
        port_summary = "  ports: " + "  ".join(port_tags)
    else:
        port_summary = f"  {C.GRAY}no open ports found{C.RESET}"

    ms = f"{result.response_time_ms}ms" if result.response_time_ms else "?"
    hostname = f" ({result.hostname})" if result.hostname != result.ip else ""

    print(f"  {C.GREEN}●{C.RESET}  {C.WHITE}{C.BOLD}{result.ip}{C.RESET}{C.GRAY}{hostname}{C.RESET}  {C.GRAY}{ms}{C.RESET}")
    print(f"      {port_summary}")

    if verbose:
        for p in result.open_ports:
            if p.get("banner"):
                print(f"        {C.GRAY}↳ {p['port']}: {p['banner'][:70]}{C.RESET}")


def progress_callback(current: int, total: int, result: ScanResult):
    """Live progress shown inline."""
    bar_width = 30
    filled = int(bar_width * current / total)
    bar = "█" * filled + "░" * (bar_width - filled)
    pct = int(100 * current / total)
    found = f"  alive: {C.GREEN}{result.ip}{C.RESET}" if result.is_alive else ""
    print(f"\r  [{C.CYAN}{bar}{C.RESET}] {pct}%{found}          ", end="", flush=True)


def parse_ports(port_args: list[str]) -> list[int]:
    """Parse port args: individual numbers or 'common' keyword."""
    if not port_args or port_args == ["common"]:
        return list(COMMON_PORTS.keys())

    ports = []
    for arg in port_args:
        if "-" in arg:
            start, end = arg.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(arg))
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(
        prog="netscanner",
        description="Network Scanner — Packet Journey Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python netscanner.py -t 192.168.1.0/24
  python netscanner.py -t 10.0.0.0/24 -p 22 80 443
  python netscanner.py -t 192.168.1.0/24 -p 1-1024 --export both
  python netscanner.py -t 192.168.1.0/24 --threads 50 --verbose
        """
    )

    parser.add_argument("-t", "--target", required=True,
                        help="Target CIDR range (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", nargs="+", default=["common"],
                        help="Ports to scan. Use 'common' for defaults, or list ports / ranges (e.g. 22 80 443 or 1-1024)")
    parser.add_argument("--threads", type=int, default=20,
                        help="Max concurrent host threads (default: 20)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--export", choices=["json", "csv", "both"],
                        help="Export results to file")
    parser.add_argument("--output-dir", default="output",
                        help="Directory for exported results")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show all hosts including dead ones + banners")

    args = parser.parse_args()

    banner()

    # Validate target
    try:
        ip_list = generate_ip_range(args.target)
    except ValueError as e:
        print(f"  {C.RED}Error: {e}{C.RESET}")
        sys.exit(1)

    ports = parse_ports(args.ports)

    # Print scan config
    print(f"  {C.BOLD}Target:{C.RESET}   {args.target}  ({len(ip_list)} hosts)")
    print(f"  {C.BOLD}Ports:{C.RESET}    {len(ports)} ports  {C.GRAY}({ports[0]}–{ports[-1]}){C.RESET}")
    print(f"  {C.BOLD}Threads:{C.RESET}  {args.threads} host threads")
    print(f"  {C.BOLD}Started:{C.RESET}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    print(f"  {'─' * 55}\n")

    start_time = time.time()

    results = scan_network(
        cidr=args.target,
        ports=ports,
        max_host_threads=args.threads,
        timeout=args.timeout,
        on_progress=progress_callback,
    )

    elapsed = time.time() - start_time
    print(f"\n\n  {'─' * 55}\n")

    # Print results sorted by IP
    alive = [r for r in results if r.is_alive]
    dead  = [r for r in results if not r.is_alive]

    for r in sorted(results, key=lambda x: list(map(int, x.ip.split(".")))):
        print_result(r, verbose=args.verbose)

    # Summary
    total_open_ports = sum(len(r.open_ports) for r in alive)
    print(f"\n  {'─' * 55}")
    print(f"\n  {C.BOLD}Scan complete{C.RESET}  {C.GRAY}{elapsed:.1f}s{C.RESET}")
    print(f"  Hosts alive:   {C.GREEN}{len(alive)}{C.RESET} / {len(results)}")
    print(f"  Open ports:    {C.YELLOW}{total_open_ports}{C.RESET}")

    # Export
    if args.export:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = os.path.join(args.output_dir, f"scan_{timestamp}")

        if args.export in ("json", "both"):
            path = export_json(results, f"{base}.json")
            print(f"  {C.CYAN}Exported:{C.RESET}      {path}")

        if args.export in ("csv", "both"):
            path = export_csv(results, f"{base}.csv")
            print(f"  {C.CYAN}Exported:{C.RESET}      {path}")

    print()


if __name__ == "__main__":
    main()
