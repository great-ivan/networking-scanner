import socket
import threading
import time
import json
import csv
import os
from datetime import datetime
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed


# ── Common ports with service labels ─────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",        # Your home network pentest found this open!
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


class ScanResult:
    """Holds the result for a single scanned host."""

    def __init__(self, ip: str):
        self.ip = ip
        self.is_alive = False
        self.hostname = "unknown"
        self.open_ports: list[dict] = []
        self.response_time_ms: Optional[float] = None
        self.scanned_at = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "is_alive": self.is_alive,
            "response_time_ms": self.response_time_ms,
            "open_ports": self.open_ports,
            "scanned_at": self.scanned_at,
        }


# ── Host Discovery ────────────────────────────────────────────────────────────

def ping_host(ip: str, timeout: float = 1.0) -> tuple[bool, Optional[float]]:
    """
    TCP-based host discovery (no root needed).
    Tries port 80, 443, then 22 to check if host responds.
    Returns (is_alive, response_time_ms).
    """
    probe_ports = [80, 443, 22, 445]

    for port in probe_ports:
        try:
            start = time.time()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            elapsed = (time.time() - start) * 1000
            sock.close()

            if result == 0:
                return True, round(elapsed, 2)

        except (socket.timeout, OSError):
            continue

    return False, None


def resolve_hostname(ip: str) -> str:
    """Attempt reverse DNS lookup. Returns ip if it fails."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return ip


# ── Port Scanning ─────────────────────────────────────────────────────────────

def scan_port(ip: str, port: int, timeout: float = 0.5) -> Optional[dict]:
    """
    Attempt TCP connection to a single port.
    Returns port info dict if open, None if closed/filtered.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()

        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(ip, port)
            return {
                "port": port,
                "service": service,
                "banner": banner,
            }
    except (socket.timeout, OSError):
        pass
    return None


def grab_banner(ip: str, port: int, timeout: float = 0.5) -> str:
    """
    Attempt to grab a service banner (first 128 bytes).
    Useful for identifying service versions.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(128).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:80] if banner else ""
    except (socket.timeout, OSError, UnicodeDecodeError):
        return ""


def scan_ports(ip: str, ports: list[int], max_threads: int = 50) -> list[dict]:
    """
    Scan a list of ports on a single host using threads.
    Returns list of open port dicts.
    """
    open_ports = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    return sorted(open_ports, key=lambda x: x["port"])


# ── IP Range Generator ────────────────────────────────────────────────────────

def generate_ip_range(cidr: str) -> list[str]:
    """
    Parse a CIDR block (e.g. 192.168.1.0/24) into a list of IPs.
    Supports /8 to /30 ranges.
    """
    try:
        base_ip, prefix = cidr.split("/")
        prefix = int(prefix)

        if prefix < 8 or prefix > 30:
            raise ValueError(f"Prefix /{prefix} out of supported range (/8–/30)")

        parts = list(map(int, base_ip.split(".")))
        host_bits = 32 - prefix
        total_hosts = 2 ** host_bits

        # Convert base IP to integer
        base_int = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

        ips = []
        for i in range(1, total_hosts - 1):  # skip network + broadcast
            ip_int = base_int + i
            ip = f"{(ip_int >> 24) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 8) & 0xFF}.{ip_int & 0xFF}"
            ips.append(ip)

        return ips

    except (ValueError, AttributeError) as e:
        raise ValueError(f"Invalid CIDR: {cidr}. Example: 192.168.1.0/24") from e


# ── Main Scanner ─────────────────────────────────────────────────────────────

def scan_network(
    cidr: str,
    ports: Optional[list[int]] = None,
    max_host_threads: int = 20,
    port_threads: int = 50,
    timeout: float = 1.0,
    on_progress=None,
) -> list[ScanResult]:
    """
    Full network scan:
    1. Generate IP range from CIDR
    2. Discover alive hosts (threaded)
    3. Port scan alive hosts (threaded per-host)
    
    on_progress(current, total, result) → optional callback for live updates.
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    ip_list = generate_ip_range(cidr)
    total = len(ip_list)
    results: list[ScanResult] = []
    lock = threading.Lock()
    counter = [0]

    def scan_single_host(ip: str) -> ScanResult:
        result = ScanResult(ip)
        is_alive, response_ms = ping_host(ip, timeout=timeout)

        if is_alive:
            result.is_alive = True
            result.response_time_ms = response_ms
            result.hostname = resolve_hostname(ip)
            result.open_ports = scan_ports(ip, ports, max_threads=port_threads)

        with lock:
            counter[0] += 1
            results.append(result)
            if on_progress:
                on_progress(counter[0], total, result)

        return result

    with ThreadPoolExecutor(max_workers=max_host_threads) as executor:
        futures = [executor.submit(scan_single_host, ip) for ip in ip_list]
        for future in as_completed(futures):
            future.result()  # surfaces exceptions if any

    return results


# ── Export ────────────────────────────────────────────────────────────────────

def export_json(results: list[ScanResult], path: str) -> str:
    """Export scan results to JSON."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    data = {
        "scan_time": datetime.now().isoformat(),
        "total_hosts_scanned": len(results),
        "hosts_alive": sum(1 for r in results if r.is_alive),
        "results": [r.to_dict() for r in results],
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return path


def export_csv(results: list[ScanResult], path: str) -> str:
    """Export scan results to CSV (one row per open port)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Hostname", "Response_ms", "Port", "Service", "Banner", "Scanned_At"])
        for r in results:
            if r.is_alive:
                if r.open_ports:
                    for p in r.open_ports:
                        writer.writerow([
                            r.ip, r.hostname, r.response_time_ms,
                            p["port"], p["service"], p.get("banner", ""),
                            r.scanned_at
                        ])
                else:
                    writer.writerow([r.ip, r.hostname, r.response_time_ms, "", "", "", r.scanned_at])
    return path
