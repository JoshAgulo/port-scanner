"""portscan.py - a simple TCP connect port scanner

Only scan hosts you own or have explicit permission to scan.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


MIN_PORT = 1
MAX_PORT = 65535


def parse_ports(spec: str) -> list[int]:
    """Turn a string like '22,80,100-200' into a sorted list of unique
ports."""
    ports: set[int] = set()
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(f"range start is bigger than end: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("no ports given")
    if min(ports) < MIN_PORT or max(ports) > MAX_PORT:
        raise ValueError(f"ports must be between {MIN_PORT} and {MAX_PORT}")
    return sorted(ports)


def scan_port(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_host(host: str, ports: list[int], timeout: float, workers: int) -> list[int]:
    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            if future.result():
                open_ports.append(futures[future])
    return sorted(open_ports)
