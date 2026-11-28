"""TCP connect scanning and lightweight, best-effort service detection."""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Iterable

from .services import HTTP_PORTS, TLS_PORTS, identify_service


@dataclass(frozen=True)
class ScanResult:
    host: str
    port: int
    state: str
    service: str
    banner: str | None = None


def _read_banner(sock: socket.socket, timeout: float) -> str | None:
    sock.settimeout(min(timeout, 1.0))
    try:
        data = sock.recv(1024)
        return data.decode("utf-8", errors="replace").strip() or None
    except (socket.timeout, OSError):
        return None


def _probe(host: str, port: int, timeout: float) -> str | None:
    """Read a greeting or make a minimal HTTP request to elicit a response."""
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(min(timeout, 1.0))
    sock: socket.socket = raw
    try:
        if port in TLS_PORTS:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                sock = context.wrap_socket(raw, server_hostname=host)
            except (ssl.SSLError, OSError, socket.timeout):
                return None

        if port == 6379:
            try:
                sock.sendall(b"PING\r\n")
            except OSError:
                return _read_banner(sock, timeout)
        elif port in HTTP_PORTS or port in {443, 8443}:
            request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            try:
                sock.sendall(request.encode("ascii", errors="ignore"))
            except OSError:
                return _read_banner(sock, timeout)
        return _read_banner(sock, timeout)
    except (OSError, socket.timeout):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _scan_one(host: str, port: int, timeout: float, detect_service: bool) -> ScanResult:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except ConnectionRefusedError:
        return ScanResult(host, port, "closed", "unknown")
    except TimeoutError:
        return ScanResult(host, port, "filtered", "unknown")
    except OSError:
        return ScanResult(host, port, "error", "unknown")

    banner = _probe(host, port, timeout) if detect_service else None
    service, banner = identify_service(port, banner)
    return ScanResult(host, port, "open", service, banner)


def scan_ports(
    host: str,
    ports: Iterable[int],
    *,
    timeout: float = 1.0,
    workers: int = 100,
    detect_service: bool = True,
    show_closed: bool = False,
) -> list[ScanResult]:
    """Scan TCP ports on one host. Results are returned in port order."""
    port_list = sorted(set(ports))
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_scan_one, host, port, timeout, detect_service): port
            for port in port_list
        }
        for future in as_completed(futures):
            result = future.result()
            if show_closed or result.state == "open":
                results.append(result)
    return sorted(results, key=lambda item: item.port)


def result_to_dict(result: ScanResult) -> dict[str, object]:
    return asdict(result)
