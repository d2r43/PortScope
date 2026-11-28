"""Small, dependency-free service and banner identification helpers."""

from __future__ import annotations

import re


COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}

TLS_PORTS = {443, 465, 636, 853, 990, 992, 993, 995, 8443}
HTTP_PORTS = {80, 81, 3000, 5000, 7000, 8000, 8008, 8080, 8081, 8888, 9000, 9090}

_BANNER_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^SSH-", re.I), "ssh"),
    (re.compile(r"^HTTP/", re.I), "http"),
    (re.compile(r"^220[ -].*FTP", re.I), "ftp"),
    (re.compile(r"^220[ -].*SMTP", re.I), "smtp"),
    (re.compile(r"^\+OK", re.I), "pop3"),
    (re.compile(r"^\* OK", re.I), "imap"),
    (re.compile(r"^\+PONG", re.I), "redis"),
    (re.compile(r"^-NOAUTH\b", re.I), "redis"),
    (re.compile(r"^\{.*\"ok\"", re.I), "mongodb"),
)


def identify_service(port: int, banner: str | None) -> tuple[str, str | None]:
    """Return a best-effort service name and a cleaned banner/version string."""
    service = COMMON_SERVICES.get(port, "unknown")
    if banner:
        lines = banner.strip().splitlines()
        first_line = lines[0].strip()[:240]
        for pattern, detected in _BANNER_PATTERNS:
            if pattern.search(first_line):
                service = detected
                break
        if first_line.upper().startswith("HTTP/"):
            service = "https" if port in TLS_PORTS else "http"
            details: list[str] = []
            useful_headers = {"server", "x-powered-by", "x-aspnet-version"}
            for line in lines[1:]:
                name, separator, value = line.partition(":")
                if separator and name.strip().lower() in useful_headers:
                    details.append(f"{name.strip()}: {value.strip()}")
            if details:
                first_line = f"{first_line} | {' | '.join(details)}"[:240]
        return service, first_line
    return service, None
