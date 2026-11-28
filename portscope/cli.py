"""Command line interface for the scanner."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import socket
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .scanner import ScanResult, result_to_dict, scan_ports
from .services import COMMON_SERVICES


def parse_ports(value: str) -> list[int]:
    """Parse comma-separated ports and inclusive ranges, e.g. 22,80,8000-8100."""
    ports: set[int] = set()
    try:
        for item in value.split(","):
            item = item.strip()
            if not item:
                raise ValueError
            if "-" in item:
                start_text, end_text = item.split("-", 1)
                start, end = int(start_text), int(end_text)
                if not 1 <= start <= end <= 65535:
                    raise argparse.ArgumentTypeError(
                        "ports and ranges must be ascending and between 1 and 65535"
                    )
                ports.update(range(start, end + 1))
            else:
                ports.add(int(item))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use ports like 22,80,8000-8100") from exc
    if not ports or any(port < 1 or port > 65535 for port in ports):
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
    return sorted(ports)


def resolve_host(target: str) -> str:
    """Resolve a hostname once and return an address suitable for socket connections."""
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        try:
            return socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)[0][4][0]
        except socket.gaierror as exc:
            raise argparse.ArgumentTypeError(f"could not resolve target {target!r}: {exc}") from exc


def _write_results(results: list[ScanResult], output: str, fmt: str) -> None:
    path = Path(output)
    if fmt == "json":
        path.write_text(json.dumps([result_to_dict(row) for row in results], indent=2) + "\n", encoding="utf-8")
    else:
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["host", "port", "state", "service", "banner"])
            writer.writeheader()
            writer.writerows(result_to_dict(row) for row in results)


def _print_table(results: list[ScanResult], target: str) -> None:
    print(f"\nScan results for {target}")
    print(f"{'PORT':<8} {'STATE':<8} {'SERVICE':<18} BANNER")
    print("-" * 76)
    for result in results:
        banner = (result.banner or "")[:80]
        print(f"{result.port:<8} {result.state:<8} {result.service:<18} {banner}")
    if not results:
        print("No open ports found.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscope",
        description="Scan TCP ports and identify common services on a host you are authorized to assess.",
        epilog="Example: portscope 192.168.1.10 --ports 22,80,443,8000-8100",
    )
    parser.add_argument("target", help="hostname or IP address to scan")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-p", "--ports", type=parse_ports, help="ports/ranges (default: common ports)")
    group.add_argument("--all-ports", action="store_true", help="scan all TCP ports (1-65535)")
    parser.add_argument("--timeout", type=float, default=0.8, help="connection timeout in seconds (default: 0.8)")
    parser.add_argument("-j", "--workers", type=int, default=100, help="maximum concurrent connections (1-500; default: 100)")
    parser.add_argument("--no-detect", action="store_true", help="skip service banner detection")
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="include closed, filtered, and error results",
    )
    parser.add_argument("-o", "--output", help="write results to a JSON or CSV file")
    parser.add_argument("--format", choices=("json", "csv"), help="output format (inferred from filename when omitted)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    if not 1 <= args.workers <= 500:
        parser.error("--workers must be between 1 and 500")
    if args.all_ports and args.show_closed:
        parser.error("--show-closed cannot be combined with --all-ports (too much output)")

    try:
        target = resolve_host(args.target)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    ports = args.ports or (list(range(1, 65536)) if args.all_ports else sorted(COMMON_SERVICES))
    if args.all_ports:
        print("Scanning all 65,535 TCP ports; this may take several minutes.")
    print(f"Scanning {args.target} ({target}) across {len(ports)} TCP ports...")
    try:
        results = scan_ports(
            target,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            detect_service=not args.no_detect,
            show_closed=args.show_closed,
        )
    except KeyboardInterrupt:
        print("\nScan interrupted.", file=sys.stderr)
        return 130

    _print_table(results, args.target)
    if args.output:
        fmt = args.format or Path(args.output).suffix.lstrip(".").lower()
        if fmt not in {"json", "csv"}:
            parser.error("choose --format json or csv, or use a .json/.csv filename")
        _write_results(results, args.output, fmt)
        print(f"\nSaved results to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
