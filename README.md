# Port Scanner and Service Detection Tool

A lightweight, dependency-free Python command-line tool that checks TCP ports and makes a best-effort identification of services from their port numbers and response banners.

Use it only on systems you own or have explicit permission to assess. This tool performs TCP connection attempts; it does not exploit services or scan UDP ports.

## Requirements

- Python 3.10 or newer
- No third-party runtime dependencies

## Run from the project folder

```powershell
python -m portscan 127.0.0.1
```

By default, the scanner checks a curated list of common TCP ports. Choose ports or ranges with `--ports`:

```powershell
python -m portscan 192.168.1.10 --ports 22,80,443,8000-8100
```

Scan all TCP ports (this can take a while):

```powershell
python -m portscan example.local --all-ports --timeout 0.4
```

## Options

| Option | Description |
| --- | --- |
| `-p`, `--ports` | Comma-separated ports and inclusive ranges, such as `22,80,8000-8100` |
| `--all-ports` | Scan TCP ports 1 through 65535 |
| `--timeout` | Per-connection timeout in seconds (default: `0.8`) |
| `-j`, `--workers` | Maximum concurrent connections, from 1 to 500 (default: `100`) |
| `--no-detect` | Skip service banner detection; report common services by port number |
| `--show-closed` | Include closed, filtered, and error results (not available with `--all-ports`) |
| `-o`, `--output` | Save results to a `.json` or `.csv` file |
| `--format` | Explicitly choose `json` or `csv` output |
| `--version` | Print the program version |

Examples:

```powershell
python -m portscan localhost --ports 22,80,443 --output scan.json
python -m portscan 192.168.1.10 --ports 1-1024 --format csv --output scan.csv
python -m portscan --help
```

Service identification is best-effort. Some services do not send a banner until a protocol-specific request is received, so an open port may be shown as `unknown` or by its conventional port assignment. HTTPS-style ports use a TLS handshake before the HTTP probe.

Connection results distinguish refused connections (`closed`) from timeouts (`filtered`). Other socket errors are reported as `error`; timeouts can also come from an unreachable host, so `filtered` is a best-effort label.
