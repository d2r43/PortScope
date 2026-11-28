# PortScope

PortScope is a lightweight, dependency-free Python command-line tool that checks TCP ports and makes a best-effort identification of services from their port numbers and response banners.

Use it only on systems you own or have explicit permission to assess. This tool performs TCP connection attempts; it does not exploit services or scan UDP ports.

## Requirements

- Python 3.10 or newer
- No third-party runtime dependencies

## Run from the project folder

```powershell
python -m portscope 127.0.0.1
```

By default, the scanner checks a curated list of common TCP ports. Choose ports or ranges with `--ports`:

```powershell
python -m portscope 192.168.1.10 --ports 22,80,443,8000-8100
```

Scan all TCP ports (this can take a while):

```powershell
python -m portscope example.local --all-ports --timeout 0.4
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
python -m portscope localhost --ports 22,80,443 --output scan.json
python -m portscope 192.168.1.10 --ports 1-1024 --format csv --output scan.csv
python -m portscope --help
```

Service identification combines conventional port assignments with protocol responses. PortScope reads opening banners where available, sends an HTTP `HEAD` request on known HTTP ports, and sends Redis `PING` on port 6379. For recognized TLS ports, it completes a TLS handshake before probing. HTTP responses can reveal the server and framework headers; Redis replies can identify Redis even when authentication is required. Some services remain unknown because they require other protocol-specific probes. This is best-effort fingerprinting, not a full service database.

The HTTP `HEAD` method requests response metadata without transferring the response body, and Redis `PING` checks whether the server is alive: [RFC 9110, section 9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2), [Redis PING documentation](https://redis.io/docs/latest/commands/ping/).

Connection results distinguish refused connections (`closed`) from timeouts (`filtered`). Other socket errors are reported as `error`; timeouts can also come from an unreachable host, so `filtered` is a best-effort label.
