# WebScout v2.0

A small HTTP reconnaissance tool written in Python. It sends one GET request and reports what the response says about the server's security configuration.

## Features
- Status, HTTP version, response time and response headers
- Security header analysis (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Cookie flag checks (`Secure`, `HttpOnly`, `SameSite`); cookie values are never printed
- TLS certificate details and expiry warning
- Redirect history, with a warning when a redirect leaves the original host
- JSON output
- Server-supplied text is cleaned before printing, to block terminal escape codes

## Requirements
- Python 3.10+
- requests

## Install
```bash
python -m pip install -r requirements.txt
```

## Run
```bash
python webscout.py https://example.com
python webscout.py example.com --timeout 10
python webscout.py example.com --no-redirect
python webscout.py example.com --json > report.json
```

| Option | Description |
|--------|-------------|
| `-t`, `--timeout` | Timeout in seconds, 1-60 (default: 8) |
| `--json` | Print the report as JSON |
| `--no-redirect` | Do not follow redirects |

## Example (part of a report)
```
[ Security Headers ]
  [MISSING] Strict-Transport-Security
            Browsers may still try plain HTTP, which allows SSL stripping.
  [OK     ] X-Content-Type-Options

[ Cookies ]
  session
    - no Secure: can be sent over plain HTTP
    - no HttpOnly: readable by JavaScript
    - no SameSite: relies on the browser default (CSRF)
```

## Tests
```bash
python -m unittest -v
```

## Limitations
- Checks one URL only; it does not crawl.
- Findings are configuration observations, not proof of a vulnerability.
- Redirects are followed by default. Use `--no-redirect` to stay on the target.
- An invalid or expired certificate stops the scan with a TLS error.

## Disclaimer
Use only against systems you own or are explicitly authorized to assess.

## License
MIT
