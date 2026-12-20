#!/usr/bin/env python3
"""
WebScout v2.0 - HTTP Reconnaissance Module

Use only against systems you own or are explicitly authorized to assess.
Sends one GET request (plus redirects) and reports response metadata,
security headers, cookie flags and the TLS certificate. It does not attempt
to exploit vulnerabilities.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from requests.exceptions import (
    ConnectionError as RequestsConnectionError,
    InvalidSchema,
    MissingSchema,
    RequestException,
    SSLError,
    Timeout,
    TooManyRedirects,
)

from analysis import analyze_cookie, check_security_headers, get_tls_info


DEFAULT_TIMEOUT = 8
USER_AGENT = "WebScout/2.0 (authorized security assessment)"
HTTP_VERSIONS = {9: "HTTP/0.9", 10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}


def printable(value) -> str:
    """Remove control characters so a server cannot inject terminal codes."""
    return "".join(ch if ch.isprintable() else "." for ch in str(value))



def normalize_and_validate_url(raw_url: str) -> str:
    """Validate an HTTP(S) URL and add a scheme when the user omitted it."""
    candidate = raw_url.strip()

    if not candidate:
        raise ValueError("URL cannot be empty.")

    # Look for a scheme at the start only, not inside the path or query
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        # Accessing .port also validates that the port is numeric and in range.
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are supported.")

    if not parsed.hostname:
        raise ValueError("The URL must contain a valid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords are not accepted.")

    # Rebuild the URL with a normalized lowercase scheme and hostname.
    hostname = parsed.hostname.encode("idna").decode("ascii").lower()
    host_for_url = f"[{hostname}]" if ":" in hostname else hostname
    netloc = host_for_url

    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"

    path = parsed.path or "/"
    return urlunsplit(
        (parsed.scheme.lower(), netloc, path, parsed.query, parsed.fragment)
    )


def perform_http_recon(
    url: str, timeout: int = DEFAULT_TIMEOUT, follow_redirects: bool = True
) -> dict:
    """Send a GET request and return response metadata and security findings."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
    }

    started_at = time.perf_counter()

    try:
        with requests.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=follow_redirects,
            stream=True,
        ) as response:
            total_elapsed_ms = (time.perf_counter() - started_at) * 1000
            final = urlsplit(response.url)
            is_https = final.scheme == "https"

            # raw.headers keeps every Set-Cookie header separate
            cookies = []
            for item in [*response.history, response]:
                item_https = urlsplit(item.url).scheme == "https"
                for line in item.raw.headers.getlist("Set-Cookie"):
                    cookie = analyze_cookie(line, item_https)
                    cookie["url"] = item.url
                    cookies.append(cookie)

            shown_headers = dict(response.headers)
            for name in list(shown_headers):
                if name.lower() == "set-cookie":
                    shown_headers[name] = "(hidden, see cookies)"

            redirects = [
                {
                    "status_code": item.status_code,
                    "url": item.url,
                    "location": item.headers.get("Location", ""),
                }
                for item in response.history
            ]

            # Warn when any redirect leaves the original host (scope check)
            start_host = urlsplit(url).hostname
            targets = [urljoin(r["url"], r["location"]) for r in redirects]
            if not follow_redirects and response.is_redirect:
                targets.append(urljoin(response.url, response.headers["Location"]))
            other_hosts = sorted(
                {urlsplit(t).hostname for t in targets} - {start_host, None}
            )

            result = {
                "requested_url": url,
                "final_url": response.url,
                "status_code": response.status_code,
                "reason": response.reason,
                "http_version": HTTP_VERSIONS.get(
                    response.raw.version, str(response.raw.version)
                ),
                "response_time_ms": round(total_elapsed_ms, 2),
                "server": response.headers.get("Server", "Not disclosed"),
                "content_type": response.headers.get("Content-Type", "Not disclosed"),
                "redirects_followed": follow_redirects,
                "redirect_count": len(response.history),
                "redirects": redirects,
                "other_hosts": other_hosts,
                "headers": shown_headers,
                "security_headers": check_security_headers(response.headers, is_https),
                "cookies": cookies,
                "tls": None,
            }

        if is_https:
            result["tls"] = get_tls_info(final.hostname, final.port or 443, timeout)
        return result

    except Timeout as exc:
        raise RuntimeError(f"Request timed out after {timeout} seconds.") from exc
    except TooManyRedirects as exc:
        raise RuntimeError("The server exceeded the allowed redirect limit.") from exc
    except SSLError as exc:  # must come before ConnectionError (its parent)
        raise RuntimeError(f"TLS/certificate error: {exc}") from exc
    except RequestsConnectionError as exc:
        raise RuntimeError(f"Could not connect to the target: {exc}") from exc
    except (InvalidSchema, MissingSchema) as exc:
        raise RuntimeError(f"Unsupported or invalid URL: {exc}") from exc
    except RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc


def print_report(result: dict) -> None:
    """Display the reconnaissance result in a readable terminal format."""
    print("\n" + "=" * 64)
    print("                         WebScout v2.0")
    print("                  HTTP Reconnaissance Report")
    print("=" * 64)

    for label, value in (
        ("Target", result["requested_url"]),
        ("Final URL", result["final_url"]),
        ("Status", f"{result['status_code']} {result['reason']}"),
        ("HTTP Version", result["http_version"]),
        ("Response", f"{result['response_time_ms']} ms"),
        ("Server", result["server"]),
        ("Content-Type", result["content_type"]),
        ("Redirects", result["redirect_count"]),
    ):
        print(f"{'[ ' + label + ' ]':<18}{printable(value)}")

    if result["redirects"]:
        print("\n[ Redirect History ]")
        for index, redirect in enumerate(result["redirects"], start=1):
            print(printable(
                f"  {index}. {redirect['status_code']} "
                f"{redirect['url']} -> {redirect['location']}"
            ))

    if result["other_hosts"]:
        hosts = printable(", ".join(result["other_hosts"]))
        print(f"\n[!] Redirect to a different host: {hosts}")
        print("    Check that it is inside your authorized scope.")

    if not result["redirects_followed"] and 300 <= result["status_code"] < 400:
        print("\n[i] Redirect not followed. Findings describe the redirect response.")

    print("\n[ Response Headers ]")
    for name, value in sorted(result["headers"].items(), key=lambda item: item[0].lower()):
        print(f"  {printable(name)}: {printable(value)}")

    print("\n[ Security Headers ]")
    for finding in result["security_headers"]:
        print(f"  [{finding['status'].upper():<7}] {finding['header']}")
        if finding["status"] != "ok":
            print(f"            {finding['note']}")

    print("\n[ Cookies ]")
    if not result["cookies"]:
        print("  No cookies were set.")
    for cookie in result["cookies"]:
        print(f"  {printable(cookie['name'])}")
        for issue in cookie["issues"] or ["flags look good"]:
            print(f"    - {issue}")

    print("\n[ TLS Certificate ]")
    tls = result["tls"]
    if tls is None:
        print("  Not used (plain HTTP).")
    elif "error" in tls:
        print(f"  Could not read certificate: {printable(tls['error'])}")
    else:
        for label, key in (("Version", "tls_version"), ("Subject", "subject"),
                           ("Issuer", "issuer"), ("Valid from", "valid_from"),
                           ("Valid until", "valid_until"), ("Days left", "days_left")):
            print(f"  {label + ':':<13}{printable(tls[key])}")
        if tls["days_left"] < 30:
            print("  [!] Certificate expires in less than 30 days.")

    print("\n" + "=" * 64)
    print("Note: Results describe the HTTP response; they do not prove a vulnerability.")
    print("=" * 64 + "\n")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="WebScout v2.0 - Basic HTTP reconnaissance."
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="Target URL, for example https://example.com",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print the report as JSON."
    )
    parser.add_argument(
        "--no-redirect", action="store_true", help="Do not follow redirects."
    )
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()

    def status(message):
        # Messages go to stderr so --json output on stdout stays valid
        print(printable(message), file=sys.stderr)

    if args.timeout < 1 or args.timeout > 60:
        status("[!] Timeout must be between 1 and 60 seconds.")
        return 2

    try:
        raw_url = args.url
        if not raw_url:
            print("Enter target URL (authorized target only): ",
                  end="", file=sys.stderr, flush=True)
            raw_url = input()

        target_url = normalize_and_validate_url(raw_url)
        status(f"[*] Starting HTTP reconnaissance against: {target_url}")
        result = perform_http_recon(
            target_url,
            timeout=args.timeout,
            follow_redirects=not args.no_redirect,
        )
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print_report(result)
        return 0
    except ValueError as exc:
        status(f"[!] Input error: {exc}")
        return 2
    except RuntimeError as exc:
        status(f"[!] Scan failed: {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        status("[!] Scan interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
