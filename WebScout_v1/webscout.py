#!/usr/bin/env python3
"""
WebScout v1.0 - HTTP Reconnaissance Module

Use only against systems you own or are explicitly authorized to assess.
This first version performs a single HTTP GET request and reports response
metadata. It does not attempt to exploit vulnerabilities.
"""

from __future__ import annotations

import argparse
import sys
import time
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.exceptions import (
    ConnectionError as RequestsConnectionError,
    InvalidSchema,
    MissingSchema,
    RequestException,
    Timeout,
    TooManyRedirects,
)


DEFAULT_TIMEOUT = 8
USER_AGENT = "WebScout/1.0 (authorized security assessment)"


def normalize_and_validate_url(raw_url: str) -> str:
    """Validate an HTTP(S) URL and add a scheme when the user omitted it."""
    candidate = raw_url.strip()

    if not candidate:
        raise ValueError("URL cannot be empty.")

    if "://" not in candidate:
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


def perform_http_recon(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Send one GET request and return response metadata."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
    }

    started_at = time.perf_counter()

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=True,
            stream=True,
        )
        total_elapsed_ms = (time.perf_counter() - started_at) * 1000

        result = {
            "requested_url": url,
            "final_url": response.url,
            "status_code": response.status_code,
            "reason": response.reason,
            "http_version": response.raw.version,
            "response_time_ms": round(total_elapsed_ms, 2),
            "server": response.headers.get("Server", "Not disclosed"),
            "content_type": response.headers.get("Content-Type", "Not disclosed"),
            "redirect_count": len(response.history),
            "redirects": [
                {
                    "status_code": item.status_code,
                    "url": item.url,
                    "location": item.headers.get("Location", ""),
                }
                for item in response.history
            ],
            "headers": dict(response.headers),
        }
        response.close()
        return result

    except Timeout as exc:
        raise RuntimeError(f"Request timed out after {timeout} seconds.") from exc
    except TooManyRedirects as exc:
        raise RuntimeError("The server exceeded the allowed redirect limit.") from exc
    except RequestsConnectionError as exc:
        raise RuntimeError(f"Could not connect to the target: {exc}") from exc
    except (InvalidSchema, MissingSchema) as exc:
        raise RuntimeError(f"Unsupported or invalid URL: {exc}") from exc
    except RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc


def print_report(result: dict) -> None:
    """Display the reconnaissance result in a readable terminal format."""
    print("\n" + "=" * 64)
    print("                         WebScout v1.0")
    print("                  HTTP Reconnaissance Report")
    print("=" * 64)

    print(f"\n[ Target ]       {result['requested_url']}")
    print(f"[ Final URL ]    {result['final_url']}")
    print(f"[ Status ]       {result['status_code']} {result['reason']}")
    print(f"[ HTTP Version ] {result['http_version']}")
    print(f"[ Response ]    {result['response_time_ms']} ms")
    print(f"[ Server ]       {result['server']}")
    print(f"[ Content-Type ] {result['content_type']}")
    print(f"[ Redirects ]    {result['redirect_count']}")

    if result["redirects"]:
        print("\n[ Redirect History ]")
        for index, redirect in enumerate(result["redirects"], start=1):
            print(
                f"  {index}. {redirect['status_code']} "
                f"{redirect['url']} -> {redirect['location']}"
            )

    print("\n[ Response Headers ]")
    for name, value in sorted(result["headers"].items(), key=lambda item: item[0].lower()):
        print(f"  {name}: {value}")

    print("\n" + "=" * 64)
    print("Note: Results describe the HTTP response; they do not prove a vulnerability.")
    print("=" * 64 + "\n")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="WebScout v1.0 - Basic HTTP reconnaissance."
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
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()

    if args.timeout < 1 or args.timeout > 60:
        print("[!] Timeout must be between 1 and 60 seconds.")
        return 2

    raw_url = args.url or input("Enter target URL (authorized target only): ")

    try:
        target_url = normalize_and_validate_url(raw_url)
        print(f"[*] Starting HTTP reconnaissance against: {target_url}")
        result = perform_http_recon(target_url, timeout=args.timeout)
        print_report(result)
        return 0
    except ValueError as exc:
        print(f"[!] Input error: {exc}")
        return 2
    except RuntimeError as exc:
        print(f"[!] Scan failed: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
