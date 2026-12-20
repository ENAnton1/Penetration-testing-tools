"""Security checks used by WebScout: headers, cookies and TLS certificate."""

from __future__ import annotations

import os
import socket
import ssl
import time

import requests


def check_security_headers(headers, is_https: bool) -> list[dict]:
    """Return one finding per header: status is 'ok', 'weak' or 'missing'."""
    lower = {name.lower(): value for name, value in headers.items()}
    csp = lower.get("content-security-policy", "")
    findings = []

    def add(header, status, note):
        findings.append({"header": header, "status": status, "note": note})

    # HSTS only has meaning over HTTPS
    if is_https:
        hsts = lower.get("strict-transport-security")
        if hsts is None:
            add("Strict-Transport-Security", "missing",
                "Browsers may still try plain HTTP, which allows SSL stripping.")
        elif "max-age=0" in hsts.replace(" ", "").lower().split(";"):
            add("Strict-Transport-Security", "weak", "max-age=0 disables HSTS.")
        elif "max-age=" not in hsts.lower():
            add("Strict-Transport-Security", "weak", "No max-age, so it is ignored.")
        else:
            add("Strict-Transport-Security", "ok", hsts)

    if not csp:
        add("Content-Security-Policy", "missing",
            "No browser-side restriction to limit the impact of XSS.")
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        add("Content-Security-Policy", "weak",
            "Contains 'unsafe-inline' or 'unsafe-eval'. Review the policy.")
    else:
        add("Content-Security-Policy", "ok", "Present (review the rules manually).")

    frame = lower.get("x-frame-options", "").strip().upper()
    if "frame-ancestors" in csp.lower() or frame in ("DENY", "SAMEORIGIN"):
        add("X-Frame-Options", "ok", "Framing is restricted.")
    else:
        add("X-Frame-Options", "weak" if frame else "missing",
            "The page may be framed by other sites (clickjacking).")

    nosniff = lower.get("x-content-type-options", "").strip().lower()
    if nosniff == "nosniff":
        add("X-Content-Type-Options", "ok", "nosniff")
    else:
        add("X-Content-Type-Options", "weak" if nosniff else "missing",
            "Browsers may guess the content type (MIME sniffing).")

    for header, note in (
        ("Referrer-Policy", "The browser default applies to leaked referrer URLs."),
        ("Permissions-Policy", "Browser features (camera, location) are not restricted."),
    ):
        value = lower.get(header.lower())
        if value is None:
            add(header, "missing", note)
        elif value.strip().lower() == "unsafe-url":
            add(header, "weak", "Full URLs are sent to other sites.")
        else:
            add(header, "ok", value)

    return findings


def analyze_cookie(set_cookie: str, is_https: bool) -> dict:
    """Check the flags of one Set-Cookie header. The value is never stored."""
    first, *attributes = set_cookie.split(";")
    name = first.split("=", 1)[0].strip()

    flags = {}
    for attribute in attributes:
        key, _, value = attribute.strip().partition("=")
        flags[key.lower()] = value.strip()

    secure = "secure" in flags
    httponly = "httponly" in flags
    samesite = flags.get("samesite") or None

    issues = []
    if not secure:
        issues.append("no Secure: can be sent over plain HTTP")
    if not httponly:
        issues.append("no HttpOnly: readable by JavaScript")
    if samesite is None:
        issues.append("no SameSite: relies on the browser default (CSRF)")
    elif samesite.lower() == "none" and not secure:
        issues.append("SameSite=None requires Secure")
    if secure and not is_https:
        issues.append("Secure cookie set over HTTP: browsers reject it")

    return {"name": name, "secure": secure, "httponly": httponly,
            "samesite": samesite, "issues": issues}


def _name_field(entries, field: str) -> str:
    """Read one field from the nested tuples returned by getpeercert()."""
    for entry in entries:
        for key, value in entry:
            if key == field:
                return value
    return "Unknown"


def get_tls_info(hostname: str, port: int, timeout: int) -> dict:
    """Open a TLS connection and describe the server certificate."""
    # Use the same CA bundle as requests so both agree on what is trusted
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or requests.certs.where()
    try:
        context = ssl.create_default_context(cafile=ca_bundle)
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        return {"error": str(exc)}

    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    return {
        "tls_version": version,
        "subject": _name_field(cert.get("subject", ()), "commonName"),
        "issuer": _name_field(cert.get("issuer", ()), "organizationName"),
        "valid_from": cert["notBefore"],
        "valid_until": cert["notAfter"],
        "days_left": int((expires - time.time()) // 86400),
    }
