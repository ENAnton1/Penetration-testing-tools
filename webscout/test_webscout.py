"""Tests run against a small local server, so no internet is needed."""

import io
import os
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

from analysis import analyze_cookie, check_security_headers
from webscout import normalize_and_validate_url, perform_http_recon, print_report

os.environ["NO_PROXY"] = "127.0.0.1,localhost"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{self.server.server_port}/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-Evil", "\x1b[31mRED")
        self.send_header("Set-Cookie", "session=secret123")
        self.send_header("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()

    def log_message(self, *args):
        pass


class ReconTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_cookies_are_separate_and_values_hidden(self):
        result = perform_http_recon(self.base + "/")
        self.assertEqual([c["name"] for c in result["cookies"]], ["session", "id"])
        self.assertNotIn("secret123", str(result))

    def test_redirect_to_other_host_is_reported(self):
        result = perform_http_recon(self.base + "/redirect")
        self.assertEqual(result["other_hosts"], ["localhost"])

    def test_no_redirect(self):
        result = perform_http_recon(self.base + "/redirect", follow_redirects=False)
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(result["other_hosts"], ["localhost"])

    def test_report_has_no_escape_codes(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            print_report(perform_http_recon(self.base + "/"))
        self.assertNotIn("\x1b", buffer.getvalue())


class CheckTests(unittest.TestCase):
    def test_url_inside_query_is_accepted(self):
        self.assertEqual(
            normalize_and_validate_url("example.com/?next=http://a.com"),
            "https://example.com/?next=http://a.com",
        )

    def test_other_schemes_rejected(self):
        with self.assertRaises(ValueError):
            normalize_and_validate_url("ftp://example.com")

    def test_missing_headers(self):
        findings = check_security_headers({}, is_https=True)
        self.assertEqual(len(findings), 6)
        self.assertTrue(all(f["status"] == "missing" for f in findings))

    def test_good_cookie(self):
        cookie = analyze_cookie("a=1; Secure; HttpOnly; SameSite=Strict", True)
        self.assertEqual(cookie["issues"], [])


if __name__ == "__main__":
    unittest.main()
