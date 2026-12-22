"""Tests. The live ones only talk to a small server on 127.0.0.1."""

import contextlib
import io
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace

import tls_certificate_checker as checker

CERT = {
    "subject": ((("commonName", "shop.example"),),),
    "issuer": ((("countryName", "XX"),), (("organizationName", "Example CA"),)),
    "subjectAltName": (("DNS", "shop.example"), ("DNS", "www.shop.example")),
    "notBefore": "Jan  1 00:00:00 2026 GMT",
    "notAfter": "Jan 31 00:00:00 2026 GMT",
}


class ParseTargetTests(unittest.TestCase):
    def test_accepted_forms(self):
        cases = {
            "example.com": ("example.com", 443),
            " example.com:8443 ": ("example.com", 8443),
            "https://example.com/a?b=c": ("example.com", 443),
            "[::1]:8443": ("::1", 8443),
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(checker.parse_target(text), expected)

    def test_rejected_forms(self):
        for text in ("", "http://example.com", "host:abc", "host:0", "host:70000", "[::1"):
            with self.subTest(text), self.assertRaises(ValueError):
                checker.parse_target(text)


class SummaryTests(unittest.TestCase):
    def test_reads_certificate_fields(self):
        now = ssl.cert_time_to_seconds("Jan 21 00:00:00 2026 GMT")
        info = checker.summarize(CERT, now)
        self.assertEqual(info["subject"], "shop.example")
        self.assertEqual(info["issuer"], "Example CA")
        self.assertEqual(info["names"], ["shop.example", "www.shop.example"])
        self.assertEqual(info["days_left"], 10)

    def test_missing_names(self):
        info = checker.summarize({"notBefore": CERT["notBefore"], "notAfter": CERT["notAfter"]}, 0)
        self.assertEqual((info["subject"], info["issuer"], info["names"]), ("(none)", "(none)", []))

    def test_verify_errors_are_explained(self):
        expired = SimpleNamespace(verify_code=10, verify_message="certificate has expired")
        self.assertIn("expired", checker.explain_verify_error(expired))
        other = SimpleNamespace(verify_code=999, verify_message="something else")
        self.assertIn("something else", checker.explain_verify_error(other))

    def test_control_codes_are_not_printed(self):
        result = {"status": "BAD", "message": "evil\x1b[2J\nname"}
        output = checker.format_result("host", 443, result)
        self.assertNotIn("\x1b", output)
        self.assertEqual(len(output.splitlines()), 2)

    def test_exit_codes(self):
        self.assertEqual(checker.exit_code(["OK", "OK"]), 0)
        self.assertEqual(checker.exit_code(["OK", "WARNING"]), 1)
        self.assertEqual(checker.exit_code(["BAD"]), 1)
        self.assertEqual(checker.exit_code(["BAD", "ERROR"]), 2)


class CommandLineTests(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = checker.main(list(args))
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_bad_arguments(self):
        for args in (["host:abc"], ["--timeout", "0", "host"], ["--ca-file", "no-such-file.pem", "host"]):
            with self.subTest(args):
                code, out, err = self.run_main(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("error:", err)

    def test_nothing_listening(self):
        with socket.socket() as unused:  # bound but not listening, so nobody else can use the port
            unused.bind(("127.0.0.1", 0))
            code, out, _ = self.run_main("--timeout", "3", f"127.0.0.1:{unused.getsockname()[1]}")
        self.assertEqual(code, 2)
        self.assertIn("Could not connect", out)


@unittest.skipUnless(shutil.which("openssl"), "the openssl command is needed to make a test certificate")
class LiveServerTests(unittest.TestCase):
    """Uses a throwaway certificate for 'localhost' that is valid for 10 days."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.cert = os.path.join(folder.name, "cert.pem")
        key = os.path.join(folder.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", key, "-out", cls.cert],
            check=True, capture_output=True, timeout=60,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        listener = socket.create_server(("127.0.0.1", 0))
        cls.port = listener.getsockname()[1]
        stop = threading.Event()

        def serve():
            while True:
                conn, _ = listener.accept()
                with conn:
                    if stop.is_set():
                        return
                    conn.settimeout(5)
                    # The client hangs up on purpose when it rejects the certificate.
                    with contextlib.suppress(OSError):
                        with context.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(1)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def shut_down():
            stop.set()
            socket.create_connection(("127.0.0.1", cls.port), timeout=5).close()
            thread.join(10)
            listener.close()

        cls.addClassCleanup(shut_down)

    def test_untrusted_certificate_is_bad(self):
        result = checker.check("localhost", self.port, checker.make_context())
        self.assertEqual(result["status"], "BAD")
        self.assertIn("self-signed", result["message"])

    def test_trusted_certificate_is_ok(self):
        result = checker.check("localhost", self.port, checker.make_context(self.cert), warn_days=5)
        self.assertEqual(result["status"], "OK", result)
        self.assertEqual(result["names"], ["localhost"])
        self.assertIn(result["protocol"], ("TLSv1.2", "TLSv1.3"))

    def test_warns_when_expiry_is_near(self):
        result = checker.check("localhost", self.port, checker.make_context(self.cert), warn_days=30)
        self.assertEqual(result["status"], "WARNING", result)

    def test_wrong_name_is_bad(self):
        result = checker.check("127.0.0.1", self.port, checker.make_context(self.cert))
        self.assertEqual(result["status"], "BAD")
        self.assertIn("different IP address", result["message"])


if __name__ == "__main__":
    unittest.main()
