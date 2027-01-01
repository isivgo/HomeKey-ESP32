#!/usr/bin/env python3
"""Real OpenSSL fixture (no network/device) and simulated renewal handshake."""
import datetime as dt
import hashlib
import http.server
import ssl
import threading
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import renew_https as r

class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = pathlib.Path(self.tmp.name)
        self.root = self.work / "root.pem"
        self.key = self.work / "root.key"
        self.csr = self.work / "device.csr"
        self.leaf = self.work / "current.pem"
        r.openssl("req", "-new", "-x509", "-newkey", "ec",
                  "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                  "-keyout", self.key, "-out", self.root, "-days", "1200",
                  "-subj", "/CN=Test CA",
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        self.key.chmod(0o600)
        r.openssl("req", "-new", "-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:prime256v1", "-nodes",
                  "-keyout", self.work / "device.key", "-out", self.csr,
                  "-subj", "/CN=192.0.2.10")
        ext = self.work / "old.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\n"
                       "extendedKeyUsage=serverAuth\n"
                       "subjectAltName=IP:192.0.2.10,DNS:reader.test\n")
        r.openssl("x509", "-req", "-in", self.csr, "-CA", self.root, "-CAkey", self.key,
                  "-set_serial", "123", "-days", "20", "-out", self.leaf, "-extfile", ext)
        self.cfg = dict(host="192.0.2.10", root_ca=str(self.root), issuer_cert=str(self.root),
                        issuer_key=str(self.key), device_csr=str(self.csr),
                        allow_online_root=True, validity_days=365, renew_before_days=45)

    def test_signing_and_sans(self):
        old = self.leaf.read_bytes()
        bundle, fp = r.make_bundle(self.cfg, old, self.work, dt.datetime.now(r.UTC))
        self.assertEqual(r.san_entries(bundle), ["IP:192.0.2.10", "DNS:reader.test"])
        self.assertEqual(r.public_key(old), r.public_key(bundle))
        self.assertEqual(fp, hashlib.sha256(r.leaf_der(bundle)).hexdigest())
        self.assertGreater(r.expiry(bundle), r.expiry(old))
        self.assertEqual(bundle.count(b"BEGIN CERTIFICATE"), 1)
        self.cfg["host"] = "192.0.2.11"
        with self.assertRaises(r.RenewalError):
            r.make_bundle(self.cfg, old, self.work, dt.datetime.now(r.UTC))

    def test_intermediate(self):
        csr = self.work / "issuer.csr"
        key = self.work / "issuer.key"
        issuer = self.work / "issuer.pem"
        r.openssl("req", "-new", "-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key,
                  "-out", csr, "-subj", "/CN=Test Issuer")
        key.chmod(0o600)
        ext = self.work / "issuer.ext"
        ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                       "keyUsage=critical,keyCertSign,cRLSign\n"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        r.openssl("x509", "-req", "-in", csr, "-CA", self.root, "-CAkey", self.key,
                  "-set_serial", "124", "-days", "800", "-out", issuer, "-extfile", ext)
        self.cfg.update(issuer_cert=str(issuer), issuer_key=str(key), allow_online_root=False)
        bundle, _ = r.make_bundle(self.cfg, self.leaf.read_bytes(), self.work, dt.datetime.now(r.UTC))
        self.assertEqual(bundle.count(b"BEGIN CERTIFICATE"), 2)
        self.assertEqual(r.san_entries(bundle), r.san_entries(self.leaf.read_bytes()))

    def test_root_requires_opt_in_and_wrong_key_rejected(self):
        self.cfg["allow_online_root"] = False
        with self.assertRaises(r.RenewalError):
            r.make_bundle(self.cfg, self.leaf.read_bytes(), self.work, dt.datetime.now(r.UTC))
        self.cfg["allow_online_root"] = True
        bad = self.work / "bad.csr"
        r.openssl("req", "-new", "-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", self.work / "bad.key",
                  "-out", bad, "-subj", "/CN=192.0.2.10")
        self.cfg["device_csr"] = str(bad)
        with self.assertRaises(r.RenewalError):
            r.make_bundle(self.cfg, self.leaf.read_bytes(), self.work, dt.datetime.now(r.UTC))

    def test_tls_verifies_before_sending_credentials(self):
        requests = []
        class Server(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.headers.get("Authorization"))
                body = b'{"success":true,"phase":"idle"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_):
                pass
        class QuietServer(http.server.HTTPServer):
            def handle_error(self, request, address):
                if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
                    super().handle_error(request, address)
        server = QuietServer(("127.0.0.1", 0), Server)
        try:
            # Add localhost IP for this isolated actual TLS fixture.
            ext = self.work / "local.ext"
            ext.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
            leaf = self.work / "local.pem"
            r.openssl("x509", "-req", "-in", self.csr, "-CA", self.root, "-CAkey", self.key,
                      "-set_serial", "125", "-days", "20", "-out", leaf, "-extfile", ext)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(leaf, self.work / "device.key")
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cfg = dict(self.cfg, host="127.0.0.1", port=server.server_port,
                       username="test", password="not-a-real-password")
            client = r.Client(cfg)
            expected = hashlib.sha256(r.leaf_der(leaf.read_bytes())).hexdigest()
            self.assertEqual(client.request(expected=expected)[2], expected)
            self.assertEqual(len(requests), 1)
            with self.assertRaises(r.RenewalError):
                client.request(expected="0"*64)
            self.assertEqual(len(requests), 1)
            # Original old leaf is not a trusted root; handshake must fail.
            cfg["root_ca"] = str(self.leaf)
            with self.assertRaises(ssl.SSLError):
                r.Client(cfg).request()
            self.assertEqual(len(requests), 1)
        finally:
            if "thread" in locals():
                server.shutdown()
                thread.join()
            server.server_close()

    def test_trial_confirmation(self):
        token, fp = "a"*64, "b"*64
        calls = []
        class Fake:
            def request(self, method="GET", op=None, body=None, expected=None):
                self_expected = expected
                calls.append((method, op, body, self_expected))
                assert self_expected == fp
                states = [{"phase":"trial", "token":token},
                          {"phase":"confirmed", "saved_token":token},
                          {"phase":"idle", "saved_token":token}]
                return states[len(calls)-1], b"", fp
        with patch.object(r.time, "sleep"):
            r.confirm_trial(Fake(), token, fp)
        self.assertEqual(calls[1], ("POST", "confirm", token.encode(), fp))
        self.assertEqual(len(calls), 3)

    def test_never_confirms_wrong_fingerprint(self):
        class Fake:
            def request(self, method="GET", **kwargs):
                assert method == "GET"
                raise r.RenewalError("Unexpected TLS leaf fingerprint")
        with patch.object(r.time, "sleep"), patch.object(r.time, "monotonic", side_effect=[0, 0, 226]):
            with self.assertRaises(r.RenewalError):
                r.confirm_trial(Fake(), "a"*64, "b"*64)

if __name__ == "__main__":
    unittest.main()
