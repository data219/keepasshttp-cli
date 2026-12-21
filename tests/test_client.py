import hmac
import http.server
import json
import os
import threading
import unittest
from unittest.mock import patch
from uuid import UUID

from keepasshttp_cli.client import (
    Association,
    CipherContext,
    ClientError,
    KeePassClient,
    LocalTransport,
    SelectionError,
    decode,
    encode,
    verifier_hmac,
)

KEY = bytes(range(32))
NONCE = encode(bytes(range(16)))
UUID_ONE = UUID(int=1).hex
UUID_TWO = UUID(int=2).hex
ASSOCIATION = Association("fake-pair", KEY, "fake-database")
URL = "https://example.invalid/"
TITLE = "Entry"
PASSWORD = "  päss\nword  "


class FakeKeePass:
    """A deterministic protocol peer, using synthetic data only."""

    def __init__(self, legacy=False):
        self.legacy = legacy
        self.entries = [(UUID_ONE, PASSWORD), (UUID_TWO, "other")]
        self.adjust = {}
        self.last_request = None

    def __call__(self, request):
        self.last_request = request
        key = decode(request["Key"], 32) if "Key" in request else KEY
        request_cipher = CipherContext(key, request["Nonce"])
        if not self.legacy:
            expected = hmac.digest(
                key, decode(request["Nonce"]) + decode(request["Verifier"]), "sha256"
            )
            if decode(request["Hmac"]) != expected:
                raise AssertionError("Invalid request HMAC")
        if request_cipher.decrypt(request["Verifier"]) != request["Nonce"]:
            raise AssertionError("Invalid request verifier")
        if "Url" in request and request_cipher.decrypt(request["Url"]) != URL:
            raise AssertionError("Unexpected search URL")
        cipher = CipherContext(key, NONCE)
        response = {
            "RequestType": request["RequestType"],
            "Success": True,
            "Id": ASSOCIATION.identifier,
            "Hash": ASSOCIATION.database_hash,
            "Version": "1.8.4.2" if self.legacy else "2.3.1.0",
            "Nonce": NONCE,
            "Verifier": cipher.encrypt(NONCE),
        }
        if not self.legacy:
            response["Hmac"] = encode(
                hmac.digest(key, decode(NONCE) + decode(response["Verifier"]), "sha256")
            )
        if request["RequestType"] in (
            "get-logins",
            "get-login-by-uuid",
            "get-logins-by-names",
        ):
            entries = self.entries
            if request["RequestType"] == "get-login-by-uuid":
                if "Url" in request:
                    raise AssertionError("Unexpected URL on direct lookup")
                target = request_cipher.decrypt(request["Uuid"])
                entries = [
                    (uuid, password) for uuid, password in entries if uuid == target
                ]
            elif request["RequestType"] == "get-logins-by-names":
                if "Url" in request or "Uuid" in request:
                    raise AssertionError("Unexpected URL or UUID on title search")
                titles = [request_cipher.decrypt(name) for name in request["Names"]]
                entries = entries if TITLE in titles else []
            response["Entries"] = [
                {
                    "Uuid": cipher.encrypt(uuid),
                    "Name": cipher.encrypt(TITLE),
                    "Login": cipher.encrypt("user"),
                    "Password": cipher.encrypt(password),
                }
                for uuid, password in entries
            ]
            if entries or self.legacy:
                response["Count"] = len(entries) if entries else None
        response.update(self.adjust)
        return response


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.peer = FakeKeePass()
        self.client = KeePassClient(self.peer)

    def test_known_openssl_vector(self):
        cipher = CipherContext(KEY, NONCE)
        expected = "H6M9GxA38yLaLBe0hYojtYYRCguVlx+TvvE4wFAXbjk="
        self.assertEqual(cipher.encrypt(NONCE), expected)
        self.assertEqual(cipher.decrypt(expected), NONCE)
        self.assertEqual(
            verifier_hmac(KEY, NONCE, expected).hex(),
            "5f8eab67dee666ad7f95adf2ec5a59ad019e699cda4073e80f156b468a109f3e",
        )

    def test_association_uses_random_key_not_existing_id(self):
        first = self.client.associate()
        second = self.client.associate()
        self.assertNotEqual(first.key, second.key)
        self.assertEqual(len(first.key), 32)
        self.assertEqual(first.identifier, ASSOCIATION.identifier)
        self.assertNotIn("Id", self.peer.last_request)

    def test_status(self):
        self.assertEqual(self.client.status(ASSOCIATION), "2.3.1.0")
        self.assertNotIn("Key", self.peer.last_request)
        self.assertEqual(self.peer.last_request["TriggerUnlock"], "true")

    def test_trigger_unlock_can_be_disabled(self):
        KeePassClient(self.peer, False).status(ASSOCIATION)
        self.assertEqual(self.peer.last_request["TriggerUnlock"], "false")

    def test_legacy_requires_explicit_opt_in(self):
        peer = FakeKeePass(legacy=True)
        with self.assertRaisesRegex(ClientError, "no HMAC"):
            KeePassClient(peer).status(ASSOCIATION)
        client = KeePassClient(peer, legacy=True)
        self.assertEqual(client.status(ASSOCIATION), "1.8.4.2")
        self.assertNotIn("Hmac", peer.last_request)
        self.assertEqual(client.get(ASSOCIATION, URL, UUID_ONE, "password"), PASSWORD)
        with self.assertRaises(ClientError):
            client.get(ASSOCIATION, None, UUID_ONE, "password")

    def test_direct_uuid_lookup(self):
        self.assertEqual(
            self.client.get(ASSOCIATION, None, UUID_ONE, "password"), PASSWORD
        )
        self.assertEqual(self.peer.last_request["RequestType"], "get-login-by-uuid")
        self.assertIn("Uuid", self.peer.last_request)
        with self.assertRaises(SelectionError):
            self.client.get(ASSOCIATION, None, UUID(int=3).hex, "password")
        self.peer.entries.append((UUID_ONE, "duplicate"))
        with self.assertRaises(SelectionError):
            self.client.get(ASSOCIATION, None, UUID_ONE, "password")

    def test_hmac_checked_before_decryption(self):
        self.peer.adjust = {"Hmac": encode(bytes(32))}
        verifier = CipherContext(KEY, NONCE).encrypt(NONCE)
        response = self.peer(
            {
                "RequestType": "test-associate",
                "Nonce": NONCE,
                "Verifier": verifier,
                "Hmac": encode(verifier_hmac(KEY, NONCE, verifier)),
            }
        )
        with patch.object(CipherContext, "decrypt") as decrypt:
            with self.assertRaisesRegex(ClientError, "HMAC did not match"):
                KeePassClient(lambda _: response).status(ASSOCIATION)
            decrypt.assert_not_called()

    def test_exact_uuid_preserves_value(self):
        self.assertEqual(
            self.client.get(ASSOCIATION, URL, UUID_ONE, "password"), PASSWORD
        )
        self.assertEqual(
            self.client.get(ASSOCIATION, URL, UUID_TWO, "password"), "other"
        )
        self.assertEqual(
            self.client.get(ASSOCIATION, URL, UUID_ONE, "username"), "user"
        )

    def test_empty_password_is_supported(self):
        self.peer.entries = [(UUID_ONE, "")]
        self.assertEqual(self.client.get(ASSOCIATION, URL, UUID_ONE, "password"), "")

    def test_find_only_metadata(self):
        matches = self.client.find(ASSOCIATION, URL)
        self.assertEqual(len(matches), 2)
        self.assertEqual(set(matches[0]), {"uuid", "title", "username"})

    def test_find_by_title_returns_all_matching_metadata(self):
        matches = self.client.find(ASSOCIATION, title=TITLE)
        self.assertEqual(
            matches,
            [
                {"uuid": UUID_ONE, "title": TITLE, "username": "user"},
                {"uuid": UUID_TWO, "title": TITLE, "username": "user"},
            ],
        )
        request = self.peer.last_request
        self.assertEqual(request["RequestType"], "get-logins-by-names")
        self.assertNotEqual(request["Names"], [TITLE])
        self.assertIn("Hmac", request)
        self.assertEqual(self.client.find(ASSOCIATION, title="Absent entry"), [])

    def test_title_search_rejects_invalid_scope_and_missing_hmac(self):
        for title in ("", "   "):
            with self.assertRaises(ClientError):
                self.client.find(ASSOCIATION, title=title)
        with self.assertRaises(ClientError):
            self.client.find(ASSOCIATION, URL, title=TITLE)
        with self.assertRaises(ClientError):
            self.client.find(ASSOCIATION)
        peer = FakeKeePass(legacy=True)
        with self.assertRaisesRegex(ClientError, "no HMAC"):
            KeePassClient(peer).find(ASSOCIATION, title=TITLE)

    def test_missing_and_duplicate_uuid(self):
        with self.assertRaises(SelectionError):
            self.client.get(ASSOCIATION, URL, UUID(int=3).hex, "password")
        self.peer.entries.append((UUID_ONE, "duplicate"))
        with self.assertRaises(SelectionError):
            self.client.get(ASSOCIATION, URL, UUID_ONE, "password")

    def test_empty_match(self):
        self.peer.entries = []
        self.assertEqual(self.client.find(ASSOCIATION, URL), [])
        with self.assertRaises(SelectionError):
            self.client.get(ASSOCIATION, URL, UUID_ONE, "password")

    def test_rejects_bad_response(self):
        for change in (
            {"Success": False},
            {"RequestType": "set-login"},
            {"Id": "foreign"},
            {"Hash": "foreign"},
            {"Hmac": ""},
            {"Hmac": encode(bytes(32))},
            {"Nonce": "invalid"},
            {"Verifier": "invalid"},
            {"Verifier": CipherContext(KEY, NONCE).encrypt("wrong")},
            {"Entries": "invalid"},
            {"Count": 999},
        ):
            with self.subTest(change=list(change)):
                self.peer.adjust = change
                with self.assertRaises(ClientError):
                    self.client.get(ASSOCIATION, URL, UUID_ONE, "password")


class HttpTests(unittest.TestCase):
    def setUp(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                request = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                self.server.received = (self.headers["Host"], request)
                self.send_response(self.server.code)
                if self.server.code == 302:
                    self.send_header("Location", "https://example.invalid/")
                self.end_headers()
                self.wfile.write(b'{"Success":true}')

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.code = 200
        self.addCleanup(self.server.server_close)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.worker.join)
        self.addCleanup(self.server.shutdown)
        self.transport = LocalTransport(self.server.server_port, 2)

    def test_local_ip_and_proxy_bypass(self):
        with patch.dict(os.environ, {"HTTP_PROXY": "http://example.invalid:9999"}):
            self.assertEqual(self.transport({"example": 1}), {"Success": True})
        host, request = self.server.received
        self.assertEqual(host, f"localhost:{self.server.server_port}")
        self.assertEqual(request, {"example": 1})

    def test_http_failure_and_redirect(self):
        for code in (302, 503):
            with self.subTest(code=code):
                self.server.code = code
                with self.assertRaises(ClientError):
                    self.transport({"example": 1})


if __name__ == "__main__":
    unittest.main()
