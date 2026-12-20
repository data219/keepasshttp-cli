import json
import unittest
from unittest.mock import patch

from keepasshttp_cli.client import Association, ClientError
from keepasshttp_cli.storage import PairingStore


class PairingTests(unittest.TestCase):
    @patch("keepasshttp_cli.storage.Keyring")
    def test_store_and_load_pairing(self, backend_class):
        backend = backend_class.return_value
        store = PairingStore("profile", 19455)
        association = Association("example", bytes(range(32)), "database")
        store.save(association)
        service, account, value = backend.set_password.call_args.args
        self.assertEqual(service, "keepasshttp-cli")
        self.assertEqual(account, "19455:profile")
        self.assertEqual(set(json.loads(value)), {"id", "hash", "key"})
        backend.get_password.return_value = value
        self.assertEqual(store.load(), association)

    @patch("keepasshttp_cli.storage.Keyring")
    def test_missing_or_corrupted_pairing(self, backend_class):
        backend = backend_class.return_value
        store = PairingStore("profile", 19455)
        backend.get_password.return_value = None
        self.assertIsNone(store.load())
        backend.get_password.return_value = "malformed"
        with self.assertRaises(ClientError):
            store.load()

    @patch("keepasshttp_cli.storage.Keyring")
    def test_keyring_error_does_not_expose_details(self, backend_class):
        backend_class.return_value.get_password.side_effect = RuntimeError(
            "sensitive data"
        )
        with self.assertRaisesRegex(ClientError, "Secret Service is unavailable"):
            PairingStore("profile", 19455).load()
