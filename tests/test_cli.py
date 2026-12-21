import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from keepasshttp_cli.cli import main
from keepasshttp_cli.client import Association, ClientError, SelectionError


class CliTests(unittest.TestCase):
    URL = "https://example.invalid/"
    UUID = "00000000000000000000000000000001"

    def setUp(self):
        self.store_patch = patch("keepasshttp_cli.cli.PairingStore")
        self.client_patch = patch("keepasshttp_cli.cli.KeePassClient")
        self.store = self.store_patch.start().return_value
        self.client = self.client_patch.start().return_value
        self.addCleanup(self.store_patch.stop)
        self.addCleanup(self.client_patch.stop)
        self.association = Association("fake-pair", bytes(32), "database")
        self.store.load.return_value = self.association
        self.output_bytes = io.BytesIO()
        self.output = io.TextIOWrapper(self.output_bytes, encoding="utf-8")
        self.addCleanup(self.output.close)
        self.errors = io.StringIO()

    def invoke(self, *args):
        with redirect_stdout(self.output), redirect_stderr(self.errors):
            result = main(list(args))
        self.output.flush()
        return result

    def test_raw_output_without_newline(self):
        self.client.get.return_value = " a\nß "
        self.assertEqual(self.invoke("get", self.URL, "--uuid", self.UUID), 0)
        self.assertEqual(self.output_bytes.getvalue(), " a\nß ".encode())
        self.client.get.assert_called_once_with(
            self.association, self.URL, self.UUID, "password"
        )

    def test_direct_uuid_without_url(self):
        self.client.get.return_value = "dummy"
        self.assertEqual(self.invoke("get", "--uuid", self.UUID), 0)
        self.client.get.assert_called_once_with(
            self.association, None, self.UUID, "password"
        )

    def test_find_by_title_without_url(self):
        matches = [{"uuid": self.UUID, "title": "Gmail – msmtp", "username": "user"}]
        self.client.find.return_value = matches
        self.assertEqual(self.invoke("find", "--title", "Gmail – msmtp"), 0)
        self.assertEqual(json.loads(self.output_bytes.getvalue()), matches)
        self.client.find.assert_called_once_with(
            self.association, None, title="Gmail – msmtp"
        )

    def test_find_by_url(self):
        self.client.find.return_value = []
        self.assertEqual(self.invoke("find", self.URL), 0)
        self.client.find.assert_called_once_with(self.association, self.URL, title=None)

    def test_find_rejects_missing_or_ambiguous_search(self):
        for args in (
            ("find",),
            ("find", self.URL, "--title", "Entry"),
            ("find", "--title", "  "),
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                self.invoke(*args)
            self.assertEqual(error.exception.code, 2)
        self.client.find.assert_not_called()

    def test_legacy_direct_uuid_rejected(self):
        with self.assertRaises(SystemExit) as error:
            self.invoke("--legacy", "get", "--uuid", self.UUID)
        self.assertEqual(error.exception.code, 2)
        self.client.get.assert_not_called()

    def test_json_output(self):
        self.client.get.return_value = " a\nß "
        self.assertEqual(self.invoke("get", self.URL, "--uuid", self.UUID, "--json"), 0)
        self.assertEqual(self.output_bytes.getvalue(), b'" a\\n\\u00df "\n')

    def test_no_credential_output_on_lookup_failure(self):
        self.client.get.side_effect = SelectionError("No matching UUID.")
        self.assertEqual(self.invoke("get", self.URL, "--uuid", self.UUID), 3)
        self.assertEqual(self.output_bytes.getvalue(), b"")

    def test_no_automatic_pairing(self):
        self.store.load.return_value = None
        self.assertEqual(self.invoke("status"), 1)
        self.client.associate.assert_not_called()

    def test_existing_pairing_not_overwritten(self):
        self.assertEqual(self.invoke("associate"), 1)
        self.client.associate.assert_not_called()
        self.store.save.assert_not_called()

    def test_declined_pairing_not_saved(self):
        self.store.load.return_value = None
        self.client.associate.side_effect = ClientError("Pairing declined.")
        self.assertEqual(self.invoke("associate"), 1)
        self.store.save.assert_not_called()

    def test_terminal_output_requires_explicit_opt_in(self):
        with (
            patch.object(self.output, "isatty", return_value=True),
            self.assertRaises(SystemExit) as error,
        ):
            self.invoke("get", self.URL, "--uuid", self.UUID)
        self.assertEqual(error.exception.code, 2)
        self.client.get.assert_not_called()
