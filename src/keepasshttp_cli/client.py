"""The legacy KeePassHTTP 1.8 protocol over a local HTTP connection."""

import base64
import hmac
import http.client
import json
import re
import secrets
from dataclasses import dataclass, field
from uuid import UUID

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class ClientError(Exception):
    """An error whose message is safe to show to the user."""


class SelectionError(ClientError):
    """The requested credential was absent or ambiguous."""


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode(value: str, length: int | None = None) -> bytes:
    try:
        if not isinstance(value, str):
            raise TypeError
        data = base64.b64decode(value, validate=True)
        if length is not None and len(data) != length:
            raise ValueError
        return data
    except (ValueError, TypeError):
        raise ClientError("Invalid KeePassHTTP cryptographic data.") from None


@dataclass(frozen=True)
class Association:
    identifier: str
    key: bytes = field(repr=False)
    database_hash: str = field(repr=False)


class CipherContext:
    def __init__(self, key: bytes, nonce: str):
        self.cipher = Cipher(algorithms.AES(key), modes.CBC(decode(nonce, 16)))

    def encrypt(self, value: str) -> str:
        padder = padding.PKCS7(128).padder()
        padded = padder.update(value.encode("utf-8")) + padder.finalize()
        encryptor = self.cipher.encryptor()
        return encode(encryptor.update(padded) + encryptor.finalize())

    def decrypt(self, value: str) -> str:
        try:
            decryptor = self.cipher.decryptor()
            padded = decryptor.update(decode(value)) + decryptor.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
        except (ValueError, UnicodeError):
            raise ClientError("Invalid KeePassHTTP encrypted response.") from None


def required_string(data: dict, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ClientError("Incomplete KeePassHTTP response.")
    return value


def normalize_uuid(value: str) -> str:
    try:
        return UUID(value).hex
    except (ValueError, AttributeError, TypeError):
        raise ClientError("Invalid entry UUID.") from None


class LocalTransport:
    MAX_RESPONSE = 8 * 1024 * 1024

    def __init__(self, port: int = 19455, timeout: float = 120):
        self.port = port
        self.timeout = timeout

    def _connect(self) -> http.client.HTTPConnection:
        # Use numeric addresses and an explicit Host header, never DNS or proxies.
        for address in ("::1", "127.0.0.1"):
            connection = http.client.HTTPConnection(
                address, self.port, timeout=self.timeout
            )
            try:
                connection.connect()
                return connection
            except OSError:
                connection.close()
        raise ClientError("KeePassHTTP is unreachable on the local port.")

    def __call__(self, request: dict) -> dict:
        connection = self._connect()
        try:
            connection.request(
                "POST",
                "/",
                body=json.dumps(request).encode("utf-8"),
                headers={
                    "Host": f"localhost:{self.port}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            with connection.getresponse() as response:
                if response.status == 503:
                    raise ClientError("KeePass database is unavailable or locked.")
                if response.status != 200:
                    raise ClientError("KeePassHTTP returned an unexpected HTTP status.")
                data = response.read(self.MAX_RESPONSE + 1)
                if len(data) > self.MAX_RESPONSE:
                    raise ClientError("KeePassHTTP response exceeds the size limit.")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ClientError("Invalid KeePassHTTP response.")
            return result
        except (OSError, http.client.HTTPException):
            raise ClientError("KeePassHTTP connection failed or timed out.") from None
        except (ValueError, UnicodeError):
            raise ClientError("Invalid KeePassHTTP response.") from None
        finally:
            connection.close()


class KeePassClient:
    def __init__(self, transport, trigger_unlock: bool = True):
        self.transport = transport
        self.trigger_unlock = trigger_unlock

    def _exchange(
        self,
        operation: str,
        key: bytes,
        association: Association | None = None,
        url: str | None = None,
    ) -> tuple[dict, CipherContext]:
        nonce = encode(secrets.token_bytes(16))
        cipher = CipherContext(key, nonce)
        request = {
            "RequestType": operation,
            "TriggerUnlock": "true" if self.trigger_unlock else "false",
            "Nonce": nonce,
            "Verifier": cipher.encrypt(nonce),
        }
        if association is None:
            request["Key"] = encode(key)
        else:
            request["Id"] = association.identifier
        if url is not None:
            request["Url"] = cipher.encrypt(url)
            request["SortSelection"] = "false"

        response = self.transport(request)
        if (
            response.get("RequestType") != operation
            or response.get("Success") is not True
        ):
            raise ClientError(
                "KeePassHTTP declined the request. Check KeePass and the pairing."
            )
        response_nonce = required_string(response, "Nonce")
        response_cipher = CipherContext(key, response_nonce)
        verifier = response_cipher.decrypt(required_string(response, "Verifier"))
        if not hmac.compare_digest(
            verifier.encode("utf-8"), response_nonce.encode("utf-8")
        ):
            raise ClientError("KeePassHTTP response verifier did not match.")
        identifier = required_string(response, "Id")
        database_hash = required_string(response, "Hash")
        if association is not None and (
            identifier != association.identifier
            or database_hash != association.database_hash
        ):
            raise ClientError(
                "KeePassHTTP responded with a different pairing or database."
            )
        return response, response_cipher

    def associate(self) -> Association:
        key = secrets.token_bytes(32)
        response, _ = self._exchange("associate", key)
        return Association(response["Id"], key, response["Hash"])

    def status(self, association: Association) -> str:
        response, _ = self._exchange("test-associate", association.key, association)
        version = required_string(response, "Version")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise ClientError("Invalid KeePassHTTP version.")
        return version

    def _entries(self, association: Association, url: str):
        response, cipher = self._exchange(
            "get-logins", association.key, association, url
        )
        entries = response.get("Entries")
        count = response.get("Count")
        # Legacy KeePassHTTP returns an empty list and a null count for no matches.
        if not isinstance(entries, list):
            raise ClientError("Invalid KeePassHTTP entry list.")
        valid_count = type(count) is int and count == len(entries)
        if not valid_count and not (count is None and not entries):
            raise ClientError("Invalid KeePassHTTP entry list.")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ClientError("Invalid KeePassHTTP entry.")
            uuid = normalize_uuid(cipher.decrypt(required_string(entry, "Uuid")))
            yield uuid, entry, cipher

    def find(self, association: Association, url: str) -> list[dict]:
        return [
            {
                "uuid": uuid,
                "title": cipher.decrypt(required_string(entry, "Name")),
                "username": cipher.decrypt(required_string(entry, "Login")),
            }
            for uuid, entry, cipher in self._entries(association, url)
        ]

    def get(
        self, association: Association, url: str, uuid: str, field_name: str
    ) -> str:
        expected_uuid = normalize_uuid(uuid)
        matches = [
            (entry, cipher)
            for entry_uuid, entry, cipher in self._entries(association, url)
            if entry_uuid == expected_uuid
        ]
        if len(matches) != 1:
            raise SelectionError("Requested UUID is absent or ambiguous for this URL.")
        entry, cipher = matches[0]
        field = {"password": "Password", "username": "Login"}[field_name]
        return cipher.decrypt(required_string(entry, field))
