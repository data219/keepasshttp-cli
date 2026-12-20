"""Persist client pairing credentials in the Linux desktop Secret Service."""

import json

from keyring.backends.SecretService import Keyring

from .client import Association, ClientError, decode, encode

SERVICE = "keepasshttp-cli"


class PairingStore:
    def __init__(self, profile: str, port: int):
        # Select the actual Secret Service implementation, never a fallback
        # keyring backend that could store secrets in a plaintext file.
        self.backend = Keyring()
        self.account = f"{port}:{profile}"

    def load(self) -> Association | None:
        try:
            value = self.backend.get_password(SERVICE, self.account)
        # Backend-specific exceptions can include sensitive details.
        except Exception:  # noqa: BLE001
            raise ClientError(
                "Desktop Secret Service is unavailable or locked."
            ) from None
        if value is None:
            return None
        try:
            data = json.loads(value)
            identifier = data["id"]
            database_hash = data["hash"]
            if not isinstance(identifier, str) or not identifier:
                raise ValueError
            if not isinstance(database_hash, str) or not database_hash:
                raise ValueError
            return Association(identifier, decode(data["key"], 32), database_hash)
        except (KeyError, ValueError, TypeError, ClientError):
            raise ClientError(
                "Stored pairing is invalid. Pair again with --replace."
            ) from None

    def save(self, association: Association) -> None:
        data = json.dumps(
            {
                "id": association.identifier,
                "key": encode(association.key),
                "hash": association.database_hash,
            }
        )
        try:
            self.backend.set_password(SERVICE, self.account, data)
        # Backend-specific exceptions can include sensitive details.
        except Exception:  # noqa: BLE001
            raise ClientError(
                "Could not save pairing in the desktop Secret Service."
            ) from None
