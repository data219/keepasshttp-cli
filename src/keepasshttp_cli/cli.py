"""Command-line entry point."""

import argparse
import json
import math
import re
import sys
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import urlsplit

from .client import (
    ClientError,
    KeePassClient,
    LocalTransport,
    SelectionError,
    normalize_uuid,
)
from .storage import PairingStore


def valid_url(value: str) -> str:
    try:
        url = urlsplit(value)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or any(character.isspace() or ord(character) < 32 for character in value)
        ):
            raise ValueError
        _ = url.port
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Use an HTTP(S) URL without embedded credentials."
        ) from None
    return value


def valid_uuid(value: str) -> str:
    try:
        return normalize_uuid(value)
    except ClientError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def valid_title(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("Provide a non-empty entry title.")
    return value


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="keepasshttp-cli",
        description="Read credentials from a running KeePass via KeePassHTTP.",
    )
    try:
        release = version("keepasshttp-cli")
    except PackageNotFoundError:
        release = "0.2.0"
    root.add_argument("--version", action="version", version=release)
    root.add_argument("--port", type=int, default=19455, help="Local KeePassHTTP port")
    root.add_argument(
        "--timeout", type=float, default=120, help="HTTP timeout in seconds"
    )
    root.add_argument(
        "--profile", default="default", help="Pairing profile in Secret Service"
    )
    root.add_argument(
        "--no-trigger-unlock",
        action="store_true",
        help="Do not request unlock (KeePassHTTP's own unlock setting still applies)",
    )
    root.add_argument(
        "--legacy",
        action="store_true",
        help="Allow the older KeePassHTTP protocol without mandatory HMAC verification",
    )
    subs = root.add_subparsers(dest="command", required=True)
    pair = subs.add_parser(
        "associate", help="Pair once using KeePass's confirmation dialog"
    )
    pair.add_argument(
        "--replace", action="store_true", help="Replace the stored local pairing"
    )
    subs.add_parser("status", help="Check the stored pairing")
    find = subs.add_parser(
        "find", help="Find matching entry UUIDs and metadata as JSON"
    )
    search = find.add_mutually_exclusive_group(required=True)
    search.add_argument("url", nargs="?", type=valid_url, help="Saved entry URL")
    search.add_argument("--title", type=valid_title, help="Exact entry title")
    get = subs.add_parser("get", help="Read one field from an exact entry UUID")
    get.add_argument(
        "url",
        nargs="?",
        type=valid_url,
        help="Optional URL scope (required with --legacy)",
    )
    get.add_argument("--uuid", required=True, type=valid_uuid)
    get.add_argument("--field", choices=("password", "username"), default="password")
    get.add_argument("--json", action="store_true", help="Output a JSON string")
    get.add_argument(
        "--show", action="store_true", help="Allow output directly to a terminal"
    )
    return root


def main(argv: list[str] | None = None) -> int:
    arg_parser = parser()
    args = arg_parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        arg_parser.error("Port must be between 1 and 65535.")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 3600:
        arg_parser.error("Timeout must be positive and at most 3600 seconds.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.profile):
        arg_parser.error(
            "Profile must contain 1–64 letters, digits, underscores or hyphens."
        )
    if args.command == "get":
        if args.legacy and args.url is None:
            arg_parser.error("A URL is required with --legacy.")
        if sys.stdout.isatty() and not args.show:
            arg_parser.error(
                "Pipe the credential to a consumer or explicitly use --show."
            )
    try:
        store = PairingStore(args.profile, args.port)
        client = KeePassClient(
            LocalTransport(args.port, args.timeout),
            not args.no_trigger_unlock,
            legacy=args.legacy,
        )
        if args.command == "associate":
            if not args.replace and store.load() is not None:
                raise ClientError(
                    "Pairing already exists. Use status or associate --replace."
                )
            print(
                "Confirm the new association in KeePass.", file=sys.stderr, flush=True
            )
            store.save(client.associate())
            print("Pairing saved in Secret Service.", file=sys.stderr)
            return 0
        association = store.load()
        if association is None:
            raise ClientError("No pairing found. Run associate first.")
        if args.command == "status":
            print(f"Paired with KeePassHTTP {client.status(association)}.")
        elif args.command == "find":
            print(
                json.dumps(
                    client.find(association, args.url, title=args.title),
                    ensure_ascii=True,
                )
            )
        elif args.command == "get":
            value = client.get(association, args.url, args.uuid, args.field)
            if args.json:
                print(json.dumps(value))
            else:
                sys.stdout.buffer.write(value.encode("utf-8"))
                sys.stdout.buffer.flush()
        return 0
    except SelectionError as error:
        print(f"keepasshttp-cli: {error}", file=sys.stderr)
        return 3
    except ClientError as error:
        print(f"keepasshttp-cli: {error}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
