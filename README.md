# KeePassHTTP CLI

A small Linux command-line client for reading credentials from a running KeePass
instance using the KeePassHTTP plugin. KeePass handles database unlocking,
including any master password or hardware challenge-response configured there.

## Installation

Requires Python 3.10+, KeePass with the [maintained KeePassHTTP fork](https://github.com/alan-null/keepasshttp)
(version 2.3.0 or newer, tested against 2.3.1.0), and a desktop Secret
Service such as KDE Wallet or GNOME Keyring. On Arch or CachyOS, see the
[Arch package recipe](https://github.com/data219/keepass-plugin-http-alan-null).
For the original plugin, explicitly pass `--legacy` before the command.

Install in an isolated environment with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install 'git+https://github.com/data219/keepasshttp-cli.git'
```

Or clone this repository and run `uv tool install .`.

## Usage

First pair the client with KeePass:

```sh
keepasshttp-cli associate
keepasshttp-cli status
```

Confirm the association in KeePass, enter a unique connection name, and save
the KeePass database. The client stores the association key, connection ID,
and database identifier in the desktop Secret Service. If the database identifier
changes or the KeePass association is revoked, pair again explicitly.

To obtain entry UUIDs, search using the URL stored in KeePass or the entry's
complete title (the maintained fork supports title searches without a URL):

```sh
keepasshttp-cli find https://example.invalid/
keepasshttp-cli find --title 'Gmail – msmtp'
```

The result is a JSON array containing UUIDs, titles and usernames for every
match, including duplicate titles. To retrieve
one credential, specify its UUID from that result:

```sh
keepasshttp-cli get --uuid 0123456789abcdef0123456789abcdef --show
keepasshttp-cli get --uuid 0123456789abcdef0123456789abcdef --field username --show
keepasshttp-cli get --uuid 0123456789abcdef0123456789abcdef --json --show
keepasshttp-cli get https://example.invalid/ --uuid 0123456789abcdef0123456789abcdef --show
```

Direct UUID lookup uses the fork's dedicated API. Supplying a URL instead
preserves the original URL-scoped lookup behavior. The original plugin
requires a URL and the explicit `--legacy` mode.

Pipe the output to the intended consumer. Plain output consists of the exact
UTF-8 credential with no appended newline. JSON output is a JSON string with
a newline. Add `--show` to explicitly allow output to a terminal.
Errors are written to stderr. Exit codes: 0 success, 1 operational/protocol
failure, 2 invalid arguments, 3 missing or ambiguous UUID, 130 interrupted.

Global options precede the command:

```sh
keepasshttp-cli --profile work --port 19455 associate
keepasshttp-cli --profile work --timeout 60 status
keepasshttp-cli --no-trigger-unlock status
```

The default profile is `default`, loopback port 19455, and HTTP timeout
120 seconds. There is no configuration file or environment-variable
override. `associate --replace` explicitly replaces the local pairing.
Revoke unused association keys using KeePassHTTP's own management interface.

## Security model

- Connections are restricted to IPv4 or IPv6 loopback. DNS, HTTP proxies and
  HTTP redirects are not used.
- Association keys stay in the operating system's Secret Service, with no
  plaintext-file fallback. The client does not persist retrieved passwords.
- The default protocol uses AES-256-CBC with PKCS#7 padding and the fork's
  HMAC-SHA256 verifier. The client sends an HMAC and requires a valid
  response HMAC before decrypting the verifier or any entry fields. It
  checks the association ID, database identifier, response type and exact
  entry UUID. The HMAC covers the IV and verifier ciphertext only.
  Individual entry fields and metadata are unauthenticated, and replay is
  possible. Trust the local machine and listener.
- The initial pairing transmits the new key over local HTTP and requires
  confirmation in KeePass. Direct UUID lookup uses the fork's dedicated
  endpoint, which grants the paired client direct access to an entry UUID
  in an accessible database. URL matching applies when a URL is provided.
  Treat each pairing as privileged access to the unlocked database.
- By default a request may trigger KeePass's unlock dialog. Each actual
  unlock is handled by KeePass. When using `--no-trigger-unlock`, the
  plugin's global unlock setting can still cause a dialog.
- Avoid putting credentials in arguments, logs, shell history or committed
  files. A process that can access your desktop Secret Service or read
  KeePass's memory may also access the passwords available to you.
- `--legacy` explicitly allows responses without an HMAC. There is no
  automatic fallback to the legacy protocol. If a response contains an HMAC,
  it is verified in either mode.

## Development

```sh
uv sync
uv run python -m unittest discover -s tests -v
```

Tests use synthetic data, exercise the protocol and its failure paths, and
test the transport against a local HTTP server. They require no real vault.

The protocol is documented by the
[maintained fork](https://alan-null.github.io/keepasshttp/api/).
The original protocol is documented by
[pfn/keepasshttp](https://github.com/pfn/keepasshttp).
