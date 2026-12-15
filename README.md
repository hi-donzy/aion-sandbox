# aion-sandbox

Zero-dependency Go client CLI and local Sovereign Ring UI for `boled` (`/v2/*`).

## Design Guarantees

- **Zero External Go Dependencies**: Built exclusively with the Go standard library (`go.sum` does not exist).
- **Pinned TLS 1.3**: Remote `https://` connections require an explicit PEM CA certificate (`--ca-cert` / `BOLE_CA_CERT`) and pin TLS 1.3 exclusively to that CA pool. Plaintext `http://` is permitted only for loopback addresses (`127.0.0.1`, `::1`, `localhost`).
- **Sovereign Ring Key Separation**: Browser Ed25519 keys (`sk_Ring`) are generated with `extractable: false` in WebCrypto, persisted in IndexedDB, and gated by WebAuthn user presence. Neither the local BFF nor `boled` ever receives `sk_Ring`.

## Build

```bash
make build
make build-windows
make check
```

## Configuration

| Flag | Environment Variable | Description |
| --- | --- | --- |
| `--remote` | `BOLE_REMOTE` | `boled` base URL (e.g. `https://bole.example:8443`) |
| `--ca-cert` | `BOLE_CA_CERT` | Path to pinned PEM CA certificate |
| `--token` | `BOLE_TOKEN` | Bearer token |
| `--token-file` | `BOLE_TOKEN_FILE` | Path to file containing bearer token |

## Usage

Check connectivity, kernel architecture, and enrolled Rings:

```bash
aion-sandbox status
```

Run a sandboxed command with clean-room Judge verification:

```bash
aion-sandbox run --repo /path/to/repo --rule "go test ./..." -- sh -c "echo ok > out.txt"
```

Run an N-way parallel Race across competing branches (Mode A: distinct `--cmd`, Mode B: `--count N`):

```bash
aion-sandbox race --repo /path/to/repo --rule "go test ./..." --cmd "b1=echo v1 > a.txt" --cmd "b2=echo v2 > a.txt" --keep-all --freeze
aion-sandbox race --repo /path/to/repo --rule "go test ./..." --count 3 --keep-all -- sh -c "echo ok > out.txt"
```

Compose two orthogonal verified branches (`P1 ⊕ P2`):

```bash
aion-sandbox compose --repo /path/to/repo --b1 branch-1 --b2 branch-2 [--out merged-id]
```

Inspect live/recent branch execution phases and Gate LLM proxy URL:

```bash
aion-sandbox branches --repo /path/to/repo [--json]
```

Inspect a digest-verified unified diff for a pending branch:

```bash
aion-sandbox diff --repo /path/to/repo --branch branch-1 [--max-bytes 65536] [--json]
```

Start the local Secure Context Ring UI (`127.0.0.1` only):

```bash
aion-sandbox ring --listen 127.0.0.1:49990
```
