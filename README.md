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

## Dogfooding Workflow

1. Check connectivity, kernel architecture, and enrolled Rings:

```bash
aion-sandbox status
```

2. Run a sandboxed command or an N-way parallel Race (Mode A: distinct `--cmd`, Mode B: `--count 1..8`):

```bash
aion-sandbox run --repo /path/to/repo --rule "go test ./..." -- sh -c "echo ok > out.txt"
aion-sandbox race --repo /path/to/repo --rule "go test ./..." --cmd "b1=echo v1 > a.txt" --cmd "b2=echo v2 > b.txt" --keep-all --freeze
aion-sandbox race --repo /path/to/repo --rule "go test ./..." --count 3 --keep-all -- sh -c "echo ok > out.txt"
```

3. Inspect live/recent branch phases (`branches`), pending verified candidates (`pending`), and digest-verified diffs (`diff`):

```bash
aion-sandbox branches --repo /path/to/repo [--json]
aion-sandbox pending --repo /path/to/repo [--json]
aion-sandbox diff --repo /path/to/repo --branch b1 [--max-bytes 65536] [--json]
```

4. Optionally compose two orthogonal verified branches (`P1 ⊕ P2`):

```bash
aion-sandbox compose --repo /path/to/repo --b1 b1 --b2 b2 [--out merged-id]
```

5. Review and seal with the Sovereign Ring UI (`127.0.0.1` only), or discard a rejected candidate (`discard`), then inspect the ledger (`log`):

```bash
aion-sandbox ring --listen 127.0.0.1:49990
aion-sandbox discard --repo /path/to/repo --branch b2 --reason "superseded"
aion-sandbox log --repo /path/to/repo [--limit 20] [--json]
```
