# aion-sandbox

Zero-dependency Go client CLI and local Sovereign Ring UI for `boled` (`/v2/*`).

## Overview & Architecture

`aion-sandbox` is the Zone 1 local client for remote `boled` execution:

- **CLI (`aion-sandbox`)**: Dispatches zero-credential sandboxed runs and parallel Races, inspects live branch phases, fetches digest-verified diffs, composes orthogonal branches, and queries the ledger.
- **Loopback Ring BFF (`aion-sandbox ring`)**: Serves an embedded static UI over `127.0.0.1` (WebCrypto Ed25519 `extractable: false` + WebAuthn `sk_Ring`), proxies `/api/*` to `boled` over pinned TLS 1.3 `/v2/*`, and never sees `sk_Ring`.
- **Zero External Dependencies**: Built exclusively with the Go standard library (`go.sum` does not exist).

## Requirements & Build

- Go toolchain (standard library only; no external modules).
- `make` (optional; standard `go build` works directly).

```bash
# Build native binary (bin/aion-sandbox)
make build

# Cross-compile Windows binary (bin/aion-sandbox.exe)
make build-windows

# Run vet, race-enabled tests, and both builds
make check
```

## Configuration

Shared flags can be passed before or after the subcommand, or supplied via environment variables:

| Flag | Environment Variable | Description |
| --- | --- | --- |
| `--remote` | `BOLE_REMOTE` | `boled` base URL (e.g., `https://<boled-host>:49983`) |
| `--ca-cert` | `BOLE_CA_CERT` | Path to pinned PEM CA certificate (required for `https://`) |
| `--token` | `BOLE_TOKEN` | Bearer token |
| `--token-file` | `BOLE_TOKEN_FILE` | Path to file containing bearer token |
| `--ring-id` | `BOLE_RING_ID` | Enrolled Ring ID (used by `run` and `race` when multiple Rings exist) |

## CLI Subcommands

| Subcommand | Description | Key Flags |
| --- | --- | --- |
| `status` | Verify pinned TLS 1.3 connectivity and print `boled` status & enrolled Rings | Shared flags |
| `run` | Execute a zero-credential sandboxed run via `/v2/evolve` | `--repo`, `--rule`, `--branch`, `--image`, `--objective`, `--ring-id`, `--timeout`, `-- <cmd...>` |
| `race` | Execute N competing branches in parallel via `/v2/race` | `--repo`, `--rule`, `--cmd <branch=cmd>` (repeatable), `--count 1..8`, `--keep-all`, `--freeze`, `--ring-id`, `--timeout`, `--json`, `-- <cmd...>` |
| `branches` | List live/recent branch execution phases via `/v2/branches` | `--repo`, `--json` |
| `pending` | List pending verified candidates and Point-A obligations | `--repo`, `--json` |
| `diff` | Fetch digest-verified unified diff for a pending branch | `--repo`, `--branch`, `--max-bytes`, `--json` |
| `compose` | Merge two orthogonal verified branches (`P1 ⊕ P2`) via `/v2/compose` | `--repo`, `--b1`, `--b2`, `--out`, `--json` |
| `discard` | Discard a pending candidate branch and record a Scar | `--repo`, `--branch`, `--reason`, `--json` |
| `log` | Print recent `COMMITTED` / `SCAR` ledger entries | `--repo`, `--limit` (default `20`, `0` for all), `--json` |
| `ring` | Start the local loopback Sovereign Ring UI server | `--listen` (default `127.0.0.1:49990`) |
| `version` | Print version information (`aion-sandbox 0.1.0`) | — |

## End-to-End Zero-Credential Workflow

1. Configure connection environment variables:

```bash
export BOLE_REMOTE="https://<boled-host>:49983"
export BOLE_CA_CERT="/path/to/bole-ca.pem"
export BOLE_TOKEN_FILE="/path/to/bole.token"
```

2. Verify pinned TLS 1.3 connectivity and enrolled Rings:

```bash
aion-sandbox status
```

3. Run a sandboxed command or a parallel Race (Mode A: distinct `--cmd`; Mode B: `--count 1..8`):

```bash
aion-sandbox run --repo /srv/repos/example --rule "go test ./..." -- sh -c "echo ok > out.txt"

aion-sandbox race \
  --repo /srv/repos/example \
  --rule "go test ./..." \
  --cmd "b1=echo v1 > a.txt" \
  --cmd "b2=echo v2 > b.txt" \
  --keep-all --freeze

aion-sandbox race \
  --repo /srv/repos/example \
  --rule "go test ./..." \
  --count 3 --keep-all -- sh -c "echo ok > out.txt"
```

4. Inspect live branch phases, pending candidates, and digest-verified diffs:

```bash
aion-sandbox branches --repo /srv/repos/example
aion-sandbox pending --repo /srv/repos/example
aion-sandbox diff --repo /srv/repos/example --branch b1
```

5. Optionally compose two orthogonal verified branches (`P1 ⊕ P2`):

```bash
aion-sandbox compose --repo /srv/repos/example --b1 b1 --b2 b2 --out merged-b1-b2
```

6. Review, verify digests, and seal via the local Sovereign Ring UI (`127.0.0.1` only), or discard a rejected branch, then inspect the ledger:

```bash
aion-sandbox ring --listen 127.0.0.1:49990
aion-sandbox discard --repo /srv/repos/example --branch b2 --reason "superseded"
aion-sandbox log --repo /srv/repos/example --limit 20
```
