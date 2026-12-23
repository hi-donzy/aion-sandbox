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
| `run` | Execute a zero-credential sandboxed run via `/v2/evolve` | `--repo`, `--rule`, `--branch`, `--image`, `--objective`, `--ring-id`, `--timeout`, `--pin-base` (repeatable), `--protect` (repeatable), `-- <cmd...>` |
| `race` | Execute N competing branches in parallel via `/v2/race` | `--repo`, `--rule`, `--cmd <branch=cmd>` (repeatable), `--count 1..8`, `--keep-all`, `--freeze`, `--ring-id`, `--timeout`, `--pin-base` (repeatable), `--protect` (repeatable), `--json`, `-- <cmd...>` |
| `verify` | Re-verify a pending candidate branch against the current base via `/v2/verify` | `--repo`, `--branch`, `--timeout`, `--json` |
| `pr check` | Verify a PR patch (local file or zero-key gate connector) through clean-room Judge | `--repo`, `--rule`, `--patch` or `--connector`/`--target`, `--pin-base`, `--protect`, `--allow-prefix`, `--branch`, `--image`, `--objective`, `--ring-id`, `--timeout`, `--format text\|json\|markdown`, `--json` |
| `pr race` | Race competing strategies on a PR patch via `/v2/race` | `--repo`, `--rule`, `--patch` or `--connector`/`--target`, `--pin-base`, `--protect`, `--allow-prefix`, `--ring-id`, `--timeout`, `--keep-all`, `--freeze`, `--count 1..8`, `--cmd <branch=cmd>` (repeatable), `--format text\|json\|markdown`, `--json`, `-- <cmd...>` |
| `branches` | List live/recent branch execution phases via `/v2/branches` | `--repo`, `--json` |
| `pending` | List pending verified candidates and Point-A obligations | `--repo`, `--json` |
| `diff` | Fetch digest-verified unified diff for a pending branch | `--repo`, `--branch`, `--max-bytes`, `--json` |
| `compose` | Merge two orthogonal verified branches (`P1 ⊕ P2`) via `/v2/compose` | `--repo`, `--b1`, `--b2`, `--out`, `--json` |
| `discard` | Discard a pending candidate branch and record a Scar | `--repo`, `--branch`, `--reason`, `--json` |
| `log` | Print recent `COMMITTED` / `SCAR` ledger entries | `--repo`, `--limit` (default `20`, `0` for all), `--json` |
| `ring` | Start the local loopback Sovereign Ring UI server | `--listen` (default `127.0.0.1:49990`) |
| `mcp` | Run the built-in stdio MCP bridge (13 proposal-only/read-only tools) or print client config snippets | `--print-codex`, `--print-claude` |
| `handoff` | Inspect (`--inspect`) or perform a cross-model agent handoff via `/v2/handoff` | `--repo`, `--inspect`, `--task`, `--goal`, `--from`, `--to`, `--clearance`, `--branch`, `--image`, `--json`, `-- <cmd...>` |
| `schedule` | Manage autonomous scheduled jobs via `/v2/schedules` (`list`, `add`, `run`) | `--repo`, `--id`, `--name`, `--interval`, `--rule`, `--pin-base`, `--protect`, `--allow-prefix`, `--image`, `--objective`, `--ring-id`, `--enabled`, `--high-risk`, `--json` |
| `version` | Print version information (`aion-sandbox 0.1.2`) | — |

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

## MCP Bridge, Handoff, and Schedules (v0.1.2)

`aion-sandbox` v0.1.2 adds:

- **Built-in MCP bridge (`aion-sandbox mcp`)**: A stdlib-only newline-delimited JSON-RPC 2.0 stdio server exposing 13 proposal-only/read-only `boled` tools over pinned TLS 1.3. `--print-codex` and `--print-claude` emit ready-to-paste client configuration snippets using `BOLE_TOKEN_FILE` (never a raw token).
- **Handoff (`aion-sandbox handoff`)**: `--inspect` reads the handoff view via `GET /v2/handoff`; without `--inspect`, performs a live cross-model handoff via `POST /v2/handoff` (`--goal`, `--to`, optional `--from`, `--clearance`, `--branch`, `--image`, and `-- <cmd...>`).
- **Schedules (`aion-sandbox schedule <list|add|run>`)**: List scheduled jobs, register a new job, or trigger a job immediately through `/v2/schedules`.
- **Ring UI (`:49990`)**: Adds schedule visibility (`GET /api/schedules`, `POST /api/schedules/run`) and Gate Outbox draft preview cards (`GET /api/outbox`), including draft preview rendering for pre-Point-A staging.
- **`pr check` / `pr race` shorthand and Outbox staging**: Both commands accept the zero-key `--pr <owner>/<repo>#<number>` GitHub shorthand (`--connector github`). `pr check` also accepts `--stage-comment`, `--stage-status <context>`, and `--commit-sha <sha>` to stage pre-Point-A GitHub comment/status drafts in the Outbox; drafts still require human Seal in the Ring UI. Patch application inside the target sandbox image uses `git apply` when available, otherwise `patch -p1`.

## PR Verification (v0.1.2)

`aion-sandbox` v0.1.2 includes the PR-focused verification surface built on the `boled v0.1.4` proof contract:

- **`verify`**: Re-verifies a pending candidate branch via `POST /v2/verify`. Exits `0` when `status == "verified"` and `1` when pruned or rejected (including `409` stale-base conflicts).
- **Pinned-base and protected rules**: `run`, `race`, `pr check`, and `pr race` accept repeatable `--pin-base` (`RuleSuite.PinnedBasePaths`) and `--protect` (`RuleSuite.ProtectedPaths`); PR commands also accept repeatable `--allow-prefix` (`RuleSuite.AllowedPrefixes`).
- **`pr check`**: Verifies a PR patch through `POST /v2/evolve` with a clean-room Judge rule. Input is mutually exclusive:
  - `--patch <file>` reads a local unified diff / git patch (fail-closed: non-empty, `<= 2 MiB`, no NUL bytes).
  - `--pr <owner>/<repo>#<number>` is a zero-key GitHub PR diff shorthand (`--connector` defaults to `github`).
  - `--connector <name> --target <target>` performs a zero-key `POST /v2/gate/observe` fetch and records `provenance_sha256` and `taint_watermark` in the report.
  - The patch is applied inside the target sandbox image via a base64-encoded POSIX `sh` wrapper (`git apply` when available, otherwise `patch -p1 --batch --forward --no-backup-if-mismatch`) and a `trap`-cleaned temp file.
  - `--stage-comment`, `--stage-status <context>`, and `--commit-sha <sha>` stage pre-Point-A GitHub comment/status drafts in the Gate Outbox for human Seal in the Ring UI.
- **`pr race`**: Wraps each competing strategy command (`--cmd <branch=command>` or `-- <cmd...>` with `--count 1..8`) in the same patch-apply wrapper and dispatches `POST /v2/race`.
- **CI reports**: `pr check` and `pr race` render `--format text|json|markdown` (`--json` is an alias for `--format json`). The Markdown table is suitable for GitHub PR comments and `GITHUB_STEP_SUMMARY`.
- **Contract-bound Judge proof in Ring UI**: Candidate cards display `goal_digest`, `rule_suite_digest`, and `evidence_digest` when present (truncated with full-value tooltips) and include a `Re-verify` button backed by `POST /api/verify`.
- **GitHub Actions template**: `.github/workflows/pr-verify.yml` is an opt-in `workflow_dispatch` workflow that builds the CLI, generates a patch against the base ref (or fetches a PR/patch URL), and runs `pr check --pin-base Makefile --format markdown` using repository secrets (`BOLE_REMOTE`, `BOLE_CA_CERT_PEM`, `BOLE_TOKEN`, `BOLE_REPO_DIR`, `BOLE_RING_ID`). A commented `pull_request` trigger snippet is included so forks without secrets are not broken.
- **Joint workflow handoff**: The zero-key `--connector` / `--target` path pairs with the `aion-guard` zero-key `GitConnector` Outbox for end-to-end PR verification handoff without granting repository credentials to the sandbox.

Example:

```bash
aion-sandbox verify --repo /srv/repos/example --branch b1

aion-sandbox pr check \
  --repo /srv/repos/example \
  --rule "go test ./..." \
  --patch ./pr.patch \
  --pin-base Makefile \
  --protect SECURITY.md \
  --format markdown

aion-sandbox pr check \
  --repo /srv/repos/example \
  --rule "go test ./..." \
  --connector github --target "owner/repo#123" \
  --pin-base Makefile \
  --format json

aion-sandbox pr race \
  --repo /srv/repos/example \
  --rule "go test ./..." \
  --patch ./pr.patch \
  --cmd "b1=echo strategy-1" \
  --cmd "b2=echo strategy-2" \
  --keep-all --format markdown
```
