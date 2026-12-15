# CLI, MCP Tools & Maintainer Reference

## `agy-1pass` CLI Reference

`--policy <path>` (overrides policy path) and `--workspace <dir>` (scopes `policy` allow/show and `doctor` to a workspace) can be passed before or after supported subcommands.

| Command | Purpose |
| :--- | :--- |
| `agy-1pass init [--policy <path>] [--workspace <dir>]` | Interactive terminal setup wizard: checks prerequisites, initializes `policy.json` non-destructively, configures Desktop and/or OS-keyring Service Account auth, opens numbered vault & Environment pickers, optionally adds a host allowlist rule, and optionally refreshes the non-secret SSH public-key cache. |
| `agy-1pass mcp [--policy <path>]` | Start the `agy-1pass_broker` stdio MCP server (logs strictly to `stderr`). |
| `agy-1pass hook` | Run the Antigravity `PreToolUse` guardrail hook (reads camelCase JSON on `stdin`, writes `{"decision":"allow"\|"deny"\|"force_ask",...}` on `stdout`; zero SDK imports). |
| `agy-1pass auth [--policy <path>] set-service-account [--stdin] [--no-verify]` | Store a 1Password Service Account token encrypted with AES-256-GCM (`service-account.enc`) + OS keyring key (reads hidden TTY prompt or `--stdin`; strictly rejects positional args). |
| `agy-1pass auth [--policy <path>] clear-service-account` | Idempotently remove the OS keyring key and `service-account.enc`. |
| `agy-1pass auth [--policy <path>] status` | Display `authMode`, effective backend, and Service Account configuration status (never prints token values or prefixes). |
| `agy-1pass policy [--policy <path>] init` | Create an empty default-deny `policy.json` if missing (`--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] set-auth-mode <auto\|service-account\|desktop\|desktop-first>` | Set policy-file-global `authMode` (`--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] set-account [--detect]` | Interactively auto-detect and verify your global 1Password Desktop Account ID via `1password-mcp` (or `op account list --format json` fallback). `--workspace` and `--no-verify` are not allowed. |
| `agy-1pass policy [--policy <path>] set-account <name-or-id> [--no-verify]` | Validate and set a specific global `defaultAccount` (automatic ASCII `'` ↔ Unicode `’` retry on `Account not found`; `--no-verify` skips live verification; `--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-vault <id-or-name>` | Add a vault ID or name to global or workspace `allowedVaults`. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-env <id-or-name>` | Add an Environment ID or name to global or workspace `allowedEnvironments`. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-host <alias-or-ref> <hostname>` | Approve an exact hostname or strict single-level `*.example.com` pattern (rejects `*` and `*.com`) for an alias or `op://` ref. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>` | Map an SSH host (exact hostname or strict single-level `*.example.com`) to a specific 1Password SSH key by item title, item ID, or SHA-256 fingerprint (workspace rule overrides global for the same host). |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] unset-ssh-host <host>` | Remove a global or workspace `sshHostKeys` mapping for `<host>`. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] show` | Display the active policy path, `authMode`, global allowlists, SSH host key mappings, and configured workspaces (or effective merged policy for `--workspace`). Never prints secret values. |
| `agy-1pass ssh [--policy <path>] [--workspace <dir>] list` | List cached (or auto-refreshed) non-secret SSH public keys (`ItemTitle`, `VaultTitle`, `Fingerprint`, `PublicKey`) plus cache age & stale status, filtered by effective policy. |
| `agy-1pass ssh [--policy <path>] [--workspace <dir>] refresh` | Refresh non-secret `ssh-pubkey-cache.json` from allowlisted vaults (never writes private keys to disk). |
| `agy-1pass ssh exec <ssh-args...>` | General SSH & Git `core.sshCommand` wrapper: forwards to native `ssh` in `desktop` mode; in `service-account` mode, runs an ephemeral lazy SSH agent (honoring `sshHostKeys`) and auto-refreshes/retries once on `Permission denied (publickey)` / `Too many authentication failures` if the key set changed. |
| `agy-1pass scp <scp-args...>` | SCP wrapper: forwards to native `scp` in `desktop` mode; in `service-account` mode, runs the ephemeral lazy SSH agent (honoring `sshHostKeys`) with sad-path single auto-refresh retry. |
| `agy-1pass sftp <sftp-args...>` | SFTP wrapper: forwards to native `sftp` in `desktop` mode; in `service-account` mode, runs the ephemeral lazy SSH agent (honoring `sshHostKeys`) with sad-path single auto-refresh retry. |
| `agy-1pass ssh run [--policy <path>] [--workspace <dir>] [--host <host>] -- <cmd> [args...]` | Generic `SSH_AUTH_SOCK` wrapper for `rsync`, `ansible-playbook`, or custom SSH tools (executes `<cmd>` directly without a shell wrapper; applies `sshHostKeys` filter when `--host` matches; delegates directly in `desktop` mode). |
| `agy-1pass ssh agent-stdio [--policy <path>] [--workspace <dir>] [--host <host>]` | Universal binary SSH-agent protocol server over `stdin`/`stdout` (serves the lazy `service-account` agent with optional `--host` filter, or proxies Windows `\\.\pipe\openssh-ssh-agent` / Unix `SSH_AUTH_SOCK` in `desktop` mode; paired with `scripts/agy-1pass-wsl` for native Linux `AF_UNIX` `SSH_AUTH_SOCK` inside WSL). |
| `agy-1pass -Y ...` / `agy-1pass ssh sign -Y ...` | Git `gpg.ssh.program` wrapper (with automatic WSL POSIX path translation on Windows): delegates to `op-ssh-sign` / `op-ssh-sign-wsl.exe` in `desktop` mode; in `service-account` mode, pre-refreshes cache on `-f <pubkey>` miss, uses the ephemeral lazy SSH agent for `-Y sign`, and forwards non-signing `-Y` calls (`verify`, `find-principals`, `check-novalidate`) straight to `ssh-keygen` (0 API calls). |
| `agy-1pass doctor [--policy <path>] [--workspace <dir>]` | Read-only health check (OS/arch, Go version, `1password-mcp`, native SDK IPC library, `authMode`/effective backend/Service Account status, active policy path + resolution source, SSH host key count, workspace count / matched workspace). |
| `agy-1pass version` | Print `agy-1pass` version string. |

### Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `PLUGIN_DATA` | Directory containing `policy.json`, `service-account.enc`, and `ssh-pubkey-cache.json` (exported automatically by Antigravity for globally installed plugins; overridden by `--policy`). |
| `OP_ACCOUNT_NAME` | DesktopAuth account fallback used **only** when `defaultAccount` is unset in `policy.json`. |
| `OP_SERVICE_ACCOUNT_TOKEN` | Headless/CI Service Account token fallback used only when no OS keyring envelope (`service-account.enc`) is configured; stripped from `run_with_secrets`, `ssh exec`, `scp`, `sftp`, `ssh run`, and `ssh sign` child processes. |
| `AGY_1PASS_SSH_CACHE_TTL` | Soft TTL Go duration for `ssh-pubkey-cache.json` (default `24h`; `"0"` disables soft TTL). |
| `OP_SSH_SIGN_PATH` | Optional explicit path to `op-ssh-sign` / `op-ssh-sign-wsl.exe` used in `desktop` mode. |

## MCP Tool Reference

### `agy-1pass_broker` (Local Go Broker — 8 Eager Tools, Zero Raw-Secret Tools)

All 8 tools accept an optional `project_dir` string for per-workspace policy scoping (validated against host MCP `roots` when advertised).

| Tool | Parameters | Behavior & Limits |
| :--- | :--- | :--- |
| **`setup_status`** | `project_dir?` | **100% read-only** health & onboarding status check returning structured pass/warn/action checks, prerequisite & auth status (never secrets or token prefixes), offline `policy.json` allowlist counts with non-secret rule names, manifest & SSH cache summary (including non-secret `ssh_cache_updated_at`, `ssh_cache_age`, `ssh_cache_stale`, and `ssh_cached_keys` as `"<ItemTitle> (<VaultTitle>)"`), and a clean shell-quoted `agy-1pass init` command. Backed by the embedded MCP App resource `ui://agy-1pass/status.html` (`text/html;profile=mcp-app`, inline chat card + `global` sidebar view in Antigravity App; clean plain-text fallback in CLI/IDE). |
| **`inspect_manifest`** | `project_dir?` | Reads `agy-1pass.json` + optional gitignored `agy-1pass.local.json`; reports `matched_workspace`, `auth_mode`, `effective_auth_backend`, `service_account_configured` (bool only), declared aliases/hosts, and policy approval status. |
| **`list_environments`** | `project_dir?` | Lists only Environments allowlisted in the effective policy. |
| **`list_environment_secrets`** | `environment`, `project_dir?` | Lists secret variable **names only** (`reveal=false`) for an allowlisted Environment. |
| **`search_secrets`** | `query?`, `category?`, `domain?`, `include_fields?`, `limit?` (default `25`, max `50`), `project_dir?` | Searches allowlisted vaults and returns metadata only (`vault_id`, `vault_title`, `item_id`, `title`, `category`, `tags`, `websites`, `op_ref_prefix`, and optional stripped field labels/types/`op_ref`; when empty and Environments are allowlisted, includes a hint to call `list_environments` / `list_environment_secrets`). All values, notes, and TOTP codes are stripped in-process. |
| **`find_login_hint`** | `domain`, `project_dir?` | Searches allowlisted vaults for matching `Login` items and returns **only** `{vault_title, item_title, url}` for human pause-and-resume web login. |
| **`authenticated_http`** | `method`, `url`, `headers`, `body?`, `project_dir?`, `timeout_seconds?` (default `30`, max `120`) | Requires **≥ 1 non-empty `{{ALIAS}}` or `{{op://...}}` placeholder** in non-`Host` headers. HTTPS-only, `Proxy: nil`, rejects URL credentials/placeholders and `Host` overrides, enforces out-of-workspace host allowlists, DNS-pinned SSRF protection, disabled redirects, 256 KiB response cap (`truncated`), and multi-encoding response/header/error scrubbing. |
| **`run_with_secrets`** | `command` (argv `[]string`), `dir?`, `secrets?` (`[]string`), `environment?`, `env?` (`map[string]string`), `project_dir?`, `timeout_seconds?` (default `60`, max `300`) | Requires **≥ 1 non-empty secret or `environment`**. `secrets` supports 4 formats: `ALIAS`, `op://...`, `NAME=ALIAS`, `NAME=op://...`. Optional non-secret `env` blocks `OP_*` auth vars (secrets override on collision; not scrubbed). On Windows, when `command[0]` is `wsl`/`wsl.exe`, automatically merges `<KEY>/u` into `WSLENV` for injected secrets & `env`. Direct `exec.CommandContext` (no shell wrapper), blocks env-dumpers, strips inherited parent `OP_*` auth vars, injects secrets in memory, caps stdout/stderr at 256 KiB each, and scrubs outputs across encodings. |

### `agy-1pass_1password` (Official `1password-mcp`)

| Platform | Exposed Tools | Notes |
| :--- | :--- | :--- |
| **Windows** | **6 tools**: `authenticate`, `list_environments`, `list_secrets`, `create_environment`, `rename_environment`, `append_secrets` | Call `authenticate` first to obtain camelCase **`accountId`**, which is required on all 5 post-auth tools. Local `.env` FIFO mount tools are not exposed on Windows (use `agy-1pass_broker` `run_with_secrets` instead). |
| **macOS, Linux, WSL** | **8 tools**: all 6 above **plus** `create_local_env_file`, `list_local_env_files` | Adds in-memory UNIX FIFO `.env` mounts (max 25 enabled mounts/device). Never read mounted `.env` files with agent tools. |

## Project Manifest Schema (`agy-1pass.json`)

Commit a non-secret `agy-1pass.json` at the repo root (optional personal overrides go in gitignored `agy-1pass.local.json`, see [`examples/agy-1pass.example.json`](../examples/agy-1pass.example.json)):

```json
{
  "environment": "<optional-env-id>",
  "secrets": {
    "OPENAI_API_KEY": {
      "ref": "op://<vault_id>/<item_id>/credential",
      "allowedHosts": ["api.openai.com"]
    }
  }
}
```

`allowedHosts` inside `agy-1pass.json` is informational only; egress is authorized exclusively by your out-of-workspace `policy.json` (see [`examples/policy.example.json`](../examples/policy.example.json)).

## Maintainer CI & Cutting a Release

- **CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)):** Runs on pushes and pull requests to `main` across Linux (`CGO_ENABLED=1`, `go vet ./...`, `go test -race -count=1 ./...`) and Windows (`CGO_ENABLED=0`, `go vet ./...`, `go test -count=1 ./...`), plus a `validate-plugin` job verifying all JSON/example files (valid JSON, strict UTF-8 without BOM), `assets/logo.svg` XML, `rules/AGENTS.md` (no YAML frontmatter, < 24 KiB), and all `skills/*/SKILL.md` frontmatter. Push CI intentionally skips macOS runners to conserve free-tier minutes.
- **Release ([`.github/workflows/release.yml`](../.github/workflows/release.yml)):** Free native GitHub Actions workflow using only the built-in `GITHUB_TOKEN` (no extra secrets required). Trigger a release by pushing a semver tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The release workflow natively builds all 5 targets (`linux/amd64` and `linux/arm64` via `gcc-aarch64-linux-gnu` with `CGO_ENABLED=1`, `darwin/arm64` and `darwin/amd64` on `macos-latest` with `CGO_ENABLED=1`, and `windows/amd64` with `CGO_ENABLED=0`), injects the tag version into `main.version` via `-ldflags`, packages each platform archive (`agy-1pass` binary + 10-file thin `plugin/` bundle) alongside standalone `agy-1pass-plugin_<tag>.{tar.gz,zip}` bundles, generates deterministic SHA-256 `checksums.txt`, and publishes a GitHub Release with auto-generated notes.
