# `agy-1pass` — 1Password for Antigravity

A native **Google Antigravity** plugin providing secretless 1Password integration across Windows, macOS, and Linux.

## Architecture (Option C: Hybrid Official MCP + Local Go Broker)

`agy-1pass` combines four defense-in-depth layers inside a single Antigravity plugin bundle:

1. **Official 1Password Environments MCP (`agy-1pass_1password`)** — Registers `1password-mcp` from the 1Password Desktop App for parity with 1Password's official Codex and Claude Code plugins (`authenticate`, `list_environments`, `list_secrets`, `create_environment`, `rename_environment`, `append_secrets`, `create_local_env_file`, `list_local_env_files`).
2. **Local Secretless Go Broker (`agy-1pass_broker`)** — Runs `agy-1pass mcp` over `stdio` on the host using the official `onepassword-sdk-go` and `modelcontextprotocol/go-sdk`. Exposes **zero raw-secret retrieval tools**:
   - `inspect_manifest` — Inspects project `agy-1pass.json` aliases and compares them against your local `${PLUGIN_DATA}/policy.json`.
   - `list_environments` / `list_environment_secrets` — Lists allowlisted Environments and variable *names only* (`reveal=false`).
   - `search_secrets` — Searches allowlisted vaults and strips all field values, notes, and TOTP codes in-process.
   - `find_login_hint` — Returns non-secret `{vault_title, item_title, url}` reminders for Antigravity's pause-and-resume browser login handoff.
   - `authenticated_http` — Injects `{{ALIAS}}` or `{{op://...}}` secrets into HTTPS request headers on the wire with strict host allowlisting, DNS-pinned SSRF protection, disabled redirects, and multi-encoding response scrubbing.
   - `run_with_secrets` — Injects allowlisted secrets or a 1Password Environment directly into a child process's memory (no shell wrapper, no `.env` file on disk) and multi-encoding scrubs `stdout` and `stderr`.
3. **Fast `PreToolUse` Guardrail Hook (`hooks.json`)** — Runs `agy-1pass hook` (pure Go stdlib, zero SDK imports, ~5–15 ms startup) on `run_command`, `read_file`, and `view_file`:
   - **Denies** reads of `.env`/`.env.*` (allowing safe templates `.env.example`, `.env.sample`, `.env.template`, `.env.op`, `.env.dist`), private keys (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`, etc.), and credential files (`.git-credentials`, `.netrc`, `.npmrc`, `credentials.json`, etc.).
   - **Denies** `op read`, `op item get`, `--reveal`, `--no-masking`, `OP_RUN_NO_MASKING`, and shell commands reading `.env`.
   - **Forces interactive confirmation (`force_ask`)** on `op run` and `op inject`.
4. **Rules & Progressive-Disclosure Skills** — Always-on security invariants in [`rules/AGENTS.md`](rules/AGENTS.md) plus dedicated workflows in [`skills/1password-environments/SKILL.md`](skills/1password-environments/SKILL.md) and [`skills/1password-secrets/SKILL.md`](skills/1password-secrets/SKILL.md).

## Prerequisites

1. **1Password Desktop App** (signed in and unlocked):
   - Enable **Settings > Developer > Integrate with MCP clients** (required for `1password-mcp`; on macOS 27+, also grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders**).
   - Enable **Settings > Developer > Integrate with other apps** (enables local Desktop App IPC integration used by `onepassword-sdk-go` via Windows Hello, Touch ID, or Linux PolKit).
   - *(Optional headless fallback)*: Set `OP_SERVICE_ACCOUNT_TOKEN` to authenticate via a scoped 1Password Service Account instead of Desktop App integration.
2. **Go 1.24+** (tested on Go 1.27.x) — only needed if building from source instead of installing a pre-built GitHub Release.

## Installing from GitHub Releases (Pre-Built Binaries)

Each tagged release (`v*`) publishes pre-built archives for all 5 supported targets, SHA-256 checksums, and standalone plugin bundles:

- **Platform archives:** `agy-1pass_<tag>_<os>_<arch>.tar.gz` (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`) and `agy-1pass_<tag>_windows_amd64.zip` (`windows/amd64`).
- **Verification & standalone plugin bundles:** `checksums.txt`, `agy-1pass-plugin_<tag>.tar.gz`, and `agy-1pass-plugin_<tag>.zip`.

Each platform archive contains both:

1. The **`agy-1pass`** (or **`agy-1pass.exe`**) binary — place it in a directory on your `PATH`.
2. The thin **`plugin/`** bundle — copy its contents into `~/.gemini/config/plugins/agy-1pass` (global, recommended; Windows: `%USERPROFILE%\.gemini\config\plugins\agy-1pass`) or `<your-repo>/.agents/plugins/agy-1pass` (workspace-scoped).

After verifying `checksums.txt` and unpacking, run `agy-1pass version` and `agy-1pass doctor`.

## Build & Install onto `PATH` (From Source)

### Option 1: `go install`

```bash
go install ./cmd/agy-1pass
```

Ensure `$(go env GOPATH)/bin` (on Windows, `%USERPROFILE%\go\bin`) is on your `PATH`.

### Option 2: Build locally and copy to `PATH`

**Windows (PowerShell):**

```powershell
go build -o bin\agy-1pass.exe .\cmd\agy-1pass
# Copy bin\agy-1pass.exe to a directory on your PATH (for example, $env:USERPROFILE\bin)
```

**macOS / Linux:**

```bash
CGO_ENABLED=1 go build -o bin/agy-1pass ./cmd/agy-1pass
# Copy bin/agy-1pass to /usr/local/bin or ~/.local/bin
```

> **macOS & Linux `CGO_ENABLED=1` build note:** `onepassword-sdk-go` links against native 1Password core/IPC bindings. On macOS and Linux, build with `CGO_ENABLED=1` and an installed C toolchain (Xcode Command Line Tools on macOS; `gcc`/`clang` and standard C headers on Linux). On Windows, the SDK loads its native IPC library (`op_sdk_ipc_client.dll`) without requiring a local C compiler.

> **Windows `PATH` restart note:** If you added Go or `agy-1pass` to your Windows `PATH` while Antigravity was already running, restart Antigravity once so the Language Server inherits the updated `PATH` for `agy-1pass_broker` and `hooks.json`.

Verify the binary and environment:

```bash
agy-1pass version
agy-1pass doctor
```

## Install the Plugin in Antigravity

Choose either a **global** install (available in all workspaces) or a **workspace-scoped** install:

- **Global (recommended):** Copy or symlink this repository into `~/.gemini/config/plugins/agy-1pass` (Windows: `%USERPROFILE%\.gemini\config\plugins\agy-1pass`).
- **Workspace-scoped:** Copy this repository into `<your-repo>/.agents/plugins/agy-1pass`, or register its path in `<your-repo>/.agents/plugins.json`.

Antigravity discovers new plugins live without a restart. If you rebuild the `agy-1pass` binary while Antigravity is open, restart `agy-1pass_broker` from **Additional Options (...) > MCP Servers** (or restart Antigravity once if `PATH` was updated while Antigravity was running).

## Configuring `${PLUGIN_DATA}/policy.json`

`agy-1pass` is **default-deny**: until you explicitly allowlist vaults, Environments, and egress hosts in your local policy file, the broker refuses all secret operations.

- **Automatic policy path resolution:** Policy files are stored outside any Git repository (with `0600` permissions where supported) using this precedence order:
  1. Explicit `--policy <path>` flag (supported on `agy-1pass policy ...` and `agy-1pass doctor`).
  2. `${PLUGIN_DATA}/policy.json` when `PLUGIN_DATA` is set (automatically exported by Antigravity to plugin MCP servers and hooks).
  3. **Auto-detected global Antigravity plugin:** When `PLUGIN_DATA` is unset in a standalone terminal and `~/.gemini/config/plugins/agy-1pass` exists, `agy-1pass` automatically targets `~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` — no manual `PLUGIN_DATA` export required on Windows, macOS, or Linux.
  4. Fallback to your OS user config directory (`<UserConfigDir>/agy-1pass/policy.json`).
  Run `agy-1pass doctor` to verify the active policy path and resolution source.
- **Account selection (interactive auto-detect recommended):**
  - Run `agy-1pass policy set-account` (with no arguments, or `--detect`) to open 1Password Desktop's native account chooser via `1password-mcp` (falling back to `op account list --format json` if `1password-mcp` is unavailable), verify the detected Account ID via `DesktopAuth`, and save it to `policy.json` — avoiding display-name punctuation mismatches such as curly apostrophe `’` vs ASCII `'`.
  - Or pass an account name/ID manually with `agy-1pass policy set-account "<name>"`: `agy-1pass` verifies it against 1Password Desktop before saving (automatically retrying ASCII `'` ↔ Unicode curly apostrophe `’` if 1Password reports `Account not found`), or pass `--no-verify` for offline/headless setup. You can also override the account via `OP_ACCOUNT_NAME`.

Initialize and configure your allowlist using the CLI:

```bash
agy-1pass policy init
agy-1pass policy set-account                 # interactive auto-detect (recommended)
# or manually: agy-1pass policy set-account "My Account"
agy-1pass policy allow-vault Dev
agy-1pass policy allow-env my-app-dev
agy-1pass policy allow-host OPENAI_API_KEY api.openai.com
agy-1pass policy show
```

See [`examples/policy.example.json`](examples/policy.example.json) for the full policy schema.

### Declaring Project Aliases (`agy-1pass.json`)

Optionally commit a non-secret `agy-1pass.json` manifest at the root of a project (see [`examples/agy-1pass.example.json`](examples/agy-1pass.example.json)), with optional gitignored personal overrides in `agy-1pass.local.json`:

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

> **Important:** `allowedHosts` inside a repository's `agy-1pass.json` is **informational only** (it helps `inspect_manifest` tell you which hosts a project expects). An untrusted repository can **never** self-approve vaults, Environments, or egress hosts — every grant must exist in your local `${PLUGIN_DATA}/policy.json`.

## Honest Security Model

No local tool can turn a hostile local subprocess into a hardware enclave. `agy-1pass` is designed around explicit, honest security tiers:

| Workflow | Boundary Strength | What It Protects Against | Honest Limitations |
| :--- | :--- | :--- | :--- |
| **`authenticated_http`** | **Strongest** | Secret never enters LLM context, never enters a child process, never touches disk. Enforces HTTPS-only, local `policy.json` host allowlist (no `*` wildcard), DNS-pinned SSRF blocking (loopback, RFC1918, link-local / cloud metadata `169.254.169.254`, CGNAT, IPv4-mapped IPv6), disabled 3xx redirects, header-only placeholders, and multi-encoding scrubbing on responses and errors. | Cannot stop a compromised remote API server that you explicitly allowlisted from misusing credentials sent to it. |
| **`run_with_secrets`** | **Practical (Process-Scoped)** | Direct `exec.CommandContext` (no shell wrapper); blocks direct env-dumpers (`env`, `printenv`, `set`, `op read`, etc.); injects secrets into child memory only; scrubs raw, base64, URL-encoded, hex, and JSON-escaped secret variants from `stdout` and `stderr`. Works natively on Windows, macOS, and Linux. | Code executing *inside* the child process has access to its own environment variables and could exfiltrate them over the network or via custom encodings if the command itself is untrusted. Prefer `authenticated_http` for API calls and run only trusted commands/tests. |
| **Website login (`find_login_hint` + pause-and-resume)** | **Human-in-the-Loop** | Passwords, passkeys, and TOTP codes never enter LLM context or browser automation tools. `find_login_hint` returns only `{vault_title, item_title, url}` while the user signs in directly. | Requires manual user sign-in step (intentional). |
| **`PreToolUse` hook (`agy-1pass hook`)** | **Defense-in-Depth Guardrail** | Blocks accidental `.env`/key file reads and `op read`/`--reveal`/`--no-masking` commands; enforces `force_ask` on `op run`/`op inject`. | Per Antigravity's hook contract, user/workspace `PreToolUse` hooks **fail open** if the hook binary is missing or crashes — keep `agy-1pass` on `PATH` and verify with `agy-1pass doctor`. |

### Additional Notes

- **1Password Desktop App Auth scope:** 1Password Desktop App integration authorizes the local `agy-1pass` process for the unlocked account for up to 10 minutes of inactivity (or until 1Password locks). `agy-1pass` enforces its own default-deny `${PLUGIN_DATA}/policy.json` vault and Environment allowlists in-process on every tool call so the agent can never enumerate or use unapproved vaults. For stricter vault-level isolation at the 1Password layer itself, use a scoped Service Account (`OP_SERVICE_ACCOUNT_TOKEN`).
- **Windows vs. macOS / Linux / WSL:** 1Password's local `.env` FIFO mounts (`create_local_env_file` in `1password-mcp`) rely on UNIX named pipes and work on macOS, Linux, and WSL only. On native Windows, use `agy-1pass`'s `run_with_secrets` (with `"environment": "..."`) for first-class Environment injection with Windows Hello and zero `.env` files on disk.

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `agy-1pass mcp` | Start the `agy-1pass_broker` stdio MCP server (logs strictly to `stderr`). |
| `agy-1pass hook` | Run the Antigravity `PreToolUse` guardrail hook reading camelCase JSON on `stdin` and writing JSON on `stdout`. |
| `agy-1pass policy [--policy <path>] show` | Display the active policy path and allowlists (never prints secret values). |
| `agy-1pass policy [--policy <path>] init` | Create an empty default-deny `policy.json` if missing. |
| `agy-1pass policy [--policy <path>] set-account [--detect \| <name>] [--no-verify]` | Interactively auto-detect and verify your 1Password Desktop Account ID (no args / `--detect`), or validate and set a specific account name/ID (with automatic `'` ↔ `’` retry; `--no-verify` skips live verification). |
| `agy-1pass policy [--policy <path>] allow-vault <id-or-name>` | Add a vault ID or name to `allowedVaults`. |
| `agy-1pass policy [--policy <path>] allow-env <id-or-name>` | Add an Environment ID or name to `allowedEnvironments`. |
| `agy-1pass policy [--policy <path>] allow-host <alias-or-ref> <hostname>` | Approve an egress hostname for an alias or `op://` ref. |
| `agy-1pass doctor [--policy <path>]` | Read-only health check (OS/arch, Go version, `1password-mcp`, native SDK IPC library, active policy path + resolution source, and allowlist summary). |
| `agy-1pass version` | Print `agy-1pass` version information. |

## CI & Cutting a Release (Maintainers)

- **CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Runs on pushes and pull requests to `main` on Linux (`CGO_ENABLED=1`, `go vet ./...`, `go test -race -count=1 ./...`) and Windows (`CGO_ENABLED=0`, `go vet ./...`, `go test -count=1 ./...`), plus a `validate-plugin` job that checks all plugin JSON/example files (valid JSON, strict UTF-8 without BOM), `assets/logo.svg` XML, `rules/AGENTS.md` (no YAML frontmatter), and `skills/*/SKILL.md` frontmatter. Push CI intentionally skips macOS runners to conserve private-repo free-tier minutes.
- **Release ([`.github/workflows/release.yml`](.github/workflows/release.yml)):** Free, native GitHub Actions workflow using only the built-in `GITHUB_TOKEN` (no paid licenses or extra secrets). Trigger a release by pushing a semver tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The release workflow builds all 5 OS/arch targets natively (`CGO_ENABLED=1` on Linux and macOS, `CGO_ENABLED=0` on Windows), injects the tag version via `-ldflags`, packages each platform archive (`agy-1pass` binary + thin `plugin/` bundle) alongside standalone `agy-1pass-plugin_<tag>.{tar.gz,zip}` bundles, generates SHA-256 `checksums.txt`, and publishes a GitHub Release with auto-generated release notes.
