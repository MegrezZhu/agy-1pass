# `agy-1pass` — 1Password for Antigravity

A native **Google Antigravity** plugin providing secretless 1Password integration across Windows, macOS, and Linux.

## Architecture (Option C: Hybrid Official MCP + Local Go Broker)

`agy-1pass` combines four defense-in-depth layers inside a single Antigravity plugin bundle:

1. **Official 1Password Environments MCP (`agy-1pass_1password`)** — Registers `1password-mcp` from the 1Password Desktop App for parity with 1Password's official Codex and Claude Code plugins:
   - **6 tools on Windows** (`authenticate`, `list_environments`, `list_secrets`, `create_environment`, `rename_environment`, `append_secrets`).
   - **8 tools on macOS, Linux, and WSL** (adds `create_local_env_file` and `list_local_env_files` for in-memory UNIX FIFO `.env` mounts).
2. **Local Secretless Go Broker (`agy-1pass_broker`)** — Runs `agy-1pass mcp` over `stdio` on the host using the official `onepassword-sdk-go` and `modelcontextprotocol/go-sdk`. Exposes **zero raw-secret retrieval tools**; all 7 tools accept an optional `project_dir` for per-workspace policy scoping:
   - `inspect_manifest` — Inspects a workspace's `agy-1pass.json` (+ optional gitignored `agy-1pass.local.json`), reports `matched_workspace`, authentication status (`auth_mode`, `effective_auth_backend`, `service_account_configured` — boolean only, never token values), and compares declared aliases/hosts against your out-of-workspace `policy.json`.
   - `list_environments` / `list_environment_secrets` — Lists allowlisted Environments and variable *names only* (`reveal=false`).
   - `search_secrets` — Searches allowlisted vaults (optional `query`, `category`, `domain`, `include_fields`, `limit` [default 25, max 50]) and returns metadata + `tags` only (all field values, notes, and TOTP codes stripped in-process).
   - `find_login_hint` — Returns non-secret `{vault_title, item_title, url}` reminders for Antigravity's pause-and-resume browser login handoff.
   - `authenticated_http` — Requires ≥ 1 non-empty `{{ALIAS}}` or `{{op://...}}` placeholder in non-`Host` HTTPS request headers, enforces out-of-workspace host allowlists (exact hosts + strict single-level `*.example.com`), DNS-pinned SSRF protection, `Proxy: nil`, disabled redirects, 256 KiB cap, 30s/120s timeout, and multi-encoding response scrubbing.
   - `run_with_secrets` — Requires ≥ 1 secret (`ALIAS`, `op://...`, `NAME=ALIAS`, or `NAME=op://...`) or allowlisted `environment`, injects secrets directly into child process memory (no shell wrapper, no `.env` file on disk), strips inherited parent `OP_*` auth vars, caps stdout/stderr at 256 KiB each (60s/300s timeout), and multi-encoding scrubs outputs.
3. **Fast `PreToolUse` Guardrail Hook (`hooks.json`)** — Runs `agy-1pass hook` (pure Go stdlib, zero SDK imports, ~5–15 ms startup) on `run_command`, `read_file`, and `view_file`:
   - **Denies** reads of `.env`/`.env.*` (allowing safe templates `.env.example`, `.env.sample`, `.env.template`, `.env.op`, `.env.dist`), private keys (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`, etc.), credential files (`.git-credentials`, `.netrc`, `.npmrc`, `credentials.json`, etc.), and `service-account.enc`.
   - **Denies** `op read`, `op item get`, `--reveal`, `--no-masking`, `OP_RUN_NO_MASKING`, and shell file-reading commands (`cat`, `head`, `tail`, `type`, `Get-Content`/`gc`, `more`, `less`, `bat`, `tac`, `nl`, including nested shells and subshells) targeting `.env*`, private keys, credential files, or `service-account.enc` (e.g., `cat ~/.ssh/id_rsa`).
   - **Forces interactive confirmation (`force_ask`)** on `op run` and `op inject`, and emits `{"decision":"allow"}` for all permitted calls.
4. **Rules & Progressive-Disclosure Skills** — Always-on security invariants in [`rules/AGENTS.md`](rules/AGENTS.md) plus dedicated workflows in [`skills/1password-environments/SKILL.md`](skills/1password-environments/SKILL.md) and [`skills/1password-secrets/SKILL.md`](skills/1password-secrets/SKILL.md).

## Prerequisites

1. **1Password Desktop App** (signed in and unlocked):
   - Enable **Settings > Developer > Integrate with MCP clients** (required for `1password-mcp`; on macOS 27+, also grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders**).
   - Enable **Settings > Developer > Integrate with other apps** (enables local Desktop App IPC integration used by `onepassword-sdk-go` via Windows Hello, Touch ID, or Linux PolKit).
   - *(Optional remote / headless auth)*: Store a scoped 1Password Service Account token encrypted via `agy-1pass auth set-service-account` (OS keyring + AES-256-GCM envelope) or set `OP_SERVICE_ACCOUNT_TOKEN` (headless Linux/CI fallback).
2. **Go 1.25+** (`go.mod` pins `go 1.27.5`) — only needed if building from source instead of installing a pre-built GitHub Release.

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

Install **only the 8 thin plugin bundle files** (`plugin.json`, `mcp_config.json`, `hooks.json`, `README.md`, `assets/logo.svg`, `rules/AGENTS.md`, `skills/1password-environments/SKILL.md`, `skills/1password-secrets/SKILL.md`) — do not copy `.git/`, Go source, or `bin/`, and never create a symlink cycle inside a repository:

- **Global (recommended — available in all workspaces):** Copy those 8 files (preserving subdirectories) into `~/.gemini/config/plugins/agy-1pass` (Windows: `%USERPROFILE%\.gemini\config\plugins\agy-1pass`).
- **Workspace-scoped:** Copy those 8 files into `<your-repo>/.agents/plugins/agy-1pass`, **or** register a **parent** directory containing the plugin folder in `<your-repo>/.agents/plugins.json` (`entries[].path` is scanned one level deep):
  ```json
  {
    "entries": [
      { "path": "..", "include_only": ["agy-1pass"] }
    ]
  }
  ```

Antigravity discovers new plugins live — open `[agy-1pass](customization://agy-1pass)` (or **Customizations > Plugins**; `/mcp` in Antigravity CLI) to inspect/toggle it, and start a **new conversation** after installing so newly added MCP tools and `PreToolUse` hooks attach cleanly. If you rebuild the `agy-1pass` binary while Antigravity is open, restart `agy-1pass_broker` from **MCP Servers** settings (or restart Antigravity once if `PATH` was updated while Antigravity was running).

## Configuring `policy.json` (Global & Per-Workspace Scoping)

`agy-1pass` is **default-deny**: until you explicitly allowlist vaults, Environments, and egress hosts in your out-of-workspace `policy.json`, the broker refuses all secret operations.

### Policy Path Precedence & Global vs. Workspace Scope

- **Automatic policy path resolution** (`0600` permissions where supported):
  1. Explicit `--policy <path>` flag (supported on `agy-1pass mcp`, `agy-1pass policy`, and `agy-1pass doctor`).
  2. `${PLUGIN_DATA}/policy.json` when `PLUGIN_DATA` is set (automatically exported by Antigravity for globally installed plugins as `~/.gemini/antigravity/plugin_data/agy-1pass`).
  3. **Auto-detected global Antigravity plugin:** When `PLUGIN_DATA` is unset in a standalone terminal and `~/.gemini/config/plugins/agy-1pass` exists, `agy-1pass` automatically targets `~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` — no manual `PLUGIN_DATA` export needed.
  4. Fallback to your OS user config directory (`<UserConfigDir>/agy-1pass/policy.json`).
  Run `agy-1pass doctor` to verify the active policy path and resolution source.
- **Global vs. per-workspace policy scoping:**
  - `policy.json` always lives **outside** agent-writable workspaces. By default, top-level allowlists apply globally across all workspaces, whereas `agy-1pass.json` and `agy-1pass.local.json` are per-workspace non-authoritative alias/binding files.
  - For **safe per-workspace isolation**, add workspace-scoped rules under the `"workspaces"` map **inside** your out-of-workspace `policy.json` using `--workspace <dir>`. The broker computes the longest canonical directory-prefix match (`repo-a` matches `repo-a/sub`, never `repo-a-evil`) and enforces `effective = global ∪ matched workspace`. Keep top-level `allowedVaults`/`allowedEnvironments`/`allowedHosts` empty (`[]`/`{}`) for strict per-workspace isolation so untrusted repositories receive zero access.
  - **CRITICAL SECURITY WARNING:** **Never** place `policy.json` — or a workspace `.agents/mcp_config.json` overriding `--policy` — inside a Git repository or agent-writable workspace! A prompt-injected agent (or malicious cloned repo) could edit workspace files via `write_file`/`edit_file` and self-approve arbitrary vaults and egress hosts.
  - **MCP `roots` & shared-vault hygiene:** When the MCP host advertises `roots`, `agy-1pass_broker` verifies that `project_dir` (and `dir` on `run_with_secrets`) stays inside host-reported workspace roots. When a host does not advertise `roots`, rely on Antigravity's MCP `"Ask"` confirmation (which displays `project_dir`), and key `allowedHosts` by exact `op://<vault_id>/<item_id>/<field>` ref (instead of a bare alias) whenever sharing a vault across repositories so an untrusted repo's `agy-1pass.json` cannot rebind an alias.
- **Account selection (interactive auto-detect recommended):**
  - Run `agy-1pass policy set-account` (with no arguments, or `--detect`) to open 1Password Desktop's native account chooser via `1password-mcp` (falling back to `op account list --format json` if `1password-mcp` is unavailable), verify the detected Account ID via `DesktopAuth`, and save it to `policy.json` — avoiding display-name punctuation mismatches such as curly apostrophe `’` vs ASCII `'`.
  - Or pass an explicit account name/ID with `agy-1pass policy set-account "<name>"`: `agy-1pass` validates it against 1Password Desktop before saving (automatically retrying ASCII `'` ↔ Unicode curly apostrophe `’` on `Account not found`), or add `--no-verify` for offline/headless setup (`--no-verify` requires an explicit name/ID and cannot be combined with `--detect`).
  - `OP_ACCOUNT_NAME` is a **fallback when `defaultAccount` is unset in `policy.json`** (it does not override an explicit `defaultAccount`).

Initialize and configure your allowlist using the CLI:

```bash
agy-1pass policy init
agy-1pass policy set-account                                    # interactive auto-detect (recommended)
# or manually: agy-1pass policy set-account "My Account" [--no-verify]

# Scope grants to a single workspace (omit --workspace <dir> for global grants):
agy-1pass policy --workspace /path/to/my-app allow-vault Dev
agy-1pass policy --workspace /path/to/my-app allow-env my-app-dev
agy-1pass policy --workspace /path/to/my-app allow-host OPENAI_API_KEY api.openai.com
agy-1pass policy --workspace /path/to/my-app show
```

See [`examples/policy.example.json`](examples/policy.example.json) for the full policy schema (including `"workspaces"`).

### Authentication Modes & Service Account Storage (Remote / Headless Support)

`agy-1pass` supports both **1Password Desktop App integration** (Windows Hello / Touch ID / PolKit) and **scoped 1Password Service Accounts** (ideal for remote/headless sessions when the desktop screen is locked), controlled by `authMode` in `policy.json` (policy-file global; `--workspace` is rejected):

| `authMode` | Resolution Order | Best For |
| :--- | :--- | :--- |
| **`auto`** *(default, or omitted)* | **Service Account > DesktopAuth** | Seamlessly uses a stored/env Service Account token when configured (avoiding locked-screen Windows Hello hangs during remote sessions), while keeping DesktopAuth-only setups 100% unchanged. |
| **`service-account`** | **Service Account only** | Strictly headless/scoped operation; fails closed if missing or revoked and never touches 1Password Desktop IPC. |
| **`desktop`** | **DesktopAuth only** | Ignores any stored or env Service Account token so you can switch back to Windows Hello / Touch ID at your desk without deleting your stored token. |
| **`desktop-first`** | **DesktopAuth > Service Account** | Prefer interactive DesktopAuth when configured, falling back to Service Account only if no Desktop account is configured. |

- **No silent privilege escalation:** When a Service Account is active (including in `auto` mode), vault or Environment permission/not-found errors **never** silently escalate to whole-account `DesktopAuth`. Instead, `agy-1pass` fails cleanly with an actionable hint explaining that the active Service Account cannot access that vault/Environment and suggesting `agy-1pass policy set-auth-mode desktop` if DesktopAuth is intended.
- **Cross-platform OS keyring + AES-256-GCM envelope storage (`agy-1pass auth`):**
  - Run `agy-1pass auth set-service-account` (or pipe with `--stdin`; pass `--no-verify` to skip live connectivity validation). Positional token arguments are **strictly rejected** so tokens never appear in process lists or shell history.
  - `agy-1pass` reads the token from a hidden TTY prompt (`golang.org/x/term`) or `--stdin`, validates the `ops_` prefix and live connectivity, generates a random 32-byte key + random 12-byte nonce (`crypto/rand`), and encrypts the token using **AES-256-GCM** with policy-directory-bound AAD into `service-account.enc` (`0600`) alongside `policy.json`. **Only the random 32-byte key** (~44–64 bytes) is stored in the native OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service — pure Go via `go-keyring`, zero CGO, safely below Windows Credential Manager's 2,560-byte blob limit).
  - `service-account.enc` is blocked by the `PreToolUse` hook (`read_file`/`view_file` and shell readers) and ignored by `.gitignore` (`*.enc`, `service-account.enc`).
  - **Token source precedence:** **OS keyring envelope (`service-account.enc`) > `OP_SERVICE_ACCOUNT_TOKEN` env var** (headless Linux/CI fallback). If `service-account.enc` exists but its keyring key is missing or the envelope is tampered/corrupted, `agy-1pass` **fails closed**. Any active Service Account token is scrubbed from SDK/broker errors and outputs, and `run_with_secrets` strips `OP_SERVICE_ACCOUNT_TOKEN` from child processes.
  - Use `agy-1pass auth status` (and `agy-1pass doctor`) to inspect `authMode`, effective backend, and Service Account status (`configured (OS keyring)` / `configured (OP_SERVICE_ACCOUNT_TOKEN env)` / `not configured`) — **never prints token values or prefixes**. Use `agy-1pass auth clear-service-account` to remove both the keyring key and `service-account.enc`.
- **Dedicated `Agent-Dev` Vault Tip:** Because 1Password Service Account vault permissions are fixed at creation (and cannot access Personal/Private vaults), create a dedicated dev vault (e.g., `Agent-Dev`) and/or dev Environments when minting your Service Account token. You can then move development secrets into or out of `Agent-Dev` anytime without recreating the Service Account, and revoke the token immediately from your phone on `1password.com` if needed.

```bash
# Store a Service Account token securely (hidden prompt; never pass token as an argument)
agy-1pass auth set-service-account
agy-1pass auth status

# Switch auth mode anytime without deleting your stored token:
agy-1pass policy set-auth-mode desktop           # use Windows Hello / Touch ID at your desk
agy-1pass policy set-auth-mode auto              # prefer Service Account when configured (default)
agy-1pass policy set-auth-mode service-account   # headless Service Account only

# Remove stored keyring key + service-account.enc:
agy-1pass auth clear-service-account
```

### Headless Git Push & Commit Signing (Service Account SSH Agent)

When working over remote/headless sessions (where 1Password Desktop's SSH Agent / Windows Hello prompt cannot be interacted with), `agy-1pass` provides an ephemeral, read-only, lazy SSH agent backed by your allowlisted 1Password vaults:

- **How it works:**
  - `agy-1pass ssh refresh` auto-discovers `SSH Key` items across your allowlisted vaults and writes **only non-secret public-key metadata** (`publicKey`, SHA-256 `fingerprint`, vault/item IDs, and `op://` reference — zero private keys on disk) to `ssh-pubkey-cache.json` (`0600`, ignored by `.gitignore`) alongside `policy.json`.
  - Each `git push` (`agy-1pass git-ssh`) or signed `git commit` (`agy-1pass -Y sign` / `agy-1pass git-sign -Y sign`) starts an **ephemeral per-invocation lazy SSH agent** (Windows Named Pipe restricted via SDDL ACL to the current user SID only; Unix `0700` temp directory + `0600` socket) with no persistent daemon.
  - `List` serves public keys from `ssh-pubkey-cache.json` (**0** private-key API calls). On `Sign`/`SignWithFlags` (Ed25519, RSA SHA-256/SHA-512), the agent resolves **only the 1 requested private key** (`1` API call), verifies that the derived public key matches the requested key, signs in memory, immediately wipes PEM bytes, and tears down the listener as soon as Git finishes. Mutating agent operations (`Add`, `Remove`, `Lock`, etc.) are rejected, and `OP_SERVICE_ACCOUNT_TOKEN` is stripped from child `ssh`/`ssh-keygen` environments.
- **Seamless `authMode` switching:**
  - When the effective backend is **`desktop`**, `agy-1pass git-ssh` forwards directly to native `ssh` (preserving 1Password Desktop SSH Agent + Windows Hello / Touch ID) and `agy-1pass -Y ...` delegates to `op-ssh-sign`.
  - When the effective backend is **`service-account`**, `agy-1pass` automatically spins up the ephemeral lazy SSH agent for `git-ssh` and `-Y sign` — while non-signing operations (`-Y verify`, `-Y find-principals`, `-Y check-novalidate`) forward directly to native `ssh-keygen` with **0** 1Password API calls.
- **Git configuration:**

```powershell
agy-1pass policy allow-vault "<dev-vault-with-ssh-key>"
agy-1pass ssh refresh
agy-1pass ssh list
git config core.sshCommand "agy-1pass git-ssh"
git config gpg.format ssh
git config gpg.ssh.program "C:/Users/<you>/go/bin/agy-1pass.exe"   # or $(which agy-1pass) on macOS/Linux
git config user.signingkey "key::ssh-ed25519 AAAA..."              # copy public key from `agy-1pass ssh list`
git config commit.gpgsign true
```

- **Multi-key tip:** If multiple SSH keys exist across your allowlisted vaults, configure `~/.ssh/config` with `IdentityFile ~/.ssh/<key>.pub` and `IdentitiesOnly yes` per Git host so OpenSSH selects the exact public key you want for each remote.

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

> **Important:** `allowedHosts` inside a repository's `agy-1pass.json` is **informational only** (it helps `inspect_manifest` tell you which hosts a project expects). An untrusted repository can **never** self-approve vaults, Environments, or egress hosts — every grant must exist in your out-of-workspace `policy.json`.

## Honest Security Model

No local tool can turn a hostile local subprocess into a hardware enclave. `agy-1pass` is designed around explicit, honest security tiers:

| Workflow | Boundary Strength | What It Protects Against | Honest Limitations |
| :--- | :--- | :--- | :--- |
| **`authenticated_http`** | **Strongest** | Secret never enters LLM context, never enters a child process, never touches disk. Requires ≥ 1 non-empty `{{...}}` placeholder in non-`Host` headers; enforces HTTPS-only, `Proxy: nil`, out-of-workspace `policy.json` host allowlist (exact hosts + strict single-level `*.example.com`; rejects `*` and `*.com`), `Host` override blocking, DNS-pinned SSRF blocking (loopback, RFC1918, link-local / cloud metadata `169.254.169.254`, CGNAT, IPv4-mapped IPv6), disabled 3xx redirects, 256 KiB response cap (30s default / 120s max timeout), and multi-encoding scrubbing on responses and errors. | Cannot stop a compromised remote API server that you explicitly allowlisted from misusing credentials sent to it. Multi-encoding scrubbing skips secrets shorter than 4 bytes to prevent false-positive corruption. |
| **`run_with_secrets`** | **Practical (Process-Scoped)** | Requires ≥ 1 secret or `environment`; direct `exec.CommandContext` (no shell wrapper); blocks direct env-dumpers (`env`, `printenv`, `set`, `op read`, etc.); strips inherited parent `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_CONNECT_HOST`, `OP_RUN_NO_MASKING`, and `OP_SESSION_*`; injects secrets into child memory only; caps `stdout`/`stderr` at 256 KiB each (60s default / 300s max timeout) and scrubs raw, base64, URL-encoded, hex, and JSON-escaped secret variants (≥ 4 bytes). Works natively on Windows, macOS, and Linux. | Code executing *inside* the child process has access to its own environment variables and could exfiltrate them over the network or via custom encodings if the command itself is untrusted. Prefer `authenticated_http` for API calls and run only trusted commands/tests. |
| **Website login (`find_login_hint` + pause-and-resume)** | **Human-in-the-Loop** | Passwords, passkeys, and TOTP codes never enter LLM context or browser automation tools. `find_login_hint` returns only `{vault_title, item_title, url}` while the user signs in directly. | Requires manual user sign-in step (intentional). |
| **`PreToolUse` hook (`agy-1pass hook`)** | **Defense-in-Depth Guardrail** | Blocks accidental `.env*`/private-key/credential file and `service-account.enc` reads (including shell readers like `cat`, `Get-Content`, etc., and nested shells) and `op read`/`op item get`/`--reveal`/`--no-masking` commands; enforces `force_ask` on `op run`/`op inject`; emits `{"decision":"allow"}` for permitted calls. | Per Antigravity's hook contract, user/workspace `PreToolUse` hooks **fail open** if the hook binary is missing or crashes — keep `agy-1pass` on `PATH` and verify with `agy-1pass doctor`. |

### Additional Notes

- **1Password Desktop App Auth vs. Service Account scope:** 1Password Desktop App integration authorizes the local `agy-1pass` process for the unlocked account for up to 10 minutes of inactivity (or until 1Password locks). `agy-1pass` enforces its own default-deny out-of-workspace `policy.json` vault and Environment allowlists in-process on every tool call so the agent can never enumerate or use unapproved vaults. For stricter vault-level isolation at the 1Password layer itself (and unattended remote sessions), store a scoped Service Account via `agy-1pass auth set-service-account` (or `OP_SERVICE_ACCOUNT_TOKEN`) — active Service Account tokens are scrubbed from broker errors/outputs and never silently escalate to DesktopAuth.
- **Windows vs. macOS / Linux / WSL:** 1Password's local `.env` FIFO mounts (`create_local_env_file` and `list_local_env_files` in `1password-mcp`) rely on UNIX named pipes and are exposed on macOS, Linux, and WSL only (Windows `1password-mcp` exposes the 6 Environment management tools). On native Windows, use `agy-1pass`'s `run_with_secrets` (with `"environment": "..."` and `"project_dir": "..."`) for first-class Environment injection with Windows Hello and zero `.env` files on disk.

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `agy-1pass mcp [--policy <path>]` | Start the `agy-1pass_broker` stdio MCP server (logs strictly to `stderr`). |
| `agy-1pass hook` | Run the Antigravity `PreToolUse` guardrail hook reading camelCase JSON on `stdin` and writing `{"decision":"allow"\|"deny"\|"force_ask",...}` on `stdout`. |
| `agy-1pass auth [--policy <path>] set-service-account [--stdin] [--no-verify]` | Store a 1Password Service Account token encrypted with AES-256-GCM (`service-account.enc`) + OS keyring key (reads hidden TTY prompt or `--stdin`; rejects positional args). |
| `agy-1pass auth [--policy <path>] clear-service-account` | Idempotently remove the OS keyring key and `service-account.enc`. |
| `agy-1pass auth [--policy <path>] status` | Display `authMode`, effective backend, and Service Account configuration status (never prints token values or prefixes). |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] show` | Display the active policy path, `authMode`, global allowlists, and configured workspaces (or effective merged policy for `--workspace`). Never prints secret values. |
| `agy-1pass policy [--policy <path>] init` | Create an empty default-deny `policy.json` if missing (`--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] set-auth-mode <auto\|service-account\|desktop\|desktop-first>` | Set policy-file global `authMode` (`--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] set-account [--detect]` | Interactively auto-detect and verify your global 1Password Desktop Account ID (`--workspace` and `--no-verify` not allowed). |
| `agy-1pass policy [--policy <path>] set-account <name-or-id> [--no-verify]` | Validate and set a specific global `defaultAccount` (automatic `'` ↔ `’` retry; `--no-verify` skips live verification; `--workspace` not allowed). |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-vault <id-or-name>` | Add a vault ID or name to global or workspace `allowedVaults`. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-env <id-or-name>` | Add an Environment ID or name to global or workspace `allowedEnvironments`. |
| `agy-1pass policy [--policy <path>] [--workspace <dir>] allow-host <alias-or-ref> <hostname>` | Approve an exact hostname or strict single-level `*.example.com` pattern for an alias or `op://` ref (global or workspace). |
| `agy-1pass doctor [--policy <path>] [--workspace <dir>]` | Read-only health check (OS/arch, Go version, `1password-mcp`, native SDK IPC library, `authMode`/effective backend/Service Account status, active policy path + resolution source, workspace count / matched workspace). |
| `agy-1pass ssh [--policy <path>] [--workspace <dir>] list` | List cached (or auto-refreshed) non-secret SSH public keys (`ItemTitle`, `VaultTitle`, `Fingerprint`, `PublicKey`) filtered by effective policy. |
| `agy-1pass ssh [--policy <path>] [--workspace <dir>] refresh` | Refresh non-secret `ssh-pubkey-cache.json` from allowlisted vaults (never writes private keys to disk). |
| `agy-1pass git-ssh <ssh-args...>` | Git `core.sshCommand` wrapper: delegates to native `ssh` in `desktop` mode, or runs an ephemeral per-invocation lazy SSH agent in `service-account` mode. |
| `agy-1pass -Y ...` / `agy-1pass git-sign -Y ...` | Git `gpg.ssh.program` wrapper: delegates to `op-ssh-sign` in `desktop` mode; in `service-account` mode, uses the ephemeral lazy SSH agent for `-Y sign` and forwards non-signing `-Y` operations (`verify`, `find-principals`, `check-novalidate`) directly to `ssh-keygen` (0 API calls). |
| `agy-1pass version` | Print `agy-1pass` version information. |

## CI & Cutting a Release (Maintainers)

- **CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Runs on pushes and pull requests to `main` on Linux (`CGO_ENABLED=1`, `go vet ./...`, `go test -race -count=1 ./...`) and Windows (`CGO_ENABLED=0`, `go vet ./...`, `go test -count=1 ./...`), plus a `validate-plugin` job that checks all plugin JSON/example files (valid JSON, strict UTF-8 without BOM), `assets/logo.svg` XML, `rules/AGENTS.md` (no YAML frontmatter), and `skills/*/SKILL.md` frontmatter. Push CI intentionally skips macOS runners to conserve private-repo free-tier minutes.
- **Release ([`.github/workflows/release.yml`](.github/workflows/release.yml)):** Free, native GitHub Actions workflow using only the built-in `GITHUB_TOKEN` (no paid licenses or extra secrets). Trigger a release by pushing a semver tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The release workflow builds all 5 OS/arch targets natively (`CGO_ENABLED=1` on Linux and macOS, `CGO_ENABLED=0` on Windows), injects the tag version via `-ldflags`, packages each platform archive (`agy-1pass` binary + thin `plugin/` bundle) alongside standalone `agy-1pass-plugin_<tag>.{tar.gz,zip}` bundles, generates SHA-256 `checksums.txt`, and publishes a GitHub Release with auto-generated release notes.
