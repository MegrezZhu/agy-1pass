<p align="center">
  <img src="assets/logo.svg" alt="agy-1pass logo" width="96" height="96">
</p>

# `agy-1pass` — 1Password for Antigravity

> **Unofficial community plugin:** `agy-1pass` is an independent open-source project and is **not** affiliated with, endorsed by, or maintained by 1Password (AgileBits Inc.) or Google. *1Password* and *Antigravity* are trademarks of their respective owners.

A native **Google Antigravity** plugin and local Go credential broker that lets AI coding agents work with 1Password Environments, API keys, local runtime secrets, and Git SSH keys across Windows, macOS, and Linux — **without exposing raw secret values to the LLM context, transcripts, or `.env` files on disk**.

## How It Works

| Component | What It Does |
| :--- | :--- |
| **Official `1password-mcp`** (`agy-1pass_1password`) | Connects to 1Password Desktop for opaque Environment management (6 tools on Windows; 8 on macOS, Linux, and WSL including local `.env` FIFO mounts). |
| **Secretless `agy-1pass` Broker** (`agy-1pass_broker`) | Local Go stdio MCP server with **zero raw-secret retrieval tools**: live read-only inline setup/status card (`setup_status`), wire-level `{{ALIAS}}` header injection (`authenticated_http`), in-memory subprocess injection (`run_with_secrets`), multi-encoding scrubbing, and out-of-workspace default-deny `policy.json`. |
| **Ephemeral SSH Agent** (`ssh exec`, `scp`, `sftp`, `ssh run`, `-Y` / `ssh sign`) | Auto-discovers non-secret SSH public keys from allowlisted vaults and serves per-invocation lazy SSH signing for remote servers, file transfers, `rsync`/`ansible`, headless `git push`, and signed `git commit` (seamless switching between Desktop and Service Account modes). |
| **`PreToolUse` Guardrail Hook** (`hooks.json`) | Pure-stdlib Go hook (~5–15 ms) blocking accidental `.env*`, private key, credential file, and `service-account.enc` reads, blocking `op read`/`--reveal`/`--no-masking`, and prompting on `op run`/`op inject`. |

## Quick Start

### 1. Enable 1Password Desktop Integrations

In the unlocked **1Password Desktop App**:
- Enable **Settings > Developer > Integrate with MCP clients** (for `1password-mcp`; on macOS 27+, also grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders**).
- Enable **Settings > Developer > Integrate with other apps** (for `onepassword-sdk-go` Desktop IPC via Windows Hello, Touch ID, or Linux PolKit).
- *(Optional for remote/headless sessions)*: Use a scoped 1Password Service Account via `agy-1pass auth set-service-account` (encrypted in `service-account.enc` + OS keyring) or `OP_SERVICE_ACCOUNT_TOKEN`.

### 2. Install the Binary & Thin Plugin Bundle

**Option A — Pre-built GitHub Release (recommended):**

Download the archive for your platform (`agy-1pass_<tag>_<os>_<arch>.tar.gz` for `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, or `agy-1pass_<tag>_windows_amd64.zip` for `windows/amd64`) along with `checksums.txt` (standalone `agy-1pass-plugin_<tag>.{tar.gz,zip}` bundles are also published):

1. Place **`agy-1pass`** (or **`agy-1pass.exe`**) in a directory on your `PATH`.
2. Copy the archive's **`plugin/`** folder contents (**10 thin files**: `plugin.json`, `mcp_config.json`, `hooks.json`, `README.md`, `assets/logo.svg`, `rules/AGENTS.md`, `skills/1password-environments/SKILL.md`, `skills/1password-secrets/SKILL.md`, `skills/1password-ssh-git/SKILL.md`, `skills/1password-setup/SKILL.md`) into:
   - **Global (recommended):** `~/.gemini/config/plugins/agy-1pass` (Windows: `%USERPROFILE%\.gemini\config\plugins\agy-1pass`)
   - **Workspace-scoped:** `<your-repo>/.agents/plugins/agy-1pass` (or point `<your-repo>/.agents/plugins.json` at a parent folder containing `agy-1pass` with `include_only`: `{"entries": [{"path": "..", "include_only": ["agy-1pass"]}]}`)

**Option B — Build from Source (`Go 1.25+`, `go.mod` pins `go 1.27.5`):**

```bash
# Windows (CGO_ENABLED=0 works via native op_sdk_ipc_client.dll)
go install ./cmd/agy-1pass

# macOS / Linux (CGO_ENABLED=1 + Xcode Command Line Tools or gcc/clang required by onepassword-sdk-go)
CGO_ENABLED=1 go install ./cmd/agy-1pass
```

Ensure `$(go env GOPATH)/bin` (Windows: `%USERPROFILE%\go\bin`) is on your `PATH`, then copy ONLY the **10 thin plugin files** listed above into `~/.gemini/config/plugins/agy-1pass` (do not copy `.git/`, Go source, or `bin/`).

> **Windows `PATH` note:** If you added Go or `agy-1pass` to `PATH` while Antigravity was already open, restart Antigravity once so the Language Server inherits the updated `PATH` for `agy-1pass_broker` and `hooks.json`.

### 3. Run the Interactive Setup Wizard & Verify

`agy-1pass` is **default-deny** and stores `policy.json` outside your Git repositories (automatically targeting `~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` when the global plugin is installed). Run the single interactive terminal wizard to configure Desktop/Service Account auth, pick vaults & Environments interactively, and optionally warm your SSH public-key cache:

```bash
agy-1pass init --workspace /path/to/repo     # per-workspace isolation (recommended)
# or global: agy-1pass init
```

*(Prefer granular commands? See `agy-1pass policy init`, `set-account [--detect]`, `set-account "<name>" [--no-verify]`, `allow-vault`, `allow-env`, and `allow-host` in [docs/cli-reference.md](docs/cli-reference.md); `OP_ACCOUNT_NAME` is a fallback only when `defaultAccount` is unset.)*

Open `[agy-1pass](customization://agy-1pass)` (or **Customizations > Plugins**; `/mcp` in Antigravity CLI) to verify it is enabled, start a **new conversation**, and ask Antigravity *"Help me set up and initialize the 1Password integration for this workspace"* — `setup_status` renders a live read-only interactive setup card inline in Antigravity App (and a clean checklist in CLI/IDE).

## Common Workflows

### API Calls & Local Runs with `agy-1pass.json`

Commit a non-secret `agy-1pass.json` at your repo root (see [`examples/agy-1pass.example.json`](examples/agy-1pass.example.json); personal overrides go in gitignored `agy-1pass.local.json`):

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

Then let Antigravity call `authenticated_http` (`Authorization: Bearer {{OPENAI_API_KEY}}`, strongest boundary) or `run_with_secrets` for local/WSL commands (supports optional non-secret `env` and automatic Windows → WSL `WSLENV` forwarding) with zero `.env` files on disk.

> `allowedHosts` in `agy-1pass.json` is informational only — every vault, Environment, and egress host must be approved in your out-of-workspace `policy.json` (see [`examples/policy.example.json`](examples/policy.example.json)).

### Remote & Headless Sessions (Service Account Mode)

Avoid locked-screen Windows Hello / Touch ID prompts by storing a scoped 1Password Service Account token encrypted with AES-256-GCM + your OS keyring (reads from a hidden prompt or `--stdin`; never pass tokens as CLI args):

```bash
agy-1pass auth set-service-account
agy-1pass auth status
agy-1pass policy set-auth-mode auto            # Service Account > DesktopAuth (default)
agy-1pass policy set-auth-mode desktop         # switch back to Windows Hello anytime without deleting token
```

### Headless SSH Servers, SCP/SFTP & Git Commit Signing

Connect to remote servers, transfer files, sign commits, and push over SSH using 1Password `SSH Key` items with zero private keys on disk and zero interactive prompts in Service Account mode:

```powershell
# Remote servers, file transfer, and custom SSH tools (rsync/ansible)
agy-1pass ssh exec ubuntu "whoami"
agy-1pass scp ./file.txt ubuntu:/tmp/
agy-1pass sftp ubuntu
agy-1pass ssh run --host ubuntu -- rsync -avz ./dist/ ubuntu:/srv/app/

# Git SSH push & commit signing
agy-1pass policy allow-vault "<dev-vault-with-ssh-key>"
agy-1pass ssh refresh
agy-1pass ssh list
git config core.sshCommand "agy-1pass ssh exec"
git config gpg.format ssh
git config gpg.ssh.program "C:/Users/<you>/go/bin/agy-1pass.exe"   # or $(which agy-1pass) on macOS/Linux
git config user.signingkey "key::ssh-ed25519 AAAA..."              # copy public key from `agy-1pass ssh list`
git config commit.gpgsign true
```

The public-key cache self-heals automatically (24h soft TTL + auto-refresh on auth/signing misses), `agy-1pass policy set-ssh-host <host> <key>` pins keys per SSH host, and WSL supports both direct Windows `agy-1pass.exe -Y` signing and a universal Linux `SSH_AUTH_SOCK` bridge (`scripts/agy-1pass-wsl` + `agy-1pass ssh agent-stdio` for `ansible-playbook`, `rsync`, `ssh`, etc.) — see [docs/ssh-git.md](docs/ssh-git.md).

## Guides & Reference

- **[SSH Servers, SCP/SFTP & Git Signing Guide](docs/ssh-git.md)** — Ephemeral lazy SSH agent architecture, `ssh exec`/`scp`/`sftp`/`ssh run`, `git config` setup, WSL usage, `set-ssh-host` & multi-key `~/.ssh/config`, `desktop` vs `service-account` switching, and troubleshooting.
- **[Security Model, Auth Modes & Per-Workspace Policy](docs/security-and-policy.md)** — Out-of-workspace `policy.json` precedence, per-workspace `"workspaces"` scoping, MCP `roots` anti-spoofing, AES-256-GCM keyring storage, and honest threat-model boundaries.
- **[CLI, MCP Tools & Maintainer Reference](docs/cli-reference.md)** — Complete `agy-1pass` CLI reference, all 8 broker MCP tools, `1password-mcp` tool matrix, manifest schema, and GitHub Actions CI/Release workflow guide.

## License

Licensed under the [Apache License 2.0](LICENSE).
