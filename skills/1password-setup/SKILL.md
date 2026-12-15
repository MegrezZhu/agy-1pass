---
name: 1password-setup
description: >-
  Guided first-time setup and initialization for the agy-1pass 1Password
  integration (both before and after the agy-1pass binary is installed on PATH).
  Checks prerequisites, walks through installing the binary, runs an interactive
  onboarding interview with clickable choices, hands off the single agy-1pass
  init terminal wizard, renders the live setup_status card, and scaffolds
  agy-1pass.json. Use whenever the user asks to set up, initialize, onboard, or
  troubleshoot their 1Password integration.
---

# Guided 1Password Setup & Initialization (`agy-1pass`)

Use this workflow whenever a user wants to initialize, configure, or troubleshoot `agy-1pass` in Antigravity — whether they just installed the plugin bundle or already have `agy-1pass` running on `PATH`.

## Non-Negotiable Security Boundary

- **Never** run `agy-1pass init`, `agy-1pass policy allow-*`, `agy-1pass policy set-*`, or `agy-1pass auth set-service-account` via agent `run_command`. Policy grants and Service Account tokens must always be entered directly in the user's own terminal so `policy.json` and credentials stay strictly human-controlled and outside LLM context.
- **Never** pipe unverified remote install scripts into `sh` or `iex` (`curl ... | sh` / `irm ... | iex`). Always instruct the user to verify SHA-256 checksums against `checksums.txt` or build cleanly from source.
- **Never** ask the user to paste secrets or Service Account tokens into chat.

## Step 1 — Detect Current Setup State

Check whether the `agy-1pass_broker` MCP tools (`setup_status` / `inspect_manifest`) are attached in this conversation:

### Case A: `agy-1pass_broker` is NOT attached yet (first-time install / binary missing)

1. Run a safe, read-only `PATH` check:
   - **Windows (PowerShell):** `Get-Command agy-1pass, 1password-mcp -ErrorAction SilentlyContinue | Select-Object Name, Source`
   - **macOS / Linux:** `which agy-1pass 1password-mcp`
2. **If `agy-1pass` is NOT found on `PATH`:**
   - Use **`ask_question`** to ask how the user wants to install the binary:
     - `(Recommended) Download a pre-built binary from GitHub Releases`
     - `Build from source with Go 1.25+`
   - Provide the exact, checksum-verified steps for their OS:
     - **GitHub Releases:** Download `agy-1pass_<tag>_<os>_<arch>.tar.gz` (or `agy-1pass_<tag>_windows_amd64.zip` on Windows) + `checksums.txt`, verify SHA-256 (`Get-FileHash` / `sha256sum -c`), and place `agy-1pass` (`agy-1pass.exe`) in a directory on `PATH`.
     - **From source:** `go install ./cmd/agy-1pass` on Windows (`CGO_ENABLED=0`), or `CGO_ENABLED=1 go install ./cmd/agy-1pass` on macOS/Linux (requires Xcode Command Line Tools or `gcc`/`clang`), ensuring `$(go env GOPATH)/bin` is on `PATH`.
   - Remind the user:
     - Enable **1Password Desktop > Settings > Developer > Integrate with MCP clients** and **Integrate with other apps** (and on macOS 27+, grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders**).
     - Open `[agy-1pass](customization://agy-1pass)` to confirm the plugin is enabled, refresh MCP servers (or **restart Antigravity once on Windows** if `PATH` was updated while Antigravity was open), and start a new conversation.
3. **If `agy-1pass` IS on `PATH` (but MCP tools aren't attached yet):**
   - Run read-only `agy-1pass doctor` to inspect current prerequisites and policy state.
   - Instruct the user to confirm `[agy-1pass](customization://agy-1pass)` is enabled, restart `agy-1pass_broker` from **MCP Servers** settings (or restart Antigravity once on Windows if `PATH` just changed), and open a new conversation so the MCP tools and `PreToolUse` hook attach cleanly.

### Case B: `agy-1pass_broker` IS attached

Immediately call **`setup_status`** with `{ "project_dir": "<active-repo-root>" }`.
- In Antigravity App, this renders the live read-only interactive inline setup & status card (`ui://agy-1pass/status.html`) with live **Re-check**, **Copy `agy-1pass init`**, workflow action buttons, and documentation links.
- In Antigravity CLI / IDE, it returns a concise plain-text checklist.

## Step 2 — Interactive Onboarding Interview (`ask_question`)

If `setup_status` (or `agy-1pass doctor`) shows any remaining `action` / `warn` items — or the user wants to configure new workflows — use **`ask_question`** with clickable options to tailor setup cleanly:

1. **Authentication mode:**
   - `(Recommended) Both — Service Account for headless/remote + Desktop App fallback (auto)`
   - `1Password Desktop App only (Windows Hello / Touch ID / PolKit)`
   - `Scoped Service Account only (headless / remote, OS keyring + AES-256-GCM)`
2. **Policy scope:**
   - `(Recommended) Per-workspace isolation (--workspace <repo-dir>)`
   - `Global default (shared across workspaces)`
3. **Workflows to enable** *(multi-select)*:
   - `API keys & local command runs (authenticated_http / run_with_secrets)`
   - `1Password Environments (1password-mcp)`
   - `Headless SSH servers, SCP/SFTP & Git push/commit signing (agy-1pass ssh exec / scp / sftp / ssh run / -Y)`

## Step 3 — Hand Off the Single `agy-1pass init` Terminal Wizard

Give the user **one** copy-pasteable command to run directly in their own terminal (never execute it via agent `run_command`):

- **Per-workspace (recommended):**
  ```bash
  agy-1pass init --workspace "<project_dir>"
  ```
- **Global:**
  ```bash
  agy-1pass init
  ```

Explain briefly what `agy-1pass init` does interactively outside LLM context: checks `1password-mcp` & SDK IPC, initializes out-of-workspace `policy.json`, runs Desktop account auto-detect and/or hidden Service Account token setup (`term.ReadPassword` -> OS keyring + `service-account.enc`), presents a numbered **interactive vault & Environment picker**, optionally adds an HTTPS host allowlist rule, and optionally refreshes the non-secret SSH public-key cache with a ready-to-paste `git config` snippet.

*(Optional UX enhancement on Antigravity App when `setup_status` is not yet attached: you may also render a compact `generative_ui` `<agent-embed>` checklist card with one-click Copy buttons for the tailored terminal commands.)*

## Step 4 — Verify & Scaffold Project Config

Once the user confirms they finished `agy-1pass init`:

1. Call **`setup_status`** (`{ "project_dir": "<active-repo-root>" }`) to verify that auth, vaults, Environments, and host rules are green.
2. **Offer to scaffold `agy-1pass.json`** (non-secret alias manifest at the repo root, zero raw secrets):
   - Use allowlisted `search_secrets` and/or `list_environments` (passing `project_dir`) + `ask_question` to pick the exact items/aliases and expected API hosts.
   - Write a clean `agy-1pass.json` referencing only `op://<vault_id>/<item_id>/<field>` paths and informational `allowedHosts`.
3. **Hand off to specialized skills as needed:**
   - If the user uses **WSL** workflows, check `wsl.exe -e bash -lc "command -v agy-1pass-wsl"` and, if not installed yet, guide them to install `scripts/agy-1pass-wsl` once as an executable (`install -Dm755 <path-to-scripts>/agy-1pass-wsl ~/.local/bin/agy-1pass-wsl`) so bare `agy-1pass-wsl -- <cmd>` works natively in WSL.
   - If the user selected Git SSH push / commit signing or remote SSH servers, switch to the **`1password-ssh-git`** skill.
   - If the user selected 1Password Environments management, switch to the **`1password-environments`** skill.
   - For day-to-day secretless API calls and local runs, use **`1password-secrets`**.
