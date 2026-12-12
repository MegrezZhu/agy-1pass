---
name: 1password-environments
description: >-
  Manage 1Password Environments using the official 1password-mcp server
  (agy-1pass_1password): authenticate with 1Password Desktop, list Environments
  and secret names without revealing values, create or rename Environments,
  append secrets, and manage local .env FIFO mounts on macOS, Linux, and WSL.
  Use when the user asks to inspect, create, update, or mount a 1Password
  Environment for a project.
---

# 1Password Environments (`1password-mcp`)

Use this workflow to manage project secrets via the official 1Password Desktop Environments MCP server (`agy-1pass_1password`, backed by `1password-mcp`). Every `1password-mcp` tool is **opaque by design**: it operates on Environment metadata and secret variable *names* and never returns raw secret values to the model.

## Prerequisites

1. **1Password Desktop App** must be installed, unlocked, and configured with:
   - **Settings > Developer > Integrate with MCP clients** enabled.
   - On **macOS 27+**, grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders** for Antigravity.
2. On **native Windows**, local `.env` FIFO mounts are unsupported (and `1password-mcp` availability depends on the 1Password Desktop build). See **Windows Workflow** below.

## Step-by-Step Workflow

### 1. Authenticate first

Call `authenticate` on `agy-1pass_1password` before calling other Environment tools. This triggers a native 1Password Desktop approval prompt (Touch ID, Windows Hello, or master password). Approval persists until 1Password locks.

### 2. Discover Environments and secret names

- Call `list_environments` to list accessible Environments and their IDs.
- Call `list_secrets` with the target Environment ID to inspect configured secret variable **names only** (values are never returned).
- If multiple Environments could match the project, ask the user which one to target before mutating anything.

### 3. Create, rename, or append secrets

- **`create_environment`**: Create a new Environment for a project or stage (e.g., `my-app-dev`).
- **`rename_environment`**: Rename an existing Environment cleanly.
- **`append_secrets`**: Add new secret variables to an Environment.
  - Never ask the user to paste existing production secrets into chat if they can be added directly in 1Password Desktop.
  - If migrating secrets from a legacy plaintext `.env` file, **do not read `.env` yourself** and explicitly remind the user to **rotate** any secrets that previously lived in plaintext files or Git history.

### 4. Local `.env` FIFO mounts (macOS, Linux, and WSL only)

- Call `list_local_env_files` to see existing mounted `.env` destinations.
- Call `create_local_env_file` to mount an Environment as an in-memory UNIX named pipe (FIFO) at `.env` (max 25 enabled mounts per device).
- **Mandatory operational guardrails for FIFO mounts:**
  - **Never read the mounted `.env`** with `read_file`, `view_file`, `cat`, or any shell tool — reading the FIFO unlocks secrets into agent context.
  - **Exclude `.env` from dev-server file watchers** (e.g., Vite, Next.js, nodemon) if FIFO open/close events cause restart loops.
  - **Avoid concurrent reads** — only one process should read a FIFO `.env` mount at a time.

## Native Windows Workflow (Recommended Alternative to `.env` Mounts)

UNIX FIFO `.env` mounts are **not supported on native Windows**. On Windows (or whenever you want secretless execution without mounting any `.env` file on macOS/Linux):

1. Switch to the `1password-secrets` skill and use the **`agy-1pass` broker** (`agy-1pass_broker`):
   - `list_environments` — list allowlisted Environments from `${PLUGIN_DATA}/policy.json`.
   - `list_environment_secrets` — list secret variable names (`reveal=false`).
   - `run_with_secrets` — pass `"environment": "<env-id-or-name>"` and `"command": [...]` to inject the Environment's secrets directly into the child process's memory via the 1Password SDK + Windows Hello, with multi-encoding output scrubbing and zero `.env` file on disk.
2. If the Environment is not yet allowlisted in local policy, instruct the user to run:
   ```bash
   agy-1pass policy allow-env <env-id-or-name>
   ```
