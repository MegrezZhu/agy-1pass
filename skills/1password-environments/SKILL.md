---
name: 1password-environments
description: >-
  Manage 1Password Environments using the official 1password-mcp server
  (agy-1pass_1password): authenticate with 1Password Desktop to get accountId,
  list Environments and secret names without revealing values, create or rename
  Environments, append secrets, and (on macOS, Linux, and WSL) manage local
  .env FIFO mounts. Use when the user asks to inspect, create, update, or mount
  a 1Password Environment for a project.
---

# 1Password Environments (`1password-mcp`)

Use this workflow to manage project secrets via the official 1Password Desktop Environments MCP server (`agy-1pass_1password`, backed by `1password-mcp`). Every `1password-mcp` tool is **opaque by design**: it operates on Environment metadata and secret variable *names* and never returns raw secret values to the model.

## Platform Tool Availability & Prerequisites

1. **1Password Desktop App** must be installed, unlocked, and configured with:
   - **Settings > Developer > Integrate with MCP clients** enabled.
   - On **macOS 27+**, grant *"Data shared by 1Password"* under **System Settings > Privacy & Security > Files & Folders** for Antigravity.
2. **Tools exposed by OS:**
   - **Windows (6 tools):** `authenticate`, `list_environments`, `list_secrets`, `create_environment`, `rename_environment`, `append_secrets` — works natively on Windows for Environment management. `create_local_env_file` and `list_local_env_files` are **not exposed on Windows** (UNIX FIFO `.env` mounts are unsupported on native Windows).
   - **macOS, Linux, and WSL (8 tools):** Includes all 6 Environment management tools above **plus** `create_local_env_file` and `list_local_env_files` for in-memory UNIX FIFO `.env` mounts.

## Step-by-Step Workflow

### 1. Authenticate first and capture `accountId`

Call `authenticate` (no arguments) on `agy-1pass_1password` before calling any other tool. This triggers a native 1Password Desktop approval prompt (Touch ID, Windows Hello, or master password) and returns **`accountId`**.

- **Important:** Every post-auth `1password-mcp` tool requires **`accountId`** (exact camelCase parameter name). Save the returned `accountId` and pass it on all subsequent calls in this workflow. Approval persists until 1Password locks.

### 2. Discover Environments and secret names

- Call `list_environments` with `{ "accountId": "<accountId>" }` to list accessible Environments and their IDs.
- Call `list_secrets` with `{ "accountId": "<accountId>", "environmentId": "<environmentId>" }` to inspect configured secret variable **names only** (values are never returned).
- If multiple Environments could match the project, ask the user which one to target before mutating anything.

### 3. Create, rename, or append secrets

- **`create_environment`**: Pass `{ "accountId": "<accountId>", "environmentName": "<name>" }` to create a new Environment (e.g., `my-app-dev`).
- **`rename_environment`**: Pass `{ "accountId": "<accountId>", "environmentId": "<environmentId>", "environmentName": "<new-name>" }` to rename an existing Environment.
- **`append_secrets`**: Pass `{ "accountId": "<accountId>", "environmentId": "<environmentId>", "secrets": [...] }` to add new secret entries to an Environment.
  - Never ask the user to paste existing production secrets into chat if they can be added directly in 1Password Desktop.
  - If migrating secrets from a legacy plaintext `.env` file, **do not read `.env` yourself** and explicitly remind the user to **rotate** any secrets that previously lived in plaintext files or Git history.

### 4. Local `.env` FIFO mounts (macOS, Linux, and WSL only — not exposed on Windows)

On macOS, Linux, and WSL (where `list_local_env_files` and `create_local_env_file` are available):

- Call `list_local_env_files` to inspect existing mounted `.env` destinations.
- Call `create_local_env_file` to mount an Environment as an in-memory UNIX named pipe (FIFO) at `.env` (max 25 enabled mounts per device).
- **Mandatory operational guardrails for FIFO mounts:**
  - **Never read the mounted `.env`** with `read_file`, `view_file`, `cat`, or any shell tool — reading the FIFO unlocks secrets into agent context.
  - **Exclude `.env` from dev-server file watchers** (e.g., Vite, Next.js, nodemon) if FIFO open/close events cause restart loops.
  - **Avoid concurrent reads** — only one process should read a FIFO `.env` mount at a time.

## Native Windows Workflow (Recommended Alternative to `.env` Mounts)

Because `create_local_env_file` and `list_local_env_files` are not exposed on native Windows (and whenever you want secretless execution without mounting any `.env` file on macOS/Linux):

1. Use `1password-mcp` (`agy-1pass_1password`) for creating/renaming/managing Environments via its 6 Windows tools.
2. Switch to the `1password-secrets` skill and use the **`agy-1pass` broker** (`agy-1pass_broker`) to run local apps/tests with Environment secrets:
   - `list_environments` (pass `project_dir`) — list allowlisted Environments from your out-of-workspace `policy.json`.
   - `list_environment_secrets` (pass `environment` and `project_dir`) — list secret variable names (`reveal=false`).
   - `run_with_secrets` — pass `"environment": "<env-id-or-name>"`, `"project_dir": "<repo-root>"`, and `"command": [...]` to inject the Environment's secrets directly into the child process's memory via the 1Password SDK + Windows Hello, with multi-encoding output scrubbing and zero `.env` file on disk.
3. If the Environment is not yet allowlisted in local policy, instruct the user to run:
   ```bash
   agy-1pass policy --workspace <repo-dir> allow-env <env-id-or-name>
   ```
