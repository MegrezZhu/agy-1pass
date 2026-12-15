---
name: 1password-secrets
description: >-
  Use the local agy-1pass secretless broker (agy-1pass_broker) to inspect
  agy-1pass.json manifests, discover allowlisted 1Password items without exposing
  values, make authenticated HTTPS API calls with {{ALIAS}} header placeholders,
  run local commands/tests with in-memory secret injection and scrubbed output,
  surface non-secret website login hints, and guide users through out-of-workspace
  global and per-workspace agy-1pass policy configuration.
---

# Secretless 1Password Broker Workflow (`agy-1pass`)

Use `agy-1pass_broker` whenever a task needs credentials for an external API call, a local test/CLI command, or a website sign-in reminder. The broker exposes **zero raw-secret retrieval tools**: secret values never enter the LLM context, tool responses, or logs.

*(For first-time onboarding or interactive setup, use the **`1password-setup`** skill or run `agy-1pass init` in your terminal.)*

**Workspace scoping rule:** Pass `project_dir` (set to the active repository root) on **all 8 broker tools** so the broker evaluates the effective policy (`global ∪ matched workspace` from the user's out-of-workspace `policy.json`). When the MCP host advertises `roots`, the broker also verifies that `project_dir` stays within host-reported workspace roots.

## Discovery & Execution Workflow

### Step 1 — Check the project manifest first (`inspect_manifest`)

Always start by calling `inspect_manifest` with `project_dir` set to the active repository root.

- `inspect_manifest` reads the workspace's non-authoritative `agy-1pass.json` (plus optional gitignored `agy-1pass.local.json` overrides) and reports:
  - Optional project `environment`.
  - Declared secret aliases (`OPENAI_API_KEY`, etc.), their `op://` references, and informational `allowedHosts`.
  - `matched_workspace` (which `"workspaces"` rule in `policy.json` matched, if any), authentication status (`auth_mode`, `effective_auth_backend`, `service_account_configured` — boolean only, never token values), and whether each vault, Environment, and egress host is currently approved under the effective policy.
- **Security boundary:** A repository's `agy-1pass.json` **cannot self-approve** vaults, Environments, or egress hosts. Only the user's out-of-workspace `policy.json` authorizes egress and access.

### Step 2 — Allowlisted metadata discovery & disambiguation

If the secret is not declared in `agy-1pass.json`:

1. Call `search_secrets` (optional `query`, `category`, `domain`, `include_fields: true`, `limit` [default 25, max 50], `project_dir`) to search **only allowlisted vaults** for this workspace. It returns metadata only (`vault_id`, `vault_title`, `item_id`, `title`, `category`, `tags`, `websites`, `op_ref_prefix`, and optionally field labels/types/`op_ref` with all values, notes, and TOTP codes stripped).
2. For Environment-backed projects, call `list_environments` (`project_dir`) and `list_environment_secrets` (`environment`, `project_dir`) — returns secret variable *names* only with `reveal=false`.
3. **Disambiguate before acting:** If more than one vault item, field, or Environment matches, use `ask_question` to confirm the exact choice with the user instead of guessing.

### Step 3 — Execute without exposing secrets

Choose the narrowest execution tool that fits the task:

#### Option A: External HTTPS API calls — `authenticated_http` *(Strongest boundary — prefer this)*

Use `authenticated_http` whenever calling a third-party REST/GraphQL/JSON API:

- **Arguments:** `{method, url, headers, body, project_dir, timeout_seconds}`.
- **Placeholders:** Must include **at least one non-empty `{{ALIAS}}` or `{{op://vault/item/field}}` placeholder** inside non-`Host` **`headers` values only** (unauthenticated requests with zero placeholders are rejected so the broker can never act as a general HTTP proxy):
  ```json
  {
    "method": "GET",
    "url": "https://api.openai.com/v1/models",
    "headers": {
      "Authorization": "Bearer {{OPENAI_API_KEY}}"
    },
    "project_dir": "/path/to/repo"
  }
  ```
- **Enforced guardrails:**
  - HTTPS only, `Proxy: nil` (ignores ambient HTTP proxy env vars), embedded URL credentials (`https://user:pass@...`), `Host` header overrides, and placeholders in URLs, query strings, header names, or `Host` are rejected.
  - Target hostname must match an approved entry for that alias/ref in the effective out-of-workspace `policy.json` (rejects `*` and `*.com`; supports exact hostnames and strict single-level subdomain wildcards like `*.example.com`, matching `sub.example.com` only — never `example.com` or `a.b.example.com`).
  - DNS-pinned SSRF protection blocks loopback, RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`), CGNAT, and IPv4-mapped IPv6 addresses.
  - Redirects are disabled so `Authorization` headers are never forwarded across hosts.
  - Default timeout 30s (max 120s); response body capped at 256 KiB (`truncated: true` if exceeded).
  - Response bodies, headers, and error strings are multi-encoding scrubbed (raw, base64 variants, URL-encoded, hex, JSON-escaped; secrets shorter than 4 bytes are not scrubbed to avoid corruption) before returning.

#### Option B: Local commands, test suites, and tools — `run_with_secrets`

Use `run_with_secrets` when a local binary or test runner needs secrets via environment variables (also the recommended Environment runner on native Windows):

- **Arguments:** `{command: [...], dir, secrets: [...], environment, env: {...}, project_dir, timeout_seconds}`.
- **Required secrets/environment:** Must specify **at least one non-empty `secrets` entry or `environment`** (use `run_command` for commands that need no secrets).
- Pass `command` as an argv array (e.g., `["go", "test", "./..."]`, `["pytest", "tests/integration"]`, or `["wsl.exe", "-e", "bash", "-lc", "..."]`). `run_with_secrets` executes directly with **no shell wrapper**, blocks env-dumping commands (`env`, `printenv`, `set`, `op read`, `--reveal`, etc.), and strips inherited parent broker auth vars (`OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_CONNECT_HOST`, `OP_RUN_NO_MASKING`, `OP_SESSION_*`).
- **`secrets` accepts 4 entry formats:**
  - `ALIAS` (declared in `agy-1pass.json`; sets env var `ALIAS`)
  - `op://<vault>/<item>/<field>` (derives an uppercase env var name from `<field>`)
  - `NAME=ALIAS` (sets explicit env var `NAME` from manifest `ALIAS`)
  - `NAME=op://<vault>/<item>/<field>` (sets explicit env var `NAME` from an allowlisted `op://` ref)
- `environment` accepts an allowlisted Environment ID or name.
- **Optional non-secret `env` map:** Pass non-secret runtime environment variables (e.g., `{"ANSIBLE_HOST_KEY_CHECKING": "True"}`) alongside secrets. `OP_*` auth vars are blocked in `env`, resolved secrets always take precedence on key collision, and non-secret `env` values are not added to the secret scrubber.
- **Automatic Windows → WSL forwarding (`WSLENV`):** On Windows, when `command[0]` is `wsl` or `wsl.exe`, `run_with_secrets` automatically merges `<KEY>/u` into `WSLENV` for every injected secret and `env` key (preserving existing `WSLENV` entries/flags) so Linux processes inside WSL receive them directly — no scratch wrapper scripts needed!
- Default timeout 60s (max 300s); `stdout` and `stderr` are each capped at 256 KiB and multi-encoding scrubbed (secrets ≥ 4 bytes).
- **Honest scope note:** Code inside the child process can still read its own environment during execution, so prefer `authenticated_http` for single API requests and run only trusted commands/test targets.

### Step 4 — Website logins (`find_login_hint` + pause-and-resume)

Never retrieve, paste, or type passwords, passkeys, or TOTP codes into a browser:

1. Optionally call `find_login_hint` with `{ "domain": "github.com", "project_dir": "/path/to/repo" }`. It searches allowlisted vaults for matching `Login` items and returns **only** `{vault_title, item_title, url}` — never usernames, passwords, or TOTP codes.
2. Share the vault/item hint with the user and pause so the user can sign in directly in the browser (using 1Password's own browser extension/autofill), then resume once they confirm login is complete.

### Step 5 — Handling default-deny policy & auth blocks (`agy-1pass policy` / `agy-1pass auth`)

`policy.json` lives **outside** agent-writable workspaces (`~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` for global plugin installs) and starts empty (**default-deny**). **Never** hand-edit `policy.json`, ask the user to paste a Service Account token into chat, pass a token as a positional CLI argument, or tell the user to put `policy.json` (or `.agents/mcp_config.json --policy`) inside a git repository.

- **Auth modes (`policy.authMode`):**
  - `auto` *(default)*: **Service Account > DesktopAuth** (uses a configured Service Account token first, else falls back to DesktopAuth).
  - `service-account`: Service Account only (never touches 1Password Desktop IPC; fails closed if missing/revoked).
  - `desktop`: DesktopAuth only (strictly ignores stored/env Service Account tokens so users can switch back to Windows Hello / Touch ID without deleting their stored token).
  - `desktop-first`: DesktopAuth > Service Account.
- **No silent privilege escalation:** When a Service Account is active and lacks access to a vault or Environment, `agy-1pass` never silently falls back to whole-account `DesktopAuth` (Service Account vault permissions are fixed at creation and cannot touch Personal/Private vaults). Instruct the user either to place dev secrets in a vault granted to the Service Account (e.g., a dedicated `Agent-Dev` vault) or switch to `agy-1pass policy set-auth-mode desktop` if DesktopAuth is intended.
- **Policy path & workspace scoping:** When `PLUGIN_DATA` is unset in a standalone terminal, `agy-1pass` automatically detects a globally installed Antigravity plugin (`~/.gemini/config/plugins/agy-1pass`) and targets `~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` (pass `--policy <path>` to override). Prefer **`--workspace <dir>`** for per-project isolation (longest canonical directory-prefix match inside `"workspaces"`; keep top-level allowlists empty for strict isolation, and key `allowedHosts` by exact `op://<vault_id>/<item_id>/<field>` ref when sharing a vault across repositories).

When a tool reports that authentication, an account, vault, Environment, or egress host is not configured or allowlisted, give the user the exact CLI commands to inspect and approve access:

```bash
# Check installation, 1Password Desktop IPC, auth mode/backend, active policy path, and workspace match
agy-1pass doctor --workspace /path/to/repo
agy-1pass auth status

# Initialize policy.json (if not yet created)
agy-1pass policy init

# DesktopAuth setup: interactively auto-detect and verify your 1Password Desktop Account ID (recommended — avoids curly apostrophe ’ vs ' mismatches)
agy-1pass policy set-account
# Or set manually (verified live with automatic ' ↔ ’ retry; --no-verify requires an explicit name/ID and cannot combine with --detect):
# agy-1pass policy set-account "My Account" [--no-verify]

# Service Account setup (for remote/headless sessions; NEVER pass token as a CLI arg — reads from hidden prompt or --stdin)
agy-1pass auth set-service-account
# Clear stored keyring key + service-account.enc:
# agy-1pass auth clear-service-account

# Switch global authMode (auto | service-account | desktop | desktop-first; rejects --workspace)
agy-1pass policy set-auth-mode auto

# Allowlist a vault and/or Environment strictly for one workspace (omit --workspace for global)
agy-1pass policy --workspace /path/to/repo allow-vault Dev
agy-1pass policy --workspace /path/to/repo allow-env my-app-dev

# Approve an egress hostname for an alias or exact op:// reference (supports exact hosts and *.example.com)
agy-1pass policy --workspace /path/to/repo allow-host OPENAI_API_KEY api.openai.com

# Inspect the active global + workspace allowlists (never prints secret values)
agy-1pass policy --workspace /path/to/repo show
```

After the user approves the policy or auth change, retry the original `agy-1pass_broker` tool call.

### Step 6 — SSH Servers, SCP/SFTP & Git Commit Signing

For remote SSH (`agy-1pass ssh exec`), file transfers (`agy-1pass scp`, `agy-1pass sftp`), generic `SSH_AUTH_SOCK` wrappers (`agy-1pass ssh run`), SSH commit signing (`agy-1pass -Y` / `agy-1pass ssh sign`), or cached SSH public keys (`agy-1pass ssh list|refresh`), switch to the dedicated **`1password-ssh-git`** skill (always prefer `agy-1pass` SSH commands over bare `ssh`/`scp`/`sftp`, and never extract SSH private keys with `op read`).
