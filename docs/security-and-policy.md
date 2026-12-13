# Security Model, Auth Modes & Per-Workspace Policy

`agy-1pass` is designed around explicit, honest trust boundaries: secrets are resolved inside a local host-side broker process, never returned raw to the LLM, and strictly gated by an out-of-workspace default-deny policy file.

## Out-of-Workspace `policy.json`

`agy-1pass` is **default-deny**. Until you explicitly allowlist vaults, Environments, and egress hosts in `policy.json`, all broker secret operations are refused.

### Policy Path Resolution Precedence

Policy files are created with `0600` permissions (where supported) using this strict precedence order:

1. **Explicit `--policy <path>` flag** — supported on `agy-1pass init`, `agy-1pass mcp`, `agy-1pass policy`, `agy-1pass auth`, `agy-1pass ssh`, and `agy-1pass doctor`.
2. **`PLUGIN_DATA` environment variable** — `${PLUGIN_DATA}/policy.json` (automatically exported by Antigravity for globally installed plugins as `~/.gemini/antigravity/plugin_data/agy-1pass`).
3. **Auto-detected global Antigravity plugin** — when `PLUGIN_DATA` is unset in a standalone terminal and `~/.gemini/config/plugins/agy-1pass` exists as a directory, `agy-1pass` automatically targets `~/.gemini/antigravity/plugin_data/agy-1pass/policy.json` (no manual `PLUGIN_DATA` export required).
4. **OS user config directory fallback** — `<UserConfigDir>/agy-1pass/policy.json`.

Run `agy-1pass doctor` to inspect the active policy path and resolution source.

> **CRITICAL SECURITY WARNING:** **Never** place `policy.json` — or a workspace `.agents/mcp_config.json` overriding `--policy` — inside a Git repository or any agent-writable workspace! Because an agent has `write_file`/`edit_file` access inside the workspace (and user/workspace hooks fail open), a prompt-injected agent or malicious repository could overwrite an in-repo policy to allowlist Personal vaults and arbitrary exfiltration hosts.

## Global vs. Per-Workspace Policy Scoping

- **Project manifests (`agy-1pass.json` + optional gitignored `agy-1pass.local.json`)** live inside each workspace and are **strictly non-authoritative**: they map convenient alias names (`OPENAI_API_KEY`) to `op://` references and list informational `allowedHosts`. An untrusted repo can **never** self-approve vaults, Environments, or egress hosts.
- **Per-workspace allowlists (`"workspaces"` inside out-of-workspace `policy.json`)**:
  - Add workspace-scoped grants with `--workspace <dir>` on `agy-1pass policy` (`allow-vault`, `allow-env`, `allow-host`, `set-ssh-host`, `unset-ssh-host`, `show`) and inspect them with `agy-1pass doctor --workspace <dir>`.
  - Matching uses the **longest canonical directory-prefix match** with strict directory-boundary checks (`E:/dev/repo-a` matches `E:/dev/repo-a` and `E:/dev/repo-a/sub`, and **never** matches `E:/dev/repo-a-evil`). Paths are normalized across slashes, symlinks, and Windows case.
  - The effective policy for a tool call is **`global ∪ matched workspace`** (for `sshHostKeys`, a matched workspace rule overrides a global rule for the same normalized host). For strict per-workspace isolation, leave top-level `allowedVaults`, `allowedEnvironments`, `allowedHosts`, and `sshHostKeys` empty (`[]` / `{}`) so any untrusted repository matches zero workspace rules and gets zero access.
  - **`sshHostKeys` host-to-key scoping**: Both top-level `Policy` and `WorkspacePolicy` support optional `"sshHostKeys": { "<host>": "<key-title-id-or-fingerprint>" }`. Host keys follow the same strict validation as `allowedHosts` (exact lowercase hostname or strict single-level `*.example.com`; rejects `*`, `*.com`, and empty selectors; strips ports/trailing dots). When `agy-1pass ssh exec`, `scp`, `sftp`, or `ssh run --host <h>` connects to a matching host (exact host takes precedence over `*.domain`), the ephemeral agent filters `List()` and `SignWithFlags()` strictly to matching key(s) by `ItemTitle` (case-insensitive), exact `ItemID`, or SHA-256 `Fingerprint`.
  - See [`examples/policy.example.json`](../examples/policy.example.json) for a complete example.
- **MCP `roots` anti-spoofing & shared-vault hygiene**:
  - All 8 broker MCP tools accept optional `project_dir`. When the MCP host advertises `roots` (`Capabilities.RootsV2`), `agy-1pass_broker` verifies that `project_dir` (and `dir` on `run_with_secrets`) stays inside the host's reported workspace roots and rejects cross-workspace spoofing.
  - When a host does not advertise `roots`, rely on Antigravity's MCP `"Ask"` confirmation (which shows `project_dir`), and key `allowedHosts` by exact `op://<vault_id>/<item_id>/<field>` reference instead of a bare alias whenever sharing a vault across repositories so an untrusted repo's `agy-1pass.json` cannot rebind an alias.

## Authentication Modes & OS Keyring Envelope Storage

`authMode` is a policy-file-global setting (`--workspace` is rejected on `set-auth-mode`, `set-account`, and `init`):

| `authMode` | Resolution Order | Behavior |
| :--- | :--- | :--- |
| **`auto`** *(default / omitted)* | **Service Account > DesktopAuth** | Uses a configured Service Account token first (preventing locked-screen Windows Hello hangs in remote sessions), falling back to DesktopAuth when no Service Account token is configured. |
| **`service-account`** | **Service Account only** | Never touches 1Password Desktop IPC; fails closed if the Service Account token is missing or revoked. |
| **`desktop`** | **DesktopAuth only** | Strictly ignores any stored or env Service Account token so you can switch back to Windows Hello / Touch ID at your desk without deleting your stored token. |
| **`desktop-first`** | **DesktopAuth > Service Account** | Uses DesktopAuth if `defaultAccount` / `OP_ACCOUNT_NAME` is configured, falling back to Service Account otherwise. |

- **Account name fallback (`OP_ACCOUNT_NAME`)**: For DesktopAuth, `defaultAccount` in `policy.json` takes precedence; `OP_ACCOUNT_NAME` is a **fallback only when `defaultAccount` is unset** (it does not override `policy.json`).
- **No silent privilege escalation**: When a Service Account is active (including in `auto` mode), missing vault/Environment permissions or not-found errors **never** silently fall back to whole-account `DesktopAuth`. Instead, `agy-1pass` returns an actionable hint to either grant access via a Service Account vault or switch to `agy-1pass policy set-auth-mode desktop`.
- **Cross-platform OS keyring + AES-256-GCM envelope (`service-account.enc`)**:
  - `agy-1pass auth set-service-account [--stdin] [--no-verify]` rejects positional arguments (so tokens never leak into process lists or shell history), reads from a hidden TTY prompt (`golang.org/x/term`) or `--stdin`, validates the `ops_` prefix and live SDK connectivity (unless `--no-verify`), and wipes plaintext byte slices via `defer`.
  - Encrypts the token with **AES-256-GCM** using a fresh random 32-byte key, random 12-byte nonce (`crypto/rand`), and policy-directory-bound AAD (`agy-1pass:service-account:v1:<keyUser>`) into an atomic `0600` JSON envelope `service-account.enc` beside `policy.json`.
  - Stores **only the 32-byte key** (~44 bytes base64, well below Windows Credential Manager's 2,560-byte blob limit) in the native OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service) via pure-Go `go-keyring` (zero CGO). Separate `--policy` directories use distinct keyring entries so profiles never collide.
  - **Token source precedence**: **OS keyring envelope (`service-account.enc`) > `OP_SERVICE_ACCOUNT_TOKEN` env var** (headless Linux/CI fallback). If `service-account.enc` exists but its keyring key is missing or ciphertext/AAD is tampered, `agy-1pass` **fails closed**.
  - Active Service Account tokens are scrubbed from SDK and broker errors/outputs, `service-account.enc` is blocked by the `PreToolUse` hook and ignored by `.gitignore` (`*.enc`, `service-account.enc`), and `auth status` / `doctor` / `policy show` / `inspect_manifest` **never print token values or prefixes**.
- **Dedicated `Agent-Dev` Vault Tip**: Because 1Password Service Account vault grants are fixed at creation and cannot access Personal/Private vaults, create a dedicated dev vault (e.g., `Agent-Dev`) and/or dev Environments when minting the token. You can then move dev secrets into or out of `Agent-Dev` anytime without recreating the Service Account, and revoke the token instantly from your phone on `1password.com`.

## Honest Security Boundaries

No local tool turns an arbitrary local subprocess into a hardware enclave. Choose the narrowest boundary for each task:

| Mechanism | Boundary Strength | Enforced Guardrails | Honest Limitations |
| :--- | :--- | :--- | :--- |
| **`authenticated_http`** | **Strongest** | Secret never enters LLM context, child processes, or disk. Requires ≥ 1 non-empty `{{...}}` placeholder in non-`Host` headers; enforces HTTPS-only, `Proxy: nil`, out-of-workspace `policy.json` host allowlist (exact hosts + strict single-level `*.example.com`, rejecting `*` and `*.com`), `Host` override blocking, DNS-pinned SSRF blocking (loopback, RFC1918, ULA, link-local / cloud metadata `169.254.169.254`, CGNAT, IPv4-mapped IPv6, multicast/broadcast/reserved), disabled 3xx redirects, 256 KiB cap, 30s default / 120s max timeout, and multi-encoding scrubbing on body, headers, and errors. | Cannot prevent an explicitly allowlisted remote server from misusing credentials sent to it. Scrubbing ignores secrets shorter than 4 bytes to prevent false-positive corruption. |
| **`run_with_secrets`** | **Process-Scoped** | Requires ≥ 1 secret or `environment`; direct `exec.CommandContext` (no shell wrapper); blocks direct env-dumpers (`env`, `printenv`, `set`, `export`, `op read`, etc.); strips inherited parent `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_CONNECT_HOST`, `OP_RUN_NO_MASKING`, and `OP_SESSION_*`; injects secrets into child memory only; caps stdout/stderr at 256 KiB each (60s default / 300s max timeout); scrubs raw, base64 (Std/RawStd/URL/RawURL), URL-escaped, hex, and JSON-escaped variants (≥ 4 bytes). | Code executing *inside* the child process can read its own environment and exfiltrate it if the command itself is untrusted. Prefer `authenticated_http` for API calls and run only trusted commands/tests. |
| **Website login (`find_login_hint` + pause-and-resume)** | **Human-in-the-Loop** | Passwords, passkeys, and TOTP codes never enter LLM context or browser tools. `find_login_hint` returns only `{vault_title, item_title, url}` while the user signs in directly. | Intentional manual sign-in step. |
| **Ephemeral SSH agent (`ssh exec`, `scp`, `sftp`, `ssh run`, `-Y` / `ssh sign`)** | **Per-Invocation Lazy** | Zero private keys on disk; user-SID-only SDDL Named Pipe (Windows) / `0700`+`0600` Unix socket; read-only protocol; derived public-key check on `Sign`; immediate PEM wiping and teardown; `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_*`, and `OP_SESSION_*` stripped from child env; `ssh run` executes directly without a shell wrapper. | Any local process running as the same OS user during the brief signing window could connect to the pipe/socket (same OS-user trust boundary as `ssh-agent`). |
| **`setup_status` MCP App (`ui://agy-1pass/status.html`)** | **Strictly Read-Only UI** | Renders live setup & policy checks inline in Antigravity App (and `global` sidebar view) with Copy, Re-check, and prompt/doc buttons, backed by zero external scripts (`default-src 'none'` CSP). Exposes **zero** `policy.json`-mutating or token-writing MCP tools (safe even in clients that ignore `_meta.ui.visibility: ["app"]`); all policy/auth changes run exclusively in the user's terminal via `agy-1pass init` / `policy` / `auth`. | Read-only by design: policy changes and Service Account token entry intentionally stay in the user's terminal outside LLM context. |
| **`PreToolUse` hook (`agy-1pass hook`)** | **Defense-in-Depth Guardrail** | Blocks `read_file`/`view_file` and shell readers (`cat`, `head`, `tail`, `type`, `Get-Content`/`gc`, `more`, `less`, `bat`, `tac`, `nl`, incl. nested shells/subshells) on `.env*` (allowing safe templates `.env.{example,sample,template,op,dist}`), private keys, credential files, and `service-account.enc`; denies `op read`/`op item get`/`--reveal`/`--no-masking`/`OP_RUN_NO_MASKING`; returns `force_ask` on `op run`/`op inject` and `{"decision":"allow"}` on permitted calls. | Per Antigravity's hook contract, user/workspace `PreToolUse` hooks **fail open** if the binary is missing or crashes — keep `agy-1pass` on `PATH` and verify with `agy-1pass doctor`. |

- **1Password Desktop App Auth scope**: Desktop App integration authorizes the local `agy-1pass` process for the unlocked account for up to 10 minutes of inactivity (or until 1Password locks). `agy-1pass` enforces its own default-deny `policy.json` allowlists on every call; use a scoped Service Account for vault-level isolation at the 1Password layer itself.
- **Windows vs. macOS / Linux / WSL**: `1password-mcp` local `.env` FIFO mounts (`create_local_env_file`, `list_local_env_files`) use UNIX named pipes and are exposed on macOS, Linux, and WSL only. On native Windows, use `agy-1pass` `run_with_secrets` (with `"environment": "..."` and `"project_dir": "..."`) for first-class Environment injection with zero `.env` files on disk.
