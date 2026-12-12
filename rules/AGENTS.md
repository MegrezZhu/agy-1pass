# 1Password Secret-Handling Rules (`agy-1pass`)

These security invariants are mandatory whenever working with credentials, API keys, tokens, or 1Password vaults:

1. **Never read plaintext secret files.** Do not open or inspect `.env` or `.env.*` files (except safe templates: `.env.example`, `.env.sample`, `.env.template`, `.env.op`, `.env.dist`), private keys (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, `id_ecdsa`), or credential files (`.git-credentials`, `.netrc`, `_netrc`, `.npmrc`, `.pypirc`, `credentials.json`, `service-account*.json`) via `read_file`, `view_file`, or shell commands (`cat`, `head`, `tail`, `type`, `Get-Content`).
2. **Never extract, print, or echo secret values.** Never run `op read`, `op item get`, `--reveal`, `--no-masking`, `OP_RUN_NO_MASKING`, or environment-dumping commands (`env`, `printenv`, `set`, `Get-ChildItem Env:`). Never ask the user to paste secrets into chat or commit raw secrets to files.
3. **Never touch website passwords or TOTP codes in a browser.** Do not attempt to retrieve, read, or type credentials into web login forms. Use Antigravity's pause-and-resume login handoff so the user authenticates directly (optionally call `find_login_hint` first to surface a non-secret `{vault_title, item_title, url}` reminder).
4. **Route every secret operation through the right tool:**
   - **External HTTPS API calls:** Prefer `authenticated_http` (`agy-1pass_broker`) using `{{ALIAS}}` placeholders declared in `agy-1pass.json` (headers only — never in URLs, query strings, or `Host`).
   - **Local commands, tests, and apps needing env vars:** Use `run_with_secrets` (`agy-1pass_broker`) with explicit aliases/`op://` refs or an allowlisted 1Password Environment.
   - **Managing 1Password Environments:** Use `1password-mcp` (`agy-1pass_1password`) to authenticate, list Environments or secret names, create/rename Environments, append secrets, or manage local `.env` FIFO mounts (macOS/Linux/WSL only).
5. **Respect the local policy boundary.** `${PLUGIN_DATA}/policy.json` is default-deny and user-controlled. Never modify `policy.json` directly or assume `agy-1pass.json` `allowedHosts` grants permission; if a vault, Environment, or egress host is blocked, provide the exact `agy-1pass policy ...` command for the user to approve.
