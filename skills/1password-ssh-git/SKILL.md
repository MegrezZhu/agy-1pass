---
name: 1password-ssh-git
description: >-
  Set up, use, and troubleshoot 1Password SSH keys for Git push (agy-1pass
  git-ssh) and SSH commit signing (agy-1pass -Y / git-sign), including WSL
  usage, self-healing public-key cache, per-host key scoping (set-ssh-host),
  and switching cleanly between desktop and service-account Git auth modes. Use
  when the user asks to configure Git SSH push, SSH commit signing, 1Password
  SSH keys, WSL Git signing, or headless Git authentication.
---

# 1Password Git SSH Push & Commit Signing (`agy-1pass`)

Use this workflow whenever setting up or troubleshooting Git SSH authentication and SSH commit signing backed by 1Password `SSH Key` items. `agy-1pass` keeps **zero private keys on disk**: it caches only non-secret public-key metadata in `ssh-pubkey-cache.json` (`0600`, alongside `policy.json`) and serves per-invocation lazy signing in memory under `service-account` mode, while transparently delegating to native `ssh` / `op-ssh-sign` under `desktop` mode.

## Non-Negotiable Guardrails

- **Never** extract SSH private keys with `op read` or write private keys to disk.
- **Never** edit the user's global `~/.gitconfig` without asking first — default to repo-local `git config` commands or present exact commands for the user to run.
- **Never** bypass commit signing with `git commit --no-gpg-sign` unless the user explicitly instructs you to.
- **Never** disable SSH host-key verification (`StrictHostKeyChecking=no`).

## Step-by-Step Procedure

### 1. Check current authentication mode and cached SSH keys

Run read-only diagnostics first:

```bash
agy-1pass auth status
agy-1pass ssh --workspace /path/to/repo list
```

- `agy-1pass ssh list` displays cached key titles, vaults, fingerprints, public keys, and cache age / stale status.
- If `agy-1pass ssh list` reports that no vaults are allowlisted, instruct the user to allowlist the vault containing their `SSH Key` item and refresh the non-secret cache:
  ```bash
  agy-1pass policy --workspace /path/to/repo allow-vault "<vault-name-or-id>"
  agy-1pass ssh --workspace /path/to/repo refresh
  agy-1pass ssh --workspace /path/to/repo list
  ```
- Remember: in `service-account` / `auto` mode (when a Service Account token is configured), the vault must have been granted to the Service Account when it was created (Service Accounts cannot access Personal/Private vaults). If the SSH key lives in a Personal/Private vault and DesktopAuth is intended, guide the user to run `agy-1pass policy set-auth-mode desktop`.

### 2. Configure Git for `agy-1pass` SSH push and commit signing

Using the `ssh-ed25519 AAAA...` (or `ssh-rsa AAAA...`) public key printed by `agy-1pass ssh list`, configure the repository (or `--global` only if the user asks):

**Windows (PowerShell):**
```powershell
git config core.sshCommand "agy-1pass git-ssh"
git config gpg.format ssh
git config gpg.ssh.program "C:/Users/<you>/go/bin/agy-1pass.exe"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

**macOS / Linux:**
```bash
git config core.sshCommand "agy-1pass git-ssh"
git config gpg.format ssh
git config gpg.ssh.program "$(which agy-1pass)"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

### 3. Verify SSH authentication, self-healing cache, commit signing, and push

1. **Test SSH authentication** (non-interactive; GitHub returns exit code `1` with `Hi <username>! You've successfully authenticated...` on success):
   ```bash
   agy-1pass git-ssh -o BatchMode=yes -T git@github.com
   ```
2. **Self-healing public-key cache**:
   - `ssh-pubkey-cache.json` has a soft **24h TTL** (override with `AGY_1PASS_SSH_CACHE_TTL`; set `"0"` to disable). On a warm cache, happy-path `git-ssh` makes **0** discovery calls.
   - If `agy-1pass git-ssh` fails with `Permission denied (publickey)` or `Too many authentication failures`, it automatically refreshes `ssh-pubkey-cache.json` once from 1Password and retries **once** if the offered key set actually changed.
   - `agy-1pass -Y sign -f <pubkey>` automatically pre-refreshes the cache on cache miss or staleness before invoking `ssh-keygen`, so newly added or renamed signing keys work on the first commit.
   - Users can still run `agy-1pass ssh refresh` anytime for an immediate manual refresh.
3. **Verify remote uses SSH** (e.g., `git@github.com:<owner>/<repo>.git`, not `https://...`) before pushing over `core.sshCommand`.
4. **Verify signing** after committing:
   ```bash
   git log -1 --show-signature
   ```
   *(Non-signing `-Y verify`, `-Y find-principals`, and `-Y check-novalidate` calls pass straight to native `ssh-keygen` with 0 1Password API calls.)*

### 4. WSL Usage (Windows Subsystem for Linux)

On Windows + WSL, **reusing the Windows `agy-1pass.exe` binary from WSL** is strongly recommended over installing a separate Linux binary: it shares your single Windows Credential Manager keyring, single `policy.json`, single `ssh-pubkey-cache.json`, and seamless `desktop` mode fallback (`op-ssh-sign-wsl.exe` when available).

Windows `agy-1pass.exe -Y` automatically translates WSL POSIX paths (`/tmp/...`, `/home/...`, `/mnt/<drive>/...`) for `-f`, `-s`, and payload files so commit signing works natively from inside WSL:

```bash
git config core.sshCommand "/mnt/c/Users/<you>/go/bin/agy-1pass.exe git-ssh"
git config gpg.format ssh
git config gpg.ssh.program "/mnt/c/Users/<you>/go/bin/agy-1pass.exe"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

### 5. Per-Host Key Scoping (`set-ssh-host` & `~/.ssh/config`)

When multiple SSH keys exist across allowlisted vaults, scope a specific key per Git host in out-of-workspace `policy.json` to avoid `Too many authentication failures` (matches by item title case-insensitively, exact item ID, or SHA-256 fingerprint):

```bash
# Bind github.com to a specific 1Password SSH key (omit --workspace for global)
agy-1pass policy --workspace /path/to/repo set-ssh-host github.com "GitHub"

# Remove a host binding
agy-1pass policy --workspace /path/to/repo unset-ssh-host github.com
```

Alternatively (or in addition), save the public key to `~/.ssh/<name>.pub` and add an `IdentityFile` + `IdentitiesOnly yes` entry in `~/.ssh/config`:

```sshconfig
Host github.com
  User git
  IdentityFile ~/.ssh/agent-dev-github.pub
  IdentitiesOnly yes
```

### 6. Common Troubleshooting

- **`Permission denied (publickey)` on `git push` while commit signing works**: GitHub requires registering the public key separately as both an **Authentication Key** (for push/fetch) and a **Signing Key** (for Verified commits).
- **`Too many authentication failures`**: Bind the host to a single key via `agy-1pass policy [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>` or `~/.ssh/config` `IdentitiesOnly yes`.
- **`gpg.ssh.allowedSignersFile needs to be configured` on `git log --show-signature`**: Add `<email> <ssh-public-key>` to `~/.ssh/allowed_signers` and set `git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers`.
- **Host key verification failed**: Have the user verify the host fingerprint out of band and add it to `~/.ssh/known_hosts`.
- **Passphrase-protected SSH keys in Service Account mode**: Headless Service Account mode cannot prompt for a key passphrase; use an unencrypted 1Password SSH Key item or switch to `agy-1pass policy set-auth-mode desktop`.
