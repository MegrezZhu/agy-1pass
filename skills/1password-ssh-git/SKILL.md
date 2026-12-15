---
name: 1password-ssh-git
description: >-
  Use 1Password SSH keys via agy-1pass for ANY SSH task: connecting to remote
  servers (ubuntu, nas, mac, etc.) with agy-1pass ssh exec, copying files with
  agy-1pass scp or agy-1pass sftp, running rsync/ansible/custom SSH tools via
  agy-1pass ssh run or agy-1pass-wsl (ssh agent-stdio), rotating
  authorized_keys, per-host key pinning (set-ssh-host), WSL SSH/signing, and
  Git SSH push & commit signing (agy-1pass ssh exec and agy-1pass -Y / ssh
  sign). Use whenever the user asks to SSH into a server, run scp/sftp/rsync/
  ansible over SSH, configure or troubleshoot 1Password SSH keys, or set up Git
  SSH push and commit signing.
---

# 1Password SSH, SCP, SFTP & Git Signing (`agy-1pass`)

Use this workflow for **all** SSH, SCP, SFTP, `rsync`/`ansible`, and Git SSH push/signing operations backed by 1Password `SSH Key` items. `agy-1pass` keeps **zero private keys on disk**: it caches only non-secret public-key metadata in `ssh-pubkey-cache.json` (`0600`, alongside `policy.json`) and serves a per-invocation lazy SSH agent in memory under `service-account` mode, while transparently delegating to native `ssh`/`scp`/`sftp`/`op-ssh-sign` under `desktop` mode.

## Non-Negotiable Guardrails

- **Always prefer `agy-1pass` wrappers over bare SSH binaries**: Use **`agy-1pass ssh exec`**, **`agy-1pass scp`**, **`agy-1pass sftp`**, **`agy-1pass ssh run`**, and **`agy-1pass -Y`** / **`agy-1pass ssh sign`** by default instead of bare `ssh`, `scp`, or `sftp` — so authentication always respects the user's active `authMode` and never hangs on a locked-screen 1Password Desktop prompt.
- **Never** fall back to bare `ssh.exe` / 1Password Desktop SSH Agent unless the user explicitly asks to test native Desktop SSH.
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

### 2. Remote Servers, SCP, SFTP, `rsync` / `ansible`, and `authorized_keys` Rollovers

Use `agy-1pass` directly for all remote server SSH tasks (automatically honoring `authMode` and `sshHostKeys`):

```bash
# Run commands or open an SSH session on remote servers (e.g., ubuntu, nas, mac)
agy-1pass ssh exec ubuntu "whoami && uptime"
agy-1pass ssh exec -o BatchMode=yes nas "uname -a"

# Copy files over SCP or run SFTP
agy-1pass scp ./artifact.tar.gz ubuntu:/tmp/
agy-1pass sftp ubuntu

# Wrap rsync, ansible-playbook, or any tool honoring SSH_AUTH_SOCK (no shell wrapper)
agy-1pass ssh run --host ubuntu -- rsync -avz ./dist/ ubuntu:/srv/app/
agy-1pass ssh run --host prod.example.com -- ansible-playbook site.yml
```

For **`authorized_keys` key rollovers**: inspect the target public key via `agy-1pass ssh list`, connect with the existing working key via `agy-1pass ssh exec <host> ...` to append the new public key to `~/.ssh/authorized_keys`, verify login with the new key (using `agy-1pass policy set-ssh-host <host> "<new-key>"` or `-i ~/.ssh/<new>.pub`), and only then remove the old public key.

### 3. Configure Git for `agy-1pass` SSH Push and Commit Signing

Using the `ssh-ed25519 AAAA...` (or `ssh-rsa AAAA...`) public key printed by `agy-1pass ssh list`, configure the repository (or `--global` only if the user asks):

**Windows (PowerShell):**
```powershell
git config core.sshCommand "agy-1pass ssh exec"
git config gpg.format ssh
git config gpg.ssh.program "C:/Users/<you>/go/bin/agy-1pass.exe"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

**macOS / Linux:**
```bash
git config core.sshCommand "agy-1pass ssh exec"
git config gpg.format ssh
git config gpg.ssh.program "$(which agy-1pass)"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

### 4. Verify SSH Authentication, Self-Healing Cache, Commit Signing, and Push

1. **Test SSH authentication** (non-interactive; GitHub returns exit code `1` with `Hi <username>! You've successfully authenticated...` on success):
   ```bash
   agy-1pass ssh exec -o BatchMode=yes -T git@github.com
   ```
2. **Self-healing public-key cache**:
   - `ssh-pubkey-cache.json` has a soft **24h TTL** (override with `AGY_1PASS_SSH_CACHE_TTL`; set `"0"` to disable). On a warm cache, happy-path `ssh exec` / `scp` / `sftp` makes **0** discovery calls.
   - If `agy-1pass ssh exec`, `scp`, or `sftp` fails with `Permission denied (publickey)` or `Too many authentication failures`, it automatically refreshes `ssh-pubkey-cache.json` once from 1Password and retries **once** if the offered key set actually changed.
   - `agy-1pass -Y sign -f <pubkey>` (and `agy-1pass ssh sign -Y sign -f <pubkey>`) automatically pre-refreshes the cache on cache miss or staleness before invoking `ssh-keygen`, so newly added or renamed signing keys work on the first commit.
   - Users can still run `agy-1pass ssh refresh` anytime for an immediate manual refresh.
3. **Verify remote uses SSH** (e.g., `git@github.com:<owner>/<repo>.git`, not `https://...`) before pushing over `core.sshCommand`.
4. **Verify signing** after committing:
   ```bash
   git log -1 --show-signature
   ```
   *(Non-signing `-Y verify`, `-Y find-principals`, and `-Y check-novalidate` calls pass straight to native `ssh-keygen` with 0 1Password API calls.)*

### 5. WSL Usage (Windows Subsystem for Linux)

On Windows + WSL, **reusing the Windows `agy-1pass.exe` binary from WSL** is strongly recommended over installing a separate Linux binary: it shares your single Windows Credential Manager keyring, single `policy.json`, single `ssh-pubkey-cache.json`, and seamless `desktop` mode fallback.

#### Universal WSL `SSH_AUTH_SOCK` Bridge (`agy-1pass-wsl` + `agy-1pass ssh agent-stdio`)

Default to bare **`agy-1pass-wsl -- <cmd>`** for **any** unmodified Linux SSH tool inside WSL (`ssh`, `scp`, `sftp`, `rsync`, `ansible-playbook`, `sshfs`, `terraform`, `docker -H ssh://`, `git`) — including native Linux `ControlMaster` multiplexing — over Windows `ssh.exe` workarounds:

1. **Check whether `agy-1pass-wsl` is already installed on WSL `PATH`:**
   ```bash
   command -v agy-1pass-wsl
   ```
2. **If missing, install it once as executable `+x` at `~/.local/bin/agy-1pass-wsl`** (no `python3` prefix needed once installed):
   ```bash
   # From a local checkout (or use scripts/agy-1pass-wsl from a GitHub Release archive):
   install -Dm755 /mnt/e/dev/agy-1pass/scripts/agy-1pass-wsl ~/.local/bin/agy-1pass-wsl
   ```
3. **Run any Linux SSH tool natively with an ephemeral `0700`/`0600` Linux `AF_UNIX` `SSH_AUTH_SOCK`:**
   - `agy-1pass-wsl` spawns `agy-1pass.exe ssh agent-stdio [--host <host>]` per connection (serving the lazy `service-account` agent or proxying Windows `\\.\pipe\openssh-ssh-agent` in `desktop` mode), strips `OP_SERVICE_ACCOUNT_TOKEN` / `OP_CONNECT_*` / `OP_SESSION_*`, executes `<cmd> [args...]` directly (no shell wrapper, no `socat`/`npiperelay.exe`, no persistent daemon), and cleans up on exit:
   ```bash
   agy-1pass-wsl -- ansible-playbook site.yml
   agy-1pass-wsl --host github.com -- ssh -o BatchMode=yes -T git@github.com
   agy-1pass-wsl -- rsync -avz ./dist/ ubuntu:/srv/app/
   ```
   - **Invoking from Windows via non-interactive `wsl.exe`** (e.g., inside `run_with_secrets`): non-interactive `wsl.exe` does not source `~/.profile`, so `~/.local/bin` may not be on its default `PATH`. Use `wsl.exe -e bash -lc "agy-1pass-wsl -- ..."` or call `/home/<user>/.local/bin/agy-1pass-wsl` directly.

#### Direct WSL Git Config (`core.sshCommand` + `gpg.ssh.program`)

Windows `agy-1pass.exe -Y` also automatically translates WSL POSIX paths (`/tmp/...`, `/home/...`, `/mnt/<drive>/...`) for `-f`, `-s`, and payload files (and prefers `op-ssh-sign-wsl.exe` in `desktop` mode) so Git commit signing and push work directly from WSL without any wrapper:

```bash
git config core.sshCommand "/mnt/c/Users/<you>/go/bin/agy-1pass.exe ssh exec"
git config gpg.format ssh
git config gpg.ssh.program "/mnt/c/Users/<you>/go/bin/agy-1pass.exe"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

### 6. Per-Host Key Scoping (`set-ssh-host` & `~/.ssh/config`)

When multiple SSH keys exist across allowlisted vaults, scope a specific key per host in out-of-workspace `policy.json` to avoid `Too many authentication failures` (matches by item title case-insensitively, exact item ID, or SHA-256 fingerprint):

```bash
# Bind a host to a specific 1Password SSH key (omit --workspace for global)
agy-1pass policy --workspace /path/to/repo set-ssh-host github.com "GitHub"
agy-1pass policy set-ssh-host ubuntu "Homelab Key"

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

### 7. Common Troubleshooting

- **`Permission denied (publickey)` on `git push` while commit signing works**: GitHub requires registering the public key separately as both an **Authentication Key** (for push/fetch) and a **Signing Key** (for Verified commits).
- **`Too many authentication failures`**: Pin the host to a single key via `agy-1pass policy [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>` or `~/.ssh/config` `IdentitiesOnly yes`.
- **`gpg.ssh.allowedSignersFile needs to be configured` on `git log --show-signature`**: Add `<email> <ssh-public-key>` to `~/.ssh/allowed_signers` and set `git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers`.
- **Host key verification failed**: Have the user verify the host fingerprint out of band and add it to `~/.ssh/known_hosts`.
- **Passphrase-protected SSH keys in Service Account mode**: Headless Service Account mode cannot prompt for a key passphrase; use an unencrypted 1Password SSH Key item or switch to `agy-1pass policy set-auth-mode desktop`.
