---
name: 1password-ssh-git
description: >-
  Set up, use, and troubleshoot 1Password SSH keys for Git push (agy-1pass
  git-ssh) and SSH commit signing (agy-1pass -Y / git-sign), refresh or list
  cached non-secret SSH public keys, and switch cleanly between desktop and
  service-account Git auth modes. Use when the user asks to configure Git SSH
  push, SSH commit signing, 1Password SSH keys, or headless Git authentication.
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

### 3. Verify SSH authentication, commit signing, and push

1. **Test SSH authentication** (non-interactive; GitHub returns exit code `1` with `Hi <username>! You've successfully authenticated...` on success):
   ```bash
   agy-1pass git-ssh -o BatchMode=yes -T git@github.com
   ```
2. **Verify remote uses SSH** (e.g., `git@github.com:<owner>/<repo>.git`, not `https://...`) before pushing over `core.sshCommand`.
3. **Verify signing** after committing:
   ```bash
   git log -1 --show-signature
   ```
   *(Non-signing `-Y verify`, `-Y find-principals`, and `-Y check-novalidate` calls pass straight to native `ssh-keygen` with 0 1Password API calls.)*

### 4. Multi-key selection (`~/.ssh/config`)

If multiple SSH keys exist across allowlisted vaults, save each key's public key to `~/.ssh/<name>.pub` and add a host block in `~/.ssh/config`:

```sshconfig
Host github.com
  User git
  IdentityFile ~/.ssh/agent-dev-github.pub
  IdentitiesOnly yes
```

### 5. Common Troubleshooting

- **`Permission denied (publickey)` on `git push` while commit signing works**: GitHub requires registering the public key separately as both an **Authentication Key** (for push/fetch) and a **Signing Key** (for Verified commits).
- **`gpg.ssh.allowedSignersFile needs to be configured` on `git log --show-signature`**: Add `<email> <ssh-public-key>` to `~/.ssh/allowed_signers` and set `git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers`.
- **Host key verification failed**: Have the user verify the host fingerprint out of band and add it to `~/.ssh/known_hosts`.
- **Passphrase-protected SSH keys in Service Account mode**: Headless Service Account mode cannot prompt for a key passphrase; use an unencrypted 1Password SSH Key item or switch to `agy-1pass policy set-auth-mode desktop`.
- **Key rotated or newly added**: Run `agy-1pass ssh refresh` (note `Sign` also self-heals stale cached `opRef`s automatically once per invocation).
