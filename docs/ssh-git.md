# Git SSH Push & Commit Signing (`agy-1pass`)

`agy-1pass` lets you push to Git remotes over SSH and create SSH-signed commits using `SSH Key` items stored in 1Password — working seamlessly both at your desk (`desktop` mode) and over unattended remote/headless sessions (`service-account` mode) with **zero private keys written to disk**.

## How It Works

1. **Non-secret public-key cache (`ssh-pubkey-cache.json`)**:
   - Stored alongside `policy.json` (`0600`, UTF-8 without BOM, ignored by `.gitignore`) — never inside a Git repository.
   - `agy-1pass ssh refresh` queries allowlisted vaults (respecting `--workspace`), fetches `SSH Key` items in one batch call per vault, and records **only public metadata**: `publicKey`, SHA-256 `fingerprint`, `vaultId`, `vaultTitle`, `itemId`, `itemTitle`, `opRef`, and `updatedAt`.
   - Uses the locale-independent `private_key` field ID (`op://<vaultId>/<itemId>/private_key?ssh-format=openssh`) so non-English 1Password locales work reliably.
2. **Ephemeral per-invocation lazy SSH agent (no persistent daemon)**:
   - Each `git push` (`agy-1pass git-ssh`) or signed `git commit` (`agy-1pass -Y sign` / `agy-1pass git-sign -Y sign`) starts a short-lived, strictly read-only SSH agent (`Add`, `Remove`, `RemoveAll`, `Lock`, `Unlock`, `Extension` all return read-only errors) and tears it down immediately when Git exits:
     - **Windows**: Named Pipe (`\\.\pipe\agy-1pass-ssh-<rand>`) protected with an SDDL DACL granting access **only to the current user's SID**.
     - **macOS / Linux**: Temporary directory (`0700`) containing `agent.sock` (`0600`), removed cleanly on exit.
   - **Zero API calls on `List` & `-Y verify`**: `List` serves cached public keys filtered by the effective policy (auto-refreshing once only if the cache is missing/empty); non-signing `-Y verify`, `-Y find-principals`, and `-Y check-novalidate` forward straight to native `ssh-keygen` without starting an agent or contacting 1Password.
   - **1 lazy API call on `Sign` / `SignWithFlags`**: Resolves **only the single requested private key** from 1Password, verifies the derived public key matches the requested public key byte-for-byte (failing closed if rotated/swapped), signs in memory (Ed25519, RSA SHA-256, RSA SHA-512), and immediately wipes PEM bytes from memory.
   - **Stale-cache self-healing**: If a cached `opRef` fails to resolve (e.g., an item changed or an older cache entry went stale), the agent automatically refreshes the cache once and retries if the resolved `opRef` changed.
   - **Child env isolation**: `OP_SERVICE_ACCOUNT_TOKEN` is stripped from child `ssh` and `ssh-keygen` environments.

## Seamless `authMode` Switching

You only need to configure Git once — `agy-1pass` inspects your active authentication backend automatically:

| Effective Auth Backend | `agy-1pass git-ssh` Behavior | `agy-1pass -Y ...` / `git-sign` Behavior |
| :--- | :--- | :--- |
| **`desktop`** | Forwards directly to native `ssh` without overriding `IdentityAgent` (preserving 1Password Desktop's SSH Agent + Windows Hello / Touch ID). | Delegates directly to `op-ssh-sign` (`OP_SSH_SIGN_PATH` → `PATH` → standard 1Password install path). |
| **`service-account`** | Starts the ephemeral lazy SSH agent, passes `-o IdentityAgent=<pipe-or-sock>` and `SSH_AUTH_SOCK`, and tears down on exit. | Starts the ephemeral lazy SSH agent for `-Y sign`; forwards `-Y verify` / `-Y find-principals` / `-Y check-novalidate` straight to native `ssh-keygen` (0 API calls). |

Switch modes anytime without touching `.git/config` or deleting your stored Service Account token:

```bash
agy-1pass policy set-auth-mode desktop           # interactive Windows Hello / Touch ID at your desk
agy-1pass policy set-auth-mode auto              # prefer Service Account when configured (default)
agy-1pass policy set-auth-mode service-account   # strictly headless Service Account
```

## Step-by-Step Setup

1. **Allowlist the vault containing your `SSH Key` item** (use `--workspace <dir>` for per-repo isolation, or omit for global):
   ```bash
   agy-1pass policy --workspace /path/to/repo allow-vault "Agent-Dev"
   ```
   *(If using Service Account mode, make sure your Service Account was granted access to that vault when created.)*

2. **Discover and inspect your cached public keys**:
   ```bash
   agy-1pass ssh --workspace /path/to/repo refresh
   agy-1pass ssh --workspace /path/to/repo list
   ```
   Copy the `ssh-ed25519 AAAA...` (or `ssh-rsa AAAA...`) public key line for the key you want to use.

3. **Register the public key on GitHub (or your Git host)**:
   - Add it under **Settings > SSH and GPG keys > New SSH key** as an **Authentication Key** (required for `git push` / `git fetch`).
   - Add the same public key a second time as a **Signing Key** (required for GitHub's **Verified** commit badge).

4. **Configure Git** (run inside a repository for repo-local config, or add `--global` if desired):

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

5. **Verify SSH auth, signed commit, and push**:
   ```bash
   # Test GitHub SSH auth (non-interactive; exit 1 with "Hi <user>! You've successfully authenticated" = success)
   agy-1pass git-ssh -o BatchMode=yes -T git@github.com

   # Create a signed commit and verify signature locally
   git commit -m "Test signed commit"
   git log -1 --show-signature

   # Push over SSH (ensure origin uses git@github.com:<owner>/<repo>.git)
   git push
   ```

## Multi-Key Setup (`~/.ssh/config`)

When multiple SSH keys exist across your allowlisted vaults, save each key's **public** key to `~/.ssh/<name>.pub` and select it per host in `~/.ssh/config`:

```sshconfig
Host github.com
  User git
  IdentityFile ~/.ssh/agent-dev-github.pub
  IdentitiesOnly yes
```

OpenSSH matches the `.pub` file against the key advertised by `agy-1pass`'s ephemeral agent and requests a signature for only that exact key.

## Troubleshooting

- **`Permission denied (publickey)` on `git push` even though commit signing works**: GitHub treats **Authentication Keys** and **Signing Keys** separately. Confirm the public key is added as an **Authentication Key** in GitHub Settings, and check your remote uses SSH (`git@github.com:owner/repo.git`) rather than HTTPS.
- **Unverified badge on GitHub**: Confirm the public key is also added as a **Signing Key** on GitHub and your Git `user.email` matches an email verified on your GitHub account.
- **Local `git log --show-signature` says `gpg.ssh.allowedSignersFile needs to be configured`**: Create a local allowed-signers file containing `<your-email> <ssh-public-key>` (e.g., `~/.ssh/allowed_signers`) and point Git at it:
  ```bash
  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  ```
- **Host key verification failed (`known_hosts`)**: Verify the remote host's SSH fingerprint out of band and add it to `~/.ssh/known_hosts` (never disable `StrictHostKeyChecking`).
- **`no 1Password vaults are allowlisted in policy.json`**: Allowlist the vault containing your SSH key via `agy-1pass policy --workspace <dir> allow-vault "<vault>"` (or omit `--workspace` for global), then run `agy-1pass ssh refresh`.
- **Passphrase-protected SSH keys in Service Account mode**: Headless Service Account mode cannot prompt interactively for a key passphrase; use an unencrypted 1Password SSH Key item (1Password already encrypts it at rest in your vault) or switch to `desktop` mode.
- **Rotated or newly added SSH keys**: Run `agy-1pass ssh refresh` (or let `Sign` auto-refresh on cache miss).
