# SSH Servers, SCP/SFTP & Git Commit Signing (`agy-1pass`)

`agy-1pass` lets you connect to remote servers (`ssh exec`), transfer files (`scp`, `sftp`), wrap SSH-based tools (`ssh run` for `rsync`, `ansible`, etc.), push to Git remotes over SSH, and create SSH-signed commits using `SSH Key` items stored in 1Password — working seamlessly on Windows, macOS, Linux, and WSL both at your desk (`desktop` mode) and over unattended remote/headless sessions (`service-account` mode) with **zero private keys written to disk**.

## How It Works

1. **Self-healing non-secret public-key cache (`ssh-pubkey-cache.json`)**:
   - Stored alongside `policy.json` (`0600`, UTF-8 without BOM, ignored by `.gitignore`) — never inside a Git repository.
   - `agy-1pass ssh refresh` queries allowlisted vaults (respecting `--workspace`), fetches `SSH Key` items in one batch call per vault, and records **only public metadata**: `publicKey`, SHA-256 `fingerprint`, `vaultId`, `vaultTitle`, `itemId`, `itemTitle`, `opRef`, and `updatedAt`.
   - Uses the locale-independent `private_key` field ID (`op://<vaultId>/<itemId>/private_key?ssh-format=openssh`) so non-English 1Password locales work reliably.
   - **Soft 24h TTL (`AGY_1PASS_SSH_CACHE_TTL`)**: Warm caches (`< 24h`) make **0** 1Password discovery calls on happy-path `ssh exec` / `scp` / `sftp` (override with a Go duration such as `12h`, or `"0"` to disable soft TTL). Cache age, stale status, and cached key titles are visible in both `agy-1pass ssh list` and the read-only `setup_status` MCP tool/card.
   - **Pre-flight `-Y sign` cache-miss refresh**: Before launching `ssh-keygen`, `agy-1pass -Y sign -f <pubkey>` (or `agy-1pass ssh sign -Y sign -f <pubkey>`) checks whether the signing key is present in a warm cache; on miss or staleness, it auto-refreshes once so newly added or renamed signing keys succeed on the very first commit.
   - **Sad-path auto-refresh & single retry (`ssh exec`, `scp`, `sftp`)**: If `ssh`, `scp`, or `sftp` fails with `Permission denied (publickey)` or `Too many authentication failures` (and the cache was not already refreshed during this run), `agy-1pass` refreshes the cache once from 1Password and retries **at most once** — and *only* if the refreshed key fingerprint set actually changed.
2. **Ephemeral per-invocation lazy SSH agent (no persistent daemon)**:
   - Each `agy-1pass ssh exec`, `agy-1pass scp`, `agy-1pass sftp`, `agy-1pass ssh run`, or signed `git commit` (`agy-1pass -Y sign` / `agy-1pass ssh sign -Y sign`) starts a short-lived, strictly read-only SSH agent (`Add`, `Remove`, `RemoveAll`, `Lock`, `Unlock`, `Extension` all return read-only errors) and tears it down immediately when the command exits:
     - **Windows**: Named Pipe (`\\.\pipe\agy-1pass-ssh-<rand>`) protected with an SDDL DACL granting access **only to the current user's SID**.
     - **macOS / Linux**: Temporary directory (`0700`) containing `agent.sock` (`0600`), removed cleanly on exit.
   - **Zero API calls on `List` & `-Y verify`**: `List` serves cached public keys filtered by the effective policy (and any `sshHostKeys` filter); non-signing `-Y verify`, `-Y find-principals`, and `-Y check-novalidate` forward straight to native `ssh-keygen` without starting an agent or contacting 1Password.
   - **1 lazy API call on `Sign` / `SignWithFlags`**: Resolves **only the single requested private key** from 1Password, verifies the derived public key matches the requested public key byte-for-byte (failing closed if rotated/swapped), signs in memory (Ed25519, RSA SHA-256, RSA SHA-512), and immediately wipes PEM bytes from memory. If a cached `opRef` fails to resolve, the agent auto-refreshes once and retries if `opRef` changed.
   - **Child env isolation**: `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_*`, and `OP_SESSION_*` are stripped from child `ssh`, `scp`, `sftp`, `ssh-keygen`, and `ssh run` environments.

## Seamless `authMode` Switching

You only need to configure SSH and Git once — `agy-1pass` inspects your active authentication backend automatically:

| Effective Auth Backend | `ssh exec` / `scp` / `sftp` / `ssh run` Behavior | `agy-1pass -Y ...` / `ssh sign` Behavior |
| :--- | :--- | :--- |
| **`desktop`** | Forwards directly to native `ssh`, `scp`, `sftp`, or `<cmd>` without overriding `IdentityAgent` / `SSH_AUTH_SOCK` (preserving 1Password Desktop's SSH Agent + Windows Hello / Touch ID). | Delegates directly to `op-ssh-sign` (or prefers `op-ssh-sign-wsl.exe` when WSL POSIX paths are detected on Windows). |
| **`service-account`** | Starts the ephemeral lazy SSH agent (honoring `sshHostKeys` if configured), passes `-o IdentityAgent=<pipe-or-sock>` (for `ssh`/`scp`/`sftp`) and `SSH_AUTH_SOCK`, auto-refreshes/retries once on key-set change, and tears down on exit. | Pre-refreshes cache if `-f <pubkey>` is missing/stale, starts the ephemeral lazy SSH agent for `-Y sign`; forwards `-Y verify` / `-Y find-principals` / `-Y check-novalidate` straight to native `ssh-keygen` (0 API calls). |

Switch modes anytime without touching `.git/config` or deleting your stored Service Account token:

```bash
agy-1pass policy set-auth-mode desktop           # interactive Windows Hello / Touch ID at your desk
agy-1pass policy set-auth-mode auto              # prefer Service Account when configured (default)
agy-1pass policy set-auth-mode service-account   # strictly headless Service Account
```

## Remote Servers, SCP, SFTP & Custom SSH Tools (`ssh run`)

Always prefer `agy-1pass` wrappers over bare `ssh`, `scp`, or `sftp` so authentication follows your active `authMode`:

```bash
# Run remote commands or start an interactive SSH session
agy-1pass ssh exec ubuntu "whoami && uptime"
agy-1pass ssh exec -o BatchMode=yes nas "uname -a"

# Copy files with SCP or use SFTP
agy-1pass scp ./file.txt ubuntu:/tmp/
agy-1pass scp -r ./build ubuntu:/srv/app/
agy-1pass sftp ubuntu

# Run rsync, ansible-playbook, or any tool that honors SSH_AUTH_SOCK (no shell wrapper)
agy-1pass ssh run --host ubuntu -- rsync -avz ./dist/ ubuntu:/srv/app/
agy-1pass ssh run --host prod.example.com -- ansible-playbook site.yml
```

## Step-by-Step Git Setup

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

5. **Verify SSH auth, signed commit, and push**:
   ```bash
   # Test GitHub SSH auth (non-interactive; exit 1 with "Hi <user>! You've successfully authenticated" = success)
   agy-1pass ssh exec -o BatchMode=yes -T git@github.com

   # Create a signed commit and verify signature locally
   git commit -m "Test signed commit"
   git log -1 --show-signature

   # Push over SSH (ensure origin uses git@github.com:<owner>/<repo>.git)
   git push
   ```

## Using from WSL (Windows Subsystem for Linux)

On Windows + WSL, **reusing the Windows `agy-1pass.exe` binary directly from WSL** is recommended over installing a separate Linux binary inside WSL: it shares your single Windows Credential Manager keyring (`service-account.enc`), single `policy.json`, single `ssh-pubkey-cache.json`, and seamless `desktop` mode fallback.

### Universal WSL `SSH_AUTH_SOCK` Bridge (`agy-1pass ssh agent-stdio` + `scripts/agy-1pass-wsl`)

`agy-1pass.exe ssh agent-stdio [--policy <path>] [--workspace <dir>] [--host <host>]` speaks the binary OpenSSH agent protocol directly over `stdin`/`stdout` (serving the lazy `service-account` agent with optional `--host` `sshHostKeys` scoping, or proxying Windows `\\.\pipe\openssh-ssh-agent` in `desktop` mode).

`scripts/agy-1pass-wsl` is a tiny, zero-dependency Python 3 stdlib wrapper that exposes `agy-1pass.exe ssh agent-stdio` as an ephemeral `0700`/`0600` Linux `AF_UNIX` `SSH_AUTH_SOCK` for the lifetime of a single command — so **any** unmodified Linux SSH client (`ssh`, `scp`, `sftp`, `rsync`, `ansible-playbook`, `sshfs`, `terraform`, `docker -H ssh://`, `git`) works natively inside WSL, including native Linux `ControlMaster` multiplexing, with zero `socat`, zero `npiperelay.exe`, and zero persistent daemon.

Install it once inside WSL as an executable (no `python3` prefix needed):

```bash
# From a local checkout (or from scripts/agy-1pass-wsl inside a GitHub Release archive):
install -Dm755 /mnt/e/dev/agy-1pass/scripts/agy-1pass-wsl ~/.local/bin/agy-1pass-wsl
```

Then run bare `agy-1pass-wsl -- <cmd>` for any Linux SSH tool:

```bash
agy-1pass-wsl -- ansible-playbook site.yml
agy-1pass-wsl --host github.com -- ssh -o BatchMode=yes -T git@github.com
agy-1pass-wsl -- ssh-add -L
agy-1pass-wsl -- rsync -avz ./dist/ ubuntu:/srv/app/
```

*(When invoking from Windows via non-interactive `wsl.exe` — for example inside `run_with_secrets` — `~/.profile` is not sourced automatically, so use `wsl.exe -e bash -lc "agy-1pass-wsl -- ..."` or invoke `/home/<user>/.local/bin/agy-1pass-wsl` directly.)*

`scripts/agy-1pass-wsl` strips `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_*`, and `OP_SESSION_*` from child environments, executes `<command> [args...]` directly without a shell wrapper, and removes the temporary socket directory on exit.

### Direct WSL Git Config (`core.sshCommand` + `gpg.ssh.program`)

When WSL Git invokes `/mnt/c/.../agy-1pass.exe -Y ...`, `agy-1pass.exe` automatically detects POSIX paths (`/tmp/...`, `/home/...`, `/mnt/<drive>/...`) on `-f`, `-s`, and payload arguments, translates them cleanly for Windows `ssh-keygen.exe` (preferring `op-ssh-sign-wsl.exe` in `desktop` mode), and ensures the generated `.sig` signature is readable back in WSL:

```bash
git config core.sshCommand "/mnt/c/Users/<you>/go/bin/agy-1pass.exe ssh exec"
git config gpg.format ssh
git config gpg.ssh.program "/mnt/c/Users/<you>/go/bin/agy-1pass.exe"
git config user.signingkey "key::ssh-ed25519 AAAA..."
git config commit.gpgsign true
```

## Multi-Key & Host-to-Key Scoping (`sshHostKeys` & `~/.ssh/config`)

When multiple SSH keys exist across allowlisted vaults, you can pin a specific key per SSH host directly in your out-of-workspace `policy.json` using **`sshHostKeys`** — preventing `agy-1pass ssh exec`, `scp`, `sftp`, and `ssh run --host <h>` from offering unrelated keys (and avoiding `Too many authentication failures`):

```bash
# Map a host to a specific 1Password SSH key (by ItemTitle, ItemID, or SHA-256 fingerprint)
agy-1pass policy --workspace /path/to/repo set-ssh-host github.com "GitHub"
agy-1pass policy set-ssh-host ubuntu "Homelab Key"

# Strict single-level wildcard domains are also supported (never * or *.com)
agy-1pass policy set-ssh-host "*.corp.example.com" "Work SSH Key"

# Remove a host-to-key mapping
agy-1pass policy --workspace /path/to/repo unset-ssh-host github.com
```

- Exact host matches take precedence over strict single-level `*.domain` matches, and a workspace `sshHostKeys` entry overrides a global entry for the same host.
- You can also (or alternatively) save each key's **public** key to `~/.ssh/<name>.pub` and select it per host in `~/.ssh/config`:

```sshconfig
Host github.com
  User git
  IdentityFile ~/.ssh/agent-dev-github.pub
  IdentitiesOnly yes
```

OpenSSH matches the `.pub` file against the key advertised by `agy-1pass`'s ephemeral agent and requests a signature for only that exact key.

## Troubleshooting

- **`Permission denied (publickey)` on `git push` even though commit signing works**: GitHub treats **Authentication Keys** and **Signing Keys** separately. Confirm the public key is added as an **Authentication Key** in GitHub Settings, and check your remote uses SSH (`git@github.com:owner/repo.git`) rather than HTTPS.
- **`Too many authentication failures`**: Pin the host to a single key via `agy-1pass policy [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>` or `~/.ssh/config` `IdentitiesOnly yes`.
- **Unverified badge on GitHub**: Confirm the public key is also added as a **Signing Key** on GitHub and your Git `user.email` matches an email verified on your GitHub account.
- **Local `git log --show-signature` says `gpg.ssh.allowedSignersFile needs to be configured`**: Create a local allowed-signers file containing `<your-email> <ssh-public-key>` (e.g., `~/.ssh/allowed_signers`) and point Git at it:
  ```bash
  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  ```
- **Host key verification failed (`known_hosts`)**: Verify the remote host's SSH fingerprint out of band and add it to `~/.ssh/known_hosts` (never disable `StrictHostKeyChecking`).
- **`no 1Password vaults are allowlisted in policy.json`**: Allowlist the vault containing your SSH key via `agy-1pass policy --workspace <dir> allow-vault "<vault>"` (or omit `--workspace` for global), then run `agy-1pass ssh refresh`.
- **Passphrase-protected SSH keys in Service Account mode**: Headless Service Account mode cannot prompt interactively for a key passphrase; use an unencrypted 1Password SSH Key item (1Password already encrypts it at rest in your vault) or switch to `desktop` mode.
- **Rotated or newly added SSH keys**: `agy-1pass ssh exec`, `scp`, `sftp`, and `-Y sign` self-heal automatically on cache miss/auth failure; run `agy-1pass ssh refresh` anytime for an immediate manual refresh.
