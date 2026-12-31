<p align="center">
  <img src="assets/zenthracore-mark-dark-512.png" alt="ZenthraCore" width="128">
</p>

<p align="center">
  <a href="https://github.com/zenthracore/opencode-ssh-manager-plugin/releases"><img src="https://img.shields.io/github/v/release/zenthracore/opencode-ssh-manager-plugin" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/zenthracore/opencode-ssh-manager-plugin" alt="License"></a>
  <a href="https://opencode.ai/docs/plugins/"><img src="https://img.shields.io/badge/OpenCode%20Desktop-2.6.4%2B-blue" alt="OpenCode Desktop 2.6.4+"></a>
</p>

# OpenCode SSH Manager

A native SSH host manager for **OpenCode Desktop 2.6.4+**, built as a Psychoscript plugin for the OpenCode Rune plugin API (contract `1.22`). It brings the classic SSH Manager sidebar to OpenCode: save hosts and groups, connect with a click, keep credentials in the OS keychain or a master-password vault, and run the interactive shell in OpenCode's own terminal dock.

The plugin has no build step and no native dependencies. Hosts and settings live in OpenCode's plugin store inside an encrypted vault; passwords stay in the system keychain by default, or can be moved into the vault behind a master password. The SSH session is a normal `ssh` process attached to an OpenCode terminal.

## Features

### Host management

- **Sidebar panel** with search by name, address, username, or group.
- **Groups** with host counts, built-in presets (Work, Personal, Study, Other), and any custom group name. Named groups are sorted alphabetically; ungrouped hosts come last.
- **Auto-promotion**: connected and connecting hosts move to the top of their group.
- **Collapsible icon rail** (52 px) showing the hosts that currently have a session and their status dots.
- **Icons**: 14 generic icons plus 12 OS / distribution logos (Ubuntu, Debian, Alpine, Arch, Fedora, CentOS, RHEL, Amazon Linux, SUSE, Gentoo, NixOS, Rocky).
- **Colors**: 13 preset colors or no color.
- **Status styling**: every connected host keeps a green dot and frame; the selected connected host is filled green.
- **Full host form**: name, icon, color, group, host/IP, port, username, authentication mode, and credentials.
- **Authentication modes**:
  - **Password** — stored in the OS keychain (Keychain vault mode) or inside the encrypted vault (master-password mode);
  - **Key file** — path to a private key, with a file picker and an optional passphrase stored in the same place;
  - **SSH agent** — no stored secret.
- **Host validation** prevents malformed addresses and unsafe values (such as options starting with `-`) for manual saves and imported records alike. `ssh` is also invoked with `--` before the destination.
- **Last connection time** is recorded for each host when a session becomes connected.
- **Editing** keeps a saved secret when authentication and password field are left unchanged. Changing authentication or entering a new secret updates/removes the stored secret accordingly. Editing a connected host's address, port, user, authentication or key path closes its live session so it reconnects with the new identity.
- **Delete host** asks for confirmation, removes its stored secret regardless of record flags (and keeps the host if the secret store refuses deletion), closes its session and removes the host from the store.

### Connections and terminal

- One session per host; connect, reconnect, and disconnect from the host row or the connection card.
- Sessions are scoped to the routed OpenCode session: switching to another session closes all open SSH connections and aborts in-flight connects.
- Interactive SSH runs in **OpenCode's terminal dock**, which is where the live PTY renders. On connect the themed terminal is created, selected, and focused; the connection card has a **Show terminal** button to jump back to it.
- The dock tab keeps the **host name** as its title. A small bash wrapper re-asserts the title with an OSC sequence because remote shells overwrite it with their own `user@host` prompt title.
- **Local terminal** button in the panel header and a palette command bound to `Mod+L` (`⌘L` on macOS) open a local terminal via `Terminal.New`.
- `/ssh` slash command opens the SSH Manager panel; the panel is also available from the **+** menu.
- **Key file permissions** are repaired automatically before connecting: the path must point to a regular private-key file owned by the user (its first line must be a `-----BEGIN … PRIVATE KEY-----` header), and if the original key has group/other permission bits the plugin runs `chmod 600` on that same file and re-checks it; it never copies the key. Keys that are missing, not owned by the user, not private-key files, or cannot be restricted stop the connection with a clear localized error without changing unrelated files.
- **Host-key handling**: every connection uses `StrictHostKeyChecking=accept-new`, so a new host key is recorded automatically on first connect without a `yes` prompt. A changed key is still refused and requires explicit confirmation in the plugin. Key-file authentication also uses `PreferredAuthentications=publickey`, so a remote server cannot solicit the saved key passphrase as a server password prompt; a legacy key-auth record without a usable key path is normalized to agent auth instead of an unrestricted secret-backed login.
- **Post-quantum SSH**: optional key-exchange and host-key policies (`Auto`, `Prefer`, `Require`) derived from the local OpenSSH client's `ssh -Q` capabilities. See [Post-quantum SSH](#post-quantum-ssh).
- Further security details are described under [Vault and master password](#vault-and-master-password), [How credentials work](#how-credentials-work) and [How host keys and `known_hosts` are handled](#how-host-keys-and-known_hosts-are-handled).

### Connection card

The right pane shows the selected session:

- Host name, address, status dot and status label.
- Actions: **Show terminal**, **Reconnect** / **Disconnect**, **Edit**, **Copy SSH command** (shell-appropriate quoting: POSIX single-quoting or Windows double-quoting), and **Replace key & reconnect** when a host-key change was detected.
- **Connection details**: host, port, username, address, authentication mode, group, key path (for key auth), whether a saved password exists (Keychain or vault, depending on the vault mode), and last connection time. Copy buttons are available next to copyable values.
- **Session** section: connected time, live duration, terminal ID, exit code, and the last connection error.
- **Connection log** with **Copy log** and **Refresh** buttons, plus the parsed failure reason (for example `Connection refused` or `Host key verification failed`) so it is clear why a connection did not succeed.
- **Security** section: the session's KEX and host-key policies, whether OpenSSH reported a non-post-quantum KEX warning, the identity key type/fingerprint (key auth, read with `ssh-keygen -l -f`), and the matching `known_hosts` entry for the host (read with `ssh-keygen -F <spec> -l`, tagged `PQ` for ML-DSA keys).

### Host-key protection

If a known server's host key changes — including when the server is reinstalled or a hostname/IP now points to another machine — SSH refuses the connection with `REMOTE HOST IDENTIFICATION HAS CHANGED`. The plugin:

1. Detects the warning in the captured SSH log and stops the failed session.
2. Shows a confirmation dialog in the style of Termius with the new fingerprint, the previous fingerprint when it can be read from `known_hosts`, and the offending `known_hosts` file and line.
3. Only after explicit confirmation runs `ssh-keygen -f <known_hosts> -R <host>` (using `[host]:port` for non-22 ports, or `ssh-keygen -R <host>` if the file is unknown). OpenSSH may keep a `.old` backup of the edited file.
4. Reconnects with `StrictHostKeyChecking=accept-new`, so the new key is accepted and recorded automatically.

Cancelling the dialog leaves `known_hosts` untouched; the card keeps a **Replace key & reconnect** button so the replacement can be confirmed later. Nothing is removed silently.

### Settings

The Settings dialog is a wide `x-large` dialog whose content is split into four tabs — **Vault & Encryption**, **Post-Quantum SSH**, **Backup & Restore** and **Danger Zone** — with a fixed header and footer so the Close button stays in place. Each tab holds native settings cards with aligned rows: titles and explanations on the left, controls (status pill, switch, select, action buttons) on the right. The tab body scrolls when its content exceeds the available height.

- **Vault & Encryption**: a settings card showing the vault mode/status with a state pill and the actions for that state (enable, change, or disable the master password; **Lock now** in master-password mode; **Unlock** and **Reset vault** when locked; **Retry** and **Reset vault** on error). In unlocked master-password mode it also has an **Auto-unlock on this device** switch with an explanatory line. While the vault is locked, in error, or busy, data actions and policy changes are disabled.
- **Post-Quantum SSH**: key-exchange and host-key policy selectors (Auto / Prefer / Require), each explaining the selected policy, plus an info card with the locally detected OpenSSH support. See [Post-quantum SSH](#post-quantum-ssh).
- **Export Hosts** writes `ssh-hosts-YYYY-MM-DD.json` with `{ version: 1, exportedAt, hosts }` as **plaintext**. Saved passwords are **never** included, even while the encrypted-export option below is switched on.
- **Include saved passwords** is a switch in the same card that applies **only to Export Encrypted** and is **off by default**. When switched on, its row shows a risk warning and **Export Encrypted** first asks for an explicit destructive confirmation; only after confirmation does it ask for the export password. Confirmed exports include saved SSH passwords and key passphrases for password/key hosts (never SSH-agent hosts) inside the encrypted payload. The switch resets to off after a successful export, so each backup that contains saved passwords must be opted into explicitly.
- **Export Encrypted** asks for an export password (at least 8 characters, entered twice) and writes `ssh-hosts-YYYY-MM-DD.encrypted.json` with a version 3 `sshm-export` envelope: the same `{ version: 1, exportedAt, hosts }` payload encrypted with AES-256-GCM under a PBKDF2-HMAC-SHA256 key (600,000 iterations, random salt; see [Data compatibility](#data-compatibility)). With **Include saved passwords** off (the default) the payload has no secrets and the envelope records `secretsIncluded: false`. With it on, the authenticated payload also carries `secrets: { [hostId]: value }` and the envelope records `secretsIncluded: true`; the flag is bound into the header authentication, so tampering with it fails decryption. Both export actions — and the switch — are unavailable while the vault is locked or in error.
- **Import Hosts** reads a plaintext or encrypted export, a bare array of hosts, or the legacy `{ hosts: [...] }` shape. Encrypted files are detected by their `format: "sshm-export"` header; the plugin prompts for the export password only for those files and rejects a wrong password or corrupted/unsupported file without changing anything. A plaintext import never asks for a password. Old records with `hasPassword` and without `icon`/`color`/`group` are normalized, while invalid host/username/key-path records are skipped. Saved passwords are restored **only** from a version 3 encrypted file whose authenticated header says `secretsIncluded: true`; plaintext files, legacy version 2 exports, and `secretsIncluded: false` files never restore a secret or trust an injected `secrets` map, and host records never become secret-backed from their own flags. Restored secrets are written into the current vault mode (system Keychain under `host-<id>`, or inside the encrypted vault payload in master-password mode), only for matching host ids and never for SSH-agent hosts; a duplicate id in one file is not given the same saved password twice, and a colliding record with a different target gets a fresh local id with its own secret key. A record with an existing id keeps its id only when the connection identity is unchanged: its existing saved password is preserved unless the encrypted backup carries one for that host, in which case the backup value replaces it. Malformed saved-password entries abort the import before anything is written. If writing a host entry or any secret fails, everything written by that import — hosts and newly written or overwritten secrets — is rolled back. The success toast reports how many hosts and saved passwords were restored. Import files are limited to 8 MB / 5000 records and saved passwords to the Keychain's 2560-byte limit; the read itself is byte-bounded before parsing, with the pre-read size probe used only as an early check. Import is unavailable while the vault is locked or in error.
- **Backup & Restore** is one settings card with rows for **Plaintext JSON**, **Encrypted JSON**, **Include saved passwords** (a switch, not an export format), **Import hosts** and **Termial backup**. **Danger Zone** is a separate tab holding **Delete all hosts**. While a backup action is running its controls are disabled and the action button shows a spinner.
- **Import from Termial** reads Termial backups (`.termial` or JSON), both plain JSON and encrypted backups (PBKDF2-HMAC-SHA256 with 100,000 iterations + AES-256-GCM). It asks for a backup password before opening every file; plain JSON backups ignore that password, while encrypted backups decrypt with it. It accepts common Termial shapes (`connections`, `hosts`, nested `data`, arrays) and maps `address`/`ip`/`host`, `user`/`username`, `keyPath`/`privateKeyPath`, `sshPort`/`port`, and tags/groups. Imported passwords are stored only for password-authenticated hosts, are bounded to the same 2560-byte secret limit as JSON import, and are committed atomically with the host list through the same vault import commit (one encrypted vault write in master-password mode, snapshot/rollback in Keychain mode). Backups with an id colliding with a local host (or within the backup) get fresh local ids, so an import never overwrites an existing host or secret entry. Unavailable while the vault is locked or in error.
- **Delete All** asks for confirmation, closes every live session, removes connection logs and stored secrets, and clears the host records. Its controls stay disabled while it runs, and a failed host-store write restores deleted secrets instead of reporting success. If a stored secret cannot be deleted, that host is kept so the deletion can be retried. Unavailable while the vault is locked or in error.

### Vault and master password

Hosts and settings are always stored in an encrypted vault inside the `hosts` store value. A single random AES-256-GCM data-encryption key (DEK) encrypts the payload; the store holds only a JSON envelope with the ciphertext, IV, authentication tag, and the wrapped or referenced DEK. Host addresses, names, and passwords exist only inside the encrypted payload. A fresh profile writes nothing until the first change.

Two unlock modes are available:

- **Keychain key (default, always on)** — the 32-byte DEK is stored in OpenCode's `Secrets` service under `sshm-vault-dek`. Saved host passwords and key passphrases stay in `Secrets` under `host-<id>`, exactly like earlier plugin versions. Existing plaintext host data is migrated automatically on first load: a new key is created, the host list is encrypted, decrypted again for verification, and only then written back; any failure leaves the plaintext store untouched and opens the vault error screen.
- **Master password (opt-in in Settings)** — you choose a master password of at least 8 characters and repeat it. The vault key is wrapped with a key derived from the master password using PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt) and committed with a fresh random DEK. Saved host passwords and key passphrases are moved out of the system keychain into the encrypted vault payload; the old keychain vault key is deleted last. The master password itself is never stored anywhere.

In master-password mode the vault starts **locked** on every OpenCode launch unless you explicitly turn on **Auto-unlock on this device** (see below). Enter the password on the unlock screen, or press **Lock now** to lock manually. Locking clears the in-memory DEK, hosts, secrets, and settings, closes live SSH sessions, and blocks connecting, editing, copying the SSH command, exporting, importing, and deleting hosts until unlocked. **Lock now** is disabled while host-form, import, export, or delete-all work is in flight, and an encrypted export rechecks the vault epoch before saving so a lock cannot be followed by a secret-bearing file write. Wrong passwords show an error and leave the vault locked.

**Auto-unlock on this device (optional, master-password mode only).** Turn on the **Auto-unlock on this device** switch in Settings to store the vault's raw 32-byte DEK in OpenCode's `Secrets` service (the system Keychain) under `sshm-vault-device-dek`. The `hosts` store envelope stays wrapped by the master password, so the password is still required on any other device, after the store is copied elsewhere, and after the device key is removed. On the next launch the plugin reads that key and unlocks the vault silently when it matches the envelope; hosts then appear without a password prompt.

- If the device key is missing, unreadable, malformed, or does not match the current envelope, the vault falls back to the locked screen (never an error screen). A mismatched or malformed key is removed as stale. With a mismatched key, unlocking with the master password also cleans it up and leaves auto-unlock off.
- Turning **Auto-unlock on this device** off removes the device key immediately. **Lock now** always removes it before locking (even when auto-unlock was off), so a manual lock guarantees the next launch asks for the master password; if the key cannot be removed, the lock is refused and the vault stays unlocked with an error toast.
- Enabling the master password clears any stale device key; disabling the master password and **Reset vault** remove it; changing the master password rotates the remembered key to the new DEK, or removes it and turns auto-unlock off if that keychain write fails.
- Anyone who can read this device's Keychain (or use your OS session) can open the vault while the device key is present. Remembering is a convenience trade-off, not a second factor, and it does not change the password requirement elsewhere.

Changing the master password re-wraps a freshly generated DEK with a new salt and re-encrypts the payload. Disabling the master password writes a new Keychain-key vault, moves saved secrets back to the system keychain, and removes the password envelope. Every write is verified and rolled back on failure, including secret movement. Keychain rollback is ownership-based: each compare-and-restore runs under a per-entry lock and only restores or deletes the exact value that failed operation wrote, so an external `hosts` store change cannot make it skip undoing its own writes and a rollback cannot overwrite a concurrent device-key deletion.

The master password cannot be recovered. If you forget it, the only option is **Reset vault**, which permanently deletes all saved hosts and passwords and creates a new empty Keychain-key vault. The same destructive reset is offered when an envelope is corrupted or its Keychain key is missing; unreadable vault data is never silently overwritten. Reset also cannot list or remove orphaned `host-<id>` entries left in the system keychain by an unreadable store — remove those manually in Keychain Access if needed. If you remembered the device, reset still removes `sshm-vault-device-dek`.

### Post-quantum SSH

Settings → **Post-Quantum SSH** configures how `ssh` is invoked. OpenSSH has no single switch for post-quantum algorithms, so the plugin builds explicit options from the algorithms reported by the local client (`ssh -Q kex`, `ssh -Q key`); detection runs once on demand and is then cached. It is triggered when Settings opens, before connecting, or before copying the SSH command.

- **Key exchange** policy (`auto` / `prefer` / `require`, default **prefer**):
  - `auto` — no extra SSH option; the client's built-in default applies.
  - `prefer` — prepends locally supported post-quantum KEX algorithms with `-o KexAlgorithms=^<list>`, keeping classical algorithms as fallback. If the client supports none, no option is added.
  - `require` — passes only the supported post-quantum algorithms, `-o KexAlgorithms=<list>`, with no fallback. If the local client supports none, connecting fails closed with a clear localized error before any terminal opens.
- **Host key** policy (`auto` / `prefer` / `require`, default **auto**) does the same for `-o HostKeyAlgorithms=^<list>` / `-o HostKeyAlgorithms=<list>`.
- Candidate order follows the local client's support, restricted to known names: KEX `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`; host keys `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert`.
- Policy is stored inside the encrypted vault payload and saved through a verified vault write, not in `plugin.toml`.

When `require` is active and the server rejects the negotiation, the raw SSH log is mapped to a localized error ("Server does not support a post-quantum key exchange (policy: Require)" or "Server does not offer a post-quantum host key (policy: Require)") and shown once as a toast plus on the connection card. For any policy, if OpenSSH prints "connection is not using a post-quantum key exchange algorithm", the card's Security section shows the KEX warning. The same section shows the session's policies, the identity key type/fingerprint (`ssh-keygen -l -f`), and the effective `known_hosts` key for the host (`ssh-keygen -F <spec> -l`), marked `PQ` for ML-DSA keys.

Notes:

- The plugin never generates SSH keys. Create post-quantum identity keys with your own `ssh-keygen` and select the file in the host form.
- `Prefer` still depends on the server offering a post-quantum algorithm; it never forces a warning-free session.
- `StrictHostKeyChecking=accept-new` records whichever host key is negotiated on first connect. Changing the host-key policy later can cause OpenSSH to record an additional key type for the same host, which is normal `known_hosts` behavior.

### Language

The interface follows the language selected in OpenCode through the `I18n` service.

- Built-in catalogs: English (`en`) and Russian (`ru`) in `gui/locales/`.
- Missing keys and other OpenCode languages fall back to `locales/en.json`.
- Language changes redraw open views immediately. Labels registered at plugin load (panel launcher title, palette command titles) refresh when the plugin reloads; a full restart guarantees every surface uses the new language.
- To add a language, copy `gui/locales/en.json` to `gui/locales/<locale-id>.json` where `<locale-id>` is the OpenCode catalog id (such as `de`, `fr`, `es`, `zht`), translate the values, and keep placeholders such as `{{name}}` and `{{count}}` intact.

## Requirements

- **OpenCode Desktop 2.6.4+** with Psychoscript plugins (Rune, plugin contract `1.22`; the Settings tabs use `ui.tabs`, added in contract 1.22).
- **OpenSSH 7.6+** for `StrictHostKeyChecking=accept-new`. Post-quantum KEX and host-key policies take effect only for algorithms the local client reports through `ssh -Q`; older clients simply have no post-quantum candidates (and `Require` policies fail closed).
- POSIX userland: `/bin/bash`, `/bin/sh`, `/bin/rm`, and on `PATH` `ssh`, `ssh-keygen`, `tee`, `head`, `tail`, `cat`, `wc`, `sed`, `awk`, `find`, `rm`, `mkdir`, `chmod`, `stat`, `sleep`, `mktemp`, `stty`, `dd`, and `base64`. `dd` and `base64` read OS random bytes from `/dev/urandom` for the vault and encrypted exports.
- An OS keychain exposed through OpenCode's `Secrets` service (macOS Keychain, for example). It is required in all modes for the vault key (Keychain mode) or for enabling/disabling the master password; in master-password mode after unlocking, saved host secrets live inside the vault.
- Primary target is macOS, where the plugin is developed and tested (OpenCode Desktop 2.6.7, host contract 1.23; the plugin declares the minimum contract 1.22). On Windows-style workspace paths automatic secret injection and POSIX key permission repair are skipped because they rely on a POSIX shell; PowerShell is used for secure random bytes and reading chosen backup files, and you should expect to type passwords manually in the terminal.

## Installation

### From npm (published package)

Install the package globally with the OpenCode CLI:

```bash
opencode plugin add opencode-ssh-manager
```

Or add it to `plugins` in your global `~/.config/opencode/opencode.json(c)`:

```jsonc
{
  "plugins": ["opencode-ssh-manager"]
}
```

Then fully quit OpenCode (`⌘Q`) and reopen it. On first launch OpenCode asks whether to enable the plugin and lists its requested capabilities (approve all four as described below). OpenCode Desktop 2.6.4+ is required for the GUI part.

### From source (local plugin)

1. Clone or copy this folder somewhere stable, for example `~/plugins/opencode-ssh-manager`. The folder contains `package.json`, `gui/plugin.toml`, and the plugin sources.
2. Add the folder to `plugins` in `~/.config/opencode/opencode.json`:

   ```json
   {
     "plugins": [
       "/Users/you/plugins/opencode-ssh-manager"
     ]
   }
   ```

   `package.json` exports `./gui-experimental` → `./gui/plugin.toml`, so the package root is enough. If your OpenCode build does not pick it up, point `plugins` at the inner `gui` folder directly (`/Users/you/plugins/opencode-ssh-manager/gui`).

3. Fully quit OpenCode (`⌘Q`) and reopen it.
4. On first launch OpenCode asks whether to enable the plugin and lists its requested capabilities. Approve all four:

   | Capability | Why it is needed |
   | --- | --- |
   | `terminal` | Create the SSH terminal in the dock, reveal/focus it, and open a local terminal. |
   | `secrets` | Store and retrieve passwords and key passphrases in the OS keychain. |
   | `process` | Prepare private key permissions (`stat`/`chmod 600`), read the per-session SSH log, run `ssh-keygen` for fingerprints and `known_hosts` replacement, and read chosen import files outside the workspace (bounded local read, PowerShell on Windows). |
   | `workspace-write` | Save exported host JSON through the native save dialog. |

5. Open the sidebar → **+** → **SSH Manager**, or type `/ssh` in the composer.

Note: OpenCode remembers approval by file hash. Editing plugin files later may trigger the approval prompt again.

### Verify the installation

- **Settings → Extensions → Plugins** should list **SSH Manager** (with a Reload action).
- From a terminal, `opencode-desktop --plugin-index` shows plugin state and contributions.

## Usage

1. Press **Add host** in the sidebar (or the **+** button in an empty list).
2. Fill in the host form:
   - name, icon, optional color, group;
   - host/IP and port, username;
   - authentication: password, key file, or SSH agent;
   - for password/key auth, enter the password or key passphrase. It is stored in the keychain (or inside the encrypted vault in master-password mode); leaving the field empty on edit keeps an already saved secret.
3. Press **Connect** on the host row. The SSH terminal opens in the terminal dock and the panel shows the connection card.
4. When connected, use **Show terminal** to focus the shell. Return to the card to inspect connection details, copy the SSH command, view the log, or disconnect/reconnect.
5. Manage backup and migration from the gear button in the sidebar footer (**Settings**).

Copyable SSH command uses the host's port, key path, and authentication options but never includes a password. It is useful for pasting a connection into another terminal.

## How credentials work

- Host records, settings and the post-quantum policy are read from the encrypted vault in the `hosts` store; write actions (host save/delete, policy change) go through the vault's serialized write queue and are verified before commit. In master-password mode, saved secrets live inside the encrypted vault payload; otherwise they are stored through OpenCode's `Secrets` service under the key `host-<host-id>`. On macOS the `Secrets` service is backed by the system Keychain.
- On connect, when the host record has a saved secret (`hasSecret`) for password/key auth and the vault is unlocked, the plugin starts a `bash -c` wrapper in the SSH terminal. The wrapper disables echo (or exits if `stty` fails), writes a per-session readiness marker to the log, and waits for a token-tagged secret line. Only after the marker is observed does the plugin type `SSHM-<token>:<secret>` into the PTY; early keyboard input is ignored until that tagged line. The wrapper writes a temporary `SSH_ASKPASS` helper (mode `700`) in a private temp directory, answers `ssh`'s password/passphrase prompt from the exported environment variable, and removes the temp directory on exit.
- Secrets containing embedded CR/LF/NUL cannot be framed by the line-based wrapper; such a connection falls back to the plain interactive `ssh` path instead of writing a malformed line.
- The secret never appears in the SSH command line, in process arguments, in the connection log, in plaintext exports, or in the panel. The panel only shows whether a secret is saved (in the keychain or the vault). It is placed in an encrypted export only when **Include saved passwords** is explicitly enabled and confirmed, and even then only inside the authenticated AES-256-GCM ciphertext, never in the envelope header.
- Async form actions (reveal/copy secret, key browse, save) are bound to the form generation that started them; results from an earlier form generation are discarded, and a save commits the validated snapshot taken before its keychain awaits. A pending connect re-checks that the host record and binding are unchanged after its keychain read and aborts otherwise.
- For key-file authentication, before the SSH terminal opens the plugin checks the original key file (expanding `~/` and resolving relative paths against the terminal directory). It must be a regular file owned by the current user and start with a `-----BEGIN … PRIVATE KEY-----` header. If group/other permission bits are set or the owner cannot read it, the plugin runs `chmod 600` on that same file and re-checks the mode; the key is never copied to a temporary location. If the file is missing, owned by someone else, not a private-key file, not readable, or cannot be restricted to `600`, the connection stops with a localized error and no terminal is created. The key path is passed to the helper through the environment, never interpolated into shell code. On POSIX paths the `process` capability is used for `stat`/`chmod`.
- Every connection is started with `StrictHostKeyChecking=accept-new`: an unknown host key is accepted and recorded in `known_hosts` on first connect (no interactive `yes` prompt), while a changed key is still refused and triggers the plugin's replacement dialog. Connections that inject a stored secret also use `NumberOfPasswordPrompts=1`; connections without a stored secret run plain interactive `ssh`.
- Stored secrets exist only for password and key-file authentication. With SSH agent auth no secret is stored, and switching an existing host to agent removes its saved secret.
- Plaintext exports and Termial backups stay unencrypted at the user's chosen location; **Export Encrypted** and encrypted Termial backups are protected only by their own export/backup passwords. Plaintext exports never include saved secrets. Encrypted exports include saved passwords only when you explicitly enable and confirm **Include saved passwords**; such a file is only as safe as its export password, so use a strong unique password, do not reuse the master password, and share the file only through trusted channels. Export and import are unavailable while the vault is locked or in error. The vault encrypts the plugin's own `hosts` store; it does not encrypt files you export outside it.
- On Windows-style workspace paths automatic injection and POSIX key permission repair are skipped; enter credentials directly in the terminal and manage key file ACLs with Windows tools.

## How host keys and `known_hosts` are handled

OpenSSH writes its diagnostics to stderr. The bash wrapper mirrors stderr to a per-session log file while still showing it in the terminal:

- Log path: `${HOME}/.ssh-manager-logs/<session-token>.log` (falling back to a per-user temp directory only when no home directory is available) where the token comes from `System.RandomId()` (raw SSH output plus wrapper lines such as `ssh-manager: connecting to <name>` and `ssh-manager: exit code <n>`). The wrapper creates/uses the directory with mode `0700` (rejecting a symlink or another user's directory), creates the log without following symlinks/existing files, and sets mode `0600`. Only the first 64 KiB of ssh stderr is mirrored; further output is drained and discarded, and reads take a bounded tail of the regular file only.
- The file contains no passwords or askpass answers. It is deleted when the session is closed, the host is removed, the routed OpenCode session changes, or the session reaches a terminal closed/error/host-key state (after trailing diagnostics are captured; host-key stops drop the file immediately while keeping the in-memory log tail). The readiness marker line is filtered from displayed/copied log text.
- On plugin startup, the plugin removes its own regular `.log` files older than 24 hours from `${HOME}/.ssh-manager-logs` (never following symlinks and only when the directory belongs to the current user), covering logs left by a crash or force-quit.
- The connection card renders the latest log lines and shows the most useful failure line. If the file cannot be read, the card reports `ssh-manager: log unavailable: <reason>`.

When SSH reports a changed host key, the plugin offers replacement only if the log contains the complete ordered OpenSSH warning block ending in `Host key verification failed.`, the warning names the local `~/.ssh/known_hosts` file and the saved host's `known_hosts` spec, and a local `ssh-keygen -F <spec> -f <file>` lookup finds an entry at the exact reported line and key type with a readable old fingerprint; otherwise the warning is treated as an ordinary connection error and no replacement dialog or `ssh-keygen` call is made. Remote banner text alone therefore cannot open the replacement dialog. On confirmation it runs `ssh-keygen -f <file> -R <spec>` where `<spec>` is computed from the saved host record (`host` or `[host]:port` for non-22 ports), then reconnects; every connection uses `StrictHostKeyChecking=accept-new`, so the new key is recorded and a fresh host's key is recorded automatically on first connect. The file is constrained to the standard `~/.ssh/known_hosts` / `.../.ssh/known_hosts` path: remote-influenced warning text cannot redirect `ssh-keygen` to an arbitrary file or host spec. A previously saved `known_hosts.old` backup, if created by `ssh-keygen`, is left as OpenSSH made it.

## Data compatibility

- The `hosts` store value is an encrypted envelope: `{ format: "sshm-vault", version: 1, unlock: "keychain" | "password", key, data }`. `data` is AES-256-GCM over the UTF-8 JSON payload `{ format: "sshm-content", version: 1, hosts, secrets, settings: { kex, hostKey } }` with AAD `sshm-vault|1|<unlock>`. In password mode, `key` is `{ iterations: 600000, salt, iv, ciphertext, tag }` wrapping the 32-byte DEK with AES-256-GCM and AAD `sshm-vault-key|1|<iterations>|<salt>`; in keychain mode, `key` is `{ id: "sshm-vault-dek" }` and the DEK lives in `Secrets`.
- Plaintext legacy data — a bare array or `{ hosts: [...] }` — is still read on first load and migrated automatically to a Keychain-key envelope. A fresh empty profile creates no envelope or vault key until the first write. If a migration or write fails, plaintext/source data is left untouched and the vault shows its error screen with Retry and destructive Reset.
- **Downgrade warning:** plugin builds up to 0.5.0 read `hosts` as a plain array and cannot read this envelope; do not run an old build against the same dev profile after upgrading (it may show an empty list, and saving from it would replace the vault with plaintext). In Keychain mode the plugin migrates such externally written plaintext back into the encrypted vault; in master-password mode it refuses the plaintext (error screen) instead of trusting it.
- Host records read from the vault are copied as-is; the plugin adds the additive fields `icon`, `color`, `group` and `lastConnectedAt` where available. Import normalization rebuilds each host record from validated fields (`id`, `name`, `host`, `port`, `username`, `auth`, `keyPath`, icon, optional color/group/lastConnectedAt), accepts legacy `hasPassword` as `hasSecret`, validates host, username and key path, and normalizes a missing or invalid port to 22.
- In Keychain mode secrets stay under `host-<id>`, matching earlier versions of the plugin; the vault key uses `sshm-vault-dek`. In master-password mode, `secrets` is `{ [hostId]: value }` inside the encrypted payload and the corresponding `host-<id>` keychain entries are deleted when the mode is enabled; the optional remembered device key uses `sshm-vault-device-dek`.
- Plaintext export JSON: `{ version: 1, exportedAt, hosts }`. Plaintext exports never include secrets or app settings, and reading a plaintext export never asks for a password.
- Encrypted export JSON (current version 3): `{ format: "sshm-export", version: 3, encrypted: true, kdf: "pbkdf2-sha256", cipher: "aes-256-gcm", iterations: 600000, salt, iv, tag, ciphertext, secretsIncluded }`. `salt` (16 bytes), `iv` (12 bytes), `tag` (16 bytes) and `ciphertext` are base64 and `secretsIncluded` is a boolean. The plaintext is UTF-8 JSON `{ version: 1, exportedAt, hosts }`, plus `secrets: { [hostId]: string }` when `secretsIncluded` is `true`; when it is `false` the payload has no `secrets` field. The 32-byte key is PBKDF2-HMAC-SHA256(export password, salt, `iterations`), the tag is 16 bytes, and the AAD is the UTF-8 string `sshm-export|3|pbkdf2-sha256|aes-256-gcm|<iterations>|<saltB64>|secrets` or `...|no-secrets`, matching `secretsIncluded`, so tampering with the version, KDF parameters or the opt-in flag fails authentication. Import accepts versions 3 and 2 with `iterations` between 10,000 and 5,000,000 and rejects other shapes before asking for a password. Version 2 envelopes (`{ format: "sshm-export", version: 2, encrypted: true, kdf, cipher, iterations, salt, iv, tag, ciphertext }`, payload `{ version: 1, exportedAt, hosts }`, AAD `sshm-export|2|pbkdf2-sha256|aes-256-gcm|<iterations>|<saltB64>`) remain readable for backups made by earlier builds, but never restore saved passwords even if their payload contains an extra `secrets` map. Older builds that only understand version 2 reject version 3 files as unsupported. Import auto-detects encrypted files from `format: "sshm-export"` (or an `encrypted: true` marker, which is then validated as the same format). Matched saved-password entries from a version 3 file are validated as non-empty strings of at most 2560 UTF-8 bytes before anything is written.
- Import merges into the current store by host `id`: an imported record with the same id and the same connection identity updates metadata; its existing local secret is preserved unless a trusted encrypted backup carries a saved password for that host, in which case the backup password replaces it. A colliding record with a different identity receives a fresh local id and never overwrites the original host; its saved password, if present, is stored under the fresh id. Plaintext and legacy imports never mark a host as secret-backed. In master-password mode the host merge and restored secrets commit in one encrypted vault write; in Keychain mode every affected `host-<id>` entry is snapshotted before writing, and the merge plus keychain changes are rolled back if any write fails. The merge plan is re-evaluated after Keychain awaits so a host removed or edited during an import is not resurrected by a stale snapshot. Concurrent vault windows coordinate per Keychain entry with ownership tokens and a store-sync guard, so a stale import cannot overwrite a peer commit or roll back a credential that peer committed; an external reload that races an in-flight operation is deferred and retried. A connecting session rechecks the vault epoch before typing a saved password into the PTY, so a rotated credential is not sent after the change. Termial import uses the same path and gives every colliding id a fresh local id.

## Localization

All plugin-authored user-facing strings go through `I18n.T`, including panel, dialog, and command titles, toasts, form labels, connection card, log notes, and formatted durations. Raw SSH diagnostics, host data, and unclassified system error text are displayed as data rather than translated.

- `gui/locales/en.json` is the fallback catalog.
- `gui/locales/ru.json` provides Russian.
- `I18n.Changed` bumps the plugin render signal so open views update when the language changes.
- Session state stores only raw SSH output and structured note objects (`{ key, params }` or `{ text }`); localized log notes and read errors are composed at render/copy time, so switching language never leaves old-language strings in session state.

## Security notes

- Never paste secrets into host names, groups, or the SSH command field.
- The temporary askpass script and password exist in the PTY/wrapper environment only for the lifetime of the connection; the wrapper deletes its temp directory on exit.
- Host-key replacement is always explicit. Without confirmation the plugin does not modify existing `known_hosts` entries.
- The plugin does not disable host-key checking. Every connection uses `StrictHostKeyChecking=accept-new`, which accepts a new host key once and records it automatically, but still refuses a changed one.
- Key permission repair only changes the mode of a user-owned private-key file to `600` when group/other bits are set; it verifies the private-key header first and never copies, uploads, or logs key contents.
- Host records (without passwords) and connection logs are readable by the user account; the wrapper restricts its log directory/files to the current user (`0700`/`0600`), and existing logs are cleaned up as described above. Protect your OpenCode data directory on shared machines.
- Imported fields are validated and imports are bounded. Plaintext, legacy version 2 and bare JSON/Termial records cannot set `hasSecret` to reuse an existing secret entry, and colliding ids are re-keyed. Saved passwords are restored only from an authenticated version 3 encrypted export that explicitly opted in; entries are matched by host id, duplicate ids inside one file cannot copy one password onto another host, invalid values abort the import, and any failed vault or Keychain write rolls back the secrets and hosts written by that import. Secret deletion failures keep the host record (and roll back mode switches) so revocation can be retried.
- The vault protects the `hosts` store at rest and hides hosts/secrets while locked in master-password mode. It cannot protect data from malware or another process already running with access to your OpenCode profile and Keychain. Plaintext exports and Termial backups you create are unencrypted; encrypted exports rely on the strength of their own export password, and an encrypted export with **Include saved passwords** enabled contains your saved SSH passwords and key passphrases, so treat the file like the credentials themselves.
- **Auto-unlock on this device** stores the vault DEK in the system Keychain: anyone with access to that Keychain can unlock the vault on this device without the master password. Leave the switch off on shared or untrusted machines, and turn it off or use **Lock now** (both remove the device key) when handing the device over. Removing the device key does not change the store envelope; the master password is still required everywhere else.
- There is no master-password recovery. Resetting the vault permanently deletes all hosts and stored secrets; if you need a backup, make an encrypted export with **Include saved passwords** enabled first and keep its export password safe.
- Post-quantum policies apply only to algorithms the local `ssh` reports; `Require` fails closed for local or server lack of support, and `Prefer` never guarantees negotiation. The plugin does not generate keys or change server configuration.
- Repository tests use synthetic fixtures only; never commit real backup paths or passwords.

## Development

The plugin runs directly from source; there is no compile or bundle step.

```bash
npm install            # dev dependencies: TypeScript and OpenCode plugin type package
npm test               # node --test "test/*.test.cjs"
npm run typecheck      # tsc -p gui/tsconfig.json (contract type check)
npm run check:privacy  # scan working tree for real-looking hosts/secrets/backups
```

- Runtime: CommonJS modules under `gui/`, loaded by OpenCode Psychoscript.
- Tests: mocked OpenCode host smoke tests plus definition, crypto, encrypted export format, PQC, structure/i18n, and repository privacy tests.
- Plugin manifest: `gui/plugin.toml` declares `id = "ssh-manager"`, `contract = "1.22"`, capabilities, and the `hosts` store.
- No runtime dependencies outside the OpenCode plugin APIs and standard OS commands.

### Repository privacy checks

Use the plugin folder itself as the git repository root. Never initialize git in a parent folder that also contains OpenCode data, exports, keys, or other projects.

- `npm run check:privacy` scans every file in the working tree, including binaries and build output (excluding only `.git` and `node_modules`). It fails on:
  - IPv4 addresses outside RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and the synthetic test range `10.0.0.0/8`;
  - private key blocks, token prefixes, and hardcoded `password`/`passphrase`/`secret`/`token` literals that are not in the explicit synthetic-fixture allowlist;
  - personal `/Users/<name>` or `/home/<name>` paths (the placeholders `/Users/me` and `/Users/you` are allowed);
  - symlinks and backup, export, log, credential, `known_hosts`, `.env` or key files.
- `.gitignore` is a safety net, not the gate: the scan intentionally checks ignored files in the working tree too, so remove generated `.DS_Store`, exports, logs or backups instead of only hiding them.
- After `git init`, enable the pre-commit hook once:

  ```bash
  git config core.hooksPath .githooks
  ```

- Stage explicit paths (never `git add -A`), review `git diff --cached` and `git ls-files`, and run `npm run check:privacy` on a clean clone or `git archive` before publishing. The tests use synthetic fixtures only; never commit real hostnames, addresses, usernames, key paths, exported JSON, `.termial` backups or passwords.

### Project layout

| Path | Purpose |
| --- | --- |
| `gui/plugin.toml` | Plugin manifest: id, name, version, contract, capabilities, stores. |
| `gui/init.js` | Window entry point: services, shared state, module wiring, panel/dialog/command registration. |
| `gui/i18n.js` | `I18n.T` wrapper and `I18n.Changed` subscription. |
| `gui/hosts.js` | Host CRUD, host form state, secret saving through the vault. |
| `gui/vault.js` | Encrypted host vault: envelope parsing, legacy migration, lock/unlock, master-password mode switches, optional remembered device key, serialized writes, secret access, atomic import commit with rollback, PQC policy storage. |
| `gui/export.js` | Password-encrypted hosts export format v3 (with legacy v2 read support): header validation, PBKDF2 + AES-256-GCM encryption/decryption with AAD including the secrets opt-in flag, chunked through `crypto.js`. |
| `gui/pqc.js` | Post-quantum policy planning, local `ssh -Q` capability detection, KEX warning and failure mapping, identity/known_hosts key info. |
| `gui/sessions.js` | PTY sessions, connect/reconnect/disconnect, liveness polling, log polling, host-key replacement. |
| `gui/transfer.js` | Settings actions: plaintext and encrypted JSON export (opt-in saved passwords with warning confirmation), JSON import with v3 secret restoration and rollback, Termial import, delete all. |
| `gui/panel.js` | Sidebar / icon rail and connection card view. |
| `gui/form.js` | Add / Edit host dialog view. |
| `gui/settings.js` | Settings dialog view. |
| `gui/definition.js` | Pure helpers: validation, icon/color palettes, SSH args (with optional PQC options), wrapper scripts, log parsing, import normalization, UTC formatting. |
| `gui/crypto.js` | Pure-JS SHA-256, HMAC, PBKDF2, AES-256-GCM (AAD support, sync and chunked async), OS-backed secure random bytes for the vault and encrypted exports, and Termial backup decryption. |
| `gui/locales/` | Language catalogs (`en.json`, `ru.json`). |
| `gui/icons/` | SVG icons (`ssh-*` generic/UI and `ssh-icon-*` host icons). |
| `test/` | Node test suites: smoke tests (including vault, encrypted export and PQC flows), definition helpers, PQC helpers, crypto, export format, structure/localization, privacy. |
| `scripts/privacy-check.cjs` | Working-tree privacy gate for publishing; excludes only `.git` and `node_modules`. |
| `.githooks/pre-commit` | Optional pre-commit hook running the privacy gate (`git config core.hooksPath .githooks`). |
| `.gitignore` | Ignores metadata, exports, backups, logs, keys and environment files. |

### How the session lifecycle works

1. `connect()` in `sessions.js` checks that the vault is unlocked, reads the stored secret (from the vault payload or Keychain, aborting if the vault locks meanwhile), prepares the original key file for key auth (`stat`/`chmod 600`, aborting on failure or stale host/session), detects local OpenSSH PQC capabilities and plans the policy (failing closed on `Require` without local support), builds `ssh` arguments via `definition.js`, and calls `Terminal.Create` with the bash wrapper.
2. The wrapper re-asserts the dock tab title, optionally captures the secret via `SSH_ASKPASS`, mirrors SSH stderr to the session log, and executes `ssh`.
3. `watchPty()` polls `PtySession.Running()` because this OpenCode build exposes no `Exited` signal on adopted terminals; the first tick promotes `connecting` → `connected` and records `lastConnectedAt`. A future build's `Exited` signal is used too when present.
4. `pollLog()` reads the log file, updates the card, parses failures, and starts host-key confirmation when `REMOTE HOST IDENTIFICATION HAS CHANGED` is found.
5. Switching the routed session calls `resetSessions()`, increments the epoch (cancelling pending timers and connects), closes every PTY, and removes log files.

### Manual runtime validation

Run this checklist against a disposable OpenCode Desktop profile and a throwaway SSH server (for example a local container or test VM) with a dummy host name and dummy password. Do not record real credentials or host data in the repository.

1. Start OpenCode with an isolated profile/data directory, approve the plugin capabilities, and confirm **SSH Manager** appears in the panel and `/ssh` works.
2. Add only the dummy host, connect with password authentication, and confirm the shell opens in the terminal dock. Paste or type in the terminal to check input still works.
3. Confirm the dummy password is not echoed in the terminal, does not appear in `ps` arguments, in plaintext exported JSON, or in `${HOME}/.ssh-manager-logs/*.log`, and that the log directory is mode `0700` while the log file is mode `0600`.
4. Check that the card shows the connection log, and that the log file is removed after a natural exit, **Disconnect**, host deletion, **Delete All**, and switching the routed OpenCode session.
5. With key-file auth, set the dummy private key mode to `0644`, connect, and verify the connection succeeds and the original key file becomes mode `0600` without any prompt or manual `chmod`; verify an unreadable/missing key shows a clear error and no terminal opens. On a fresh dummy host (not yet in `known_hosts`), verify the first connect records the host key automatically without asking `yes`.
6. Trigger a host-key change (re-key the throwaway server), cancel the confirmation, and verify `known_hosts` is unchanged. Trigger it again, confirm replacement, and verify only the matching host entry was rewritten and the reconnect succeeds.
7. Force-quit OpenCode during an active session. Confirm a leftover log may remain, mark a synthetic leftover log older than 24 hours, restart the plugin, and verify startup cleanup removes only that regular user-owned log without touching symlinks or the directory.
8. Check the log card when the file is missing or unreadable and confirm it reports the unavailable state instead of breaking the panel.
9. With a disposable profile that has a dummy host, inspect the `hosts` store value: it should be a `sshm-vault` envelope with no host name or address in plaintext, and `sshm-vault-dek` should be present in the system keychain. Verify a stored dummy password still appears only under `host-<id>` in Keychain mode.
10. Enable the master password in Settings (try a short password and a mismatched repeat first — both should be rejected). Verify the dummy password is removed from the keychain, the store shows `unlock: "password"` with `iterations: 600000`, and the header/settings show the master-password state.
11. Restart OpenCode and confirm the vault starts locked, hosts are hidden, and data actions are disabled. Try a wrong password (error, still locked), then unlock and connect. Use **Lock now** during a live session and confirm the terminal closes and export/import/delete/copy are blocked with a clear message.
12. Change the master password, lock, confirm the old password fails and the new one unlocks; disable the master password and confirm the dummy password is back in the keychain as `host-<id>` and the envelope is Keychain-key again. Separately, from a locked password-mode vault (or the error screen), try **Reset vault**: cancel leaves data intact, and confirm creates a new empty Keychain-key vault.
13. On an OpenSSH build with post-quantum algorithms, open Settings → Post-Quantum SSH and check the detected client lines. Set KEX **Prefer** and connect; inspect the `ssh` process arguments (`ps`) for `-o KexAlgorithms=^...` and confirm the connection still works against the throwaway server. Set KEX/Host key **Require** and verify either a PQ session or the mapped server failure message shown once; set both to **Auto** and verify no extra `-o` arguments are added.
14. Check the card's Security section for policies, KEX warning/OK, identity key fingerprint for key auth, and the `known_hosts` fingerprint after connecting. Confirm **Copy SSH command** includes the same PQC options and never includes secrets. On a client without PQC support, confirm `Require` fails before opening a terminal with a localized error.
15. Export hosts in both formats. Confirm the plaintext `ssh-hosts-YYYY-MM-DD.json` contains only `{ version, exportedAt, hosts }` and never contains the dummy password, even if **Include saved passwords** is switched on. With the switch off (default), confirm **Export Encrypted** asks only for the export password, rejects a short or mismatched password, writes `ssh-hosts-YYYY-MM-DD.encrypted.json` with `format: "sshm-export"`, `version: 3`, `iterations: 600000`, `secretsIncluded: false`, no readable host names/addresses/passwords, and no `secrets` field after decryption, and the UI stays responsive during derivation. Switch **Include saved passwords** on: confirm the row shows the risk warning, **Export Encrypted** first shows the destructive confirmation (cancel → no password prompt and nothing written), and a confirmed export writes `secretsIncluded: true` with the dummy password inside `secrets` only after decryption; confirm the switch returns to off afterwards. Delete the dummy host (or use **Delete All hosts**), then import the full encrypted file back (wrong password first → localized error and unchanged hosts/secrets; correct password → hosts merged and the dummy password restored into the current vault mode). In Keychain mode confirm `host-<id>` holds it again; in master-password mode confirm it is inside the vault payload and absent from Keychain. Import a plaintext file carrying a hand-edited `secrets` map or `hasSecret: true` and confirm nothing is stored and no prompt appears. Confirm both export buttons and the include switch are disabled while the vault is locked.
16. In master-password mode, unlock with the master password and turn on **Auto-unlock on this device**: the switch should turn on and its description should change to the auto-unlock explanation. Restart OpenCode and confirm the vault opens silently with hosts visible and no prompt, and that the store envelope still has `unlock: "password"` while `sshm-vault-device-dek` exists in Keychain. Turn the switch off and confirm the key disappears and the next restart is locked. Turn it on again, restart, and press **Lock now**: the device key must be removed and the next restart must ask for the password. Change the master password while remembered and confirm the device key rotates (or disappears and auto-unlock turns off if the keychain write is blocked), and confirm disabling the master password or resetting the vault removes `sshm-vault-device-dek`. Verify a Keychain-key vault ignores any leftover device key.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for the full license text.

Copyright 2026 zenthracore.

## Support

If this plugin is useful to you, thank you! Donations to support development are welcome:

- **Monero (XMR):** `87kmJ1tFTpXQk4o8ueaEX8ThsiuedQMWU65iE8TM18BPGNz3e3CYtaDAUmKkzMAijW5i4hdooV34yAbvDKxM4swU1siF57s`
- **USDT (ERC20):** `0x9508e4a115Adbbb5dcE533b5Dea800997d440696`
