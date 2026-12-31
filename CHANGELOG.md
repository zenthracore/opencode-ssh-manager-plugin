# Changelog

All notable changes to OpenCode SSH Manager are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-31

### Added

- Native OpenCode Desktop GUI plugin (`contract = "1.22"`) with a host panel, groups, search, icon rail, connection cards, and `/ssh` command.
- Host management with password, key-file, and SSH-agent authentication; icons, colors, groups, and last-connection timestamps.
- Encrypted vault in the `hosts` store with a Keychain-key mode (default) and an opt-in master-password mode; optional per-device auto-unlock.
- Terminal-dock SSH sessions with per-session logs, startup cleanup, automatic private-key permission repair, and explicit host-key replacement confirmation.
- Encrypted export format v3 with opt-in saved passwords, legacy v2 import, plaintext import, Termial backup import, and atomic rollback on failures.
- Post-quantum SSH policy controls (`auto` / `prefer` / `require`) driven by the local OpenSSH client's `ssh -Q` capabilities.
- English and Russian localization catalogs (318 keys each).
- Privacy gate (`npm run check:privacy`) and optional pre-commit hook.
- Repository whitelist `.gitignore`, release workflow, and npm publication metadata (`opencode-plugin` keyword).

### Security

- Ownership-based Keychain rollback with per-entry locks and store/epoch guards.
- Host-key warning validation bound to the final OpenSSH warning block and the local `known_hosts` entry.
- Bounded file reads and log sizes; symlink-safe log directory and cleanup handling.
- No runtime npm dependencies; dev dependencies pinned with security overrides (`tar`, `glob`, `minimatch`).

[0.7.0]: https://github.com/zenthracore/opencode-ssh-manager-plugin/releases/tag/v0.7.0
