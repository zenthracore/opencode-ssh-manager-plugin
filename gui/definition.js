"use strict"

// Pure host model helpers shared by the window half modules. Nothing here touches a service,
// so the same rules apply to the form, the list, import and the SSH launcher.

const HOST_RE = /^[A-Za-z0-9._:\-[\]]+$/
const USER_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/

const errorText = (error) => String(error && error.message ? error.message : error)

const validHost = (value) => typeof value === "string" && value.length <= 253 && HOST_RE.test(value) && !value.startsWith("-")
const validUser = (value) => value === "" || (typeof value === "string" && value.length <= 128 && USER_RE.test(value))
const validPort = (value) => Number.isInteger(value) && value >= 1 && value <= 65535
const validHostId = (value) =>
  typeof value === "string" &&
  /^[A-Za-z0-9._:-]{1,128}$/.test(value) &&
  !(value in Object.prototype)
const validKeyPath = (value) =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= 4096 &&
  !/[\x00-\x1f\x7f"`$%!]/.test(value)
const isWindowsPath = (dir) => /^[A-Za-z]:[\\/]/.test(dir || "") || /^\\\\/.test(dir || "")
// Imports may not overwrite another host identity while keeping its id-bound keychain secret.
const sameConnection = (a, b) =>
  !!a &&
  !!b &&
  String(a.host || "") === String(b.host || "") &&
  Number(a.port || 22) === Number(b.port || 22) &&
  String(a.username || "") === String(b.username || "") &&
  String(a.auth || "password") === String(b.auth || "password") &&
  (String(a.auth || "") !== "key" || String(a.keyPath || "") === String(b.keyPath || ""))
// Importers are bounded so a lower-trust file cannot drive unbounded synchronous parsing/keychain work.
const MAX_IMPORT_BYTES = 8 * 1024 * 1024
const MAX_IMPORT_HOSTS = 5000
const MAX_HOSTS = 5000
const MAX_SECRET_BYTES = 2560
const SECRET_READY_MARKER = "ssh-manager: secret prompt ready"
const secretLine = (token, secret) => "SSHM-" + token + ":" + secret + "\n"
const LOG_READ_BYTES = 65536
const LOG_WRITE_BYTES = 65536
const LOG_TOKEN_RE = /^[A-Za-z0-9._-]{1,128}$/
const validLogToken = (value) => typeof value === "string" && LOG_TOKEN_RE.test(value)
const LOG_DIR = (() => {
  const env = typeof process !== "undefined" && process && process.env ? process.env : {}
  const home = String(env.HOME || env.USERPROFILE || "").replace(/[\\/]+$/, "")
  if (home) return home + "/.ssh-manager-logs"
  const temp = String(env.TMPDIR || env.TEMP || env.TMP || "/tmp").replace(/[\\/]+$/, "")
  const uid = typeof process !== "undefined" && process && typeof process.getuid === "function" ? process.getuid() : "user"
  return temp + "/ssh-manager-logs-" + uid
})()
const validLogPath = (value) =>
  typeof value === "string" &&
  value.length <= 4096 &&
  value.startsWith(LOG_DIR + "/") &&
  /^[A-Za-z0-9._-]{1,128}\.log$/.test(value.slice(LOG_DIR.length + 1))
// OpenSSH warning text is untrusted remote-influenced output; only the standard user
// known_hosts file (or an absolute .../.ssh/known_hosts path) may be edited.
const validKnownHostsPath = (value) =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= 4096 &&
  !/[\x00-\x1f\x7f]/.test(value) &&
  (value === "~/.ssh/known_hosts" ||
    value === "/root/.ssh/known_hosts" ||
    /^\/(?:Users|home)\/[^/\\]+\/\.ssh\/known_hosts$/.test(value) ||
    /^[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]\.ssh[\\/]known_hosts$/.test(value))

// Secret entries stored in the OS keychain use the `host-<id>` key format.
const secretKey = (id) => "host-" + id

// The icon palette offered in the host form. Each id maps to a plugin icon `ssh-icon-<id>`.
const HOST_ICON_IDS = [
  "sparkle",
  "square",
  "host",
  "database",
  "cloud",
  "globe",
  "home",
  "lock",
  "shield",
  "terminal",
  "code",
  "folder",
  "chip",
  "network",
  "ubuntu",
  "debian",
  "alpine",
  "arch",
  "fedora",
  "centos",
  "redhat",
  "amazon",
  "suse",
  "gentoo",
  "nixos",
  "rocky",
]

const HOST_ICON_LABELS = {
  ubuntu: "Ubuntu",
  debian: "Debian",
  alpine: "Alpine",
  arch: "Arch",
  fedora: "Fedora",
  centos: "CentOS",
  redhat: "RHEL",
  amazon: "Amazon Linux",
  suse: "SUSE",
  gentoo: "Gentoo",
  nixos: "NixOS",
  rocky: "Rocky",
}

const resolveHostIcon = (value) => (HOST_ICON_IDS.includes(value) ? value : "host")
const hostIconName = (value) => "ssh-icon-" + resolveHostIcon(value)
const hostIconLabel = (value) => HOST_ICON_LABELS[value] || value

// The colour palette offered in the host form. Empty means the default text colour.
const HOST_COLORS = [
  "#f87171",
  "#fb923c",
  "#fbbf24",
  "#a3e635",
  "#4ade80",
  "#22d3ee",
  "#60a5fa",
  "#94a3b8",
  "#a78bfa",
  "#f472b6",
  "#fb7185",
  "#c4b5fd",
  "#bae6fd",
]

const resolveHostColor = (value) =>
  typeof value === "string" && /^#[0-9a-fA-F]{6}$/.test(value) ? value : ""

const GROUP_PRESETS = ["work", "personal", "study", "other"]

const hasSecret = (host) => !!(host && (host.hasSecret || host.hasPassword))
const displayName = (host) => (host && (host.name || host.host)) || ""
const target = (host) =>
  host ? (host.username ? host.username + "@" : "") + host.host + (Number(host.port) === 22 ? "" : ":" + host.port) : ""

// `$0` of `bash -c` carries the host's display name. The remote shell overwrites the dock tab's
// title with its own OSC `user@host` sequence on every prompt, so a small background loop keeps
// re-asserting our name. It writes only control bytes into the pty, never into ssh's input.
const TITLE = [
  "printf '\\033]0;%s\\007' \"$0\"",
  '( while :; do sleep 0.5; printf \'\\033]0;%s\\007\' "$0"; done ) & SSHM_TITLE_PID=$!',
  'trap \'kill "$SSHM_TITLE_PID" 2>/dev/null\' EXIT HUP TERM INT',
].join("\n")

// ssh writes its diagnostics to stderr; mirror them into a per-session log file (while still
// showing them in the terminal) so the card can display connection errors and detect a changed
// host key. `$1` is the log directory, `$2` a unique token; after `shift 2`, `"$@"` is ssh args.
const logPath = (token) => LOG_DIR + "/" + token + ".log"
const LOG_RUN = [
  // Only the first 64 KiB of ssh stderr is mirrored to the log/terminal; the rest is drained
  // and discarded so a remote peer cannot grow the log or memory without bound.
  'ssh "$@" 2> >(head -c ' + LOG_WRITE_BYTES + ' | tee -a "$log" >&2; cat >/dev/null)',
  'code=$?',
  'sleep 0.1',
  'printf \'ssh-manager: exit code %s\\n\' "$code" >> "$log"',
  'exit "$code"',
].join("\n")

// Runs in `bash -c` inside the terminal. The password/passphrase is typed into the pty by the
// plugin only after the wrapper has disabled echo and written a readiness marker to the log. The
// line is prefixed with the per-session token so early keyboard input cannot be mistaken for the
// secret, exported only to the ssh child, and answered by a temporary askpass script. The secret
// never appears on the command line or on disk.
const LOG_SETUP = [
  'log_dir=$1',
  'log_id=$2',
  'secret_tag="SSHM-$log_id:"',
  'shift 2',
  'umask 077',
  'if [ -L "$log_dir" ] || { [ -e "$log_dir" ] && [ ! -d "$log_dir" ]; }; then exit 1; fi',
  'mkdir -p -m 700 "$log_dir" 2>/dev/null || exit 1',
  'if [ -L "$log_dir" ] || [ ! -d "$log_dir" ] || [ ! -O "$log_dir" ]; then exit 1; fi',
  'chmod 700 "$log_dir" 2>/dev/null || exit 1',
  'log="$log_dir/$log_id.log"',
  'if [ -L "$log" ] || [ -e "$log" ]; then exit 1; fi',
  '( set -C; : > "$log" ) 2>/dev/null || exit 1',
  'chmod 600 "$log" 2>/dev/null || exit 1',
  'printf \'ssh-manager: connecting to %s\\n\' "$0" >> "$log"',
].join("\n")
const WRAP = [
  TITLE,
  LOG_SETUP,
  "stty -echo 2>/dev/null || { printf 'ssh-manager: cannot disable echo\\n' >> \"$log\"; exit 1; }",
  "printf 'ssh-manager: secret prompt ready\\n' >> \"$log\"",
  'SSHM_PW=""',
  'while IFS= read -r line; do',
  '  case "$line" in',
  '    "$secret_tag"*) SSHM_PW=${line#"$secret_tag"}; break ;;',
  '  esac',
  'done',
  "stty echo 2>/dev/null",
  "export SSHM_PW",
  'd=$(mktemp -d "${TMPDIR:-/tmp}/sshm.XXXXXX") || exit 1',
  "trap 'kill \"$SSHM_TITLE_PID\" 2>/dev/null; rm -rf \"$d\"' EXIT HUP TERM INT",
  "printf '%s\\n' '#!/bin/sh' 'case \"$1\" in' '  *[Pp]assword*|*[Pp]assphrase*) printf \"%s\\n\" \"$SSHM_PW\" ;;' '  *) exit 1 ;;' 'esac' > \"$d/ap\"",
  'chmod 700 "$d/ap"',
  'SSH_ASKPASS="$d/ap" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-sshm}" ' + LOG_RUN,
].join("\n")

// Same title keeping and logging for connections without a stored secret (plain ssh).
const WRAP_PLAIN = [TITLE, LOG_SETUP, LOG_RUN].join("\n")

function sshArgs(h, withSecret, pqcArgs) {
  const args = ["-p", String(h.port)]
  const auth =
    h.auth === "key" || h.auth === "agent" || h.auth === "password"
      ? h.auth
      : h.keyPath
        ? "key"
        : "password"

  if (auth === "key") {
    if (h.keyPath) args.push("-i", h.keyPath, "-o", "IdentitiesOnly=yes")
    args.push("-o", "PreferredAuthentications=publickey")
  }
  if (auth === "password") {
    args.push("-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no")
  }
  // Every connection trusts a new host key once and records it in known_hosts; a changed key
  // is still refused and goes through the explicit replacement dialog.
  args.push("-o", "StrictHostKeyChecking=accept-new")
  if (withSecret) args.push("-o", "NumberOfPasswordPrompts=1")
  // Resolved post-quantum policy options (KexAlgorithms / HostKeyAlgorithms), if any.
  if (Array.isArray(pqcArgs) && pqcArgs.length) args.push(...pqcArgs)

  // Stop option parsing before the destination, even for a legacy stored/imported host.
  args.push("--")
  args.push(h.username ? h.username + "@" + h.host : h.host)
  return args
}

// Runs as `/bin/sh -c <script> sh` with SSHM_KEY (the original key path) and SSHM_DIR (the
// terminal working directory) in the environment, so key paths never enter the command string.
// If group/other permission bits are set on the key, it chmods that same file to 600 and verifies
// the result; an unowned or missing file is refused. Output is "sshm-key-ok" or
// "sshm-key-error:<reason>" so callers can map failures to localized messages.
const KEY_PERM_SCRIPT = [
  "key=$SSHM_KEY",
  'fail() { printf "sshm-key-error:%s\\n" "$1"; exit 1; }',
  '[ -n "$key" ] || fail empty',
  "h=$HOME",
  '[ -n "$h" ] || h=$(cd ~ 2>/dev/null && pwd) || fail home',
  'case "$key" in',
  '  "~") key=$h ;;',
  '  "~/"*) key=$h/${key#??} ;;',
  '  /*) ;;',
  '  *) key=${SSHM_DIR:-$PWD}/$key ;;',
  'esac',
  '[ -f "$key" ] || fail not-file',
  '[ -O "$key" ] || fail owner',
  "mode() {",
  '  m=$(stat -f %Lp "$1" 2>/dev/null) || m=""',
  '  case "$m" in ""|*[!0-7]*) m=$(stat -c %a "$1" 2>/dev/null) ;; esac',
  '  case "$m" in ""|*[!0-7]*) return 1 ;; esac',
  '  printf "%s" "$m"',
  "}",
  'm=$(mode "$key") || fail stat',
  'orig=$m',
  "if [ $((0$m & 0400)) -eq 0 ]; then",
  '  chmod 600 "$key" 2>/dev/null || fail chmod',
  '  m=600',
  "fi",
  'first=""',
  'IFS= read -r first < "$key" 2>/dev/null || first=""',
  'case "$first" in',
  '  "-----BEGIN "*"PRIVATE KEY-----") ;;',
  '  *) if [ "$m" != "$orig" ]; then chmod "$orig" "$key" 2>/dev/null; fi; fail not-key ;;',
  'esac',
  "if [ $((0$m & 077)) -ne 0 ] || [ $((0$m & 0400)) -eq 0 ]; then",
  '  chmod 600 "$key" 2>/dev/null || fail chmod',
  '  m=$(mode "$key") || fail stat',
  "  { [ $((0$m & 077)) -eq 0 ] && [ $((0$m & 0400)) -ne 0 ]; } || fail mode",
  "fi",
  "[ $((0$m & 0400)) -ne 0 ] || fail unreadable",
  'printf "sshm-key-ok\\n"',
].join("\n")

const KEY_PERMISSION_ERRORS = {
  home: "error.keyNotFound",
  "not-key": "error.keyNotKey",
  "not-file": "error.keyNotFound",
  owner: "error.keyOwner",
  stat: "error.keyStat",
  chmod: "error.keyChmod",
  mode: "error.keyMode",
  unreadable: "error.keyUnreadable",
}

// Returns "" when the key-permission script succeeded, otherwise a localization key describing
// the failure without echoing the key path or command output.
function keyPermissionErrorKey(output) {
  const text = output && typeof output.stdout === "string" ? output.stdout.trim() : ""
  if (output && output.ok && text === "sshm-key-ok") return ""
  if (text.startsWith("sshm-key-error:")) {
    const code = text.slice("sshm-key-error:".length).trim()
    return KEY_PERMISSION_ERRORS[code] || "error.keyPermission"
  }
  return "error.keyPermission"
}

// OpenSSH's known_hosts lookup key for a host/port pair.
function knownHostsKeySpec(h) {
  if (!h || !h.host) return ""
  const port = Number(h.port) || 22
  return port === 22 ? String(h.host) : "[" + h.host + "]:" + port
}

// Removes terminal escape sequences (OSC title, ANSI colours) from captured ssh output.
function cleanLog(text) {
  if (typeof text !== "string" || !text) return ""
  const cleaned = text
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/\r\n?/g, "\n")
    .replace(/^ssh-manager: secret prompt ready\n?/gm, "")
    .trim()
  return cleaned.length > 12000 ? cleaned.slice(-12000) : cleaned
}

// Parses OpenSSH's "REMOTE HOST IDENTIFICATION HAS CHANGED" warning.
function parseHostKeyError(log) {
  const text = cleanLog(log)
  if (!/REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(text)) return null
  if (!/Host key verification failed/i.test(text)) return null
  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== "")
  if (!lines.length || lines[lines.length - 1].trim() !== "ssh-manager: exit code 255") return null
  // Require the complete OpenSSH warning block in order and its final verification-failure line.
  // Remote userauth banners appear before the genuine local warning, so extraction is scoped to
  // the final warning block rather than allowing earlier banner lines to shadow its fields.
  const blocks = [
    ...text.matchAll(/@{10,}\r?\n@\s+WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\s+@\r?\n@{10,}/g),
  ]
  if (!blocks.length) return null
  const block = text.slice(blocks[blocks.length - 1].index)
  if (!/^@{10,}\r?\n@\s+WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\s+@\r?\n@{10,}\r?\nIT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!/.test(block)) {
    return null
  }
  if (!/Host key verification failed\.\r?\nssh-manager: exit code 255$/.test(block)) return null

  const fp = /The fingerprint for the (\S+) key sent by the remote host is[^\n]*\n\s*(\S+)/i.exec(block)
  const offending = /Offending[^\n]*? key in ([^:\n]+):(\d+)/i.exec(block)
  const target = /Add correct host key in ([^\n]+) to get rid of this message/i.exec(block)
  const spec = /Host key for (.+?) has changed/i.exec(block)
  if (!fp || !offending || !target || !spec) return null
  const newFingerprint = fp[2].replace(/\.$/, "")
  if (!/^(SHA256:[A-Za-z0-9+/=]+|\d{2,4}:[0-9a-fA-F:]{10,})$/.test(newFingerprint)) return null
  const offendingLine = Number(offending[2])
  if (!Number.isInteger(offendingLine) || offendingLine < 1) return null
  return {
    keyType: fp[1],
    newFingerprint,
    offendingFile: offending[1].trim(),
    offendingLine,
    knownHostsFile: target[1].trim(),
    hostSpec: spec[1].trim(),
  }
}

// Picks the most useful diagnostic line from ssh output for the status/toast summary.
function parseFailureReason(log) {
  const lines = cleanLog(log)
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("ssh-manager:"))
  if (!lines.length) return ""
  const interesting =
    /Host key verification failed|Permission denied|Connection refused|Connection timed out|Operation timed out|No route to host|Could not resolve hostname|Too many authentication failures|Connection reset by peer|Broken pipe|Unable to negotiate|kex_exchange_identification|Connection closed|ssh: /i
  for (let i = 0; i < lines.length; i += 1) {
    if (/REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(lines[i])) continue
    if (interesting.test(lines[i])) return lines[i].slice(0, 240)
  }
  return lines[lines.length - 1].slice(0, 240)
}

// A copyable ssh command for display/copy (no secrets, no askpass wrapper).
function sshCommand(h, pqcArgs, platform) {
  if (!h) return "ssh"
  const current =
    platform || (typeof process !== "undefined" && process && process.platform ? process.platform : "")
  const windows = current === "win32"
  const quote = (value) => {
    const s = String(value || "")
    if (/^[A-Za-z0-9._@%+=:,/~\-^]+$/.test(s)) return s
    if (windows) return '"' + s.replace(/"/g, '""') + '"'
    return "'" + s.replace(/'/g, "'\\''") + "'"
  }
  return ["ssh"].concat(sshArgs(h, false, pqcArgs)).map(quote).join(" ")
}

// Brings a host from an old JSON export (hasPassword, missing icon/color/group) into the
// current record shape. Returns null for entries that are not hosts.
function normalizeImportedHost(h) {
  if (!h || typeof h !== "object") return null
  const id = h.id != null ? String(h.id).trim() : ""
  const name = h.name != null ? String(h.name).replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 256) : ""
  const host = h.host != null ? String(h.host).trim() : ""
  const username = h.username != null ? String(h.username).trim() : ""
  if (!id || !name || !host) return null
  if (!validHostId(id) || !validHost(host) || !validUser(username)) return null

  const auth = h.auth === "key" || h.auth === "agent" || h.auth === "password" ? h.auth : h.keyPath ? "key" : "password"
  const keyPath = auth === "key" && h.keyPath != null ? String(h.keyPath).trim() : ""
  if (auth === "key" && !validKeyPath(keyPath)) return null
  const port = Number(h.port)
  const record = {
    id,
    name,
    host,
    port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 22,
    username,
    auth,
    keyPath,
    hasSecret: !!(h.hasSecret || h.hasPassword),
    icon: resolveHostIcon(h.icon),
  }
  const color = resolveHostColor(h.color)
  if (color) record.color = color
  const group = typeof h.group === "string" ? h.group.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 128) : ""
  if (group) record.group = group
  if (
    typeof h.lastConnectedAt === "string" &&
    h.lastConnectedAt.length <= 64 &&
    !/[\x00-\x1f\x7f]/.test(h.lastConnectedAt)
  ) {
    record.lastConnectedAt = h.lastConnectedAt
  }
  return record
}

// Extracts hosts from a decrypted Termial backup. Returns records plus `_secret` (the password
// to place in the keychain, stripped before saving the host).
function termialHosts(data, makeId, limit) {
  if (!data || typeof data !== "object") return []
  const candidates = [
    data.connections,
    data.hosts,
    data.data && data.data.connections,
    data.data && data.data.hosts,
    Array.isArray(data) ? data : null,
  ].filter(Boolean)

  for (const arr of candidates) {
    if (!Array.isArray(arr) || arr.length === 0) continue
    const first = arr[0]
    if (!first || (!first.host && !first.address && !first.ip)) continue

    const out = []
    for (const c of arr) {
      if (!c || typeof c !== "object") continue
      const host = String(c.host || c.address || c.ip || "").trim()
      const username = String(c.username || c.user || "").trim()
      if (!validHost(host) || !validUser(username)) continue
      const rawId = c.id != null ? String(c.id).trim() : ""
      const id = validHostId(rawId) ? rawId : makeId()
      const name = String(c.name || c.label || host).replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 256) || host
      const rawKeyPath = c.keyPath || c.privateKeyPath || ""
      const keyPath = typeof rawKeyPath === "string" ? rawKeyPath.trim() : ""
      if (keyPath && !validKeyPath(keyPath)) continue
      const password = typeof c.password === "string" && !/[\x00-\x1f\x7f]/.test(c.password) ? c.password : ""
      const auth = keyPath ? "key" : password ? "password" : "agent"
      const port = Number(c.port != null ? c.port : c.sshPort != null ? c.sshPort : 22)
      const rawGroup = c.group || (Array.isArray(c.tags) && c.tags[0]) || "Personal"
      const group = String(rawGroup).replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 128) || "Personal"

      out.push({
        id,
        name,
        host,
        port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 22,
        username,
        auth,
        keyPath,
        hasSecret: auth === "password",
        icon: "terminal",
        color: undefined,
        group,
        _secret: password,
      })
      if (limit && out.length > limit) throw new Error("Too many hosts")
    }
    return out
  }
  return []
}

// Formats milliseconds since the Unix epoch as an ISO-8601 UTC string without relying on Date.
const pad = (value, width) => {
  let text = String(value)
  while (text.length < width) text = "0" + text
  return text
}

function isoUtc(ms) {
  const total = Math.floor(ms / 1000)
  let seconds = total - Math.floor(total / 86400) * 86400
  const z = Math.floor(total / 86400) + 719468
  const era = Math.floor(z / 146097)
  const doe = z - era * 146097
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365)
  const y = yoe + era * 400
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100))
  const mp = Math.floor((5 * doy + 2) / 153)
  const day = doy - Math.floor((153 * mp + 2) / 5) + 1
  const month = mp + (mp < 10 ? 3 : -9)
  const year = y + (month <= 2 ? 1 : 0)
  const hour = Math.floor(seconds / 3600)
  seconds -= hour * 3600
  const minute = Math.floor(seconds / 60)
  const second = seconds - minute * 60
  const millis = ms - total * 1000
  return (
    pad(year, 4) +
    "-" +
    pad(month, 2) +
    "-" +
    pad(day, 2) +
    "T" +
    pad(hour, 2) +
    ":" +
    pad(minute, 2) +
    ":" +
    pad(second, 2) +
    "." +
    pad(millis, 3) +
    "Z"
  )
}

module.exports = {
  errorText,
  validHost,
  validUser,
  validPort,
  isWindowsPath,
  isoUtc,
  secretKey,
  validHostId,
  validKeyPath,
  sameConnection,
  MAX_IMPORT_BYTES,
  MAX_IMPORT_HOSTS,
  MAX_HOSTS,
  MAX_SECRET_BYTES,
  SECRET_READY_MARKER,
  secretLine,
  LOG_READ_BYTES,
  validLogToken,
  validLogPath,
  validKnownHostsPath,
  HOST_ICON_IDS,
  HOST_ICON_LABELS,
  resolveHostIcon,
  hostIconName,
  hostIconLabel,
  HOST_COLORS,
  resolveHostColor,
  GROUP_PRESETS,
  hasSecret,
  displayName,
  target,
  LOG_DIR,
  logPath,
  WRAP,
  WRAP_PLAIN,
  sshArgs,
  sshCommand,
  KEY_PERM_SCRIPT,
  keyPermissionErrorKey,
  knownHostsKeySpec,
  cleanLog,
  parseHostKeyError,
  parseFailureReason,
  normalizeImportedHost,
  termialHosts,
}
