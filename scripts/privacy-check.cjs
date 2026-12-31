"use strict"

// Repository privacy gate. Scans every file in the working tree (including binary files and
// build output, except .git and node_modules) for real-looking hosts/secrets, personal home
// paths, symlinks and backup/credential files. Run directly or from .githooks/pre-commit.

const fs = require("node:fs")
const path = require("node:path")

const REPO_ROOT = path.resolve(__dirname, "..")
const ALLOWED_HOME_NAMES = new Set(["me", "you"])

// Synthetic fixture values that appear in this repository's own tests. Never add real
// credentials or real host output here.
const SAFE_SECRET_VALUES = new Set([
  "secret",
  "p2",
  "pp",
  "pw1",
  "pw2",
  "evil",
  "S3cret!",
  "test-pass",
  "vault-pass-1",
  "vault-pass-2",
  "pw",
  "x",
])

function isAllowedIPv4(value) {
  const parts = value.split(".").map(Number)
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return true
  const [a, b, c] = parts
  // RFC 5737 documentation ranges plus the RFC 1918 range reserved for synthetic tests.
  if (a === 10) return true
  if (a === 192 && b === 0 && c === 2) return true
  if (a === 198 && b === 51 && c === 100) return true
  if (a === 203 && b === 0 && c === 113) return true
  return false
}

function maskIPv4(value) {
  const parts = value.split(".")
  return parts.slice(0, 2).join(".") + ".x.x"
}

function forbiddenFileReason(relativePath) {
  const base = path.basename(relativePath)
  if (base === ".DS_Store") return "macOS metadata file"
  if (/\.log$/i.test(base)) return "log file"
  if (/\.termial$/i.test(base)) return "Termial backup file"
  if (/^ssh-hosts-.*\.json$/i.test(base)) return "hosts export file"
  if (/\.(?:bak|old|pem|key|p12|pfx|sqlite\d?|db|kdbx|gpg|age)$/i.test(base)) return "backup, key or credential extension"
  if (/^id_(?:rsa|ed25519|ecdsa|dsa)(?:\.|$)/i.test(base)) return "SSH private key file"
  if (/^known_hosts(?:\.|$)/i.test(base)) return "SSH known_hosts file"
  if (/^\.env(?:\.|$)/i.test(base)) return "environment file"
  if (/\.json$/i.test(base) && /(?:^|[._-])(?:hosts?|export|backup|credentials?|secrets?)(?:[._-]|$)/i.test(base)) {
    return "host or credential JSON file"
  }
  return ""
}

function isAllowedSecretValue(value) {
  const text = value.trim()
  if (!text) return true
  if (SAFE_SECRET_VALUES.has(text)) return true
  // Template expressions and obvious placeholders/docs strings are not literal credentials.
  if (/^(?:\$\{?|%|<|\{\{|\[)/.test(text)) return true
  if (/^(?:your|my|enter|used|the|saved|keychain|password|passphrase|backup|termial|fixture|dummy|example|test|sample|placeholder|not[-_ ]?real)\b/i.test(text)) return true
  if (/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(text)) return true
  return false
}

function lineOf(text, index) {
  let line = 1
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1
  }
  return line
}

function scanText(text, relativePath, add) {
  let scan = text
  // SVG path/point geometry can contain IP-shaped digit runs; scan every other byte of the SVG.
  if (/\.svg$/i.test(relativePath)) {
    scan = scan
      .replace(/\s(?:d|points)\s*=\s*"[^"]*"/gi, " geometry ")
      .replace(/\s(?:d|points)\s*=\s*'[^']*'/gi, " geometry ")
  }

  const ipv4Re = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g
  let match
  while ((match = ipv4Re.exec(scan)) !== null) {
    if (!isAllowedIPv4(match[0])) {
      add("ipv4", "non-documentation IPv4 " + maskIPv4(match[0]), lineOf(scan, match.index))
    }
  }

  const privateKeyRe = new RegExp("-----BEGIN (?:[A-Z0-9]+ )*" + "PRIVATE KEY-----", "g")
  while ((match = privateKeyRe.exec(scan)) !== null) {
    add("private-key", "private key block", lineOf(scan, match.index))
  }
  const puttyKeyRe = /PuTTY-User-Key-File-\d+:/g
  while ((match = puttyKeyRe.exec(scan)) !== null) {
    add("private-key", "PuTTY private key block", lineOf(scan, match.index))
  }

  const secretAssignRe =
    /(?<![A-Za-z0-9_.-])["']?((?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key))["']?\s*[:=]\s*["'`]([^"'`\r\n]{1,300})["'`]/gi
  while ((match = secretAssignRe.exec(scan)) !== null) {
    // Do not mistake a ternary branch such as `cond ? "password" : "agent"` for a literal.
    if (/\?\s*$/.test(scan.slice(Math.max(0, match.index - 16), match.index))) continue
    if (!isAllowedSecretValue(match[2])) {
      add("hardcoded-secret", "hardcoded " + match[1].toLowerCase() + " literal (" + match[2].length + " chars)", lineOf(scan, match.index))
    }
  }

  const tokenPrefixRe = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g
  while ((match = tokenPrefixRe.exec(scan)) !== null) {
    add("token-prefix", "credential-like token prefix", lineOf(scan, match.index))
  }

  const macHomeRe = /\/Users\/([A-Za-z0-9._-]+)/g
  while ((match = macHomeRe.exec(scan)) !== null) {
    if (!ALLOWED_HOME_NAMES.has(match[1])) add("personal-path", "personal macOS home path", lineOf(scan, match.index))
  }
  const linuxHomeRe = /\/home\/([A-Za-z0-9._-]+)/g
  while ((match = linuxHomeRe.exec(scan)) !== null) {
    add("personal-path", "personal Linux home path", lineOf(scan, match.index))
  }
}

function walk(root, dir, files) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
  for (const entry of entries) {
    if (entry.name === ".git" || entry.name === "node_modules") continue
    const full = path.join(dir, entry.name)
    const rel = path.relative(root, full).split(path.sep).join("/")
    if (entry.isSymbolicLink()) {
      files.push({ full, rel, symlink: true })
    } else if (entry.isDirectory()) {
      walk(root, full, files)
    } else if (entry.isFile()) {
      files.push({ full, rel, symlink: false })
    }
  }
}

function scanRepository(root) {
  const base = path.resolve(root || REPO_ROOT)
  const files = []
  walk(base, base, files)
  const violations = []

  for (const item of files) {
    const seen = new Set()
    const add = (rule, detail, line) => {
      const key = rule + "\0" + detail
      if (seen.has(key)) return
      seen.add(key)
      violations.push({ file: item.rel, line, rule, detail })
    }

    const forbidden = forbiddenFileReason(item.rel)
    if (forbidden) add("forbidden-file", forbidden, 1)
    if (item.symlink) {
      add("symlink", "symbolic link inside repository", 1)
      continue
    }

    let buffer
    try {
      buffer = fs.readFileSync(item.full)
    } catch (error) {
      add("unreadable", "could not read file", 1)
      continue
    }
    scanText(buffer.toString("latin1"), item.rel, add)
  }

  violations.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule))
  return { ok: violations.length === 0, files: files.length, violations }
}

function main() {
  const root = process.argv[2] ? path.resolve(process.argv[2]) : REPO_ROOT
  const result = scanRepository(root)
  if (!result.ok) {
    console.error("privacy-check: " + result.violations.length + " violation(s) in " + result.files + " files")
    for (const item of result.violations) {
      console.error("- " + item.file + ":" + item.line + " [" + item.rule + "] " + item.detail)
    }
    process.exitCode = 1
    return
  }
  console.log("privacy-check: OK (" + result.files + " files scanned)")
}

if (require.main === module) main()

module.exports = { scanRepository, isAllowedIPv4, forbiddenFileReason }
