"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")
const { scanRepository } = require("../scripts/privacy-check.cjs")

function inTempDir(run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sshm-privacy-"))
  try {
    return run(dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function writeFile(root, relativePath, content) {
  const full = path.join(root, relativePath)
  fs.mkdirSync(path.dirname(full), { recursive: true })
  fs.writeFileSync(full, content)
}

test("repository working tree passes the privacy check", () => {
  const result = scanRepository(path.join(__dirname, ".."))
  assert.equal(
    result.ok,
    true,
    result.violations.map((item) => item.file + ":" + item.line + " " + item.rule).join("; "),
  )
})

test("privacy check allows documentation IPs, synthetic fixture secrets and placeholder homes", () => {
  inTempDir((dir) => {
    writeFile(
      dir,
      "notes.txt",
      [
        "192.0.2.5",
        "198.51.100.7",
        "203.0.113.9",
        "10.0.0.5",
        "/Users/me/.ssh/known_hosts",
        "/Users/you/plugins/example",
        'pass' + 'word: "secret"',
      ].join("\n"),
    )
    const result = scanRepository(dir)
    assert.equal(
      result.ok,
      true,
      result.violations.map((item) => item.file + ":" + item.line + " " + item.rule).join("; "),
    )
  })
})

test("privacy check catches real-looking hosts, secrets, personal paths and forbidden files", () => {
  inTempDir((dir) => {
    writeFile(dir, "hosts.txt", "host " + "8.8." + "8.8" + "\n")
    writeFile(dir, "key.txt", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n")
    writeFile(dir, "config.yml", "pass" + 'word: "hunter' + '2"' + "\n")
    writeFile(dir, "token.txt", "tok" + 'en: "' + "ghp_" + "A".repeat(24) + '"\n')
    writeFile(dir, "notes.md", "see /Users/" + "alice/private/notes.txt\n")
    writeFile(dir, "linux.txt", "/home/" + "alice/.ssh/config\n")
    writeFile(dir, "leak.termial", "{}")
    writeFile(dir, ".DS" + "_Store", "")
    const result = scanRepository(dir)
    assert.equal(result.ok, false)
    const rules = new Set(result.violations.map((item) => item.rule))
    for (const rule of ["ipv4", "private-key", "hardcoded-secret", "token-prefix", "personal-path", "forbidden-file"]) {
      assert.ok(rules.has(rule), "expected violation rule " + rule)
    }
    assert.ok(result.violations.some((item) => item.file === "leak.termial" && item.rule === "forbidden-file"))
    assert.ok(result.violations.some((item) => item.file === ".DS" + "_Store" && item.rule === "forbidden-file"))
    assert.ok(!result.violations.some((item) => item.detail.includes("hunter")), "violation output must not echo secrets")
  })
})
