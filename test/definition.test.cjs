"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const { spawnSync } = require("node:child_process")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")
const D = require("../gui/definition")

test("host, user and port validation", () => {
  assert.ok(D.validHost("192.0.2.1"))
  assert.ok(D.validHost("server.example"))
  assert.ok(D.validHost("2001:db8::1"))
  assert.ok(!D.validHost("-oProxyCommand=evil"))
  assert.ok(!D.validHost("host name"))
  assert.ok(D.validUser(""))
  assert.ok(D.validUser("deploy"))
  assert.ok(D.validUser("deploy_1"))
  assert.ok(!D.validUser("-bad"))
  assert.ok(D.validPort(22))
  assert.ok(D.validPort(65535))
  assert.ok(!D.validPort(0))
  assert.ok(!D.validPort(22.5))
  assert.ok(!D.validPort(70000))
  assert.ok(D.isWindowsPath("C:\\Users\\me"))
  assert.ok(D.isWindowsPath("\\\\server\\share"))
  assert.ok(!D.isWindowsPath("/Users/me"))
})

test("icon palette resolves every old id and falls back to host", () => {
  assert.equal(D.HOST_ICON_IDS.length, 26)
  for (const id of D.HOST_ICON_IDS) {
    assert.equal(D.resolveHostIcon(id), id)
    assert.equal(D.hostIconName(id), "ssh-icon-" + id)
  }
  for (const id of ["sparkle", "network", "terminal", "ubuntu", "debian", "alpine", "arch", "fedora", "centos", "redhat", "amazon", "suse", "gentoo", "nixos", "rocky"]) {
    assert.ok(D.HOST_ICON_IDS.includes(id))
  }
  assert.equal(D.hostIconLabel("ubuntu"), "Ubuntu")
  assert.equal(D.hostIconLabel("amazon"), "Amazon Linux")
  assert.equal(D.hostIconLabel("host"), "host")
  assert.equal(D.resolveHostIcon(undefined), "host")
  assert.equal(D.resolveHostIcon("legacy"), "host")
})

test("color palette resolves only real hex colors", () => {
  assert.equal(D.HOST_COLORS.length, 13)
  for (const value of D.HOST_COLORS) assert.equal(D.resolveHostColor(value), value)
  assert.equal(D.resolveHostColor(""), "")
  assert.equal(D.resolveHostColor(undefined), "")
  assert.equal(D.resolveHostColor("red"), "")
  assert.equal(D.resolveHostColor("#fff"), "")
})

test("SSH arguments and wrapper match the old behaviour", () => {
  const h = { host: "srv.test", port: 2222, username: "deploy", auth: "password", keyPath: "" }
  assert.deepEqual(D.sshArgs(h, false), [
    "-p", "2222",
    "-o", "PreferredAuthentications=password,keyboard-interactive",
    "-o", "PubkeyAuthentication=no",
    "-o", "StrictHostKeyChecking=accept-new",
    "--",
    "deploy@srv.test",
  ])
  assert.deepEqual(D.sshArgs(h, true).slice(-6), [
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", "NumberOfPasswordPrompts=1",
    "--",
    "deploy@srv.test",
  ])
  const k = { host: "srv.test", port: 22, username: "", auth: "key", keyPath: "~/.ssh/id_ed25519" }
  assert.deepEqual(D.sshArgs(k, false), [
    "-p", "22",
    "-i", "~/.ssh/id_ed25519",
    "-o", "IdentitiesOnly=yes",
    "-o", "PreferredAuthentications=publickey",
    "-o", "StrictHostKeyChecking=accept-new",
    "--",
    "srv.test",
  ])
  const kNoPath = { host: "srv.test", port: 22, username: "deploy", auth: "key", keyPath: "", hasPassword: true }
  assert.deepEqual(D.sshArgs(kNoPath, true), [
    "-p", "22",
    "-o", "PreferredAuthentications=publickey",
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", "NumberOfPasswordPrompts=1",
    "--",
    "deploy@srv.test",
  ])
  const a = { host: "srv.test", port: 22, username: "deploy", auth: "agent", keyPath: "" }
  assert.deepEqual(D.sshArgs(a, false), ["-p", "22", "-o", "StrictHostKeyChecking=accept-new", "--", "deploy@srv.test"])
  assert.ok(D.WRAP.includes("stty -echo"))
  assert.ok(D.WRAP.includes("SSH_ASKPASS_REQUIRE=force"))
  assert.ok(D.WRAP.includes('ssh "$@"'))
  assert.ok(D.WRAP.includes('printf \'\\033]0;%s\\007\' "$0"'), "re-asserts the host name as the tab title")
  assert.ok(D.WRAP_PLAIN.includes('ssh "$@"'))
  assert.ok(D.WRAP_PLAIN.includes("$0"))
  assert.ok(!D.WRAP.includes("undefined"))
})

test("display helpers handle old and new hosts", () => {
  assert.equal(D.displayName({ name: "Box", host: "192.0.2.1" }), "Box")
  assert.equal(D.displayName({ host: "192.0.2.1" }), "192.0.2.1")
  assert.equal(D.target({ username: "deploy", host: "192.0.2.1", port: 22 }), "deploy@192.0.2.1")
  assert.equal(D.target({ username: "deploy", host: "192.0.2.1", port: 2200 }), "deploy@192.0.2.1:2200")
  assert.equal(D.target({ host: "192.0.2.1", port: 22 }), "192.0.2.1")
  assert.ok(D.hasSecret({ hasSecret: true }))
  assert.ok(D.hasSecret({ hasPassword: true }))
  assert.ok(!D.hasSecret({}))
  assert.equal(D.secretKey("abc"), "host-abc")
})

test("import normalizes old export records", () => {
  const legacy = {
    id: "h1",
    name: "Old",
    host: "10.0.0.1",
    port: 2200,
    username: "deploy",
    keyPath: "",
    hasPassword: true,
  }
  const record = D.normalizeImportedHost(legacy)
  assert.deepEqual(record, {
    id: "h1",
    name: "Old",
    host: "10.0.0.1",
    port: 2200,
    username: "deploy",
    auth: "password",
    keyPath: "",
    hasSecret: true,
    icon: "host",
  })
  const keyLegacy = { id: "h2", name: "Key", host: "h", keyPath: "~/.ssh/id_rsa", hasSecret: true, icon: "cloud", color: "#22d3ee", group: " Work " }
  const keyRecord = D.normalizeImportedHost(keyLegacy)
  assert.equal(keyRecord.auth, "key")
  assert.equal(keyRecord.keyPath, "~/.ssh/id_rsa")
  assert.equal(keyRecord.icon, "cloud")
  assert.equal(keyRecord.color, "#22d3ee")
  assert.equal(keyRecord.group, "Work")
  assert.equal(D.normalizeImportedHost({ id: "x", host: "h" }), null)
  assert.equal(D.normalizeImportedHost(null), null)
})

test("sshCommand is copyable and preserves lastConnectedAt on import", () => {
  const h = { host: "srv.test", port: 2222, username: "deploy", auth: "key", keyPath: "~/.ssh/id_ed25519" }
  assert.equal(D.sshCommand(h), "ssh -p 2222 -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=accept-new -- deploy@srv.test")
  const spaced = { host: "srv.test", port: 22, username: "deploy", auth: "key", keyPath: "/tmp/my key" }
  assert.equal(D.sshCommand(spaced), "ssh -p 22 -i '/tmp/my key' -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=accept-new -- deploy@srv.test")

  const withLast = D.normalizeImportedHost({ id: "h3", name: "N", host: "198.51.100.4", group: "Work", lastConnectedAt: "2026-12-20T10:00:00.000Z" })
  assert.equal(withLast.lastConnectedAt, "2026-12-20T10:00:00.000Z")
  assert.equal(withLast.group, "Work")
  const noLast = D.normalizeImportedHost({ id: "h4", name: "N2", host: "198.51.100.5" })
  assert.equal(noLast.lastConnectedAt, undefined)
})

test("Termial extraction handles all backup shapes and keeps passwords aside", () => {
  const data = {
    connections: [
      { id: "c1", name: "Prod", host: "10.0.0.5", port: 2200, username: "deploy", password: "secret", group: "Work" },
      { label: "Box", ip: "10.0.0.6", user: "deploy", privateKeyPath: "~/.ssh/id_ed25519", tags: ["Infra"] },
      { host: "10.0.0.7", sshPort: 2022, password: "p2" },
    ],
  }
  const hosts = D.termialHosts(data, () => "gen-1")
  assert.equal(hosts.length, 3)
  assert.equal(hosts[0].id, "c1")
  assert.equal(hosts[0].auth, "password")
  assert.equal(hosts[0].hasSecret, true)
  assert.equal(hosts[0]._secret, "secret")
  assert.equal(hosts[0].group, "Work")
  assert.equal(hosts[0].icon, "terminal")
  assert.equal(hosts[1].id, "gen-1")
  assert.equal(hosts[1].name, "Box")
  assert.equal(hosts[1].auth, "key")
  assert.equal(hosts[1].keyPath, "~/.ssh/id_ed25519")
  assert.equal(hosts[1].group, "Infra")
  assert.equal(hosts[2].port, 2022)
  assert.equal(hosts[2].group, "Personal")
  assert.equal(D.termialHosts({ hosts: [{ host: "a" }] }, () => "x").length, 1)
  assert.equal(D.termialHosts({ data: { connections: [{ address: "b" }] } }, () => "x").length, 1)
  assert.deepEqual(D.termialHosts({ nope: true }, () => "x"), [])
})

test("isoUtc formats the same timestamps as Date.toISOString", () => {
  const samples = [0, 1, 999, 1000, 951782400000, 1700000000123, 1797584383000, 4102444800000, 253402300799999]
  for (const ms of samples) assert.equal(D.isoUtc(ms), new Date(ms).toISOString(), String(ms))
  for (let i = 0; i < 200; i += 1) {
    const ms = Math.floor(Math.random() * 4102444800000)
    assert.equal(D.isoUtc(ms), new Date(ms).toISOString(), String(ms))
  }
})

test("wrappers mirror ssh stderr into a per-session log", () => {
  assert.equal(D.logPath("tok"), D.LOG_DIR + "/tok.log")
  assert.ok(D.LOG_DIR.length > 1 && D.LOG_DIR !== "/tmp/ssh-manager-logs")
  for (const script of [D.WRAP, D.WRAP_PLAIN]) {
    assert.ok(script.includes('log_dir=$1'))
    assert.ok(script.includes('log_id=$2'))
    assert.ok(script.includes('shift 2'))
    assert.ok(script.includes('ssh "$@" 2> >(head -c 65536 | tee -a "$log" >&2; cat >/dev/null)'))
    assert.ok(script.includes("ssh-manager: exit code"))
    assert.ok(script.includes("umask 077"))
    assert.ok(script.includes('[ ! -O "$log_dir" ]'))
    assert.ok(script.includes("set -C; : >"))
  }
  assert.ok(D.WRAP.includes('SSH_ASKPASS="$d/ap"'))
  assert.ok(!D.WRAP.includes("S3cret"))
})

test("every connection trusts a new host key once and still refuses a changed one", () => {
  const hosts = [
    { host: "srv.test", port: 2222, username: "deploy", auth: "password" },
    { host: "srv.test", port: 22, username: "deploy", auth: "key", keyPath: "~/.ssh/id_ed25519" },
    { host: "srv.test", port: 22, username: "deploy", auth: "agent", keyPath: "" },
  ]
  for (const h of hosts) {
    for (const withSecret of [false, true]) {
      const args = D.sshArgs(h, withSecret)
      assert.ok(args.includes("StrictHostKeyChecking=accept-new"))
      assert.ok(!args.includes("StrictHostKeyChecking=no"))
      assert.equal(args.includes("NumberOfPasswordPrompts=1"), withSecret)
    }
  }
  assert.equal(D.knownHostsKeySpec({ host: "srv.test", port: 22 }), "srv.test")
  assert.equal(D.knownHostsKeySpec({ host: "srv.test", port: 2222 }), "[srv.test]:2222")
})

test("key permission script repairs open modes and reports clear failures", () => {
  const KEY_FIXTURE = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nfixture\n-----END " + "OPENSSH PRIVATE KEY-----\n"
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sshm-key-"))
  const run = (key, extra) =>
    spawnSync("/bin/sh", ["-c", D.KEY_PERM_SCRIPT, "sh"], {
      encoding: "utf8",
      env: Object.assign({}, process.env, { SSHM_KEY: key }, extra || {}),
    })
  const modeOf = (file) => fs.statSync(file).mode & 0o777
  try {
    const key = path.join(dir, "id_ed25519_test")
    fs.writeFileSync(key, KEY_FIXTURE)
    fs.chmodSync(key, 0o644)
    let result = run(key)
    assert.equal(result.status, 0)
    assert.equal(result.stdout.trim(), "sshm-key-ok")
    assert.equal(modeOf(key), 0o600, "open original key is chmodded to 600")

    // A key with path spaces under ~ resolves against HOME and is fixed in place.
    fs.mkdirSync(path.join(dir, ".ssh"))
    const tildeKey = path.join(dir, ".ssh", "id test")
    fs.writeFileSync(tildeKey, KEY_FIXTURE)
    fs.chmodSync(tildeKey, 0o640)
    result = run("~/.ssh/id test", { HOME: dir })
    assert.equal(result.stdout.trim(), "sshm-key-ok")
    assert.equal(modeOf(tildeKey), 0o600)

    // Relative key paths resolve against the terminal working directory.
    const relKey = path.join(dir, "rel key")
    fs.writeFileSync(relKey, KEY_FIXTURE)
    fs.chmodSync(relKey, 0o604)
    result = run("rel key", { SSHM_DIR: dir })
    assert.equal(result.stdout.trim(), "sshm-key-ok")
    assert.equal(modeOf(relKey), 0o600)

    // An owner-unreadable key is also repaired in place.
    const closedKey = path.join(dir, "closed key")
    fs.writeFileSync(closedKey, KEY_FIXTURE)
    fs.chmodSync(closedKey, 0o000)
    result = run(closedKey)
    assert.equal(result.stdout.trim(), "sshm-key-ok")
    assert.equal(modeOf(closedKey), 0o600)

    // Already closed key stays untouched and success is reported.
    result = run(relKey)
    assert.equal(result.stdout.trim(), "sshm-key-ok")
    assert.equal(modeOf(relKey), 0o600)

    const notKey = path.join(dir, "not-a-key")
    fs.writeFileSync(notKey, "ordinary user file\n")
    fs.chmodSync(notKey, 0o644)
    result = run(notKey)
    assert.equal(result.status, 1)
    assert.equal(result.stdout.trim(), "sshm-key-error:not-key")
    assert.equal(modeOf(notKey), 0o644, "unrelated file mode is not changed")

    result = run(path.join(dir, "missing"))
    assert.equal(result.status, 1)
    assert.equal(result.stdout.trim(), "sshm-key-error:not-file")

    assert.equal(D.keyPermissionErrorKey({ ok: true, stdout: "sshm-key-ok\n" }), "")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:chmod\n" }), "error.keyChmod")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:owner\n" }), "error.keyOwner")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:mode\n" }), "error.keyMode")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:stat\n" }), "error.keyStat")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:not-key\n" }), "error.keyNotKey")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "sshm-key-error:unreadable\n" }), "error.keyUnreadable")
    assert.equal(D.keyPermissionErrorKey({ ok: false, stdout: "", error: "denied" }), "error.keyPermission")
    assert.equal(D.keyPermissionErrorKey({ ok: true, stdout: "unexpected\n" }), "error.keyPermission")
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

const CHANGED_KEY_LOG = [
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
  "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
  "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!",
  "The fingerprint for the ED25519 key sent by the remote host is",
  "SHA256:NewFingerprintValue1234567890abcdef.",
  "Add correct host key in /Users/me/.ssh/known_hosts to get rid of this message.",
  "Offending ED25519 key in /Users/me/.ssh/known_hosts:12",
  '  ssh-keygen -f "/Users/me/.ssh/known_hosts" -R "203.0.113.21"',
  "Host key for 203.0.113.21 has changed and you have strict checking enabled.",
  "Host key verification failed.",
  "ssh-manager: exit code 255",
].join("\n")

test("cleanLog removes terminal escapes and parseHostKeyError reads ssh's warning", () => {
  assert.equal(D.cleanLog("\x1b]0;example-host\x07\x1b[31mHello\x1b[0m\r\nWorld\n"), "Hello\nWorld")
  assert.equal(D.parseHostKeyError("ssh: connect to host x: Connection refused"), null)
  const issue = D.parseHostKeyError(CHANGED_KEY_LOG)
  assert.equal(issue.keyType, "ED25519")
  assert.equal(issue.newFingerprint, "SHA256:NewFingerprintValue1234567890abcdef")
  assert.equal(issue.offendingFile, "/Users/me/.ssh/known_hosts")
  assert.equal(issue.offendingLine, 12)
  assert.equal(issue.knownHostsFile, "/Users/me/.ssh/known_hosts")
  assert.equal(issue.hostSpec, "203.0.113.21")
  assert.match(D.parseFailureReason(CHANGED_KEY_LOG), /Host key verification failed/)
  assert.equal(D.parseHostKeyError(CHANGED_KEY_LOG.replace("ssh-manager: exit code 255", "")), null)
  const bannerOnly = CHANGED_KEY_LOG.replace(
    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n",
    "",
  )
  assert.equal(D.parseHostKeyError(bannerOnly), null, "a bare banner line is not an OpenSSH warning")
  assert.equal(
    D.parseHostKeyError(CHANGED_KEY_LOG.replace("IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n", "")),
    null,
  )
  const shadowed =
    "The fingerprint for the ED25519 key sent by the remote host is\nSHA256:AttackerFingerprintValue1234567890\n" +
    CHANGED_KEY_LOG
  const parsed = D.parseHostKeyError(shadowed)
  assert.equal(parsed.newFingerprint, "SHA256:NewFingerprintValue1234567890abcdef", "banner lines cannot shadow warning fields")
})

test("parseFailureReason surfaces connection errors", () => {
  assert.equal(D.parseFailureReason("ssh-manager: connecting to example-host\nssh: connect to host 203.0.113.21 port 22: Connection refused\nssh-manager: exit code 255"), "ssh: connect to host 203.0.113.21 port 22: Connection refused")
  assert.equal(D.parseFailureReason("deploy@203.0.113.21: Permission denied (publickey,password)."), "deploy@203.0.113.21: Permission denied (publickey,password).")
  assert.equal(D.parseFailureReason(""), "")
})

test("import validation rejects option-shaped hosts/users and bad key paths", () => {
  assert.equal(D.normalizeImportedHost({ id: "h1", name: "X", host: "-oProxyCommand=evil" }), null)
  assert.equal(D.normalizeImportedHost({ id: "h1", name: "X", host: "ok.test", username: "-bad" }), null)
  assert.equal(D.normalizeImportedHost({ id: "../x", name: "X", host: "ok.test" }), null)
  assert.equal(D.normalizeImportedHost({ id: "h1", name: "X", host: "ok.test", auth: "key", keyPath: "bad\npath" }), null)
  assert.equal(D.validHostId("h1"), true)
  assert.equal(D.validHostId("bad/id"), false)
  assert.ok(D.validKeyPath("~/.ssh/id_ed25519"))
  assert.ok(!D.validKeyPath("bad\npath"))
  const same = { host: "a.test", port: 22, username: "u", auth: "key", keyPath: "k" }
  assert.ok(D.sameConnection(same, Object.assign({}, same)))
  assert.ok(!D.sameConnection(same, Object.assign({}, same, { host: "b.test" })))
  assert.ok(!D.sameConnection(same, Object.assign({}, same, { keyPath: "other" })))
  assert.ok(D.MAX_IMPORT_BYTES > 0 && D.MAX_IMPORT_HOSTS > 0)
  assert.equal(D.secretLine("tok", "pw"), "SSHM-tok:pw\n")
  assert.equal(D.cleanLog("a\nssh-manager: secret prompt ready\nb"), "a\nb")
})

test("log and known_hosts path validation constrain file access", () => {
  assert.ok(D.validLogPath(D.logPath("id-1")))
  assert.ok(!D.validLogPath(D.LOG_DIR + "/../evil.log"))
  assert.ok(!D.validLogPath("/tmp/other.log"))
  assert.ok(D.validKnownHostsPath("/Users/me/.ssh/known_hosts"))
  assert.ok(D.validKnownHostsPath("~/.ssh/known_hosts"))
  assert.ok(!D.validKnownHostsPath("/tmp/evil_known_hosts"))
  assert.ok(!D.validKnownHostsPath("/Users/me/.ssh/known_hosts\n"))
  assert.ok(D.LOG_READ_BYTES > 0 && D.LOG_READ_BYTES <= 131072)
  assert.ok(D.MAX_HOSTS >= D.MAX_IMPORT_HOSTS)
  assert.ok(D.WRAP.includes("head -c 65536"))
})

test("post-quantum options are inserted before the destination and quoted for copying", () => {
  const h = { host: "203.0.113.10", port: 2222, username: "deploy", auth: "password" }
  const pq = [
    "-o",
    "KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
    "-o",
    "HostKeyAlgorithms=^ssh-mldsa44-ed25519",
  ]
  assert.deepEqual(D.sshArgs(h, true, pq), [
    "-p",
    "2222",
    "-o",
    "PreferredAuthentications=password,keyboard-interactive",
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    "NumberOfPasswordPrompts=1",
    ...pq,
    "--",
    "deploy@203.0.113.10",
  ])
  assert.equal(
    D.sshCommand(h, ["-o", "KexAlgorithms=^mlkem768x25519-sha256"]),
    "ssh -p 2222 -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new -o KexAlgorithms=^mlkem768x25519-sha256 -- deploy@203.0.113.10",
  )
  assert.equal(D.sshCommand(h, ["-o", "KexAlgorithms=^mlkem768x25519-sha256,invalid value"]).includes("'KexAlgorithms=^mlkem768x25519-sha256,invalid value'"), true)
  assert.deepEqual(D.sshArgs(h, false), [
    "-p",
    "2222",
    "-o",
    "PreferredAuthentications=password,keyboard-interactive",
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "StrictHostKeyChecking=accept-new",
    "--",
    "deploy@203.0.113.10",
  ])
})

test("Windows copy command uses double-quote safe quoting and key paths reject shell metacharacters", () => {
  const h = { host: "srv.test", port: 22, username: "deploy", auth: "key", keyPath: "C:\\my keys\\id_ed25519" }
  assert.ok(D.validKeyPath(h.keyPath))
  assert.ok(!D.validKeyPath("C:\\keys\\id\"$(calc)"))
  assert.ok(!D.validKeyPath("/keys/$HOME/id"))
  assert.ok(!D.validKeyPath("/keys/%PATH%/id"))
  const command = D.sshCommand(h, [], "win32")
  assert.ok(command.includes('-i "C:\\my keys\\id_ed25519"'))
  assert.ok(!command.includes("'C:\\my keys\\id_ed25519'"))
})
