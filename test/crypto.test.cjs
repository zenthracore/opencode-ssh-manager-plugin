"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const C = require("../gui/crypto")

// Encrypts a fixture the same way Termial does: PBKDF2-SHA256(100000) + AES-256-GCM,
// payload = iv(12) | tag(16) | ciphertext, all base64.
const FIXTURE = {
  encrypted: true,
  version: 1,
  salt: "AQIDBAUGBwgJCgsMDQ4PEA==",
  data: "EBESExQVFhcYGRobey6TnHBkTo3f5YLnrZFO0l3f10mHZbFmmubOrXJJC5SVnPOvwKwB+fRAnZ3/FyE8DkFf5aDsktAw2UkbNItxUAe5GCba6JoaHoah4MUTkw8BDXB5DoB7Vq4yb5gYzFPK8sXrFswRCeD1XwvTAGwb/hvlnvo3iIgxpGAl3OB+dW/Q7acigCHUh4msHQVOxDiZvZfSKo12R8DNpGaxC+n8XCDm3rUCq9txInsf14F1Yy7rMk87Tt+609eQ0KSzFzzOZqRWwbCINosp2lRmVnA4H85Qv1y6+tEv9A9HI8xtdxlOrUDL0hqA676vauXWt42BIZlxHDjgFX2j71ouO2t4oghqys8ApJPbA3Bb3GwY8M2kotqB",
}

test("decrypts an encrypted Termial backup", () => {
  const data = C.decryptTermial(JSON.stringify(FIXTURE), "test-pass")
  assert.equal(data.connections.length, 2)
  assert.equal(data.connections[0].host, "10.0.0.5")
  assert.equal(data.connections[0].password, "pw1")
  assert.equal(data.connections[1].privateKeyPath, "~/.ssh/id_ed25519")
})

test("rejects an oversized Termial salt before deriving a key", async () => {
  const hugeSalt = Buffer.alloc(4096).toString("base64")
  const huge = Object.assign({}, FIXTURE, { salt: hugeSalt })
  assert.throws(
    () => C.decryptTermial(JSON.stringify(huge), "test-pass"),
    /Unsupported Termial backup format/,
  )
  await assert.rejects(
    () => C.decryptTermialAsync(JSON.stringify(huge), "test-pass"),
    /Unsupported Termial backup format/,
  )
})

test("rejects a wrong password or corrupted payload", () => {
  assert.throws(() => C.decryptTermial(JSON.stringify(FIXTURE), "nope"), /Wrong password or corrupted Termial backup/)
  const bad = Object.assign({}, FIXTURE, { data: Buffer.alloc(40).toString("base64") })
  assert.throws(() => C.decryptTermial(JSON.stringify(bad), "test-pass"), /Wrong password or corrupted Termial backup/)
})

test("passes unencrypted backups through and rejects unsupported shapes", () => {
  const plain = { connections: [{ host: "198.51.100.4" }] }
  assert.deepEqual(C.decryptTermial(JSON.stringify(plain), "x"), plain)
  assert.throws(() => C.decryptTermial(JSON.stringify({ encrypted: true, version: 2, salt: "AA==", data: "AA==" }), "x"), /Unsupported Termial backup format/)
  assert.throws(() => C.decryptTermial(JSON.stringify({ encrypted: true, version: 1, salt: "AA==", data: "AA==" }), "x"), /Encrypted data too short/)
})

test("async chunked decrypt matches the sync result and yields to the scheduler", async () => {
  let yields = 0
  const data = await C.decryptTermialAsync(JSON.stringify(FIXTURE), "test-pass", {
    wait: async () => {
      yields += 1
    },
    now: () => Date.now(),
  })
  assert.equal(data.connections.length, 2)
  assert.equal(data.connections[0].password, "pw1")
  assert.ok(yields > 0, "heavy work must yield between chunks")

  await assert.rejects(
    () => C.decryptTermialAsync(JSON.stringify(FIXTURE), "nope", { wait: async () => {}, now: () => Date.now() }),
    /Wrong password or corrupted Termial backup/,
  )
})

test("async decrypt without a scheduler runs synchronously and matches sync", async () => {
  const data = await C.decryptTermialAsync(JSON.stringify(FIXTURE), "test-pass")
  const sync = C.decryptTermial(JSON.stringify(FIXTURE), "test-pass")
  assert.deepEqual(data, sync)
})

test("module file lives under gui/", () => {
  assert.ok(fs.existsSync(path.join(__dirname, "..", "gui", "crypto.js")))
})

const nodeCrypto = require("node:crypto")

test("AES-256-GCM with AAD interoperates with Node crypto and rejects tampering", () => {
  const key = Uint8Array.from(nodeCrypto.randomBytes(32))
  const iv = Uint8Array.from(nodeCrypto.randomBytes(12))
  const plain = C.utf8Encode("vault payload")
  const aad = C.utf8Encode("sshm-vault|1|keychain")
  const { ciphertext, tag } = C.aes256GcmEncrypt(key, iv, plain, aad)

  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", Buffer.from(key), Buffer.from(iv))
  decipher.setAAD(Buffer.from(aad))
  decipher.setAuthTag(Buffer.from(tag))
  const nodePlain = Buffer.concat([decipher.update(Buffer.from(ciphertext)), decipher.final()])
  assert.equal(C.utf8Decode(new Uint8Array(nodePlain)), "vault payload")

  const out = C.aes256GcmDecrypt(key, iv, ciphertext, tag, aad, "VAULT_DECRYPT_FAILED")
  assert.equal(C.utf8Decode(out), "vault payload")
  assert.throws(
    () => C.aes256GcmDecrypt(key, iv, ciphertext, tag, C.utf8Encode("other"), "VAULT_DECRYPT_FAILED"),
    /VAULT_DECRYPT_FAILED/,
  )
  const badTag = new Uint8Array(tag)
  badTag[0] ^= 1
  assert.throws(
    () => C.aes256GcmDecrypt(key, iv, ciphertext, badTag, aad, "VAULT_DECRYPT_FAILED"),
    /VAULT_DECRYPT_FAILED/,
  )

  // Node-encrypted ciphertext decrypts with the pure-JS implementation.
  const iv2 = Uint8Array.from(nodeCrypto.randomBytes(12))
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", Buffer.from(key), Buffer.from(iv2))
  cipher.setAAD(Buffer.from(aad))
  const ct = Buffer.concat([cipher.update(Buffer.from("interop")), cipher.final()])
  const nodeTag = cipher.getAuthTag()
  const back = C.aes256GcmDecrypt(key, iv2, Uint8Array.from(ct), Uint8Array.from(nodeTag), aad)
  assert.equal(C.utf8Decode(back), "interop")
})

test("async vault primitives match Node crypto and yield to the scheduler", async () => {
  let yields = 0
  const sched = {
    active: true,
    wait: async () => {
      yields += 1
    },
    now: () => Date.now(),
  }
  const key = Uint8Array.from(nodeCrypto.randomBytes(32))
  const iv = Uint8Array.from(nodeCrypto.randomBytes(12))
  const text = "async payload ".repeat(40)
  const plain = C.utf8Encode(text)
  const aad = C.utf8Encode("sshm-vault|1|password")
  const enc = await C.aes256GcmEncryptAsync(key, iv, plain, aad, sched)
  assert.ok(yields > 0, "chunked encryption yields")
  const dec = await C.aes256GcmDecryptAsync(key, iv, enc.ciphertext, enc.tag, sched, aad, "VAULT_DECRYPT_FAILED")
  assert.equal(C.utf8Decode(dec), text)
  await assert.rejects(
    () =>
      C.aes256GcmDecryptAsync(key, iv, enc.ciphertext, enc.tag, sched, C.utf8Encode("other"), "VAULT_BAD_PASSWORD"),
    /VAULT_BAD_PASSWORD/,
  )

  const salt = Uint8Array.from(nodeCrypto.randomBytes(16))
  const derived = await C.pbkdf2Sha256Async(C.utf8Encode("vault-pass-1"), salt, 1000, 32, sched)
  const expected = nodeCrypto.pbkdf2Sync(Buffer.from("vault-pass-1"), Buffer.from(salt), 1000, 32, "sha256")
  assert.deepEqual(Buffer.from(derived), expected)

  const b64 = C.b64Encode(plain)
  assert.deepEqual(await C.b64DecodeAsync(b64, sched), plain)
  assert.equal(await C.utf8DecodeAsync(plain, sched), text)
})

test("secure random helper uses OS entropy and rejects malformed output", async () => {
  const posix = C.randomBytesCommand(32, false)
  assert.equal(posix.program, "/bin/sh")
  assert.ok(posix.args[1].includes("dd if=/dev/urandom"))
  assert.equal(posix.args[3], "32")
  const win = C.randomBytesCommand(16, true)
  assert.equal(win.program, "powershell")
  assert.ok(win.args.at(-1).includes("RandomNumberGenerator"))

  const bytes = Buffer.from(nodeCrypto.randomBytes(24))
  let seen
  const out = await C.randomBytesAsync(24, async (spec) => {
    seen = spec
    return { ok: true, stdout: bytes.toString("base64") + "\n", stderr: "" }
  })
  assert.deepEqual(Buffer.from(out), bytes)
  assert.equal(seen.program, "/bin/sh")
  await assert.rejects(() => C.randomBytesAsync(24, async () => ({ ok: false, stdout: "" })), /secure random bytes/)
  await assert.rejects(() => C.randomBytesAsync(24, async () => ({ ok: true, stdout: "AAAA" })), /secure random bytes/)
  await assert.rejects(() => C.randomBytesAsync(0, async () => ({ ok: true, stdout: "" })), /Invalid random byte count/)
})
