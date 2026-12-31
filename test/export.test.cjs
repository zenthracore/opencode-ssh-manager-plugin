"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const nodeCrypto = require("node:crypto")
const E = require("../gui/export")

const scheduler = () => ({ active: true, wait: async () => {}, now: () => 0 })
const nodeRandom = async (count) => Uint8Array.from(nodeCrypto.randomBytes(count))

// Builds an encrypted export the same way the plugin does, but with Node's crypto, to check the
// format from the other side. `iterations` is kept low in tests that do not test the default.
function sealExport(payload, password, options = {}) {
  const iterations = options.iterations || 10000
  const version = options.version || E.EXPORT_VERSION
  const secretsIncluded = options.secretsIncluded === true
  const salt = nodeCrypto.randomBytes(16)
  const iv = nodeCrypto.randomBytes(12)
  const saltB64 = salt.toString("base64")
  const key = nodeCrypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, 32, "sha256")
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv)
  const aad =
    version === E.LEGACY_EXPORT_VERSION
      ? `sshm-export|2|pbkdf2-sha256|aes-256-gcm|${iterations}|${saltB64}`
      : E.exportAad(iterations, saltB64, version, secretsIncluded)
  cipher.setAAD(Buffer.from(aad, "utf8"))
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), "utf8")), cipher.final()])
  const envelope = {
    format: E.EXPORT_FORMAT,
    version,
    encrypted: true,
    kdf: E.EXPORT_KDF,
    cipher: E.EXPORT_CIPHER,
    iterations,
    salt: saltB64,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  }
  if (version === E.EXPORT_VERSION) envelope.secretsIncluded = secretsIncluded
  return envelope
}

test("encrypted export uses documented v3 parameters, hides plaintext and interoperates with Node crypto", async () => {
  const payload = JSON.stringify({
    version: 1,
    exportedAt: "2026-01-01T00:00:00.000Z",
    hosts: [{ id: "h1", name: "example-host", host: "203.0.113.21", username: "deploy" }],
  })
  let yields = 0
  const sched = { active: true, wait: async () => { yields += 1 }, now: () => 0 }
  const envelope = await E.encryptExportAsync(payload, "test-pass", { random: nodeRandom, sched })
  assert.equal(envelope.format, "sshm-export")
  assert.equal(envelope.version, 3)
  assert.equal(envelope.encrypted, true)
  assert.equal(envelope.kdf, "pbkdf2-sha256")
  assert.equal(envelope.cipher, "aes-256-gcm")
  assert.equal(envelope.iterations, 600000)
  assert.equal(envelope.secretsIncluded, false, "secrets are opt-in and off by default")
  assert.equal(Buffer.from(envelope.salt, "base64").length, 16)
  assert.equal(Buffer.from(envelope.iv, "base64").length, 12)
  assert.equal(Buffer.from(envelope.tag, "base64").length, 16)
  assert.ok(yields > 0, "chunked PBKDF2/AES-GCM yields to the scheduler")
  const text = JSON.stringify(envelope)
  assert.ok(!text.includes("example-host"))
  assert.ok(!text.includes("203.0.113.21"))
  assert.ok(!text.includes("deploy"))
  assert.equal(E.exportAad(envelope.iterations, envelope.salt), E.exportAad(envelope.iterations, envelope.salt, 3, false))

  const key = nodeCrypto.pbkdf2Sync(
    Buffer.from("test-pass", "utf8"),
    Buffer.from(envelope.salt, "base64"),
    envelope.iterations,
    32,
    "sha256",
  )
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"))
  decipher.setAAD(Buffer.from(E.exportAad(envelope.iterations, envelope.salt, 3, false), "utf8"))
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"))
  const plain = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()])
  assert.equal(plain.toString("utf8"), payload)

  const back = await E.decryptExportAsync(envelope, "test-pass", scheduler())
  assert.deepEqual(back, JSON.parse(payload))
})

test("v3 encrypted export with secrets binds the opt-in flag and keeps the map inside the ciphertext", async () => {
  const payload = JSON.stringify({
    version: 1,
    exportedAt: "2026-01-01T00:00:00.000Z",
    hosts: [{ id: "h1", name: "example-host", host: "203.0.113.21", username: "deploy", hasSecret: true }],
    secrets: { h1: "S3cret!" },
  })
  const envelope = await E.encryptExportAsync(payload, "test-pass", {
    random: nodeRandom,
    sched: scheduler(),
    includeSecrets: true,
  })
  assert.equal(envelope.version, 3)
  assert.equal(envelope.secretsIncluded, true)
  assert.notEqual(
    E.exportAad(envelope.iterations, envelope.salt, 3, true),
    E.exportAad(envelope.iterations, envelope.salt, 3, false),
    "the authenticated header distinguishes exports with and without secrets",
  )
  const text = JSON.stringify(envelope)
  assert.ok(!text.includes("example-host"))
  assert.ok(!text.includes("S3cret!"))
  assert.ok(!text.includes("secrets\":{"))
  assert.ok(!text.includes('"secrets"'))

  const base = E.exportAad(envelope.iterations, envelope.salt, 3, true)
  assert.ok(base.endsWith("|secrets"))
  const key = nodeCrypto.pbkdf2Sync(
    Buffer.from("test-pass", "utf8"),
    Buffer.from(envelope.salt, "base64"),
    envelope.iterations,
    32,
    "sha256",
  )
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"))
  decipher.setAAD(Buffer.from(base, "utf8"))
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"))
  const plain = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()])
  assert.equal(plain.toString("utf8"), payload)

  const back = await E.decryptExportAsync(envelope, "test-pass", scheduler())
  assert.deepEqual(back, JSON.parse(payload))

  // Flipping the authenticated header flag must fail authentication.
  await assert.rejects(
    () => E.decryptExportAsync(Object.assign({}, envelope, { secretsIncluded: false }), "test-pass", scheduler()),
    /Wrong password or corrupted export/,
  )
})

test("legacy version 2 encrypted exports remain readable and never advertise secrets", async () => {
  const payload = { version: 1, exportedAt: "2026-01-01T00:00:00.000Z", hosts: [{ id: "h1", host: "203.0.113.21" }] }
  const good = sealExport(payload, "test-pass", { version: E.LEGACY_EXPORT_VERSION, iterations: 10000 })
  assert.equal(good.version, 2)
  assert.equal("secretsIncluded" in good, false)
  const parsed = E.parseEncryptedExport(good)
  assert.equal(parsed.version, 2)
  assert.equal(parsed.secretsIncluded, false, "legacy files can never claim included secrets")
  assert.deepEqual(await E.decryptExportAsync(good, "test-pass", scheduler()), payload)

  // Even if a v2 file carries an extra flag in its JSON, it is not part of the legacy format.
  const withFlag = Object.assign({}, good, { secretsIncluded: true })
  assert.equal(E.parseEncryptedExport(withFlag).secretsIncluded, false)
  assert.deepEqual(await E.decryptExportAsync(withFlag, "test-pass", scheduler()), payload)
})

test("encrypted export rejects wrong passwords and any tampered field", async () => {
  const payload = { version: 1, exportedAt: "2026-01-01T00:00:00.000Z", hosts: [{ id: "h1", host: "203.0.113.21" }] }
  const good = sealExport(payload, "test-pass", { iterations: 10000 })
  assert.deepEqual(await E.decryptExportAsync(good, "test-pass", scheduler()), payload)
  await assert.rejects(
    () => E.decryptExportAsync(good, "wrong-pass", scheduler()),
    /Wrong password or corrupted export/,
  )

  for (const field of ["ciphertext", "tag", "iv", "salt"]) {
    const bytes = Buffer.from(good[field], "base64")
    bytes[0] ^= 1
    const tampered = Object.assign({}, good, { [field]: bytes.toString("base64") })
    await assert.rejects(
      () => E.decryptExportAsync(tampered, "test-pass", scheduler()),
      /Wrong password or corrupted export/,
      "tampered " + field + " must fail authentication",
    )
  }

  // Changing the iteration count changes both the derived key and the AAD-bound header.
  const tamperedIterations = Object.assign({}, good, { iterations: 11000 })
  await assert.rejects(
    () => E.decryptExportAsync(tamperedIterations, "test-pass", scheduler()),
    /Wrong password or corrupted export/,
  )

  // The version and secrets-included flag are authenticated too.
  await assert.rejects(
    () => E.decryptExportAsync(Object.assign({}, good, { version: 2 }), "test-pass", scheduler()),
    /Wrong password or corrupted export/,
  )
  await assert.rejects(
    () => E.decryptExportAsync(Object.assign({}, good, { secretsIncluded: true }), "test-pass", scheduler()),
    /Wrong password or corrupted export/,
  )
})

test("encrypted export header validation accepts v2/v3 and rejects unsupported or weak shapes", () => {
  const good = sealExport({ version: 1, hosts: [] }, "test-pass", { iterations: 10000 })
  assert.equal(E.isEncryptedExport(good), true)
  assert.equal(E.isEncryptedExport({ version: 1, exportedAt: "x", hosts: [] }), false)
  assert.equal(E.isEncryptedExport([{ id: "h1" }]), false)
  assert.equal(E.isEncryptedExport(null), false)
  assert.equal(E.isEncryptedExport({ encrypted: true }), true)

  assert.ok(E.parseEncryptedExport(good))
  const noFlag = Object.assign({}, good)
  delete noFlag.secretsIncluded
  const legacy = sealExport({ version: 1, hosts: [] }, "test-pass", { version: 2, iterations: 10000 })
  assert.ok(E.parseEncryptedExport(legacy), "v2 without secretsIncluded stays valid")
  const badShapes = [
    Object.assign({}, good, { format: "other" }),
    Object.assign({}, good, { version: 1 }),
    Object.assign({}, good, { version: 4 }),
    Object.assign({}, good, { encrypted: false }),
    Object.assign({}, good, { kdf: "scrypt" }),
    Object.assign({}, good, { cipher: "aes-128-gcm" }),
    Object.assign({}, good, { iterations: 9999 }),
    Object.assign({}, good, { iterations: 5000001 }),
    Object.assign({}, good, { iterations: 10000.5 }),
    Object.assign({}, good, { salt: "AAAA" }),
    Object.assign({}, good, { iv: "not base64!" }),
    Object.assign({}, good, { tag: good.tag.slice(0, 8) + "!" }),
    Object.assign({}, good, { ciphertext: "" }),
    Object.assign({}, good, { ciphertext: "A" }),
    noFlag,
    Object.assign({}, good, { secretsIncluded: "true" }),
    Object.assign({}, good, { secretsIncluded: 1 }),
    null,
    [],
  ]
  for (const shape of badShapes) {
    assert.equal(E.parseEncryptedExport(shape), null)
  }
  return Promise.all(
    [
      Object.assign({}, good, { format: "sshm-export", version: 1 }),
      Object.assign({}, good, { version: 4 }),
      Object.assign({}, good, { kdf: "scrypt" }),
      Object.assign({}, good, { iterations: 1000 }),
      noFlag,
    ].map((shape) =>
      assert.rejects(() => E.decryptExportAsync(shape, "test-pass", scheduler()), /Unsupported encrypted export format/),
    ),
  )
})

test("encryptExportAsync requires a secure random provider and valid iterations", async () => {
  await assert.rejects(() => E.encryptExportAsync("{}", "test-pass", {}), /Could not generate secure random bytes/)
  await assert.rejects(
    () => E.encryptExportAsync("{}", "test-pass", { random: nodeRandom, iterations: 100 }),
    /Invalid export iteration count/,
  )
})
