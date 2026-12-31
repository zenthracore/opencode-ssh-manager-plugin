"use strict"

// Encrypted host-store vault.
//
// The Store value `hosts` always holds an encrypted envelope:
//
//   { format: "sshm-vault", version: 1, unlock: "keychain" | "password",
//     key: {...}, data: { iv, ciphertext, tag } }
//
// The payload is JSON `{ format: "sshm-content", version: 1, hosts, secrets, settings }`.
// One random AES-256-GCM data-encryption key (DEK) protects the payload. In the always-on
// "keychain" mode the DEK lives in the OS keychain (Secrets) and host passwords stay in their
// existing `host-<id>` keychain entries. In the opt-in "password" mode the DEK is wrapped with
// PBKDF2-SHA256 (600000 iterations, random salt) from the user's master password and host
// passwords live only inside the encrypted payload.
//
// Legacy plaintext store values (a bare host array or `{ hosts: [...] }`) are migrated once:
// generate DEK -> encrypt -> verify decrypt -> write envelope. Any failure leaves the plaintext
// untouched and puts the vault into an explicit error state; nothing is ever silently
// downgraded to plaintext.

const D = require("./definition")
const Crypto = require("./crypto")

const VAULT_FORMAT = "sshm-vault"
const VAULT_VERSION = 1
const CONTENT_FORMAT = "sshm-content"
const CONTENT_VERSION = 1
const DEK_SECRET = "sshm-vault-dek"
const DEVICE_DEK_SECRET = "sshm-vault-device-dek"
const DEK_BYTES = 32
const IV_BYTES = 12
const SALT_BYTES = 16
const TAG_BYTES = 16
const PBKDF2_ITERATIONS = 600000
const MIN_ITERATIONS = 100000
const MAX_ITERATIONS = 5000000
const MIN_PASSWORD = 8
const PQC_KEX = ["auto", "prefer", "require"]
const PQC_HOST_KEY = ["auto", "prefer", "require"]
const DEFAULT_SETTINGS = { kex: "prefer", hostKey: "auto" }

// Additional authenticated data binds the envelope header fields to the ciphertexts.
const dataAad = (unlock) => VAULT_FORMAT + "|" + VAULT_VERSION + "|" + String(unlock)
const wrapAad = (iterations, saltB64) => VAULT_FORMAT + "-key|" + VAULT_VERSION + "|" + String(iterations) + "|" + String(saltB64)

function vaultError(key, detail) {
  const error = new Error(key)
  error.vaultKey = key
  if (detail) error.vaultDetail = String(detail)
  return error
}

function normalizeSettings(value) {
  const source = value && typeof value === "object" ? value : {}
  return {
    kex: PQC_KEX.includes(source.kex) ? source.kex : DEFAULT_SETTINGS.kex,
    hostKey: PQC_HOST_KEY.includes(source.hostKey) ? source.hostKey : DEFAULT_SETTINGS.hostKey,
  }
}

const cloneSettings = (value) => normalizeSettings(value)
const cloneSecrets = (value) => Object.assign({}, value || {})
const cloneHosts = (value) => (Array.isArray(value) ? value.map((host) => Object.assign({}, host)) : [])

function cloneContent(content) {
  return {
    hosts: cloneHosts(content && content.hosts),
    secrets: cloneSecrets(content && content.secrets),
    settings: cloneSettings(content && content.settings),
  }
}

function emptyContent() {
  return { hosts: [], secrets: {}, settings: normalizeSettings(null) }
}

function decodeB64(text, expectedLength) {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 !== 0) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null
  let bytes
  try {
    bytes = Crypto.b64Decode(text)
  } catch (error) {
    return null
  }
  if (expectedLength !== undefined && bytes.length !== expectedLength) return null
  return bytes
}

function sameBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i]
  return diff === 0
}

// Parses and validates the envelope header without any secrets. Returns null when the shape is
// not a supported vault envelope.
function parseEnvelope(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  if (raw.format !== VAULT_FORMAT || raw.version !== VAULT_VERSION) return null
  if (raw.unlock !== "keychain" && raw.unlock !== "password") return null
  const data = raw.data
  if (!data || typeof data !== "object") return null
  if (!decodeB64(data.iv, IV_BYTES) || !decodeB64(data.tag, TAG_BYTES)) return null
  const ciphertext = decodeB64(data.ciphertext)
  if (!ciphertext || ciphertext.length === 0) return null
  const cleanData = { iv: data.iv, ciphertext: data.ciphertext, tag: data.tag }

  if (raw.unlock === "keychain") {
    const keyObj = raw.key
    if (keyObj !== undefined && (!keyObj || typeof keyObj !== "object" || Array.isArray(keyObj))) return null
    const id = keyObj && keyObj.id !== undefined ? keyObj.id : DEK_SECRET
    if (typeof id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(id)) return null
    return { format: VAULT_FORMAT, version: VAULT_VERSION, unlock: "keychain", key: { id }, data: cleanData }
  }

  const key = raw.key
  if (!key || typeof key !== "object") return null
  const iterations = Number(key.iterations)
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) return null
  if (!decodeB64(key.salt, SALT_BYTES)) return null
  if (!decodeB64(key.iv, IV_BYTES)) return null
  if (!decodeB64(key.ciphertext, DEK_BYTES) || !decodeB64(key.tag, TAG_BYTES)) return null
  return {
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    unlock: "password",
    key: {
      iterations,
      salt: key.salt,
      iv: key.iv,
      ciphertext: key.ciphertext,
      tag: key.tag,
    },
    data: cleanData,
  }
}

function isEnvelopeish(raw) {
  return (
    !!raw &&
    typeof raw === "object" &&
    !Array.isArray(raw) &&
    (raw.format !== undefined || raw.unlock !== undefined || raw.data !== undefined || raw.key !== undefined)
  )
}

function normalizeStoredHost(host) {
  const copy = Object.assign({}, host)
  if (copy.auth !== "key" && copy.auth !== "agent" && copy.auth !== "password") {
    copy.auth = copy.keyPath ? "key" : "password"
  }
  // A legacy key-auth record without a usable key path cannot be a key-file login. Treat it as
  // agent auth so it never carries a saved secret into an unrestricted authentication attempt.
  if (copy.auth === "key" && !D.validKeyPath(copy.keyPath)) copy.auth = "agent"
  return copy
}

function normalizeContent(parsed, mode) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null
  if (parsed.format !== CONTENT_FORMAT || parsed.version !== CONTENT_VERSION) return null
  if (!Array.isArray(parsed.hosts)) return null
  for (const host of parsed.hosts) {
    if (!host || typeof host !== "object" || Array.isArray(host)) return null
  }
  const secrets = {}
  if (mode === "password" && parsed.secrets !== undefined) {
    if (!parsed.secrets || typeof parsed.secrets !== "object" || Array.isArray(parsed.secrets)) return null
    for (const id of Object.keys(parsed.secrets)) {
      if (typeof parsed.secrets[id] !== "string") return null
      secrets[id] = parsed.secrets[id]
    }
  }
  return {
    hosts: parsed.hosts.map(normalizeStoredHost),
    secrets,
    settings: normalizeSettings(parsed.settings),
  }
}

// Serializes compare-then-write Keychain operations across every vault instance in this
// process. The queue is keyed by the Keychain entry name, so unrelated entries never block each
// other while rollback still cannot interleave with a concurrent delete/overwrite of the same
// entry (for example another OpenCode window forgetting the device key).
const keychainQueues = new Map()
// Monotonic per-entry ownership tokens let a transaction distinguish its own Keychain mutation
// from a later mutation by another vault instance in this process, even when both wrote the same
// secret value.
let keychainOwnerSeq = 0
const keychainOwners = new Map()
function bumpKeychainOwner(name) {
  const owner = ++keychainOwnerSeq
  keychainOwners.set(name, owner)
  return owner
}

function withKeychainLock(name, fn) {
  const previous = keychainQueues.get(name) || Promise.resolve()
  const run = previous.then(fn, fn)
  const settled = run.then(
    () => {},
    () => {},
  )
  keychainQueues.set(name, settled)
  settled.then(() => {
    if (keychainQueues.get(name) === settled) keychainQueues.delete(name)
  })
  return run
}

function createVault(app) {
  const { env, services, bump } = app
  const { Store, Dialog, Toast, System, Secrets, Process } = services

  const hostsStore = Store.Value("hosts", null)

  const state = {
    status: "loading",
    mode: "keychain",
    busy: false,
    operation: "",
    errorKey: "",
    errorDetail: "",
    hosts: [],
    secrets: {},
    settings: normalizeSettings(null),
    deviceRemembered: false,
  }

  // Private material and bookkeeping.
  let dek = null // Uint8Array in memory while unlocked
  let wrappedKey = null // password-mode key block reused on re-encrypt
  let committed = emptyContent()
  let lastRaw = "null"
  let chain = Promise.resolve()
  let initStarted = false
  let lockEpoch = 0
  let contentSeq = 0
  let activeOp = null
  let activeWrite = null
  let opSeq = 0

  const T = (key, params) => env.T(key, params)

  // ---- helpers -----------------------------------------------------------------------------

  function enqueue(fn) {
    const run = chain.then(fn, fn)
    chain = run.then(
      () => {},
      () => {},
    )
    return run
  }

  function advanceEpoch() {
    lockEpoch += 1
    contentSeq += 1
  }

  // Every mutating vault operation acquires one synchronous token before awaiting anything.
  // A stale continuation may only clear busy or roll back external state if its token is still
  // the active one and the vault epoch/store still match what the operation started with.
  function beginOp(name) {
    if (state.busy) return null
    const op = { name, token: ++opSeq, epoch: lockEpoch }
    activeOp = op
    state.busy = true
    state.operation = name
    bump()
    return op
  }

  function isActiveOp(op) {
    return !!op && activeOp === op && state.busy && state.operation === op.name
  }

  function endOp(op) {
    if (!isActiveOp(op)) return false
    activeOp = null
    state.busy = false
    state.operation = ""
    bump()
    return true
  }

  function scheduler() {
    const wait =
      typeof task !== "undefined" && task && typeof task.wait === "function" ? () => task.wait() : () => Promise.resolve()
    const now = typeof System.Now === "function" ? () => System.Now() : () => 0
    return { wait, now, active: true }
  }

  const isWindows = () => typeof process !== "undefined" && !!process && process.platform === "win32"

  function rawText(raw) {
    return raw === undefined ? "null" : JSON.stringify(raw)
  }

  function cloneRaw(raw) {
    return raw === undefined ? null : JSON.parse(JSON.stringify(raw))
  }

  function errorMessage(error) {
    if (error && error.vaultKey) return T(error.vaultKey)
    return D.errorText(error)
  }

  function secretsAvailable() {
    return typeof Secrets.Available !== "function" || !!Secrets.Available()
  }

  async function randomBytes(count) {
    try {
      return await Crypto.randomBytesAsync(count, (spec) => Process.RunAsync(spec), { windows: isWindows() })
    } catch (error) {
      throw vaultError("vault.error.random", D.errorText(error))
    }
  }

  // ---- envelope crypto ---------------------------------------------------------------------

  async function encryptContent(content, key, unlock) {
    const payload = {
      format: CONTENT_FORMAT,
      version: CONTENT_VERSION,
      hosts: content.hosts,
      secrets: unlock === "password" ? content.secrets : {},
      settings: normalizeSettings(content.settings),
    }
    const plaintext = Crypto.utf8Encode(JSON.stringify(payload))
    const iv = await randomBytes(IV_BYTES)
    const encrypted = await Crypto.aes256GcmEncryptAsync(key, iv, plaintext, dataAad(unlock), scheduler())
    return {
      iv: Crypto.b64Encode(iv),
      ciphertext: Crypto.b64Encode(encrypted.ciphertext),
      tag: Crypto.b64Encode(encrypted.tag),
    }
  }

  async function decryptEnvelope(envelope, key, expectedMode) {
    const mode = expectedMode || envelope.unlock
    const iv = decodeB64(envelope.data.iv, IV_BYTES)
    const ciphertext = decodeB64(envelope.data.ciphertext)
    const tag = decodeB64(envelope.data.tag, TAG_BYTES)
    if (!iv || !ciphertext || !tag) throw vaultError("vault.error.corrupt", "invalid data encoding")
    let plain
    try {
      plain = await Crypto.aes256GcmDecryptAsync(
        key,
        iv,
        ciphertext,
        tag,
        scheduler(),
        dataAad(mode),
        "VAULT_DECRYPT_FAILED",
      )
    } catch (error) {
      throw vaultError("vault.error.corrupt", D.errorText(error))
    }
    try {
      const json = await Crypto.utf8DecodeAsync(plain, scheduler())
      return JSON.parse(json)
    } catch (error) {
      throw vaultError("vault.error.corrupt", D.errorText(error))
    }
  }

  async function deriveKek(password, salt, iterations) {
    return Crypto.pbkdf2Sha256Async(Crypto.utf8Encode(password), salt, iterations, 32, scheduler())
  }

  async function wrapDek(keyBytes, password) {
    const salt = await randomBytes(SALT_BYTES)
    const iterations = PBKDF2_ITERATIONS
    const saltB64 = Crypto.b64Encode(salt)
    const kek = await deriveKek(password, salt, iterations)
    const iv = await randomBytes(IV_BYTES)
    const wrapped = await Crypto.aes256GcmEncryptAsync(kek, iv, keyBytes, wrapAad(iterations, saltB64), scheduler())
    return {
      iterations,
      salt: saltB64,
      iv: Crypto.b64Encode(iv),
      ciphertext: Crypto.b64Encode(wrapped.ciphertext),
      tag: Crypto.b64Encode(wrapped.tag),
    }
  }

  async function unwrapDek(keyBlock, password) {
    const parsed = parseEnvelope({
      format: VAULT_FORMAT,
      version: VAULT_VERSION,
      unlock: "password",
      key: keyBlock,
      data: { iv: "AAAAAAAAAAAAAAAA", ciphertext: "AAAA", tag: "AAAAAAAAAAAAAAAAAAAAAA==" },
    })
    if (!parsed) throw vaultError("vault.error.corrupt", "invalid wrapped key")
    const salt = decodeB64(parsed.key.salt, SALT_BYTES)
    const iv = decodeB64(parsed.key.iv, IV_BYTES)
    const ciphertext = decodeB64(parsed.key.ciphertext, DEK_BYTES)
    const tag = decodeB64(parsed.key.tag, TAG_BYTES)
    if (!salt || !iv || !ciphertext || !tag) throw vaultError("vault.error.corrupt", "invalid wrapped key")
    const kek = await deriveKek(password, salt, parsed.key.iterations)
    try {
      const raw = await Crypto.aes256GcmDecryptAsync(
        kek,
        iv,
        ciphertext,
        tag,
        scheduler(),
        wrapAad(parsed.key.iterations, parsed.key.salt),
        "VAULT_BAD_PASSWORD",
      )
      if (raw.length !== DEK_BYTES) throw new Error("bad key length")
      return raw
    } catch (error) {
      throw vaultError("vault.wrongPassword", D.errorText(error))
    }
  }

  async function buildKeychainEnvelope(content, keyBytes) {
    return {
      format: VAULT_FORMAT,
      version: VAULT_VERSION,
      unlock: "keychain",
      key: { id: DEK_SECRET },
      data: await encryptContent(content, keyBytes, "keychain"),
    }
  }

  async function buildPasswordEnvelope(content, keyBytes, keyBlock) {
    return {
      format: VAULT_FORMAT,
      version: VAULT_VERSION,
      unlock: "password",
      key: Object.assign({}, keyBlock),
      data: await encryptContent(content, keyBytes, "password"),
    }
  }

  async function verifyEnvelope(envelope, keyBytes, mode, expectedContent) {
    const parsed = await decryptEnvelope(envelope, keyBytes, mode)
    const content = normalizeContent(parsed, mode)
    if (!content) throw vaultError("vault.error.corrupt", "verification failed")
    if (expectedContent) {
      const expected = {
        hosts: expectedContent.hosts,
        secrets: mode === "password" ? expectedContent.secrets : {},
        settings: normalizeSettings(expectedContent.settings),
      }
      const actual = {
        hosts: content.hosts,
        secrets: content.secrets,
        settings: content.settings,
      }
      if (JSON.stringify(actual) !== JSON.stringify(expected)) {
        throw vaultError("vault.error.corrupt", "verification mismatch")
      }
    }
  }

  function writeRawEnvelope(envelope) {
    const text = JSON.stringify(envelope)
    const previous = lastRaw
    lastRaw = text
    try {
      hostsStore.Set(envelope)
    } catch (error) {
      lastRaw = previous
      throw error
    }
  }

  function restoreRaw(raw) {
    const value = raw === undefined ? null : raw
    try {
      hostsStore.Set(value)
      lastRaw = rawText(value)
      return true
    } catch (error) {
      console.warn("ssh-manager vault restore failed", error)
      return false
    }
  }

  async function readKeychainDek(id) {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    let stored
    try {
      stored = await Secrets.GetAsync(id)
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    if (!stored) throw vaultError("vault.error.missingKey")
    const bytes = decodeB64(String(stored).trim(), DEK_BYTES)
    if (!bytes) throw vaultError("vault.error.missingKey", "invalid key encoding")
    return bytes
  }

  // Optional "remember on this device" key for master-password mode: the raw vault DEK is
  // stored in the OS keychain under its own name so the vault can auto-unlock at launch while the
  // store envelope stays wrapped by the master password. Removing it (forget / lock now / disable /
  // reset / master-password change failure) immediately restores the password requirement.
  // Deletes one keychain entry and confirms absence. A missing entry is success; a refused or
  // silent deletion leaves GetAsync returning a value and fails closed.
  async function keychainGetUnlocked(name) {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    let value
    try {
      value = await Secrets.GetAsync(name)
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    return typeof value === "string" && value !== "" ? value : ""
  }

  async function keychainSetUnlocked(name, value) {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    const saved = await Secrets.SetAsync(name, value)
    if (saved) bumpKeychainOwner(name)
    return saved
  }

  async function keychainDeleteVerifiedUnlocked(name) {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    let deleteError = null
    try {
      await Secrets.DeleteAsync(name)
    } catch (error) {
      deleteError = error
    }
    let left
    try {
      left = await Secrets.GetAsync(name)
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    if (left) throw vaultError("vault.error.keychain", deleteError ? D.errorText(deleteError) : "")
    // Advance ownership only after read-back confirms the entry is absent, so a refused or
    // silently ignored delete cannot invalidate another transaction's ownership token.
    return bumpKeychainOwner(name)
  }

  async function keychainSetOwnedUnlocked(name, value) {
    const saved = await keychainSetUnlocked(name, value)
    return { saved: !!saved, owner: saved ? keychainOwners.get(name) || null : null }
  }

  async function keychainTakeUnlocked(name) {
    const old = await keychainGetUnlocked(name)
    if (old === "") return { old: "", owner: null, deleted: false, verified: true }
    let deleteError = null
    try {
      await Secrets.DeleteAsync(name)
    } catch (error) {
      deleteError = error
    }
    let left
    try {
      left = await Secrets.GetAsync(name)
    } catch (error) {
      // Deletion may have happened but absence cannot be verified. Return the snapshot so the
      // caller can restore it instead of losing the credential or keeping an inconsistent host.
      return {
        old,
        owner: deleteError ? null : bumpKeychainOwner(name),
        deleted: true,
        verified: false,
        error: vaultError("vault.error.keychain", D.errorText(error)),
      }
    }
    if (left) {
      return {
        old,
        owner: null,
        deleted: false,
        verified: true,
        error: vaultError("vault.error.keychain", deleteError ? D.errorText(deleteError) : ""),
      }
    }
    return { old, owner: bumpKeychainOwner(name), deleted: true, verified: true }
  }

  function keychainTake(name) {
    return withKeychainLock(name, () => keychainTakeUnlocked(name))
  }

  async function keychainDeleteExactUnlocked(name, expected) {
    const current = await keychainGetUnlocked(name)
    if (current !== expected) return { deleted: false, owner: null, mismatch: true }
    if (current === "") return { deleted: false, owner: null, mismatch: false }
    const owner = await keychainDeleteVerifiedUnlocked(name)
    return { deleted: true, owner, mismatch: false }
  }

  function keychainDeleteExact(name, expected) {
    return withKeychainLock(name, () => keychainDeleteExactUnlocked(name, expected))
  }

  async function keychainReplaceUnlocked(name, expectedOld, value) {
    const current = await keychainGetUnlocked(name)
    if (current !== expectedOld) return { saved: false, owner: null, mismatch: true }
    const saved = await keychainSetUnlocked(name, value)
    return { saved: !!saved, owner: saved ? keychainOwners.get(name) || null : null, mismatch: false }
  }

  function keychainReplace(name, expectedOld, value) {
    return withKeychainLock(name, () => keychainReplaceUnlocked(name, expectedOld, value))
  }

  function keychainDeleteVerified(name) {
    return withKeychainLock(name, () => keychainDeleteVerifiedUnlocked(name))
  }

  function keychainSet(name, value) {
    return withKeychainLock(name, () => keychainSetUnlocked(name, value))
  }

  function keychainSetOwned(name, value) {
    return withKeychainLock(name, () => keychainSetOwnedUnlocked(name, value))
  }

  async function removeDeviceKeyQuiet() {
    try {
      await keychainDeleteVerified(DEVICE_DEK_SECRET)
      return true
    } catch (error) {
      console.warn("ssh-manager device key cleanup failed", error)
      return false
    }
  }

  // Removes the device key only when it still holds the stale value this check read. A
  // concurrent rotation to a new valid key must survive: the conditional delete runs under
  // the per-entry Keychain lock and compares the current value first.
  async function removeDeviceKeyIfCurrent(stored) {
    try {
      await keychainDeleteExact(DEVICE_DEK_SECRET, stored)
    } catch (error) {
      console.warn("ssh-manager device key cleanup failed", error)
    }
  }

  async function deleteDeviceKeyStrict() {
    await keychainDeleteVerified(DEVICE_DEK_SECRET)
  }

  // Returns `{ keyBytes, content }` when the keychain device key decrypts this envelope, or null
  // (locked). Missing, malformed, or stale device keys never produce an error gate: the user can
  // still unlock with the master password, and a key that cannot decrypt the current envelope is
  // removed as stale.
  async function tryDeviceUnlock(envelope) {
    if (!secretsAvailable()) return null
    let stored
    try {
      stored = await Secrets.GetAsync(DEVICE_DEK_SECRET)
    } catch (error) {
      return null
    }
    if (!stored) return null
    const keyBytes = decodeB64(String(stored).trim(), DEK_BYTES)
    if (!keyBytes) {
      await removeDeviceKeyIfCurrent(stored)
      return null
    }
    try {
      const parsed = await decryptEnvelope(envelope, keyBytes, "password")
      const content = normalizeContent(parsed, "password")
      if (!content) throw vaultError("vault.error.corrupt", "invalid content")
      return { keyBytes, content }
    } catch (error) {
      await removeDeviceKeyIfCurrent(stored)
      return null
    }
  }

  // Must be called while holding the per-entry lock for DEK_SECRET. A fresh vault adopts an
  // existing valid Keychain DEK instead of overwriting it, so two first writers cannot leave the
  // committed envelope encrypted under a key that is no longer installed.
  async function ensureKeychainDekUnlocked() {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    if (dek && dek.length === DEK_BYTES) {
      const stored = await keychainGetUnlocked(DEK_SECRET)
      if (stored === "") throw vaultError("vault.error.missingKey")
      const current = decodeB64(stored.trim(), DEK_BYTES)
      if (!current || !sameBytes(current, dek)) throw vaultError("vault.error.locked")
      return dek
    }
    const stored = await keychainGetUnlocked(DEK_SECRET)
    if (stored !== "") {
      const existing = decodeB64(stored.trim(), DEK_BYTES)
      if (!existing) throw vaultError("vault.error.missingKey", "invalid key encoding")
      dek = existing
      return existing
    }
    const bytes = await randomBytes(DEK_BYTES)
    let saved
    try {
      saved = await keychainSetUnlocked(DEK_SECRET, Crypto.b64Encode(bytes))
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    if (!saved) throw vaultError("vault.error.keychain")
    dek = bytes
    return bytes
  }

  // ---- state transitions -------------------------------------------------------------------

  function finishUnlocked(info) {
    lockEpoch += 1
    contentSeq += 1
    state.mode = info.mode
    state.status = "unlocked"
    state.errorKey = ""
    state.errorDetail = ""
    state.busy = false
    state.operation = ""
    activeOp = null
    state.hosts = cloneHosts(info.content.hosts)
    state.secrets = info.mode === "password" ? cloneSecrets(info.content.secrets) : {}
    state.settings = cloneSettings(info.content.settings)
    state.deviceRemembered = !!info.deviceRemembered
    committed = cloneContent({
      hosts: state.hosts,
      secrets: state.mode === "password" ? state.secrets : {},
      settings: state.settings,
    })
    dek = info.dekBytes || null
    wrappedKey = info.wrapped || null
  }

  function clearHostSecret() {
    if (!env.form || !env.editors || !env.editors.secretEd) return
    env.form.showSecret = false
    env.editors.secretEd.SetText("")
  }

  function enterError(key, detail) {
    const wasUnlocked = state.status === "unlocked"
    lockEpoch += 1
    contentSeq += 1
    state.status = "error"
    state.errorKey = key || "vault.error.corrupt"
    state.errorDetail = detail ? String(detail).slice(0, 400) : ""
    state.busy = false
    state.operation = ""
    activeOp = null
    state.hosts = []
    state.secrets = {}
    state.settings = normalizeSettings(null)
    state.deviceRemembered = false
    committed = emptyContent()
    dek = null
    wrappedKey = null
    clearHostSecret()
    if (wasUnlocked && typeof env.resetSessions === "function") env.resetSessions()
    bump()
  }

  function lockToLocked(envelope) {
    lockEpoch += 1
    contentSeq += 1
    state.status = "locked"
    state.mode = "password"
    state.busy = false
    state.operation = ""
    activeOp = null
    state.errorKey = ""
    state.errorDetail = ""
    state.hosts = []
    state.secrets = {}
    state.settings = normalizeSettings(null)
    state.deviceRemembered = false
    committed = emptyContent()
    dek = null
    wrappedKey = envelope ? envelope.key : null
    clearHostSecret()
    if (typeof env.resetSessions === "function") env.resetSessions()
    bump()
  }

  function setCachedContent(content, mode) {
    state.hosts = cloneHosts(content.hosts)
    state.secrets = mode === "password" ? cloneSecrets(content.secrets) : {}
    state.settings = cloneSettings(content.settings)
    committed = cloneContent({
      hosts: state.hosts,
      secrets: state.secrets,
      settings: state.settings,
    })
  }

  function commitFailure(error, seq) {
    state.hosts = cloneHosts(committed.hosts)
    state.secrets = cloneSecrets(committed.secrets)
    state.settings = cloneSettings(committed.settings)
    bump()
  }

  function syncExternalSessions(previousHosts, nextHosts) {
    if (typeof env.findSession !== "function" || typeof env.closeSession !== "function") return
    const next = new Map((nextHosts || []).map((host) => [host && host.id, host]))
    for (const old of previousHosts || []) {
      if (!old || !old.id) continue
      const current = next.get(old.id)
      const changed =
        !current ||
        !D.sameConnection(old, current) ||
        D.hasSecret(old) !== D.hasSecret(current)
      if (changed && env.findSession(old.id)) env.closeSession(old.id)
    }
  }

  // ---- loading, migration, external changes ------------------------------------------------

  async function migrateLegacy(content) {
    const startEpoch = lockEpoch
    const startRaw = rawText(hostsStore.Get())
    let createdKey = false
    let writtenKey = ""
    let previousKeySecret = null
    let keyOwner = null
    try {
      if (!secretsAvailable()) throw vaultError("vault.error.keychain")
      await withKeychainLock(DEK_SECRET, async () => {
        if (lockEpoch !== startEpoch || rawText(hostsStore.Get()) !== startRaw) {
          throw vaultError("vault.error.locked")
        }
        previousKeySecret = (await keychainGetUnlocked(DEK_SECRET)) || null
        const keyBytes = await randomBytes(DEK_BYTES)
        if (lockEpoch !== startEpoch || rawText(hostsStore.Get()) !== startRaw) {
          throw vaultError("vault.error.locked")
        }
        writtenKey = Crypto.b64Encode(keyBytes)
        createdKey = true
        const saved = await keychainSetUnlocked(DEK_SECRET, writtenKey)
        if (!saved) throw vaultError("vault.error.keychain")
        keyOwner = keychainOwners.get(DEK_SECRET) || null
        const envelope = await buildKeychainEnvelope(content, keyBytes)
        await verifyEnvelope(envelope, keyBytes, "keychain", content)
        if (lockEpoch !== startEpoch || rawText(hostsStore.Get()) !== startRaw) {
          throw vaultError("vault.error.locked")
        }
        const held = await keychainGetUnlocked(DEK_SECRET)
        if (held !== writtenKey) throw vaultError("vault.error.locked")
        if (lockEpoch !== startEpoch || rawText(hostsStore.Get()) !== startRaw) {
          throw vaultError("vault.error.locked")
        }
        writeRawEnvelope(envelope)
        createdKey = false
        const previousHosts = cloneHosts(state.hosts)
        advanceEpoch()
        finishUnlocked({ mode: "keychain", content, dekBytes: keyBytes, wrapped: null })
        syncExternalSessions(previousHosts, content.hosts)
        bump()
      })
    } catch (error) {
      if (createdKey) {
        const restored = await restoreKeychainConditional(DEK_SECRET, previousKeySecret, writtenKey, keyOwner)
        if (!restored) console.warn("ssh-manager vault key cleanup failed")
      }
      enterError(error.vaultKey || "vault.error.migrate", error.vaultDetail || D.errorText(error))
    }
  }

  function legacyContent(raw) {
    const list = Array.isArray(raw) ? raw : raw && Array.isArray(raw.hosts) ? raw.hosts : null
    if (!list) return null
    for (const host of list) {
      if (!host || typeof host !== "object" || Array.isArray(host)) return null
    }
    return {
      hosts: list.map(normalizeStoredHost),
      secrets: {},
      settings: normalizeSettings(null),
    }
  }

  async function loadFromStore() {
    const raw = hostsStore.Get()
    lastRaw = rawText(raw)
    state.errorKey = ""
    state.errorDetail = ""
    if (raw === null || raw === undefined) {
      if (state.mode === "password") {
        enterError("vault.error.corrupt", "store cleared while password vault was not unlocked")
        return
      }
      finishUnlocked({ mode: "keychain", content: emptyContent(), dekBytes: null, wrapped: null })
      bump()
      return
    }

    if (isEnvelopeish(raw)) {
      const envelope = parseEnvelope(raw)
      if (!envelope) {
        lastRaw = rawText(raw)
        enterError("vault.error.corrupt", "invalid envelope")
        return
      }
      if (state.mode === "password" && envelope.unlock === "keychain") {
        lastRaw = rawText(raw)
        enterError("vault.error.corrupt", "keychain envelope replaced password vault")
        return
      }
      if (envelope.unlock === "password") {
        // Password mode starts locked unless the user explicitly remembered this device. The
        // master password itself is never stored anywhere.
        const device = await tryDeviceUnlock(envelope)
        if (device) {
          finishUnlocked({
            mode: "password",
            content: device.content,
            dekBytes: device.keyBytes,
            wrapped: envelope.key,
            deviceRemembered: true,
          })
          bump()
          return
        }
        lockEpoch += 1
        state.status = "locked"
        state.mode = "password"
        state.errorKey = ""
        state.errorDetail = ""
        state.hosts = []
        state.secrets = {}
        state.settings = normalizeSettings(null)
        state.deviceRemembered = false
        committed = emptyContent()
        dek = null
        wrappedKey = envelope.key
        bump()
        return
      }
      try {
        const keyBytes = await readKeychainDek(envelope.key.id)
        const parsed = await decryptEnvelope(envelope, keyBytes, "keychain")
        const content = normalizeContent(parsed, "keychain")
        if (!content) throw vaultError("vault.error.corrupt", "invalid content")
        finishUnlocked({ mode: "keychain", content, dekBytes: keyBytes, wrapped: null })
        bump()
      } catch (error) {
        enterError(error.vaultKey || "vault.error.corrupt", error.vaultDetail || D.errorText(error))
      }
      return
    }

    if (state.mode === "password") {
      enterError("vault.error.corrupt", "plaintext store replaced password vault")
      return
    }
    const legacy = legacyContent(raw)
    if (!legacy) {
      enterError("vault.error.corrupt", "unknown store shape")
      return
    }
    await migrateLegacy(legacy)
  }

  function scheduleReloadRetry() {
    enqueue(async () => {
      try {
        await reloadExternal()
      } catch (error) {
        console.error("ssh-manager vault reload failed", error)
        enterError("vault.error.corrupt", D.errorText(error))
      }
    })
  }

  async function reloadExternal() {
    if (state.busy) {
      // An operation reserved the epoch and queued its body before this reload could run.
      // Retry after that queued work instead of dropping the already-consumed Changed event.
      scheduleReloadRetry()
      return
    }
    const raw = hostsStore.Get()
    const rawStartText = rawText(raw)
    if (rawStartText === lastRaw && state.status === "unlocked") return
    const epoch = lockEpoch
    if (raw === null || raw === undefined) {
      if (state.mode === "password") {
        // An external clear must never silently turn a password vault into an empty keychain vault.
        lastRaw = rawStartText
        enterError("vault.error.corrupt", "store cleared while password vault was not unlocked")
        return
      }
      if (state.status === "locked" || state.status === "error") {
        await loadFromStore()
        return
      }
      if (epoch !== lockEpoch) {
        scheduleReloadRetry()
        return
      }
      const previousHosts = cloneHosts(state.hosts)
      lastRaw = "null"
      finishUnlocked({ mode: "keychain", content: emptyContent(), dekBytes: null, wrapped: null })
      syncExternalSessions(previousHosts, [])
      bump()
      return
    }

    if (isEnvelopeish(raw)) {
      const envelope = parseEnvelope(raw)
      if (!envelope) {
        lastRaw = rawStartText
        enterError("vault.error.corrupt", "invalid envelope")
        return
      }
      if (state.mode === "password" && envelope.unlock === "keychain") {
        lastRaw = rawStartText
        enterError("vault.error.corrupt", "keychain envelope replaced password vault")
        return
      }
      if (state.status !== "unlocked") {
        await loadFromStore()
        return
      }
      if (envelope.unlock === "password") {
        if (state.mode !== "password" || !dek) {
          lastRaw = rawText(raw)
          lockToLocked(envelope)
          return
        }
        try {
          const parsed = await decryptEnvelope(envelope, dek, "password")
          if (
            epoch !== lockEpoch ||
            state.status !== "unlocked" ||
            state.mode !== "password" ||
            rawText(hostsStore.Get()) !== rawStartText
          ) {
            scheduleReloadRetry()
            return
          }
          const content = normalizeContent(parsed, "password")
          if (!content) throw vaultError("vault.error.corrupt", "invalid content")
          lastRaw = rawStartText
          wrappedKey = envelope.key
          const previousHosts = cloneHosts(state.hosts)
          advanceEpoch()
          setCachedContent(content, "password")
          syncExternalSessions(previousHosts, content.hosts)
          bump()
        } catch (error) {
          if (epoch !== lockEpoch || rawText(hostsStore.Get()) !== rawStartText) {
            scheduleReloadRetry()
            return
          }
          // Another window may have changed the master password: require unlocking again.
          lastRaw = rawStartText
          lockToLocked(envelope)
        }
        return
      }
      try {
        const keyBytes = await readKeychainDek(envelope.key.id)
        const parsed = await decryptEnvelope(envelope, keyBytes, "keychain")
        if (
          epoch !== lockEpoch ||
          state.status !== "unlocked" ||
          state.mode !== "keychain" ||
          rawText(hostsStore.Get()) !== rawStartText
        ) {
          scheduleReloadRetry()
          return
        }
        const content = normalizeContent(parsed, "keychain")
        if (!content) throw vaultError("vault.error.corrupt", "invalid content")
        lastRaw = rawStartText
        dek = keyBytes
        wrappedKey = null
        state.mode = "keychain"
        state.deviceRemembered = false
        const previousHosts = cloneHosts(state.hosts)
        advanceEpoch()
        setCachedContent(content, "keychain")
        syncExternalSessions(previousHosts, content.hosts)
        bump()
      } catch (error) {
        if (epoch !== lockEpoch || rawText(hostsStore.Get()) !== rawStartText) {
          scheduleReloadRetry()
          return
        }
        lastRaw = rawStartText
        enterError(error.vaultKey || "vault.error.corrupt", error.vaultDetail || D.errorText(error))
      }
      return
    }

    // Plaintext legacy value written while the vault is running (e.g. an older plugin build).
    if (state.mode === "password") {
      lastRaw = rawStartText
      enterError("vault.error.corrupt", "plaintext store replaced password vault")
      return
    }
    const legacy = legacyContent(raw)
    if (!legacy) {
      lastRaw = rawStartText
      enterError("vault.error.corrupt", "unknown store shape")
      return
    }
    lastRaw = rawStartText
    await migrateLegacy(legacy)
  }

  hostsStore.Changed.Connect(() => {
    const raw = hostsStore.Get()
    if (rawText(raw) === lastRaw) return
    enqueue(async () => {
      const current = hostsStore.Get()
      if (rawText(current) === lastRaw) return
      try {
        await reloadExternal()
      } catch (error) {
        console.error("ssh-manager vault reload failed", error)
        enterError("vault.error.corrupt", D.errorText(error))
      }
    })
  })

  async function init() {
    if (initStarted) return
    initStarted = true
    state.status = "loading"
    bump()
    await enqueue(async () => {
      try {
        await loadFromStore()
      } catch (error) {
        console.error("ssh-manager vault load failed", error)
        enterError("vault.error.corrupt", D.errorText(error))
      }
    })
  }

  async function retry() {
    if (state.busy) return false
    if (state.status !== "error" && state.status !== "locked") return false
    state.status = "loading"
    state.errorKey = ""
    state.errorDetail = ""
    state.busy = false
    bump()
    await enqueue(async () => {
      try {
        await reloadExternal()
      } catch (error) {
        console.error("ssh-manager vault retry failed", error)
        enterError("vault.error.corrupt", D.errorText(error))
      }
    })
    return state.status === "unlocked"
  }

  // ---- lock / unlock -----------------------------------------------------------------------

  async function lock() {
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    const settingsBusy = !!(
      env.settings &&
      (env.settings.exportBusy ||
        env.settings.exportEncryptedBusy ||
        env.settings.importBusy ||
        env.settings.termialBusy ||
        env.settings.clearBusy)
    )
    if (settingsBusy || !!(env.form && env.form.busy)) return false
    // "Lock now" must guarantee the next launch asks for the master password. Remove any device
    // key unconditionally (even if this session was unlocked with the password and never saw a
    // remembered key) before clearing memory; if removal fails, stay unlocked and report why.
    advanceEpoch()
    const op = beginOp("lock")
    if (!op) return false
    let failure = null
    let locked = false
    try {
      await enqueue(async () => {
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "unlocked" ||
          state.mode !== "password"
        ) {
          return
        }
        await deleteDeviceKeyStrict()
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "unlocked" ||
          state.mode !== "password"
        ) {
          return
        }
        state.deviceRemembered = false
        lockToLocked(null)
        locked = true
        Toast.Info(T("vault.locked"))
      })
    } catch (error) {
      failure = error
    }
    if (locked) return true
    if (failure) Toast.Error(T("vault.lockFailed"), errorMessage(failure))
    if (isActiveOp(op)) endOp(op)
    return false
  }

  async function unlock() {
    if (state.status !== "locked" || state.busy) return false
    const password = await Dialog.PromptAsync({
      title: T("vault.unlockTitle"),
      placeholder: T("vault.masterPasswordPlaceholder"),
      secret: true,
    })
    if (!password) return false
    if (state.status !== "locked" || state.busy) return false
    await chain
    if (state.status !== "locked" || state.busy) return false
    const op = beginOp("unlock")
    if (!op) return false
    let failure = ""
    let unlocked = false
    try {
      await enqueue(async () => {
        const rawEnvelope = hostsStore.Get()
        const rawStart = rawText(rawEnvelope)
        const envelope = parseEnvelope(rawEnvelope)
        if (!envelope || envelope.unlock !== "password") throw vaultError("vault.error.corrupt")
        const keyBytes = await unwrapDek(envelope.key, password)
        const parsed = await decryptEnvelope(envelope, keyBytes, "password")
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "locked" ||
          rawText(hostsStore.Get()) !== rawStart
        ) {
          throw vaultError("vault.error.corrupt")
        }
        const content = normalizeContent(parsed, "password")
        if (!content) throw vaultError("vault.error.corrupt")
        lastRaw = rawStart
        let remembered = false
        if (secretsAvailable()) {
          try {
            const stored = await Secrets.GetAsync(DEVICE_DEK_SECRET)
            if (stored) {
              const deviceBytes = decodeB64(String(stored).trim(), DEK_BYTES)
              if (deviceBytes && sameBytes(deviceBytes, keyBytes)) remembered = true
              else await removeDeviceKeyQuiet()
            }
          } catch (error) {
            remembered = false
          }
        }
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "locked" ||
          rawText(hostsStore.Get()) !== rawStart
        ) {
          throw vaultError("vault.error.corrupt")
        }
        finishUnlocked({
          mode: "password",
          content,
          dekBytes: keyBytes,
          wrapped: envelope.key,
          deviceRemembered: remembered,
        })
        unlocked = true
        Toast.Success(T("vault.unlocked"))
        bump()
      })
    } catch (error) {
      failure = error && error.vaultKey ? error.vaultKey : "vault.error.corrupt"
      console.warn("ssh-manager vault unlock failed", error)
    }
    if (unlocked) return true
    if (isActiveOp(op)) endOp(op)
    if (failure) Toast.Error(T("vault.unlockFailed"), T(failure))
    return false
  }

  // ---- password mode management ------------------------------------------------------------

  async function promptNewPassword() {
    const first = await Dialog.PromptAsync({
      title: T("vault.newPassword"),
      placeholder: T("vault.newPasswordPlaceholder"),
      secret: true,
    })
    if (!first) return ""
    if (first.length < MIN_PASSWORD) {
      Toast.Error(T("vault.passwordTooShort"))
      return ""
    }
    const second = await Dialog.PromptAsync({
      title: T("vault.repeatPassword"),
      placeholder: T("vault.repeatPasswordPlaceholder"),
      secret: true,
    })
    if (!second) return ""
    if (first !== second) {
      Toast.Error(T("vault.passwordMismatch"))
      return ""
    }
    return first
  }

  async function captureSecret(name) {
    let value
    try {
      value = await Secrets.GetAsync(name)
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    return typeof value === "string" && value !== "" ? value : null
  }

  async function getKeychainValue(name) {
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    let value
    try {
      value = await Secrets.GetAsync(name)
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    return typeof value === "string" && value !== "" ? value : ""
  }

  // Restores a Keychain entry only when the entry still holds the exact value this operation
  // wrote. The read/compare/write runs under the per-entry Keychain lock, so a concurrent writer
  // for the same entry (another vault instance, Lock now, or Forget device) either finishes
  // before the check or runs after it; a rollback can never resurrect a value that another
  // actor already replaced or deleted. Ownership is based on the Keychain value itself, not on
  // the shared hosts-store text: an external store write must not make this operation skip
  // undoing its own Keychain mutation and falsely report a complete rollback.

  async function restoreKeychainConditional(name, previous, expectedCurrent, expectedOwner) {
    return withKeychainLock(name, async () => {
      try {
        if (expectedOwner !== undefined && expectedOwner !== null && keychainOwners.get(name) !== expectedOwner) {
          return true
        }
        const held = await keychainGetUnlocked(name)
        if (held !== expectedCurrent) return true
        if (previous !== null && previous !== undefined && previous !== "") {
          return !!(await keychainSetUnlocked(name, previous))
        }
        await keychainDeleteVerifiedUnlocked(name)
        return true
      } catch (error) {
        console.warn("ssh-manager keychain rollback failed", error)
        return false
      }
    })
  }

  async function rememberDevice() {
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    if (state.deviceRemembered) return true
    if (!secretsAvailable()) {
      Toast.Error(T("vault.rememberFailed"), T("vault.error.keychain"))
      return false
    }
    if (!dek || dek.length !== DEK_BYTES) {
      Toast.Error(T("vault.rememberFailed"), T("vault.error.locked"))
      return false
    }
    advanceEpoch()
    const op = beginOp("remember")
    if (!op) return false
    const keyBytes = new Uint8Array(dek)
    const written = Crypto.b64Encode(keyBytes)
    let ok = false
    let failure = null
    try {
      await enqueue(async () => {
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === op.epoch &&
          state.status === "unlocked" &&
          state.mode === "password" &&
          !!dek &&
          sameBytes(dek, keyBytes)
        if (!guard()) throw vaultError("vault.error.locked")
        const previousDevice = (await keychainGetUnlocked(DEVICE_DEK_SECRET)) || null
        if (!guard()) throw vaultError("vault.error.locked")
        let replaced
        try {
          replaced = await keychainReplace(DEVICE_DEK_SECRET, previousDevice || "", written)
        } catch (error) {
          throw vaultError("vault.error.keychain", D.errorText(error))
        }
        if (replaced.mismatch) throw vaultError("vault.error.locked")
        if (!replaced.saved) throw vaultError("vault.error.keychain")
        if (!guard()) {
          await restoreKeychainConditional(DEVICE_DEK_SECRET, previousDevice, written, replaced.owner)
          throw vaultError("vault.error.locked")
        }
        state.deviceRemembered = true
        ok = true
        Toast.Success(T("vault.remembered"))
      })
    } catch (error) {
      failure = error
      console.warn("ssh-manager remember device failed", error)
      Toast.Error(T("vault.rememberFailed"), errorMessage(error))
    }
    if (isActiveOp(op)) endOp(op)
    else if (ok) bump()
    return ok
  }

  async function forgetDevice() {
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    advanceEpoch()
    const op = beginOp("forget")
    if (!op) return false
    let ok = false
    let failure = null
    try {
      await enqueue(async () => {
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "unlocked" ||
          state.mode !== "password"
        ) {
          throw vaultError("vault.error.locked")
        }
        await deleteDeviceKeyStrict()
        if (
          !isActiveOp(op) ||
          lockEpoch !== op.epoch ||
          state.status !== "unlocked" ||
          state.mode !== "password"
        ) {
          throw vaultError("vault.error.locked")
        }
        state.deviceRemembered = false
        ok = true
        Toast.Success(T("vault.forgotten"))
      })
    } catch (error) {
      failure = error
      console.warn("ssh-manager forget device failed", error)
      Toast.Error(T("vault.forgetFailed"), errorMessage(error))
    }
    if (isActiveOp(op)) endOp(op)
    else if (ok) bump()
    return ok
  }

  async function enablePassword() {
    if (state.status !== "unlocked" || state.mode !== "keychain" || state.busy) return false
    const password = await promptNewPassword()
    if (!password) return false
    if (state.status !== "unlocked" || state.mode !== "keychain" || state.busy) return false
    advanceEpoch()
    const op = beginOp("enable")
    if (!op) return false

    const startRaw = lastRaw
    const prevRaw = cloneRaw(hostsStore.Get())
    const prevDek = dek
    const hosts = cloneHosts(state.hosts)
    const settings = cloneSettings(state.settings)
    let ok = false
    let failure = null
    let rollbackIncomplete = false
    const deletedHosts = []
    let previousKeySecret = null
    let previousDeviceKey = null
    let oldKeyTouched = false
    let oldKeyOwner = null
    let deviceKeyTouched = false
    let deviceKeyOwner = null
    let wroteEnvelope = false
    let writtenRawText = ""
    try {
      await enqueue(async () => {
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === op.epoch &&
          state.status === "unlocked" &&
          state.mode === "keychain" &&
          state.operation === "enable" &&
          rawText(hostsStore.Get()) === startRaw
        try {
          if (!secretsAvailable()) throw vaultError("vault.error.keychain")
          if (!guard()) throw vaultError("vault.error.locked")
          const secretsMap = {}
          for (const host of hosts) {
            if (!host || typeof host.id !== "string") continue
            const value = await getKeychainValue(D.secretKey(host.id))
            if (value !== "") secretsMap[host.id] = value
          }
          if (!guard()) throw vaultError("vault.error.locked")

          const newDek = await randomBytes(DEK_BYTES)
          const wrapped = await wrapDek(newDek, password)
          const content = { hosts, secrets: secretsMap, settings }
          const envelope = await buildPasswordEnvelope(content, newDek, wrapped)
          const check = await unwrapDek(envelope.key, password)
          if (!sameBytes(check, newDek)) throw vaultError("vault.error.corrupt", "wrapped key verification failed")
          await verifyEnvelope(envelope, newDek, "password", content)
          if (!guard()) throw vaultError("vault.error.locked")

          for (const id of Object.keys(secretsMap)) {
            const taken = await keychainDeleteExact(D.secretKey(id), secretsMap[id])
            if (taken.mismatch) throw vaultError("vault.error.locked")
            if (!taken.deleted) continue
            deletedHosts.push({ id, old: secretsMap[id], owner: taken.owner })
            if (!guard()) throw vaultError("vault.error.locked")
          }
          const keyTaken = await keychainTake(DEK_SECRET)
          if (keyTaken.error) throw keyTaken.error
          if (keyTaken.deleted) {
            oldKeyTouched = true
            previousKeySecret = keyTaken.old
            oldKeyOwner = keyTaken.owner
          }
          if (!guard()) throw vaultError("vault.error.locked")
          const deviceTaken = await keychainTake(DEVICE_DEK_SECRET)
          if (deviceTaken.error) throw deviceTaken.error
          if (deviceTaken.deleted) {
            deviceKeyTouched = true
            previousDeviceKey = deviceTaken.old
            deviceKeyOwner = deviceTaken.owner
          }
          if (!guard()) throw vaultError("vault.error.locked")

          writeRawEnvelope(envelope)
          wroteEnvelope = true
          writtenRawText = rawText(envelope)
          advanceEpoch()
          dek = newDek
          wrappedKey = envelope.key
          state.mode = "password"
          state.deviceRemembered = false
          setCachedContent(content, "password")
          ok = true
          bump()
          Toast.Success(T("vault.enabled"))
        } catch (error) {
          failure = error
          rollbackIncomplete = false
          for (const entry of deletedHosts) {
            const restored = await restoreKeychainConditional(D.secretKey(entry.id), entry.old, "", entry.owner)
            if (!restored) rollbackIncomplete = true
          }
          if (oldKeyTouched) {
            const restored = await restoreKeychainConditional(DEK_SECRET, previousKeySecret, "", oldKeyOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (deviceKeyTouched) {
            const restored = await restoreKeychainConditional(DEVICE_DEK_SECRET, previousDeviceKey, "", deviceKeyOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (wroteEnvelope && !rollbackIncomplete) {
            if (rawText(hostsStore.Get()) === writtenRawText) {
              if (!restoreRaw(prevRaw)) rollbackIncomplete = true
            }
          }
          if (!rollbackIncomplete) {
            dek = prevDek
          }
        }
      })
    } catch (error) {
      failure = error
    }
    if (rollbackIncomplete) {
      if (isActiveOp(op)) endOp(op)
      enterError("vault.error.keychain", "enable rollback could not restore keychain state")
      Toast.Error(T("vault.enableFailed"), errorMessage(failure))
      return false
    }
    if (failure || !ok) {
      if (isActiveOp(op)) endOp(op)
      Toast.Error(T("vault.enableFailed"), errorMessage(failure || vaultError("vault.error.write")))
      return false
    }
    if (isActiveOp(op)) endOp(op)
    return true
  }

  async function disablePassword() {
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    const ok = await Dialog.ConfirmAsync({
      title: T("vault.disableTitle"),
      body: T("vault.disableBody"),
      confirmLabel: T("vault.disableAction"),
      cancelLabel: T("cancel"),
      destructive: true,
    })
    if (!ok) return false
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    advanceEpoch()
    const op = beginOp("disable")
    if (!op) return false

    const startRaw = lastRaw
    const prevRaw = cloneRaw(hostsStore.Get())
    const prevDek = dek
    const prevWrapped = wrappedKey
    const hosts = cloneHosts(state.hosts)
    const secretsMap = cloneSecrets(state.secrets)
    const settings = cloneSettings(state.settings)
    let succeeded = false
    let failure = null
    let rollbackIncomplete = false
    let previousKeySecret = null
    let previousDeviceKey = null
    let keySecretTouched = false
    let keySecretOwner = null
    let deviceKeyTouched = false
    let deviceKeyOwner = null
    let writtenKey = ""
    let wroteEnvelope = false
    let writtenRawText = ""
    const written = []
    try {
      await enqueue(async () => {
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === op.epoch &&
          state.status === "unlocked" &&
          state.mode === "password" &&
          state.operation === "disable" &&
          rawText(hostsStore.Get()) === startRaw
        try {
          if (!secretsAvailable()) throw vaultError("vault.error.keychain")
          previousKeySecret = (await keychainGetUnlocked(DEK_SECRET)) || null
          if (!guard()) throw vaultError("vault.error.locked")
          const oldHostValues = {}
          for (const id of Object.keys(secretsMap)) {
            oldHostValues[id] = await getKeychainValue(D.secretKey(id))
          }
          if (!guard()) throw vaultError("vault.error.locked")
          const deviceTaken = await keychainTake(DEVICE_DEK_SECRET)
          if (deviceTaken.error) throw deviceTaken.error
          if (deviceTaken.deleted) {
            deviceKeyTouched = true
            previousDeviceKey = deviceTaken.old
            deviceKeyOwner = deviceTaken.owner
          }
          if (!guard()) throw vaultError("vault.error.locked")

          const newDek = await randomBytes(DEK_BYTES)
          const content = { hosts, secrets: {}, settings }
          const envelope = await buildKeychainEnvelope(content, newDek)
          await verifyEnvelope(envelope, newDek, "keychain", content)
          if (!guard()) throw vaultError("vault.error.locked")

          // Move host secrets first while the password envelope is still the committed store value.
          for (const id of Object.keys(secretsMap)) {
            const replaced = await keychainReplace(D.secretKey(id), oldHostValues[id] || "", secretsMap[id])
            if (replaced.mismatch) throw vaultError("vault.error.locked")
            if (!replaced.saved) throw vaultError("vault.error.keychain")
            written.push({ id, old: oldHostValues[id], value: secretsMap[id], owner: replaced.owner })
            if (!guard()) throw vaultError("vault.error.locked")
          }
          writtenKey = Crypto.b64Encode(newDek)
          let replacedKey
          try {
            replacedKey = await keychainReplace(DEK_SECRET, previousKeySecret || "", writtenKey)
          } catch (error) {
            throw vaultError("vault.error.keychain", D.errorText(error))
          }
          if (replacedKey.mismatch) throw vaultError("vault.error.locked")
          if (!replacedKey.saved) throw vaultError("vault.error.keychain")
          keySecretTouched = true
          keySecretOwner = replacedKey.owner
          if (!guard()) throw vaultError("vault.error.locked")

          writeRawEnvelope(envelope)
          wroteEnvelope = true
          writtenRawText = rawText(envelope)
          advanceEpoch()
          dek = newDek
          wrappedKey = null
          state.mode = "keychain"
          state.deviceRemembered = false
          setCachedContent(content, "keychain")
          keySecretTouched = false
          succeeded = true
          bump()
          Toast.Success(T("vault.disabled"))
        } catch (error) {
          failure = error
          rollbackIncomplete = false
          for (const entry of written) {
            const restored = await restoreKeychainConditional(D.secretKey(entry.id), entry.old, entry.value, entry.owner)
            if (!restored) rollbackIncomplete = true
          }
          if (keySecretTouched) {
            const restored = await restoreKeychainConditional(DEK_SECRET, previousKeySecret, writtenKey, keySecretOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (deviceKeyTouched) {
            const restored = await restoreKeychainConditional(DEVICE_DEK_SECRET, previousDeviceKey, "", deviceKeyOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (wroteEnvelope && !rollbackIncomplete) {
            if (rawText(hostsStore.Get()) === writtenRawText) {
              if (!restoreRaw(prevRaw)) rollbackIncomplete = true
            }
          }
          if (!rollbackIncomplete) {
            dek = prevDek
            wrappedKey = prevWrapped
          }
        }
      })
    } catch (error) {
      failure = error
    }
    if (rollbackIncomplete) {
      if (isActiveOp(op)) endOp(op)
      enterError("vault.error.keychain", "disable rollback could not restore vault state")
      Toast.Error(T("vault.disableFailed"), errorMessage(failure))
      return false
    }
    if (failure || !succeeded) {
      if (isActiveOp(op)) endOp(op)
      Toast.Error(T("vault.disableFailed"), errorMessage(failure || vaultError("vault.error.write")))
      return false
    }
    if (isActiveOp(op)) endOp(op)
    return true
  }

  async function changePassword() {
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    const password = await promptNewPassword()
    if (!password) return false
    if (state.status !== "unlocked" || state.mode !== "password" || state.busy) return false
    advanceEpoch()
    const op = beginOp("change")
    if (!op) return false

    const startRaw = lastRaw
    const prevRaw = cloneRaw(hostsStore.Get())
    const prevDek = dek
    const prevWrapped = wrappedKey
    const wasRemembered = !!state.deviceRemembered
    const content = {
      hosts: cloneHosts(state.hosts),
      secrets: cloneSecrets(state.secrets),
      settings: cloneSettings(state.settings),
    }
    let succeeded = false
    let failure = null
    let wroteEnvelope = false
    let writtenRawText = ""
    let previousDeviceKey = null
    let deviceKeyTouched = false
    let expectedDeviceAfter = ""
    let expectedDeviceOwner = null
    let deviceRememberedAfter = false
    let deviceWarning = false
    let deviceRevoked = false
    let rollbackFailed = false
    try {
      await enqueue(async () => {
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === op.epoch &&
          state.status === "unlocked" &&
          state.mode === "password" &&
          state.operation === "change" &&
          rawText(hostsStore.Get()) === startRaw
        try {
          const newDek = await randomBytes(DEK_BYTES)
          const wrapped = await wrapDek(newDek, password)
          const envelope = await buildPasswordEnvelope(content, newDek, wrapped)
          const check = await unwrapDek(envelope.key, password)
          if (!sameBytes(check, newDek)) throw vaultError("vault.error.corrupt", "wrapped key verification failed")
          await verifyEnvelope(envelope, newDek, "password", content)
          if (!guard()) throw vaultError("vault.error.locked")

          if (secretsAvailable()) {
            const encoded = Crypto.b64Encode(newDek)
            await withKeychainLock(DEVICE_DEK_SECRET, async () => {
              let current = ""
              try {
                current = await keychainGetUnlocked(DEVICE_DEK_SECRET)
              } catch (error) {
                console.warn("ssh-manager device key snapshot failed", error)
                deviceWarning = true
                deviceRememberedAfter = false
                return
              }
              previousDeviceKey = current || null
              if (wasRemembered) {
                if (!current) {
                  // Auto-unlock was revoked in another window or removed out of band while this
                  // password change was in flight. Never recreate the revoked device key.
                  deviceRevoked = true
                  deviceRememberedAfter = false
                  return
                }
                deviceKeyTouched = true
                expectedDeviceAfter = encoded
                let saved = false
                try {
                  saved = !!(await keychainSetUnlocked(DEVICE_DEK_SECRET, encoded))
                } catch (error) {
                  console.warn("ssh-manager device key update failed", error)
                }
                if (saved) {
                  expectedDeviceOwner = keychainOwners.get(DEVICE_DEK_SECRET) || null
                  deviceRememberedAfter = true
                } else {
                  expectedDeviceAfter = ""
                  try {
                    expectedDeviceOwner = await keychainDeleteVerifiedUnlocked(DEVICE_DEK_SECRET)
                  } catch (error) {
                    console.warn("ssh-manager device key cleanup failed", error)
                  }
                  deviceWarning = true
                }
              } else {
                deviceKeyTouched = true
                expectedDeviceAfter = ""
                try {
                  expectedDeviceOwner = await keychainDeleteVerifiedUnlocked(DEVICE_DEK_SECRET)
                } catch (error) {
                  console.warn("ssh-manager device key cleanup failed", error)
                  deviceWarning = true
                }
              }
            })
          } else if (wasRemembered) {
            deviceWarning = true
          }
          if (!guard()) throw vaultError("vault.error.locked")

          writeRawEnvelope(envelope)
          wroteEnvelope = true
          writtenRawText = rawText(envelope)
          advanceEpoch()
          dek = newDek
          wrappedKey = envelope.key
          state.deviceRemembered = deviceRememberedAfter
          succeeded = true
          if (deviceWarning) Toast.Error(T("vault.changeFailed"), T("vault.error.keychain"))
          bump()
          Toast.Success(T("vault.changed"))
        } catch (error) {
          failure = error
          if (deviceKeyTouched) {
            const restored = await restoreKeychainConditional(
              DEVICE_DEK_SECRET,
              previousDeviceKey,
              expectedDeviceAfter,
              expectedDeviceOwner,
            )
            if (!restored) console.warn("ssh-manager device key rollback failed")
          }
          if (wroteEnvelope) {
            if (rawText(hostsStore.Get()) === writtenRawText) {
              if (!restoreRaw(prevRaw)) {
                rollbackFailed = true
                failure = vaultError("vault.error.write", "change password rollback failed")
              } else {
                dek = prevDek
                wrappedKey = prevWrapped
                state.deviceRemembered = wasRemembered && !deviceRevoked
              }
            } else {
              rollbackFailed = true
              failure = vaultError("vault.error.write", "change password rollback failed")
            }
          } else {
            dek = prevDek
            wrappedKey = prevWrapped
            state.deviceRemembered = wasRemembered && !deviceRevoked
          }
        }
      })
    } catch (error) {
      failure = error
    }
    if (failure || !succeeded) {
      if (isActiveOp(op)) endOp(op)
      if (rollbackFailed) enterError("vault.error.write", "change password rollback failed")
      Toast.Error(T("vault.changeFailed"), errorMessage(failure || vaultError("vault.error.write")))
      return false
    }
    if (isActiveOp(op)) endOp(op)
    return true
  }

  async function reset() {
    if (state.busy) return false
    if (state.status !== "locked" && state.status !== "error") return false
    const ok = await Dialog.ConfirmAsync({
      title: T("vault.resetTitle"),
      body: T("vault.resetBody"),
      confirmLabel: T("vault.resetAction"),
      cancelLabel: T("cancel"),
      destructive: true,
    })
    if (!ok) return false
    if (state.busy || (state.status !== "locked" && state.status !== "error")) return false
    advanceEpoch()
    const op = beginOp("reset")
    if (!op) return false

    const startRaw = lastRaw
    const prevRaw = cloneRaw(hostsStore.Get())
    let previousKeySecret = null
    let previousDeviceKey = null
    let keySecretTouched = false
    let keySecretOwner = null
    let deviceKeyTouched = false
    let deviceKeyOwner = null
    let writtenKey = ""
    let wroteEnvelope = false
    let writtenRawText = ""
    let succeeded = false
    let failure = null
    let rollbackIncomplete = false
    try {
      await enqueue(async () => {
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === op.epoch &&
          (state.status === "locked" || state.status === "error") &&
          state.operation === "reset" &&
          rawText(hostsStore.Get()) === startRaw
        try {
          if (!secretsAvailable()) throw vaultError("vault.error.keychain")
          previousKeySecret = (await keychainGetUnlocked(DEK_SECRET)) || null
          if (!guard()) throw vaultError("vault.error.locked")
          const deviceTaken = await keychainTake(DEVICE_DEK_SECRET)
          if (deviceTaken.error) throw deviceTaken.error
          if (deviceTaken.deleted) {
            deviceKeyTouched = true
            previousDeviceKey = deviceTaken.old
            deviceKeyOwner = deviceTaken.owner
          }
          if (!guard()) throw vaultError("vault.error.locked")
          const newDek = await randomBytes(DEK_BYTES)
          writtenKey = Crypto.b64Encode(newDek)
          let replacedKey
          try {
            replacedKey = await keychainReplace(DEK_SECRET, previousKeySecret || "", writtenKey)
          } catch (error) {
            throw vaultError("vault.error.keychain", D.errorText(error))
          }
          if (replacedKey.mismatch) throw vaultError("vault.error.locked")
          if (!replacedKey.saved) throw vaultError("vault.error.keychain")
          keySecretTouched = true
          keySecretOwner = replacedKey.owner
          if (!guard()) throw vaultError("vault.error.locked")
          const content = emptyContent()
          const envelope = await buildKeychainEnvelope(content, newDek)
          await verifyEnvelope(envelope, newDek, "keychain", content)
          if (!guard()) throw vaultError("vault.error.locked")
          writeRawEnvelope(envelope)
          wroteEnvelope = true
          writtenRawText = rawText(envelope)
          keySecretTouched = false
          finishUnlocked({ mode: "keychain", content, dekBytes: newDek, wrapped: null })
          succeeded = true
          bump()
          Toast.Success(T("vault.resetDone"))
        } catch (error) {
          failure = error
          if (keySecretTouched) {
            const restored = await restoreKeychainConditional(DEK_SECRET, previousKeySecret, writtenKey, keySecretOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (deviceKeyTouched) {
            const restored = await restoreKeychainConditional(DEVICE_DEK_SECRET, previousDeviceKey, "", deviceKeyOwner)
            if (!restored) rollbackIncomplete = true
          }
          if (wroteEnvelope && !rollbackIncomplete) {
            if (rawText(hostsStore.Get()) === writtenRawText && !restoreRaw(prevRaw)) rollbackIncomplete = true
          }
        }
      })
    } catch (error) {
      failure = error
    }
    if (rollbackIncomplete) {
      if (isActiveOp(op)) endOp(op)
      enterError("vault.error.keychain", "reset rollback could not restore vault state")
      Toast.Error(T("vault.resetFailed"), errorMessage(failure))
      return false
    }
    if (failure || !succeeded) {
      if (isActiveOp(op)) endOp(op)
      Toast.Error(T("vault.resetFailed"), errorMessage(failure || vaultError("vault.error.write")))
      return false
    }
    if (isActiveOp(op)) endOp(op)
    return true
  }

  // ---- host data API -----------------------------------------------------------------------

  function isUnlocked() {
    return state.status === "unlocked"
  }

  function allHosts() {
    return state.hosts
  }

  function getSettings() {
    return normalizeSettings(state.settings)
  }

  async function persistSnapshot(snapshot) {
    const expectedEpoch = snapshot.epoch
    const expectedRaw =
      snapshot.expectedRaw === undefined ? rawText(hostsStore.Get()) : snapshot.expectedRaw
    const stillCurrent = () =>
      expectedEpoch === lockEpoch &&
      state.status === "unlocked" &&
      state.mode === snapshot.mode &&
      rawText(hostsStore.Get()) === expectedRaw
    if (!stillCurrent()) throw vaultError("vault.error.locked")
    if (snapshot.mode === "keychain") {
      await withKeychainLock(DEK_SECRET, async () => {
        if (!stillCurrent()) throw vaultError("vault.error.locked")
        const keyBytes = await ensureKeychainDekUnlocked()
        const envelope = await buildKeychainEnvelope(snapshot.content, keyBytes)
        await verifyEnvelope(envelope, keyBytes, "keychain", snapshot.content)
        if (!stillCurrent()) throw vaultError("vault.error.locked")
        const held = await keychainGetUnlocked(DEK_SECRET)
        if (held !== Crypto.b64Encode(keyBytes)) throw vaultError("vault.error.locked")
        if (!stillCurrent()) throw vaultError("vault.error.locked")
        writeRawEnvelope(envelope)
        wrappedKey = null
      })
    } else {
      if (!dek || !wrappedKey) throw vaultError("vault.error.locked")
      const envelope = await buildPasswordEnvelope(snapshot.content, dek, wrappedKey)
      await verifyEnvelope(envelope, dek, "password", snapshot.content)
      if (!stillCurrent()) throw vaultError("vault.error.locked")
      writeRawEnvelope(envelope)
    }
    setCachedContent(snapshot.content, snapshot.mode)
    if (snapshot.bumpEpoch) advanceEpoch()
  }

  async function mutateCurrent(build, label, bumpEpoch = false) {
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    if (activeWrite) return { ok: false, error: vaultError("vault.error.busy") }
    const write = { token: ++opSeq }
    activeWrite = write
    let failure = null
    let skipped = false
    try {
      // Build the content only after earlier queued mutations finish, against the then-current
      // state. This prevents a stale snapshot taken before the wait from resurrecting a host.
      await chain
      if (state.status !== "unlocked" || state.busy) {
        throw vaultError(state.busy ? "vault.error.busy" : "vault.error.locked")
      }
      if (rawText(hostsStore.Get()) !== lastRaw) throw vaultError("vault.error.locked")
      const built = typeof build === "function" ? build() : build
      if (built && built.skip) {
        skipped = true
      } else {
        const content = built && built.content ? built.content : built
        const mode = (built && built.mode) || state.mode
        const snapshot = {
          mode,
          content: cloneContent(content),
          epoch: lockEpoch,
          expectedRaw: lastRaw,
          bumpEpoch,
        }
        await enqueue(() => persistSnapshot(snapshot))
      }
    } catch (error) {
      failure = error
    }
    if (activeWrite === write) activeWrite = null
    if (failure) {
      console.warn("ssh-manager vault " + (label || "write") + " failed", failure)
      const mapped = failure && failure.vaultKey ? failure : vaultError("vault.error.write", D.errorText(failure))
      return { ok: false, error: mapped }
    }
    bump()
    return { ok: true, skipped }
  }

  async function touchHostConnected(hostId, expectedHost, at) {
    const result = await mutateCurrent(() => {
      const current = state.hosts.find((host) => host && host.id === hostId)
      if (!current) return { skip: true }
      if (expectedHost && !D.sameConnection(current, expectedHost)) return { skip: true }
      const hosts = state.hosts.map((host) =>
        host && host.id === hostId ? Object.assign({}, host, { lastConnectedAt: at }) : host,
      )
      return {
        content: {
          hosts,
          secrets: cloneSecrets(state.mode === "password" ? state.secrets : {}),
          settings: cloneSettings(state.settings),
        },
      }
    }, "last-connected")
    return !!result.ok
  }

  async function writeHosts(list) {
    if (state.status !== "unlocked") throw vaultError("vault.error.locked")
    if (state.busy) throw vaultError("vault.error.busy")
    const desired = Array.isArray(list) ? list.slice() : []
    const stripped = (host) => {
      const copy = Object.assign({}, host)
      delete copy.lastConnectedAt
      return copy
    }
    const result = await mutateCurrent(() => {
      if (desired.length !== state.hosts.length) return { skip: true, stale: true }
      const currentById = new Map(state.hosts.map((host) => [host.id, host]))
      const matches = desired.every((host) => {
        const current = currentById.get(host.id)
        return (
          !!current &&
          D.sameConnection(current, host) &&
          D.hasSecret(current) === D.hasSecret(host) &&
          JSON.stringify(stripped(current)) === JSON.stringify(stripped(host))
        )
      })
      if (!matches) return { skip: true, stale: true }
      return {
        content: {
          hosts: desired,
          secrets: cloneSecrets(state.mode === "password" ? state.secrets : {}),
          settings: cloneSettings(state.settings),
        },
      }
    }, "write")
    if (result.stale) throw vaultError("vault.error.locked")
    if (!result.ok) throw result.error
    return true
  }

  // Applies an import plan together with the imported secrets. A plan is either a
  // function `(currentHosts) => { hosts, secretUpdates, meta }` evaluated against the current
  // host list, or a legacy array + secretUpdates pair.
  // In master-password mode hosts and secrets are committed in one encrypted write. In Keychain
  // mode secrets live in the system Keychain, so every affected entry is snapshotted first and
  // restored (or deleted when newly created) if a later keychain write or the vault write fails.
  // The plan is re-evaluated after the keychain awaits so concurrent host removals/edits are not
  // overwritten by an earlier snapshot.
  function normalizeImportUpdates(secretUpdates) {
    const entries = secretUpdates instanceof Map ? [...secretUpdates.entries()] : Object.entries(secretUpdates || {})
    const updates = new Map()
    for (const [id, value] of entries) {
      if (
        !D.validHostId(id) ||
        typeof value !== "string" ||
        value === "" ||
        value.length > D.MAX_SECRET_BYTES ||
        Crypto.utf8Encode(value).length > D.MAX_SECRET_BYTES
      ) {
        const error = new Error("Invalid saved password in export")
        error.preserve = true
        throw error
      }
      updates.set(id, value)
    }
    return updates
  }

  function normalizeImportDeletes(deletes) {
    const entries = deletes instanceof Set ? [...deletes] : Array.isArray(deletes) ? deletes : []
    const set = new Set()
    for (const id of entries) {
      if (D.validHostId(id)) set.add(id)
    }
    return set
  }

  async function commitImport(planOrList, secretUpdates) {
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    const startMode = state.mode
    const startEpoch = lockEpoch
    const runPlan = (currentHosts) => {
      if (typeof planOrList === "function") {
        const built = planOrList(currentHosts)
        const updates = normalizeImportUpdates(built && built.secretUpdates)
        const deletes = normalizeImportDeletes(built && built.secretDeletes)
        for (const id of updates.keys()) deletes.delete(id)
        return {
          hosts: Array.isArray(built && built.hosts) ? built.hosts.slice() : [],
          updates,
          deletes,
          meta: (built && built.meta) || {},
        }
      }
      const updates = normalizeImportUpdates(secretUpdates)
      return {
        hosts: Array.isArray(planOrList) ? planOrList.slice() : [],
        updates,
        deletes: new Set(),
        meta: {},
      }
    }
    const guard = () =>
      !state.busy &&
      state.status === "unlocked" &&
      state.mode === startMode &&
      lockEpoch === startEpoch &&
      rawText(hostsStore.Get()) === lastRaw
    const mapError = (error) =>
      error && (error.vaultKey || error.preserve)
        ? error
        : vaultError("vault.error.write", D.errorText(error))

    if (startMode === "password") {
      try {
        return await enqueue(async () => {
          if (!guard()) throw vaultError("vault.error.locked")
          const plan = runPlan(state.hosts)
          const secrets = cloneSecrets(state.secrets)
          for (const id of plan.deletes) delete secrets[id]
          for (const [id, value] of plan.updates) secrets[id] = value
          const content = {
            hosts: plan.hosts,
            secrets,
            settings: cloneSettings(state.settings),
          }
          await persistSnapshot({
            mode: "password",
            content,
            epoch: lockEpoch,
            expectedRaw: lastRaw,
          })
          if (plan.meta && plan.meta.rotateEpoch) advanceEpoch()
          bump()
          return Object.assign({ ok: true }, plan.meta)
        })
      } catch (error) {
        return { ok: false, error: mapError(error), rollbackIncomplete: false }
      }
    }

    let plan = null
    try {
      plan = runPlan(state.hosts)
    } catch (error) {
      return { ok: false, error: mapError(error), rollbackIncomplete: false }
    }
    const needsKeychain = plan.updates.size > 0 || plan.deletes.size > 0
    if (needsKeychain && !secretsAvailable()) return { ok: false, error: vaultError("vault.error.keychain") }

    // work maps id -> { old, value, owner } for entries whose keychain value differs from the
    // import target. `value` is the value this operation last wrote; `owner` is the module-level
    // mutation token for that write, so a rollback cannot overwrite a later mutation by another
    // vault instance even when both wrote the same secret string.
    const work = new Map()
    async function setDesired(id, value) {
      const name = D.secretKey(id)
      await withKeychainLock(name, async () => {
        const current = await keychainGetUnlocked(name)
        if (current === value) return
        if (!guard()) throw vaultError("vault.error.locked")
        let entry = work.get(id)
        if (!entry) {
          entry = { old: current, value: current, owner: null }
          work.set(id, entry)
        }
        entry.value = value
        let saved
        try {
          saved = await keychainSetUnlocked(name, value)
        } catch (error) {
          throw vaultError("vault.error.keychain", D.errorText(error))
        }
        if (!saved) throw vaultError("vault.error.keychain")
        entry.owner = keychainOwners.get(name) || null
        if (!guard()) throw vaultError("vault.error.locked")
      })
    }
    async function deleteDesired(id) {
      const name = D.secretKey(id)
      await withKeychainLock(name, async () => {
        const current = await keychainGetUnlocked(name)
        if (current === "") return
        if (!guard()) throw vaultError("vault.error.locked")
        let entry = work.get(id)
        if (!entry) {
          entry = { old: current, value: current, owner: null }
          work.set(id, entry)
        }
        entry.value = ""
        entry.owner = (await keychainDeleteVerifiedUnlocked(name)) || null
        if (!guard()) throw vaultError("vault.error.locked")
      })
    }
    async function rollbackWork() {
      let complete = true
      for (const [id, entry] of work) {
        if (entry.value === entry.old) continue
        const name = D.secretKey(id)
        try {
          const restored = await withKeychainLock(name, async () => {
            const current = await keychainGetUnlocked(name)
            if (current !== entry.value) return true
            if (entry.owner && keychainOwners.get(name) !== entry.owner) return true
            const hostExists = state.hosts.some((host) => host && host.id === id)
            const sameVault = state.status === "unlocked" && state.mode === startMode
            if (!sameVault) {
              // A mode/status transition already owns this Keychain entry. Never resurrect an old
              // credential into the wrong vault mode; report if an overwritten credential could
              // not be restored, and remove only a value this import created.
              if (entry.old) return false
              if (entry.value !== "") await keychainDeleteVerifiedUnlocked(name)
              return true
            }
            if (!hostExists) {
              // The host was removed while the import was in flight: never resurrect its old
              // credential. Remove only the value this import wrote.
              if (entry.value !== "") await keychainDeleteVerifiedUnlocked(name)
              return true
            }
            if (entry.old) {
              return !!(await keychainSetUnlocked(name, entry.old))
            }
            await keychainDeleteVerifiedUnlocked(name)
            return true
          })
          if (!restored) complete = false
        } catch (cleanupError) {
          complete = false
          console.warn("ssh-manager import keychain rollback failed", cleanupError)
        }
      }
      return complete
    }
    const samePlan = (a, b) =>
      a.updates.size === b.updates.size &&
      a.deletes.size === b.deletes.size &&
      JSON.stringify([...a.updates.entries()]) === JSON.stringify([...b.updates.entries()]) &&
      JSON.stringify([...a.deletes].sort()) === JSON.stringify([...b.deletes].sort())

    try {
      let stable = false
      for (let attempt = 0; attempt < 4 && !stable; attempt += 1) {
        if (!guard()) throw vaultError("vault.error.locked")
        plan = runPlan(state.hosts)
        for (const [id, value] of plan.updates) await setDesired(id, value)
        for (const id of plan.deletes) await deleteDesired(id)
        for (const [id, entry] of [...work]) {
          if (plan.updates.has(id) || plan.deletes.has(id)) continue
          if (!guard()) throw vaultError("vault.error.locked")
          const name = D.secretKey(id)
          const hostExists = plan.hosts.some((host) => host && host.id === id)
          await withKeychainLock(name, async () => {
            if (!guard()) throw vaultError("vault.error.locked")
            const current = await keychainGetUnlocked(name)
            if (current !== entry.value) return
            if (entry.owner && keychainOwners.get(name) !== entry.owner) return
            if (!hostExists) {
              if (entry.value !== "") await keychainDeleteVerifiedUnlocked(name)
              return
            }
            if (entry.old) {
              let restored
              try {
                restored = await keychainSetUnlocked(name, entry.old)
              } catch (error) {
                throw vaultError("vault.error.keychain", D.errorText(error))
              }
              if (!restored) throw vaultError("vault.error.keychain")
            } else {
              await keychainDeleteVerifiedUnlocked(name)
            }
          })
          work.delete(id)
          if (!guard()) throw vaultError("vault.error.locked")
        }
        const next = runPlan(state.hosts)
        if (samePlan(next, plan)) {
          plan = next
          stable = true
        } else {
          plan = next
        }
      }
      if (!stable) throw vaultError("vault.error.busy")
      if (!guard()) throw vaultError("vault.error.locked")
      return await enqueue(async () => {
        if (!guard()) throw vaultError("vault.error.locked")
        // Re-evaluate once more after any queued host write; keychain reconciliation already
        // followed the live host list, so this must match or the import retries/fails safely.
        const finalPlan = runPlan(state.hosts)
        if (!samePlan(finalPlan, plan)) throw vaultError("vault.error.busy")
        const content = {
          hosts: finalPlan.hosts,
          secrets: cloneSecrets(state.secrets),
          settings: cloneSettings(state.settings),
        }
        await persistSnapshot({
          mode: "keychain",
          content,
          epoch: lockEpoch,
          expectedRaw: lastRaw,
        })
        if (finalPlan.meta && finalPlan.meta.rotateEpoch) advanceEpoch()
        bump()
        return Object.assign({ ok: true }, finalPlan.meta)
      })
    } catch (error) {
      const rolledBack = await rollbackWork()
      return { ok: false, error: mapError(error), rollbackIncomplete: !rolledBack }
    }
  }

  // Clears all hosts and their stored secrets as one vault-serialized operation. In password
  // mode this is a single encrypted write; in Keychain mode each affected entry is snapshotted,
  // deleted with verification, and restored if the host-list write fails.
  async function clearAllHosts() {
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    await chain
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    const op = beginOp("clear")
    if (!op) return { ok: false, error: vaultError("vault.error.busy") }
    const startRaw = lastRaw
    const startEpoch = op.epoch
    const startMode = state.mode
    const removed = cloneHosts(state.hosts)
    const settings = cloneSettings(state.settings)
    let result = null
    try {
      result = await enqueue(async () => {
        const deleted = []
        const kept = []
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === startEpoch &&
          state.status === "unlocked" &&
          state.mode === startMode &&
          state.operation === "clear" &&
          rawText(hostsStore.Get()) === startRaw
        const rollbackGuard = () =>
          isActiveOp(op) &&
          lockEpoch === startEpoch &&
          state.status === "unlocked" &&
          state.mode === startMode &&
          state.operation === "clear" &&
          rawText(hostsStore.Get()) === startRaw
        try {
          if (startMode === "keychain") {
            if (!secretsAvailable()) throw vaultError("vault.error.keychain")
            for (const host of removed) {
              if (!host || !host.id) continue
              if (!guard()) throw vaultError("vault.error.locked")
              const name = D.secretKey(host.id)
              let taken
              try {
                taken = await keychainTake(name)
              } catch (error) {
                kept.push(host)
                continue
              }
              if (taken.deleted) deleted.push({ id: host.id, old: taken.old, owner: taken.owner })
              if (taken.error) {
                if (taken.deleted) throw taken.error
                kept.push(host)
                continue
              }
              if (!guard()) throw vaultError("vault.error.locked")
            }
          }
          const content = {
            hosts: startMode === "keychain" ? kept : [],
            secrets: {},
            settings,
          }
          await persistSnapshot({
            mode: startMode,
            content,
            epoch: startEpoch,
            expectedRaw: startRaw,
            bumpEpoch: true,
          })
          bump()
          if (startMode === "keychain") return { ok: true, kept, removedCount: removed.length }
          return { ok: true, kept: [], removedCount: removed.length }
        } catch (error) {
          let rollbackIncomplete = false
          const unchangedStore = rawText(hostsStore.Get()) === startRaw
          let liveIds = null
          if (!unchangedStore) {
            // An external commit won. Restore only credentials for hosts that still exist in the
            // winning keychain envelope; never resurrect a host it removed or migrated away.
            try {
              const rawNow = hostsStore.Get()
              const env = isEnvelopeish(rawNow) ? parseEnvelope(rawNow) : null
              if (env && env.unlock === "keychain") {
                const keyBytes = await readKeychainDek(env.key.id)
                const parsed = await decryptEnvelope(env, keyBytes, "keychain")
                const content = normalizeContent(parsed, "keychain")
                if (content) {
                  liveIds = new Set(content.hosts.filter((host) => host && D.hasSecret(host)).map((host) => host.id))
                }
              }
            } catch (readError) {
              liveIds = null
            }
          }
          if (rollbackGuard() || liveIds) {
            for (const entry of deleted) {
              const shouldRestore = rollbackGuard() || (liveIds && liveIds.has(entry.id))
              if (!shouldRestore) continue
              const restored = await restoreKeychainConditional(D.secretKey(entry.id), entry.old, "", entry.owner)
              if (!restored) rollbackIncomplete = true
            }
          }
          const mapped =
            error && error.vaultKey ? error : vaultError("vault.error.write", D.errorText(error))
          return { ok: false, error: mapped, rollbackIncomplete, kept }
        }
      })
    } catch (error) {
      const mapped = error && error.vaultKey ? error : vaultError("vault.error.keychain", D.errorText(error))
      result = { ok: false, error: mapped, kept: [] }
    }
    if (isActiveOp(op)) endOp(op)
    return result
  }

  async function setPqcPolicy(patch) {
    if (state.status !== "unlocked" || state.busy) return false
    const result = await mutateCurrent(() => {
      const next = normalizeSettings(Object.assign({}, state.settings, patch || {}))
      if (next.kex === state.settings.kex && next.hostKey === state.settings.hostKey) return { skip: true }
      return {
        content: {
          hosts: state.hosts.slice(),
          secrets: cloneSecrets(state.mode === "password" ? state.secrets : {}),
          settings: next,
        },
      }
    }, "settings", true)
    return result.ok
  }

  async function getSecret(id) {
    if (state.status !== "unlocked") throw vaultError("vault.error.locked")
    if (state.mode === "password") {
      return Object.prototype.hasOwnProperty.call(state.secrets, id) ? state.secrets[id] || "" : ""
    }
    if (!secretsAvailable()) throw vaultError("vault.error.keychain")
    const epoch = lockEpoch
    let value
    try {
      value = await Secrets.GetAsync(D.secretKey(id))
    } catch (error) {
      throw vaultError("vault.error.keychain", D.errorText(error))
    }
    if (state.status !== "unlocked" || state.mode !== "keychain" || lockEpoch !== epoch) {
      throw vaultError("vault.error.locked")
    }
    return value || ""
  }

  async function setSecret(id, value) {
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    if (state.mode !== "keychain") {
      return mutateCurrent(() => {
        const secrets = cloneSecrets(state.secrets)
        secrets[id] = value
        return {
          content: {
            hosts: state.hosts.slice(),
            secrets,
            settings: cloneSettings(state.settings),
          },
        }
      }, "secret", true)
    }
    await chain
    if (state.status !== "unlocked" || state.mode !== "keychain" || state.busy) {
      return { ok: false, error: vaultError(state.busy ? "vault.error.busy" : "vault.error.locked") }
    }
    const op = beginOp("secret")
    if (!op) return { ok: false, error: vaultError("vault.error.busy") }
    const startRaw = lastRaw
    const startEpoch = op.epoch
    let result = null
    try {
      result = await enqueue(async () => {
        const name = D.secretKey(id)
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === startEpoch &&
          state.status === "unlocked" &&
          state.mode === "keychain" &&
          rawText(hostsStore.Get()) === startRaw
        let previous = ""
        let owner = null
        let wroteAttempt = false
        try {
          if (!secretsAvailable()) return { ok: false, error: vaultError("vault.error.keychain") }
          const outcome = await withKeychainLock(name, async () => {
            const current = await keychainGetUnlocked(name)
            if (!guard()) return { locked: true }
            previous = current
            wroteAttempt = true
            let saved
            try {
              saved = await keychainSetUnlocked(name, value)
            } catch (error) {
              throw vaultError("vault.error.keychain", D.errorText(error))
            }
            if (!saved) return { failed: true }
            return { saved: true, owner: keychainOwners.get(name) || null }
          })
          if (outcome.locked) return { ok: false, error: vaultError("vault.error.locked") }
          if (outcome.failed) throw vaultError("vault.error.keychain")
          owner = outcome.owner || null
          if (!guard()) {
            const restored = await restoreKeychainConditional(name, previous, value, owner)
            return { ok: false, error: vaultError("vault.error.locked"), rollbackIncomplete: !restored }
          }
          advanceEpoch()
          bump()
          return { ok: true }
        } catch (error) {
          if (wroteAttempt) {
            await restoreKeychainConditional(name, previous, value, owner)
          }
          console.warn("ssh-manager secret store failed", error)
          return {
            ok: false,
            error: error && error.vaultKey ? error : vaultError("vault.error.keychain", D.errorText(error)),
          }
        }
      })
    } catch (error) {
      console.warn("ssh-manager secret store failed", error)
      result = {
        ok: false,
        error: error && error.vaultKey ? error : vaultError("vault.error.keychain", D.errorText(error)),
      }
    }
    if (isActiveOp(op)) endOp(op)
    return result
  }

  async function deleteSecret(id) {
    if (state.status !== "unlocked") return { ok: false, error: vaultError("vault.error.locked") }
    if (state.mode !== "keychain") {
      return mutateCurrent(() => {
        if (!Object.prototype.hasOwnProperty.call(state.secrets, id)) return { skip: true }
        const secrets = cloneSecrets(state.secrets)
        delete secrets[id]
        return {
          content: {
            hosts: state.hosts.slice(),
            secrets,
            settings: cloneSettings(state.settings),
          },
        }
      }, "secret delete", true)
    }
    await chain
    if (state.status !== "unlocked" || state.mode !== "keychain" || state.busy) {
      return { ok: false, error: vaultError(state.busy ? "vault.error.busy" : "vault.error.locked") }
    }
    const op = beginOp("secret-delete")
    if (!op) return { ok: false, error: vaultError("vault.error.busy") }
    const startRaw = lastRaw
    const startEpoch = op.epoch
    let result = null
    try {
      result = await enqueue(async () => {
        const name = D.secretKey(id)
        const guard = () =>
          isActiveOp(op) &&
          lockEpoch === startEpoch &&
          state.status === "unlocked" &&
          state.mode === "keychain" &&
          rawText(hostsStore.Get()) === startRaw
        let previous = ""
        try {
          if (!secretsAvailable()) return { ok: false, error: vaultError("vault.error.keychain") }
          const outcome = await withKeychainLock(name, async () => {
            if (!guard()) return { locked: true }
            const taken = await keychainTakeUnlocked(name)
            previous = taken.old || ""
            return taken
          })
          if (outcome.locked) return { ok: false, error: vaultError("vault.error.locked") }
          if (outcome.error) {
            const mapped =
              outcome.error && outcome.error.vaultKey
                ? outcome.error
                : vaultError("vault.error.keychain", D.errorText(outcome.error))
            if (outcome.deleted && previous) {
              const restored = await restoreKeychainConditional(name, previous, "", outcome.owner)
              return { ok: false, error: mapped, rollbackIncomplete: !restored }
            }
            return { ok: false, error: mapped }
          }
          if (outcome.deleted && !guard()) {
            let restored = true
            if (previous) {
              restored = await restoreKeychainConditional(name, previous, "", outcome.owner)
            }
            return { ok: false, error: vaultError("vault.error.locked"), rollbackIncomplete: previous ? !restored : false }
          }
          advanceEpoch()
          bump()
          return { ok: true }
        } catch (error) {
          console.warn("ssh-manager secret delete failed", error)
          return {
            ok: false,
            error: error && error.vaultKey ? error : vaultError("vault.error.keychain", D.errorText(error)),
          }
        }
      })
    } catch (error) {
      console.warn("ssh-manager secret delete failed", error)
      result = {
        ok: false,
        error: error && error.vaultKey ? error : vaultError("vault.error.keychain", D.errorText(error)),
      }
    }
    if (isActiveOp(op)) endOp(op)
    return result
  }

  return {
    state,
    init,
    retry,
    unlock,
    lock,
    enablePassword,
    disablePassword,
    changePassword,
    rememberDevice,
    forgetDevice,
    reset,
    isUnlocked,
    epoch: () => lockEpoch,
    allHosts,
    getSettings,
    setPqcPolicy,
    getSecret,
    setSecret,
    deleteSecret,
    writeHosts,
    touchHostConnected,
    commitImport,
    clearAllHosts,
    errorMessage,
  }
}

module.exports = {
  createVault,
  PQC_KEX,
  PQC_HOST_KEY,
  normalizeSettings,
}
