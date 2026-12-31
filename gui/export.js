"use strict"

// Encrypted hosts export format (password-protected backup).
//
//   { format: "sshm-export", version: 3, encrypted: true,
//     kdf: "pbkdf2-sha256", iterations: 600000, cipher: "aes-256-gcm",
//     salt, iv, tag, ciphertext, secretsIncluded }
//
// The ciphertext is AES-256-GCM over the JSON payload a plain export writes
// (`{ version: 1, exportedAt, hosts }`), plus an optional `secrets` map when the caller
// explicitly opted in with `includeSecrets: true`. The key is PBKDF2-HMAC-SHA256(password,
// salt). Header fields that influence decryption (format/version/kdf/cipher/iterations/salt,
// and for version 3 whether secrets are included) are bound as additional authenticated data,
// so tampering with them fails authentication as well.
//
// Version 2 envelopes (no `secretsIncluded` field, payload without secrets) stay readable so
// older backups can still be imported. Version 3 is always written by new exports.

const Crypto = require("./crypto")

const EXPORT_FORMAT = "sshm-export"
const EXPORT_VERSION = 3
const LEGACY_EXPORT_VERSION = 2
const EXPORT_KDF = "pbkdf2-sha256"
const EXPORT_CIPHER = "aes-256-gcm"
const EXPORT_ITERATIONS = 600000
const EXPORT_MIN_ITERATIONS = 10000
const EXPORT_MAX_ITERATIONS = 5000000
const EXPORT_SALT_BYTES = 16
const EXPORT_IV_BYTES = 12
const EXPORT_TAG_BYTES = 16
const MIN_EXPORT_PASSWORD = 8

const exportAad = (iterations, saltB64, version = EXPORT_VERSION, secretsIncluded = false) => {
  const base =
    EXPORT_FORMAT +
    "|" +
    String(version) +
    "|" +
    EXPORT_KDF +
    "|" +
    EXPORT_CIPHER +
    "|" +
    String(iterations) +
    "|" +
    String(saltB64)
  if (version === LEGACY_EXPORT_VERSION) return base
  return base + "|" + (secretsIncluded ? "secrets" : "no-secrets")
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

function isEncryptedExport(raw) {
  return !!raw && typeof raw === "object" && !Array.isArray(raw) && (raw.format === EXPORT_FORMAT || raw.encrypted === true)
}

// Validates the encrypted export header without needing the password. Returns null when the
// shape is not a supported encrypted export. Iteration bounds reject both weak KDF parameters
// and files that would make the pure-JS PBKDF2 run for an unreasonable time.
function parseEncryptedExport(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  if (raw.format !== EXPORT_FORMAT) return null
  if (raw.encrypted !== true) return null
  if (raw.version !== LEGACY_EXPORT_VERSION && raw.version !== EXPORT_VERSION) return null
  if (raw.kdf !== EXPORT_KDF || raw.cipher !== EXPORT_CIPHER) return null
  let secretsIncluded = false
  if (raw.version === EXPORT_VERSION) {
    if (typeof raw.secretsIncluded !== "boolean") return null
    secretsIncluded = raw.secretsIncluded
  }
  const iterations = Number(raw.iterations)
  if (!Number.isInteger(iterations) || iterations < EXPORT_MIN_ITERATIONS || iterations > EXPORT_MAX_ITERATIONS) {
    return null
  }
  if (!decodeB64(raw.salt, EXPORT_SALT_BYTES)) return null
  if (!decodeB64(raw.iv, EXPORT_IV_BYTES)) return null
  if (!decodeB64(raw.tag, EXPORT_TAG_BYTES)) return null
  const ciphertext = decodeB64(raw.ciphertext)
  if (!ciphertext || ciphertext.length === 0) return null
  return {
    format: EXPORT_FORMAT,
    version: raw.version,
    encrypted: true,
    kdf: EXPORT_KDF,
    cipher: EXPORT_CIPHER,
    iterations,
    salt: raw.salt,
    iv: raw.iv,
    tag: raw.tag,
    ciphertext: raw.ciphertext,
    secretsIncluded,
  }
}

async function encryptExportAsync(payloadText, password, options) {
  const opts = options || {}
  const random = opts.random
  if (typeof random !== "function") throw new Error("Could not generate secure random bytes")
  const iterations = opts.iterations || EXPORT_ITERATIONS
  if (!Number.isInteger(iterations) || iterations < EXPORT_MIN_ITERATIONS || iterations > EXPORT_MAX_ITERATIONS) {
    throw new Error("Invalid export iteration count")
  }
  const secretsIncluded = opts.includeSecrets === true
  const sched = opts.sched
  const salt = await random(EXPORT_SALT_BYTES)
  const iv = await random(EXPORT_IV_BYTES)
  const saltB64 = Crypto.b64Encode(salt)
  const key = await Crypto.pbkdf2Sha256Async(Crypto.utf8Encode(String(password)), salt, iterations, 32, sched)
  const aad = Crypto.utf8Encode(exportAad(iterations, saltB64, EXPORT_VERSION, secretsIncluded))
  const encrypted = await Crypto.aes256GcmEncryptAsync(key, iv, Crypto.utf8Encode(payloadText), aad, sched)
  return {
    format: EXPORT_FORMAT,
    version: EXPORT_VERSION,
    encrypted: true,
    kdf: EXPORT_KDF,
    cipher: EXPORT_CIPHER,
    iterations,
    salt: saltB64,
    iv: Crypto.b64Encode(iv),
    tag: Crypto.b64Encode(encrypted.tag),
    ciphertext: Crypto.b64Encode(encrypted.ciphertext),
    secretsIncluded,
  }
}

async function decryptExportAsync(raw, password, sched) {
  const header = parseEncryptedExport(raw)
  if (!header) throw new Error("Unsupported encrypted export format")
  const salt = decodeB64(header.salt, EXPORT_SALT_BYTES)
  const iv = decodeB64(header.iv, EXPORT_IV_BYTES)
  const tag = decodeB64(header.tag, EXPORT_TAG_BYTES)
  const ciphertext = decodeB64(header.ciphertext)
  const key = await Crypto.pbkdf2Sha256Async(Crypto.utf8Encode(String(password)), salt, header.iterations, 32, sched)
  const aad = Crypto.utf8Encode(
    exportAad(header.iterations, header.salt, header.version, header.secretsIncluded),
  )
  const plain = await Crypto.aes256GcmDecryptAsync(
    key,
    iv,
    ciphertext,
    tag,
    sched,
    aad,
    "Wrong password or corrupted export",
  )
  let json
  try {
    json = await Crypto.utf8DecodeAsync(plain, sched)
  } catch (error) {
    throw new Error("Wrong password or corrupted export")
  }
  try {
    return JSON.parse(json)
  } catch (error) {
    throw new Error("Wrong password or corrupted export")
  }
}

module.exports = {
  EXPORT_FORMAT,
  EXPORT_VERSION,
  LEGACY_EXPORT_VERSION,
  EXPORT_KDF,
  EXPORT_CIPHER,
  MIN_EXPORT_PASSWORD,
  exportAad,
  isEncryptedExport,
  parseEncryptedExport,
  encryptExportAsync,
  decryptExportAsync,
}
