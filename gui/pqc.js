"use strict"

// Post-quantum SSH policy and status helpers.
//
// Capabilities are detected from the local OpenSSH client (`ssh -Q kex`, `ssh -Q key`) and
// cached; the plugin never assumes system defaults support post-quantum algorithms. Policies
// are stored inside the encrypted vault payload:
//   kex:     "auto" (OpenSSH defaults) | "prefer" (PQ first, fallback) | "require" (PQ only)
//   hostKey: "auto" | "prefer" | "require"
// "require" fails closed both before connecting (client lacks support) and in the connection
// error mapping (server refused all offered PQ algorithms).

const Vault = require("./vault")

const KEX_CANDIDATES = [
  "mlkem768x25519-sha256",
  "mlkem768nistp256-sha256",
  "sntrup761x25519-sha512@openssh.com",
  "sntrup761x25519-sha512",
]

// Plain ML-DSA is listed before the certificate variant: with `-o HostKeyAlgorithms=^...` the
// list is prepended in this order, so a server offering both negotiates the plain key.
const HOST_KEY_CANDIDATES = ["ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"]

const PQC_WARNING_RE = /connection is not using a post-quantum key exchange algorithm/i

function normalizePolicy(value) {
  return Vault.normalizeSettings(value)
}

// Pure policy -> ssh option arguments. `capabilities` is `{ kex: [...], hostKey: [...] }` with
// candidate-order availability lists (empty when the client does not support PQ or detection
// failed).
function buildPlan(policy, capabilities) {
  const normalized = normalizePolicy(policy)
  const caps = capabilities || {}
  const kexAvailable = KEX_CANDIDATES.filter((name) => Array.isArray(caps.kex) && caps.kex.includes(name))
  const hostKeyAvailable = HOST_KEY_CANDIDATES.filter(
    (name) => Array.isArray(caps.hostKey) && caps.hostKey.includes(name),
  )
  const args = []
  const kexArgs = []
  const hostKeyArgs = []
  let errorKey = ""

  if (normalized.kex === "prefer" && kexAvailable.length) {
    kexArgs.push("-o", "KexAlgorithms=^" + kexAvailable.join(","))
  } else if (normalized.kex === "require") {
    if (kexAvailable.length) kexArgs.push("-o", "KexAlgorithms=" + kexAvailable.join(","))
    else errorKey = "error.pqClient"
  }

  if (!errorKey) {
    if (normalized.hostKey === "prefer" && hostKeyAvailable.length) {
      hostKeyArgs.push("-o", "HostKeyAlgorithms=^" + hostKeyAvailable.join(","))
    } else if (normalized.hostKey === "require") {
      if (hostKeyAvailable.length) hostKeyArgs.push("-o", "HostKeyAlgorithms=" + hostKeyAvailable.join(","))
      else errorKey = "error.pqHostKeyClient"
    }
  }

  args.push(...kexArgs, ...hostKeyArgs)
  return {
    policy: normalized,
    args,
    kexArgs,
    hostKeyArgs,
    errorKey,
    kexSupported: kexAvailable.length > 0,
    hostKeySupported: hostKeyAvailable.length > 0,
  }
}

// Parses `ssh-keygen -F <spec> -l` output: one `<spec> <TYPE> SHA256:...` line per match (each
// preceded by a `# Host ... found` comment). The last matching line is the most recent entry.
function parseKnownHostKey(text) {
  const lines = String(text || "").split(/\r?\n/)
  let result = null
  for (const raw of lines) {
    const line = raw.trim()
    if (!line || line.startsWith("#")) continue
    const parts = line.split(/\s+/)
    let fpIndex = -1
    for (let i = 2; i < parts.length; i += 1) {
      if (/^(SHA256:[A-Za-z0-9+/=]+|\d+:[0-9a-fA-F:]+)$/.test(parts[i])) {
        fpIndex = i
        break
      }
    }
    if (fpIndex < 2) continue
    const type = parts[fpIndex - 1]
    const fingerprint = parts[fpIndex]
    result = { type, fingerprint, pq: /ML-?DSA/i.test(type) }
  }
  return result
}

// Parses `ssh-keygen -l -f <identity key>` output: `<bits> <fingerprint> <comment> (<TYPE>)`.
function parseIdentityKey(text) {
  const lines = String(text || "").split(/\r?\n/)
  for (const raw of lines) {
    const line = raw.trim()
    if (!line || line.startsWith("#")) continue
    const fp = /(SHA256:[A-Za-z0-9+/=]+|\b\d+:[0-9a-fA-F:]{10,})/.exec(line)
    const typeMatch = /\(([^()]+)\)\s*$/.exec(line)
    if (!fp || !typeMatch) continue
    const type = typeMatch[1].trim()
    return { type, fingerprint: fp[1], pq: /ML-?DSA/i.test(type) }
  }
  return null
}

// Maps OpenSSH negotiation errors to localized messages only when the corresponding policy is
// "require"; with "prefer"/"auto" a classical fallback failure stays raw.
function pqcFailureKey(log, pqc) {
  if (!pqc) return ""
  const text = String(log || "")
  if (pqc.kex === "require" && /no matching key exchange method found/i.test(text)) return "error.pqKexServer"
  if (pqc.hostKey === "require" && /no matching host key type found/i.test(text)) return "error.pqHostKeyServer"
  return ""
}

function hasPqcWarning(log) {
  return PQC_WARNING_RE.test(String(log || ""))
}

function createPqc(app) {
  const { env, services, bump } = app
  const { Process, Toast } = services

  const state = {
    ready: false,
    loading: false,
    kex: [],
    hostKey: [],
  }

  let pending = null
  let generation = 0

  function capabilities() {
    return { kex: state.kex.slice(), hostKey: state.hostKey.slice() }
  }

  async function query(kind) {
    try {
      const output = await Process.RunAsync({ program: "ssh", args: ["-Q", kind], timeout: 10 })
      if (!output || !output.ok || typeof output.stdout !== "string") return []
      return output.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
    } catch (error) {
      console.warn("ssh-manager ssh -Q failed", error)
      return []
    }
  }

  async function detect() {
    const gen = ++generation
    state.loading = true
    const task = (async () => {
      const [kexNames, keyNames] = await Promise.all([query("kex"), query("key")])
      if (gen !== generation) return capabilities()
      state.kex = KEX_CANDIDATES.filter((name) => kexNames.includes(name))
      state.hostKey = HOST_KEY_CANDIDATES.filter((name) => keyNames.includes(name))
      state.ready = true
      state.loading = false
      bump()
      return capabilities()
    })()
    pending = task
    try {
      return await task
    } finally {
      if (pending === task) pending = null
    }
  }

  function ensureDetected() {
    if (state.ready) return Promise.resolve(capabilities())
    if (pending) return pending
    return detect()
  }

  function plan(policy) {
    return buildPlan(policy, capabilities())
  }

  async function knownHostKey(spec) {
    if (!spec) return null
    try {
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: ["-c", 'exec ssh-keygen -F "$1" -l', "sh", spec],
        timeout: 10,
      })
      if (!output || !output.ok || typeof output.stdout !== "string") return null
      return parseKnownHostKey(output.stdout)
    } catch (error) {
      console.warn("ssh-manager known host key lookup failed", error)
      return null
    }
  }

  async function identityKey(keyPath) {
    if (!keyPath) return null
    try {
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: [
          "-c",
          'case "$1" in "~") k=$HOME ;; "~/"*) k=$HOME/${1#??} ;; *) k=$1 ;; esac; exec ssh-keygen -l -f "$k"',
          "sh",
          keyPath,
        ],
        timeout: 10,
      })
      if (!output || !output.ok || typeof output.stdout !== "string") return null
      return parseIdentityKey(output.stdout)
    } catch (error) {
      console.warn("ssh-manager identity key lookup failed", error)
      return null
    }
  }

  async function setPolicy(key, value) {
    const patch = {}
    if (key === "kex" && Vault.PQC_KEX.includes(value)) patch.kex = value
    else if (key === "hostKey" && Vault.PQC_HOST_KEY.includes(value)) patch.hostKey = value
    else return false
    if (!app.vault) return false
    const ok = await app.vault.setPqcPolicy(patch)
    if (!ok && app.vault.isUnlocked()) Toast.Error(env.T("vault.error.write"))
    bump()
    return ok
  }

  return {
    state,
    capabilities,
    ensureDetected,
    plan,
    knownHostKey,
    identityKey,
    setPolicy,
  }
}

module.exports = {
  createPqc,
  normalizePolicy,
  buildPlan,
  parseKnownHostKey,
  parseIdentityKey,
  pqcFailureKey,
  hasPqcWarning,
}
