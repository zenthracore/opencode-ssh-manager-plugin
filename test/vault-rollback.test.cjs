"use strict"

// Focused vault rollback tests: Keychain ownership checks, per-entry rollback serialization,
// and rollback after another window changes the shared hosts store.

const test = require("node:test")
const assert = require("node:assert/strict")
const nodeCrypto = require("node:crypto")
const { createVault } = require("../gui/vault")

const HOST_A = {
  id: "h1",
  name: "example-host",
  host: "203.0.113.21",
  port: 22,
  username: "deploy",
  auth: "password",
  keyPath: "",
  hasSecret: true,
  icon: "cloud",
  color: "#22d3ee",
  group: "Work",
}

const SETTINGS = { kex: "prefer", hostKey: "auto" }

function openGcm(key, ivB64, dataB64, tagB64, aad) {
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64"))
  decipher.setAAD(Buffer.from(aad, "utf8"))
  decipher.setAuthTag(Buffer.from(tagB64, "base64"))
  return Buffer.concat([decipher.update(Buffer.from(dataB64, "base64")), decipher.final()])
}

function sealKeychainVault(content, dek) {
  const iv = nodeCrypto.randomBytes(12)
  const payload = Buffer.from(
    JSON.stringify({
      format: "sshm-content",
      version: 1,
      hosts: content.hosts || [],
      secrets: {},
      settings: content.settings || SETTINGS,
    }),
    "utf8",
  )
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", dek, iv)
  cipher.setAAD(Buffer.from("sshm-vault|1|keychain", "utf8"))
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()])
  return {
    format: "sshm-vault",
    version: 1,
    unlock: "keychain",
    key: { id: "sshm-vault-dek" },
    data: {
      iv: iv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
    },
  }
}

function sealPasswordVault(content, password, iterations, fixedDek) {
  const salt = nodeCrypto.randomBytes(16)
  const kek = nodeCrypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, 32, "sha256")
  const dek = fixedDek || nodeCrypto.randomBytes(32)
  const wrapIv = nodeCrypto.randomBytes(12)
  const wrap = nodeCrypto.createCipheriv("aes-256-gcm", kek, wrapIv)
  wrap.setAAD(Buffer.from("sshm-vault-key|1|" + iterations + "|" + salt.toString("base64"), "utf8"))
  const wrapped = Buffer.concat([wrap.update(dek), wrap.final()])
  const dataIv = nodeCrypto.randomBytes(12)
  const payload = Buffer.from(
    JSON.stringify({
      format: "sshm-content",
      version: 1,
      hosts: content.hosts || [],
      secrets: content.secrets || {},
      settings: content.settings || SETTINGS,
    }),
    "utf8",
  )
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", dek, dataIv)
  cipher.setAAD(Buffer.from("sshm-vault|1|password", "utf8"))
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()])
  return {
    format: "sshm-vault",
    version: 1,
    unlock: "password",
    key: {
      iterations,
      salt: salt.toString("base64"),
      iv: wrapIv.toString("base64"),
      ciphertext: wrapped.toString("base64"),
      tag: wrap.getAuthTag().toString("base64"),
    },
    data: {
      iv: dataIv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
    },
  }
}

function createSharedStore(initial, options = {}) {
  const listeners = []
  const pending = []
  const state = { value: initial, failNextSet: false }
  const fire = (value) => {
    for (const listener of listeners.slice()) listener(value)
  }
  const handle = {
    Get: () => state.value,
    Set: (value) => {
      if (state.failNextSet) {
        state.failNextSet = false
        throw new Error("store write failed")
      }
      state.value = JSON.parse(JSON.stringify(value))
      if (options.manual) pending.push(value)
      else fire(value)
    },
    Changed: {
      Connect: (cb) => {
        listeners.push(cb)
        return () => {
          const index = listeners.indexOf(cb)
          if (index >= 0) listeners.splice(index, 1)
        }
      },
    },
  }
  return {
    state,
    handle,
    service: { Value: () => handle },
    flushListeners: () => {
      while (pending.length) fire(pending.shift())
    },
  }
}

function createSharedSecrets(initial) {
  const map = new Map(Object.entries(initial || {}))
  const hooks = {}
  return {
    map,
    hooks,
    service: {
      Available: () => true,
      GetAsync: async (key) => {
        if (hooks.beforeGet) await hooks.beforeGet(key)
        const value = map.has(key) ? map.get(key) : null
        if (hooks.afterGet) await hooks.afterGet(key, value)
        return value
      },
      SetAsync: async (key, value) => {
        if (hooks.beforeSet) await hooks.beforeSet(key, value)
        map.set(key, value)
        if (hooks.afterSet) await hooks.afterSet(key, value)
        return true
      },
      DeleteAsync: async (key) => {
        const deleted = map.delete(key)
        if (hooks.afterDelete) await hooks.afterDelete(key, deleted)
        return deleted
      },
    },
  }
}

function makeVault(store, secrets, options = {}) {
  const toasts = []
  const answers = (options.prompts || []).slice()
  const app = {
    env: Object.assign({ T: (key) => key }, options.env || {}),
    services: {
      Store: store.service,
      Secrets: secrets.service,
      Dialog: {
        ConfirmAsync: async () => true,
        PromptAsync: async () => answers.shift() || "",
      },
      Toast: {
        Success: (title, description) => toasts.push({ kind: "ok", title, description }),
        Error: (title, description) => toasts.push({ kind: "err", title, description }),
        Info: (title, description) => toasts.push({ kind: "info", title, description }),
      },
      System: { Now: () => 1797584383000 },
      Process: {
        RunAsync: async (spec) => {
          const count = Number(spec.args[3])
          return { ok: true, code: 0, stdout: nodeCrypto.randomBytes(count).toString("base64") + "\n", stderr: "" }
        },
      },
    },
    bump: () => {},
  }
  return { vault: createVault(app), toasts }
}

test("vault rollback restores its Keychain key when the shared hosts store changes during reset", async () => {
  const oldKey = nodeCrypto.randomBytes(32)
  const oldKeyB64 = oldKey.toString("base64")
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, oldKey)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldKey,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-dek": oldKeyB64 })
  let externalWritten = false
  secrets.hooks.afterSet = async (key, value) => {
    if (!externalWritten && key === "sshm-vault-dek" && value !== oldKeyB64) {
      externalWritten = true
      store.handle.Set(external)
    }
  }
  const { vault } = makeVault(store, secrets)
  await vault.init()
  assert.equal(vault.state.status, "locked")
  assert.equal(await vault.reset(), false)
  assert.equal(externalWritten, true)
  assert.equal(secrets.map.get("sshm-vault-dek"), oldKeyB64, "reset restores the previous vault key")
  assert.deepEqual(store.state.value, external, "the external store write is not overwritten")
})

test("vault rollback restores the previous vault key when the shared hosts store changes during migration", async () => {
  const oldKey = nodeCrypto.randomBytes(32)
  const oldKeyB64 = oldKey.toString("base64")
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, oldKey)
  const store = createSharedStore([HOST_A])
  const secrets = createSharedSecrets({ "sshm-vault-dek": oldKeyB64, "host-h1": "S3cret!" })
  let externalWritten = false
  secrets.hooks.afterSet = async (key, value) => {
    if (!externalWritten && key === "sshm-vault-dek" && value !== oldKeyB64) {
      externalWritten = true
      store.handle.Set(external)
    }
  }
  const { vault } = makeVault(store, secrets)
  await vault.init()
  assert.equal(externalWritten, true)
  assert.equal(secrets.map.get("sshm-vault-dek"), oldKeyB64, "migration restores the previous vault key")
  assert.equal(secrets.map.get("host-h1"), "S3cret!", "host credentials stay in the keychain")
})

test("vault rollback restores all Keychain entries when the shared store changes during enablePassword", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const oldKey = oldDek.toString("base64")
  const initial = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, oldDek)
  const store = createSharedStore(initial)
  const secrets = createSharedSecrets({ "sshm-vault-dek": oldKey, "host-h1": "S3cret!" })
  const { vault } = makeVault(store, secrets, { prompts: ["vault-pass-1", "vault-pass-1"] })
  await vault.init()
  assert.equal(vault.state.status, "unlocked")
  const oldDevice = nodeCrypto.randomBytes(32).toString("base64")
  secrets.map.set("sshm-vault-device-dek", oldDevice)
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, Buffer.from(oldKey, "base64"))
  let externalWritten = false
  secrets.hooks.afterDelete = async (key) => {
    if (!externalWritten && key === "sshm-vault-dek") {
      externalWritten = true
      store.handle.Set(external)
    }
  }
  assert.equal(await vault.enablePassword(), false)
  assert.equal(externalWritten, true)
  assert.equal(secrets.map.get("host-h1"), "S3cret!", "deleted host credentials are restored")
  assert.equal(secrets.map.get("sshm-vault-dek"), oldKey, "the Keychain vault key is restored")
  assert.equal(secrets.map.get("sshm-vault-device-dek"), oldDevice, "the device key is restored")
  assert.equal(vault.state.mode, "keychain")
})

test("vault rollback restores Keychain state when the shared store changes during disablePassword", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const oldDeviceB64 = oldDek.toString("base64")
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-device-dek": oldDeviceB64 })
  const external = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  let externalWritten = false
  secrets.hooks.afterSet = async (key) => {
    if (!externalWritten && key === "sshm-vault-dek") {
      externalWritten = true
      store.handle.Set(external)
    }
  }
  const { vault } = makeVault(store, secrets)
  await vault.init()
  assert.equal(vault.state.status, "unlocked")
  assert.equal(await vault.disablePassword(), false)
  assert.equal(externalWritten, true)
  assert.equal(secrets.map.has("host-h1"), false, "copied host credentials are removed again")
  assert.equal(secrets.map.has("sshm-vault-dek"), false, "the new Keychain vault key is removed")
  assert.equal(secrets.map.get("sshm-vault-device-dek"), oldDeviceB64, "the device key is restored")
  assert.equal(vault.state.mode, "password")
  assert.equal(vault.state.status, "unlocked")
})

test("Keychain rollback cannot overwrite a concurrent forgetDevice deletion", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const oldDeviceB64 = oldDek.toString("base64")
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-device-dek": oldDeviceB64 })
  const vaultA = makeVault(store, secrets, { prompts: ["vault-pass-2", "vault-pass-2"] }).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  assert.equal(vaultA.state.status, "unlocked")
  assert.equal(vaultB.state.status, "unlocked")

  let reached = null
  const reachedPromise = new Promise((resolve) => {
    reached = resolve
  })
  let release = null
  const gate = new Promise((resolve) => {
    release = resolve
  })
  secrets.hooks.beforeSet = async (key, value) => {
    if (key === "sshm-vault-device-dek" && value === oldDeviceB64) {
      reached()
      await gate
    }
  }
  store.state.failNextSet = true
  const changing = vaultA.changePassword()
  await reachedPromise
  let forgetDone = false
  const forgetting = vaultB.forgetDevice().then((result) => {
    forgetDone = true
    return result
  })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(forgetDone, false, "forgetDevice waits for the in-flight rollback of the same entry")
  release()
  const [changed, forgotten] = await Promise.all([changing, forgetting])
  assert.equal(changed, false)
  assert.equal(forgotten, true)
  assert.equal(secrets.map.has("sshm-vault-device-dek"), false, "the revoked device key is not resurrected")
})

function openKeychainContent(envelope, dekB64) {
  return JSON.parse(
    openGcm(
      Buffer.from(dekB64, "base64"),
      envelope.data.iv,
      envelope.data.ciphertext,
      envelope.data.tag,
      "sshm-vault|1|keychain",
    ).toString("utf8"),
  )
}

const tick = () => new Promise((resolve) => setImmediate(resolve))

test("legacy key-auth hosts without a usable keyPath are normalized to agent auth", async () => {
  const legacy = [Object.assign({}, HOST_A, { auth: "key", keyPath: "", hasPassword: true })]
  delete legacy[0].hasSecret
  const store = createSharedStore(legacy)
  const secrets = createSharedSecrets({ "host-h1": "S3cret!" })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  assert.equal(vault.state.status, "unlocked")
  assert.equal(vault.state.hosts[0].auth, "agent")
  assert.equal(secrets.map.get("host-h1"), "S3cret!")
})

test("concurrent first writes on a fresh keychain vault keep one matching DEK and envelope", async () => {
  const store = createSharedStore(null)
  const secrets = createSharedSecrets({})
  const vaultA = makeVault(store, secrets).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  assert.equal(vaultA.state.status, "unlocked")
  assert.equal(vaultB.state.status, "unlocked")
  const results = await Promise.all([
    vaultA.setPqcPolicy({ kex: "require" }),
    vaultB.setPqcPolicy({ kex: "require" }),
  ])
  assert.equal(results.filter(Boolean).length, 1, "only one first writer commits")
  const dek = secrets.map.get("sshm-vault-dek")
  assert.ok(dek)
  const content = openKeychainContent(store.state.value, dek)
  assert.equal(content.settings.kex, "require")
  const vaultC = makeVault(store, secrets).vault
  await vaultC.init()
  assert.equal(vaultC.state.status, "unlocked")
  assert.equal(vaultC.getSettings().kex, "require")
})

test("concurrent legacy migrations leave a decryptable envelope and its keychain DEK", async () => {
  const store = createSharedStore([HOST_A])
  const secrets = createSharedSecrets({ "host-h1": "S3cret!" })
  const vaultA = makeVault(store, secrets).vault
  const vaultB = makeVault(store, secrets).vault
  await Promise.all([vaultA.init(), vaultB.init()])
  assert.ok([vaultA.state.status, vaultB.state.status].includes("unlocked"))
  assert.equal(store.state.value.format, "sshm-vault")
  const dek = secrets.map.get("sshm-vault-dek")
  assert.ok(dek)
  const content = openKeychainContent(store.state.value, dek)
  assert.equal(content.hosts[0].host, HOST_A.host)
  const vaultC = makeVault(store, secrets).vault
  await vaultC.init()
  assert.equal(vaultC.state.status, "unlocked")
  assert.equal(vaultC.state.hosts[0].host, HOST_A.host)
})

test("changePassword does not recreate a device key revoked by another vault instance", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-device-dek": oldDek.toString("base64") })
  const vaultA = makeVault(store, secrets, { prompts: ["vault-pass-2", "vault-pass-2"] }).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  assert.equal(vaultA.state.deviceRemembered, true)
  assert.equal(await vaultB.forgetDevice(), true)
  assert.equal(secrets.map.has("sshm-vault-device-dek"), false)
  assert.equal(vaultA.state.deviceRemembered, true, "the other window still has stale state")
  assert.equal(await vaultA.changePassword(), true)
  assert.equal(secrets.map.has("sshm-vault-device-dek"), false, "revoked device key is not recreated")
  assert.equal(vaultA.state.deviceRemembered, false)
  const vaultC = makeVault(store, secrets).vault
  await vaultC.init()
  assert.equal(vaultC.state.status, "locked")
})

test("a queued external reload does not abort Lock now and still loads the external envelope", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-device-dek": oldDek.toString("base64") })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  assert.equal(vault.state.status, "unlocked")
  const external = sealPasswordVault(
    { hosts: [], secrets: {}, settings: { kex: "require", hostKey: "auto" } },
    "vault-pass-1",
    100000,
    oldDek,
  )
  store.handle.Set(external)
  assert.equal(await vault.lock(), true)
  await tick()
  await tick()
  assert.equal(vault.state.status, "locked")
  assert.equal(secrets.map.has("sshm-vault-device-dek"), false)
  assert.deepEqual(store.state.value, external)
})

test("an external change queued before rememberDevice is applied after remember completes", async () => {
  const oldDek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    oldDek,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({})
  const vault = makeVault(store, secrets, { prompts: ["vault-pass-1"] }).vault
  await vault.init()
  assert.equal(await vault.unlock(), true)
  const external = sealPasswordVault(
    { hosts: [], secrets: {}, settings: { kex: "require", hostKey: "auto" } },
    "vault-pass-1",
    100000,
    oldDek,
  )
  store.handle.Set(external)
  assert.equal(await vault.rememberDevice(), true)
  await tick()
  await tick()
  assert.equal(vault.getSettings().kex, "require", "external change is not dropped")
  assert.equal(secrets.map.get("sshm-vault-device-dek"), oldDek.toString("base64"))
})

test("commitImport rollback does not resurrect a secret after a concurrent host removal", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({
    "sshm-vault-dek": dek.toString("base64"),
    "host-h1": "old-secret",
  })
  const vaultA = makeVault(store, secrets).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  let armed = false
  let paused = false
  let reachedResolve
  let releaseResolve
  const reached = new Promise((resolve) => {
    reachedResolve = resolve
  })
  const gate = new Promise((resolve) => {
    releaseResolve = resolve
  })
  secrets.hooks.afterSet = async (key, value) => {
    if (key === "host-h1" && value === "new-secret") armed = true
  }
  secrets.hooks.afterGet = async (key, value) => {
    if (armed && !paused && key === "host-h1" && value === "new-secret") {
      paused = true
      reachedResolve()
      await gate
    }
  }
  store.state.failNextSet = true
  const aPromise = vaultA.commitImport((hosts) => ({
    hosts: hosts.map((host) => (host.id === "h1" ? Object.assign({}, host, { name: "Renamed" }) : host)),
    secretUpdates: new Map([["h1", "new-secret"]]),
    meta: {},
  }))
  await reached
  const bPromise = vaultB.commitImport((hosts) => ({
    hosts: [],
    secretUpdates: new Map(),
    secretDeletes: new Set(["h1"]),
    meta: {},
  }))
  await tick()
  releaseResolve()
  const [a, b] = await Promise.all([aPromise, bPromise])
  assert.equal(a.ok, false)
  assert.equal(b.ok, true)
  assert.equal(secrets.map.has("host-h1"), false, "removed host secret is not resurrected")
  assert.deepEqual(openKeychainContent(store.state.value, dek.toString("base64")).hosts, [])
})

test("a stale second window cannot overwrite a committed keychain-mode import", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope, { manual: true })
  const secrets = createSharedSecrets({ "sshm-vault-dek": dek.toString("base64") })
  const vaultA = makeVault(store, secrets).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  const hostB = Object.assign({}, HOST_A, { id: "h2", name: "second", host: "203.0.113.22" })
  const hostC = Object.assign({}, HOST_A, { id: "h3", name: "third", host: "203.0.113.23" })
  const a = await vaultA.commitImport((hosts) => ({
    hosts: hosts.concat([hostB]),
    secretUpdates: new Map([["h2", "b-secret"]]),
    meta: {},
  }))
  const b = await vaultB.commitImport((hosts) => ({
    hosts: hosts.concat([hostC]),
    secretUpdates: new Map([["h3", "c-secret"]]),
    meta: {},
  }))
  assert.equal(a.ok, true)
  assert.equal(b.ok, false)
  const content = openKeychainContent(store.state.value, dek.toString("base64"))
  assert.deepEqual(content.hosts.map((host) => host.id).sort(), ["h1", "h2"])
  assert.equal(secrets.map.has("host-h3"), false)
})

test("commitImport rollback cannot clobber a peer commit that writes the same secret", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({
    "sshm-vault-dek": dek.toString("base64"),
    "host-h1": "old-secret",
  })
  const vaultA = makeVault(store, secrets).vault
  const vaultB = makeVault(store, secrets).vault
  await vaultA.init()
  await vaultB.init()
  let armed = false
  let paused = false
  let reachedResolve
  let releaseResolve
  const reached = new Promise((resolve) => {
    reachedResolve = resolve
  })
  const gate = new Promise((resolve) => {
    releaseResolve = resolve
  })
  secrets.hooks.afterSet = async (key, value) => {
    if (key === "host-h1" && value === "same-new") armed = true
  }
  secrets.hooks.afterGet = async (key, value) => {
    if (armed && !paused && key === "host-h1" && value === "same-new") {
      paused = true
      reachedResolve()
      await gate
    }
  }
  store.state.failNextSet = true
  const bPromise = vaultB.commitImport((hosts) => ({
    hosts: hosts.map((host) => (host.id === "h1" ? Object.assign({}, host, { name: "B-renamed" }) : host)),
    secretUpdates: new Map([["h1", "same-new"]]),
    meta: {},
  }))
  await reached
  const aPromise = vaultA.commitImport((hosts) => ({
    hosts: hosts.map((host) => (host.id === "h1" ? Object.assign({}, host, { name: "A-renamed" }) : host)),
    secretUpdates: new Map([["h1", "same-new"]]),
    meta: {},
  }))
  await tick()
  releaseResolve()
  const [b, a] = await Promise.all([bPromise, aPromise])
  assert.equal(b.ok, false)
  assert.equal(a.ok, true)
  assert.equal(secrets.map.get("host-h1"), "same-new", "peer's committed credential survives the stale rollback")
  assert.equal(openKeychainContent(store.state.value, dek.toString("base64")).hosts[0].name, "A-renamed")
})

test("deleteSecret restores the deleted credential when the post-delete guard loses the store", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({
    "sshm-vault-dek": dek.toString("base64"),
    "host-h1": "old-secret",
  })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, dek)
  let changed = false
  secrets.hooks.afterDelete = async (key) => {
    if (!changed && key === "host-h1") {
      changed = true
      store.handle.Set(external)
    }
  }
  const result = await vault.deleteSecret("h1")
  assert.equal(result.ok, false)
  assert.equal(result.rollbackIncomplete, false)
  assert.equal(changed, true)
  assert.equal(secrets.map.get("host-h1"), "old-secret", "completed deletion is rolled back on guard loss")
})

test("clearAllHosts rollback does not resurrect a secret after an external vault commit", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({
    "sshm-vault-dek": dek.toString("base64"),
    "host-h1": "old-secret",
  })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, dek)
  let changed = false
  secrets.hooks.afterDelete = async (key) => {
    if (!changed && key === "host-h1") {
      changed = true
      store.handle.Set(external)
    }
  }
  const result = await vault.clearAllHosts()
  assert.equal(result.ok, false)
  assert.equal(changed, true)
  assert.equal(secrets.map.has("host-h1"), false, "external commit owns the deletion")
  assert.deepEqual(store.state.value, external)
})

test("mutateCurrent rejects a stale local snapshot when the store has an unreloaded external commit", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope, { manual: true })
  const secrets = createSharedSecrets({ "sshm-vault-dek": dek.toString("base64") })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  const extra = Object.assign({}, HOST_A, { id: "h2", name: "extra", host: "203.0.113.22" })
  const external = sealKeychainVault({ hosts: [HOST_A, extra], settings: SETTINGS }, dek)
  store.handle.Set(external)
  const saved = await vault.touchHostConnected("h1", HOST_A, "2026-01-01T00:00:00.000Z")
  assert.equal(saved, false)
  assert.deepEqual(store.state.value, external, "external commit is not overwritten by a stale mutation")
})

test("migrateLegacy rechecks the store after its final Keychain DEK read", async () => {
  const store = createSharedStore([HOST_A])
  const secrets = createSharedSecrets({})
  const vault = makeVault(store, secrets).vault
  const otherDek = nodeCrypto.randomBytes(32)
  const external = sealKeychainVault({ hosts: [], settings: SETTINGS }, otherDek)
  let changed = false
  secrets.hooks.afterGet = async (key, value) => {
    if (!changed && key === "sshm-vault-dek" && typeof value === "string" && value !== "") {
      changed = true
      store.handle.Set(external)
    }
  }
  await vault.init()
  assert.equal(changed, true)
  assert.equal(vault.state.status, "error")
  assert.deepEqual(store.state.value, external, "external commit is not overwritten by stale migration")
  assert.equal(secrets.map.has("sshm-vault-dek"), false, "failed migration removes its own key")
})

test("clearAllHosts restores a deleted secret when an external commit retains the host", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, dek)
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({
    "sshm-vault-dek": dek.toString("base64"),
    "host-h1": "old-secret",
  })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  const renamed = Object.assign({}, HOST_A, { name: "renamed-elsewhere" })
  const external = sealKeychainVault({ hosts: [renamed], settings: SETTINGS }, dek)
  let changed = false
  secrets.hooks.afterDelete = async (key) => {
    if (!changed && key === "host-h1") {
      changed = true
      store.handle.Set(external)
    }
  }
  const result = await vault.clearAllHosts()
  assert.equal(result.ok, false)
  assert.equal(changed, true)
  assert.equal(secrets.map.get("host-h1"), "old-secret", "host still exists in the winning envelope")
  assert.deepEqual(store.state.value, external)
})

test("reset recovers after reloadExternal locks on an external password envelope", async () => {
  const dek1 = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: SETTINGS },
    "vault-pass-1",
    100000,
    dek1,
  )
  const store = createSharedStore(envelope)
  const secrets = createSharedSecrets({ "sshm-vault-device-dek": dek1.toString("base64") })
  const vault = makeVault(store, secrets).vault
  await vault.init()
  assert.equal(vault.state.status, "unlocked")
  const external = sealPasswordVault(
    { hosts: [], secrets: {}, settings: SETTINGS },
    "other-password",
    100000,
    nodeCrypto.randomBytes(32),
  )
  store.handle.Set(external)
  await tick()
  await tick()
  assert.equal(vault.state.status, "locked")
  assert.equal(await vault.reset(), true)
  assert.equal(store.state.value.unlock, "keychain")
})

test("persistSnapshot rechecks the store after its final Keychain DEK read", async () => {
  const store = createSharedStore(null, { manual: true })
  const secrets = createSharedSecrets({})
  const vault = makeVault(store, secrets).vault
  await vault.init()
  const external = sealKeychainVault({ hosts: [HOST_A], settings: SETTINGS }, nodeCrypto.randomBytes(32))
  let changed = false
  secrets.hooks.afterGet = async (key, value) => {
    if (!changed && key === "sshm-vault-dek" && typeof value === "string" && value !== "") {
      changed = true
      store.handle.Set(external)
    }
  }
  const saved = await vault.setPqcPolicy({ kex: "require" })
  assert.equal(saved, false)
  assert.equal(changed, true)
  assert.deepEqual(store.state.value, external, "external commit is not overwritten after the final read")
})
