"use strict"

// Mock-host smoke test: loads gui/init.js against a fake OpenCode 2.6 plugin host and drives
// the real UI handlers through the panel, host form, settings dialog and commands.

const test = require("node:test")
const assert = require("node:assert/strict")
const Module = require("node:module")
const nodeCrypto = require("node:crypto")
const D = require("../gui/definition")

const isLogRead = (spec) =>
  spec.program === "/bin/sh" &&
  Array.isArray(spec.args) &&
  /exec tail -c/.test(String(spec.args[1] || ""))

const isKeyCheck = (spec) =>
  spec.program === "/bin/sh" && Array.isArray(spec.args) && spec.args[1] === D.KEY_PERM_SCRIPT

const isRandomSpec = (spec) =>
  spec.program === "/bin/sh" && Array.isArray(spec.args) && String(spec.args[1] || "").includes("dd if=/dev/urandom")

const isSshQ = (spec) => spec.program === "ssh" && Array.isArray(spec.args) && spec.args[0] === "-Q"

const nodeOf = (t) => (...args) => ({ t, args })
const ui = new Proxy(
  {},
  {
    get: (_, name) => {
      if (name === "each") return (items, key, ver, build) => items.map((item, i) => build(item, i))
      if (name === "hex") return (c) => c
      return nodeOf(name)
    },
  },
)
const plugin = { defineWindow: (setup) => setup }
const real = Module._load
Module._load = function (request, ...rest) {
  if (request === "@opencode/plugin") return plugin
  if (request === "@opencode/ui") return ui
  return real.call(this, request, ...rest)
}

const catalogs = {
  en: require("../gui/locales/en.json"),
  ru: require("../gui/locales/ru.json"),
}
const storeData = new Map()
const storeValues = new Map()

const calls = {
  terminal: [],
  writes: [],
  toasts: [],
  secrets: new Map(),
  copies: [],
  picks: [],
  reads: [],
  saves: [],
  process: [],
  commandRuns: [],
  confirms: [],
  prompts: [],
  selects: [],
  opens: [],
  newTerminals: [],
  dialog: null,
  opened: null,
  contributions: { panels: {}, dialogs: {}, commands: {} },
}
const cfg = {
  confirmAnswer: true,
  locale: "en",
  promptAnswer: "pw",
  promptAnswers: null,
  picked: null,
  readFile: null,
  processRun: null,
  saveResult: true,
  terminalAvailable: true,
  secretGate: null,
  secretGateOnce: false,
  secretGateUsed: false,
  secretSetGate: null,
  secretDeleteError: false,
  secretSetError: false,
  secretSetFailKey: null,
  storeSetError: false,
  secretGates: null,
  secretDeleteFailKey: null,
  pqc: { kex: [], hostKey: [] },
  randomFail: false,
}

let randomSeed = 1

const timers = []
let clock = 0
let uuid = 0

const signal = () => {
  let v = 0
  const cbs = []
  return {
    Connect: (cb) => {
      cbs.push(cb)
      return () => {
        const i = cbs.indexOf(cb)
        if (i >= 0) cbs.splice(i, 1)
      }
    },
    Fire: (...a) => {
      v++
      for (const cb of cbs.slice()) cb(...a)
    },
    Version: () => v,
  }
}
const editor = (init = "") => {
  let text = init
  let v = 0
  return {
    Text: () => text,
    SetText: (t) => {
      text = t
      v++
    },
    Version: () => v,
  }
}

let currentLocale = "en"
let i18nChanged = signal()

const services = {
  I18n: {
    T: (k, params) => {
      const catalog = catalogs[currentLocale] || catalogs.en
      let s = catalog[k]
      if (s === undefined) s = catalogs.en[k]
      if (s === undefined) return "MISSING:" + k
      if (params) {
        for (const [key, val] of Object.entries(params)) s = s.replace(new RegExp("\\{\\{" + key + "\\}\\}", "g"), String(val))
      }
      return s
    },
    get Changed() {
      return i18nChanged
    },
    Locale: () => ({ id: currentLocale, tag: currentLocale, name: currentLocale, direction: "ltr" }),
  },
  Store: {
    Value: (name, def) => {
      const ch = signal()
      const handle = {
        Get: () => (storeData.has(name) ? storeData.get(name) : def),
        Set: (v) => {
          if (cfg.storeSetError) throw new Error("store write failed")
          storeData.set(name, JSON.parse(JSON.stringify(v)))
          ch.Fire(v)
        },
        Version: () => 0,
        Changed: ch,
      }
      storeValues.set(name, handle)
      return handle
    },
  },
  Terminal: {
    Available: () => cfg.terminalAvailable,
    Create: (spec) => {
      const exited = signal()
      const pty = {
        Id: "pty" + (calls.terminal.length + 1),
        // The real host object has no Exited signal; tests opt into it via cfg.noExitedSignal.
        Exited: cfg.noExitedSignal ? undefined : exited,
        dead: false,
        closed: false,
        Running: () => !pty.dead && !pty.closed,
        Write: (t) => calls.writes.push(t),
        Close: () => {
          pty.closed = true
          pty.dead = true
        },
      }
      calls.terminal.push({ spec, pty })
      return pty
    },
    New: (sid) => {
      calls.newTerminals.push([sid])
    },
    Select: (sid, id, focus) => {
      calls.selects.push([sid, id, focus])
    },
    OpenAsync: (sid, newTerminal) => {
      calls.opens.push([sid, newTerminal])
      return Promise.resolve({ id: "t", placement: "dock" })
    },
  },
  Dialog: {
    Open: (id) => {
      calls.dialog = id
    },
    Close: () => {
      calls.dialog = null
    },
    ConfirmAsync: async (opts) => {
      calls.confirms.push(opts)
      return cfg.confirmAnswer
    },
    PromptAsync: async (opts) => {
      calls.prompts.push(opts)
      if (cfg.promptAnswers && cfg.promptAnswers.length) return cfg.promptAnswers.shift()
      return cfg.promptAnswer
    },
  },
  Toast: {
    Success: (t, d) => calls.toasts.push({ kind: "ok", title: t, description: d }),
    Error: (t, d) => calls.toasts.push({ kind: "err", title: t, description: d }),
    Info: (t, d) => calls.toasts.push({ kind: "info", title: t, description: d }),
  },
  System: {
    Now: () => 1797584383000,
    RandomId: () => "id-" + ++uuid,
    CopyText: (t) => calls.copies.push(t),
  },
  Secrets: {
    Available: () => true,
    GetAsync: async (k) => {
      if (cfg.secretGates && cfg.secretGates[k]) await cfg.secretGates[k]
      if (cfg.secretGate && (!cfg.secretGateOnce || !cfg.secretGateUsed)) {
        cfg.secretGateUsed = true
        await cfg.secretGate
      }
      return calls.secrets.has(k) ? calls.secrets.get(k) : null
    },
    SetAsync: async (k, v) => {
      if (cfg.secretSetGate) await cfg.secretSetGate
      if (cfg.secretSetError || cfg.secretSetFailKey === k) return false
      calls.secrets.set(k, v)
      return true
    },
    DeleteAsync: async (k) => {
      if (cfg.secretDeleteError || cfg.secretDeleteFailKey === k) throw new Error("keychain locked")
      return calls.secrets.delete(k)
    },
  },
  Workspace: {
    PickFileAsync: async (opts) => {
      calls.picks.push(opts)
      return typeof cfg.picked === "function" ? cfg.picked(opts) : cfg.picked
    },
    ReadFileAsync: async (path) => {
      calls.reads.push(path)
      return cfg.readFile ? cfg.readFile(path) : { error: "outside workspace" }
    },
    SaveFileAsAsync: async (name, content) => {
      calls.saves.push({ name, content })
      return cfg.saveResult
    },
  },
  Process: {
    RunAsync: async (spec) => {
      // Deterministic stand-in for OS entropy and ssh -Q capability probes. These run before
      // cfg.processRun so test-specific process mocks do not break vault encryption or detection.
      if (isRandomSpec(spec)) {
        if (cfg.randomFail) return { ok: false, stdout: "", stderr: "", error: "no entropy" }
        const count = Number(spec.args[3])
        const bytes = Buffer.alloc(count)
        for (let i = 0; i < count; i += 1) bytes[i] = (randomSeed * 97 + i * 31 + 7) & 0xff
        randomSeed += 1
        return { ok: true, code: 0, stdout: bytes.toString("base64") + "\n", stderr: "" }
      }
      if (isSshQ(spec)) {
        const kind = spec.args[1] === "kex" ? "kex" : "hostKey"
        const list = (cfg.pqc && cfg.pqc[kind]) || []
        return { ok: true, code: 0, stdout: list.length ? list.join("\n") + "\n" : "", stderr: "" }
      }
      calls.process.push(spec)
      if (spec.program === "/bin/sh" && spec.args[1] && String(spec.args[1]).includes("$HOME/.ssh/known_hosts")) {
        return { ok: true, code: 0, stdout: "/Users/me/.ssh/known_hosts", stderr: "" }
      }
      if (spec.program === "/bin/sh" && spec.args[1] === 'wc -c < "$1"') {
        if (cfg.processRun) {
          const probed = await cfg.processRun(spec)
          if (probed && probed.ok && /^\d+$/.test(String(probed.stdout || "").trim())) return probed
        }
        return { ok: true, code: 0, stdout: "2\n", stderr: "" }
      }
      if (cfg.processRun) return cfg.processRun(spec)
      if (isLogRead(spec) && spec.args.some((a) => String(a).includes(D.LOG_DIR))) {
        return { ok: true, stdout: "ssh-manager: secret prompt ready\n", stderr: "" }
      }
      if (isKeyCheck(spec)) return { ok: true, stdout: "sshm-key-ok\n", stderr: "" }
      return { ok: false, stdout: "", stderr: "", error: "no process" }
    },
  },
  Layout: {
    OpenPanel: (id) => {
      calls.opened = id
    },
  },
  Commands: {
    Run: (id) => {
      calls.commandRuns.push(id)
      return cfg.commandsRun ? cfg.commandsRun(id) : id === "terminal.new"
    },
  },
}

global.task = {
  delay: (seconds, cb) => {
    timers.push({ at: clock + seconds, seconds, cb })
  },
  wait: async () => 0,
}

const ctx = {
  GetService: (name) => services[name],
  CreateSignal: signal,
  CreateEditor: editor,
  AddPanel: (spec) => {
    calls.contributions.panels[spec.id] = spec
  },
  AddDialog: (spec) => {
    calls.contributions.dialogs[spec.id] = spec
  },
  AddCommand: (spec) => {
    calls.contributions.commands[spec.id] = spec
  },
}

function advance(seconds) {
  clock += seconds
  for (;;) {
    timers.sort((a, b) => a.at - b.at)
    const index = timers.findIndex((t) => t.at <= clock)
    if (index < 0) break
    const [entry] = timers.splice(index, 1)
    entry.cb()
  }
}

function resetHost() {
  calls.terminal.length = 0
  calls.writes.length = 0
  calls.toasts.length = 0
  calls.secrets.clear()
  calls.copies.length = 0
  calls.picks.length = 0
  calls.reads.length = 0
  calls.saves.length = 0
  calls.process.length = 0
  calls.commandRuns.length = 0
  calls.confirms.length = 0
  calls.prompts.length = 0
  calls.selects.length = 0
  calls.opens.length = 0
  calls.newTerminals.length = 0
  calls.dialog = null
  calls.opened = null
  calls.contributions = { panels: {}, dialogs: {}, commands: {} }
  storeData.clear()
  storeValues.clear()
  timers.length = 0
  clock = 0
  uuid = 0
  cfg.confirmAnswer = true
  cfg.promptAnswer = "pw"
  cfg.promptAnswers = null
  cfg.picked = null
  cfg.readFile = null
  cfg.processRun = null
  cfg.saveResult = true
  cfg.terminalAvailable = true
  cfg.secretGate = null
  cfg.secretGateOnce = false
  cfg.secretGateUsed = false
  cfg.secretSetGate = null
  cfg.secretDeleteError = false
  cfg.secretSetError = false
  cfg.secretSetFailKey = null
  cfg.storeSetError = false
  cfg.secretGates = null
  cfg.secretDeleteFailKey = null
  cfg.pqc = { kex: [], hostKey: [] }
  cfg.randomFail = false
  randomSeed = 1
  cfg.commandsRun = null
  cfg.noExitedSignal = false
  cfg.locale = "en"
  currentLocale = "en"
  i18nChanged = signal()
}

async function boot(hosts, secrets, locale, opts) {
  await flush()
  resetHost()
  currentLocale = locale || "en"
  if (opts) Object.assign(cfg, opts)
  if (cfg.secretGate && typeof cfg.secretGate.catch === "function") cfg.secretGate.catch(() => {})
  if (hosts) storeData.set("hosts", JSON.parse(JSON.stringify(hosts)))
  if (secrets) for (const [k, v] of Object.entries(secrets)) calls.secrets.set(k, v)
  require("../gui/init.js")(ctx)
  await flush()
}

// Opens the vault envelope stored in the mocked Store. Uses Node's crypto so assertions verify
// the pure-JS vault format independently. `password` is required in master-password mode.
function openGcm(key, ivB64, dataB64, tagB64, aad) {
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64"))
  decipher.setAAD(Buffer.from(aad, "utf8"))
  decipher.setAuthTag(Buffer.from(tagB64, "base64"))
  return Buffer.concat([decipher.update(Buffer.from(dataB64, "base64")), decipher.final()])
}

// Simulates another OpenCode window writing the hosts store value.
function externalStoreSet(raw) {
  const handle = storeValues.get("hosts")
  assert.ok(handle, "vault registered its hosts store handle")
  handle.Set(raw)
}

// Builds a password-mode vault envelope independently with Node's crypto. Used to test locked
// startup and unlock without paying the 600k-iteration pure-JS cost of enablePassword().
function sealPasswordVault(content, password, iterations = 100000, fixedDek) {
  const salt = nodeCrypto.randomBytes(16)
  const kek = nodeCrypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, 32, "sha256")
  const dek = fixedDek || nodeCrypto.randomBytes(32)
  const wrapIv = nodeCrypto.randomBytes(12)
  const wrap = nodeCrypto.createCipheriv("aes-256-gcm", kek, wrapIv)
  wrap.setAAD(Buffer.from("sshm-vault-key|1|" + iterations + "|" + salt.toString("base64"), "utf8"))
  const wrapped = Buffer.concat([wrap.update(dek), wrap.final()])
  const wrapTag = wrap.getAuthTag()
  const dataIv = nodeCrypto.randomBytes(12)
  const payload = Buffer.from(
    JSON.stringify({
      format: "sshm-content",
      version: 1,
      hosts: content.hosts || [],
      secrets: content.secrets || {},
      settings: content.settings || { kex: "prefer", hostKey: "auto" },
    }),
    "utf8",
  )
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", dek, dataIv)
  cipher.setAAD(Buffer.from("sshm-vault|1|password", "utf8"))
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()])
  const tag = cipher.getAuthTag()
  return {
    format: "sshm-vault",
    version: 1,
    unlock: "password",
    key: {
      iterations,
      salt: salt.toString("base64"),
      iv: wrapIv.toString("base64"),
      ciphertext: wrapped.toString("base64"),
      tag: wrapTag.toString("base64"),
    },
    data: {
      iv: dataIv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: tag.toString("base64"),
    },
  }
}

// Returns the raw 32-byte data-encryption key of a password-mode envelope (Node crypto side).
function unsealPasswordDek(envelope, password) {
  const key = nodeCrypto.pbkdf2Sync(
    Buffer.from(password, "utf8"),
    Buffer.from(envelope.key.salt, "base64"),
    envelope.key.iterations,
    32,
    "sha256",
  )
  return openGcm(key, envelope.key.iv, envelope.key.ciphertext, envelope.key.tag, "sshm-vault-key|1|" + envelope.key.iterations + "|" + envelope.key.salt)
}

function exportAad(iterations, saltB64, version = 3, secretsIncluded = false) {
  const base = "sshm-export|" + version + "|pbkdf2-sha256|aes-256-gcm|" + iterations + "|" + saltB64
  if (version === 2) return base
  return base + "|" + (secretsIncluded ? "secrets" : "no-secrets")
}

// Builds an encrypted hosts export independently with Node crypto so import can be tested
// without paying the pure-JS PBKDF2 cost again. Version 3 is the current format; pass
// { version: 2 } to create a legacy envelope.
function sealHostsExport(payload, password, iterations = 10000, options = {}) {
  const version = options.version || 3
  const secretsIncluded = version === 3 && options.secretsIncluded === true
  const salt = nodeCrypto.randomBytes(16)
  const iv = nodeCrypto.randomBytes(12)
  const saltB64 = salt.toString("base64")
  const key = nodeCrypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, 32, "sha256")
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv)
  cipher.setAAD(Buffer.from(exportAad(iterations, saltB64, version, secretsIncluded), "utf8"))
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), "utf8")), cipher.final()])
  const envelope = {
    format: "sshm-export",
    version,
    encrypted: true,
    kdf: "pbkdf2-sha256",
    cipher: "aes-256-gcm",
    iterations,
    salt: saltB64,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  }
  if (version === 3) envelope.secretsIncluded = secretsIncluded
  return envelope
}

// Opens an encrypted export envelope with Node crypto and returns the decrypted payload text.
function openEncryptedExport(envelope, password) {
  const version = envelope.version
  const secretsIncluded = version === 3 && envelope.secretsIncluded === true
  const key = nodeCrypto.pbkdf2Sync(
    Buffer.from(password, "utf8"),
    Buffer.from(envelope.salt, "base64"),
    envelope.iterations,
    32,
    "sha256",
  )
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"))
  decipher.setAAD(Buffer.from(exportAad(envelope.iterations, envelope.salt, version, secretsIncluded), "utf8"))
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"))
  return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()]).toString("utf8")
}

function readVault(password) {
  const raw = storeData.get("hosts")
  assert.ok(raw && raw.format === "sshm-vault" && raw.version === 1, "hosts store holds a vault envelope")
  let dek
  if (raw.unlock === "keychain") {
    const stored = calls.secrets.get("sshm-vault-dek")
    assert.ok(stored, "keychain vault key exists")
    dek = Buffer.from(stored, "base64")
  } else {
    assert.equal(raw.unlock, "password")
    assert.ok(password, "password required to open password-mode vault")
    const kek = nodeCrypto.pbkdf2Sync(Buffer.from(password, "utf8"), Buffer.from(raw.key.salt, "base64"), raw.key.iterations, 32, "sha256")
    dek = openGcm(
      kek,
      raw.key.iv,
      raw.key.ciphertext,
      raw.key.tag,
      "sshm-vault-key|1|" + raw.key.iterations + "|" + raw.key.salt,
    )
  }
  const plain = openGcm(dek, raw.data.iv, raw.data.ciphertext, raw.data.tag, "sshm-vault|1|" + raw.unlock)
  return JSON.parse(plain.toString("utf8"))
}

// Simulates switching the OpenCode interface language at runtime.
function setLocale(id) {
  currentLocale = id
  i18nChanged.Fire({ id })
}

const view = { Memo: (k, v, build) => build(), Handler: (f) => f }
const walk = (n, fn) => {
  if (Array.isArray(n)) return n.forEach((x) => walk(x, fn))
  if (n && typeof n === "object") {
    if (n.t) fn(n)
    Object.values(n).forEach((x) => walk(x, fn))
  }
}
const find = (tree, pred) => {
  let hit
  walk(tree, (n) => {
    if (!hit && pred(n)) hit = n
  })
  return hit
}
const findAll = (tree, pred) => {
  const hits = []
  walk(tree, (n) => {
    if (pred(n)) hits.push(n)
  })
  return hits
}
const props = (n) => n.args.find((a) => a && typeof a === "object" && !Array.isArray(a)) || {}
const panel = (sessionId = "s1", width = 900) =>
  calls.contributions.panels.hosts.render(view, { directory: "/work", width, sessionId })
const dialogTree = (id = "host") => calls.contributions.dialogs[id].render(view, {})
const settingsTab = async (id) => {
  const tabs = byKey(dialogTree("settings"), "tabs", "settings-tabs")
  assert.ok(tabs, "settings tabs exist")
  await props(tabs).onChange({ value: id })
  await flush()
  return dialogTree("settings")
}
const button = (tree, text) => find(tree, (n) => n.t === "button" && props(n).text === text)
const iconBtn = (tree, key) => find(tree, (n) => n.t === "iconButton" && props(n).key === key)
const byKey = (tree, type, key) => find(tree, (n) => n.t === type && props(n).key === key)
const fieldByKey = (tree, key) => byKey(tree, "field", key)
const editorOf = (tree, key) => props(fieldByKey(tree, key)).editor
const setField = (tree, key, text) => editorOf(tree, key).SetText(text)
const press = async (n) => {
  assert.ok(n, "node to press exists")
  await props(n).onPress()
}
const texts = (tree) =>
  findAll(
    tree,
    (n) => n.t === "text" || n.t === "settingsRow" || n.t === "settingsList" || n.t === "pill" || n.t === "badge",
  ).flatMap((n) => {
    if (n.t === "text") return [n.args[0]]
    if (n.t === "pill" || n.t === "badge") return [props(n).text]
    const p = props(n)
    if (n.t === "settingsList") return typeof p.title === "string" ? [p.title] : []
    return [p.title, p.description].filter((v) => typeof v === "string")
  })
const choose = async (tree, key, value) => {
  const select = byKey(tree, "select", key)
  assert.ok(select, "select control exists: " + key)
  await props(select).onChange({ value })
}
const toggle = async (tree, key, checked) => {
  const sw = byKey(tree, "switch", key)
  assert.ok(sw, "switch exists: " + key)
  await props(sw).onChange({ checked })
}
const rowNames = (tree) =>
  findAll(tree, (n) => n.t === "text" && props(n).weight === "medium" && props(n).size === 13).map((n) => n.args[0])
const textNode = (tree, value) => find(tree, (n) => n.t === "text" && n.args[0] === value)
const hasText = (tree, value) => texts(tree).includes(value)
const headerTitle = (tree) => {
  const header = find(tree, (n) => n.t === "dialogHeader")
  return header ? props(header).title : undefined
}

const DEVICE_ON_DESC = catalogs.en["vault.device.descOn"]
const DEVICE_OFF_DESC = catalogs.en["vault.device.descOff"]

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

// Termial fixture: PBKDF2-SHA256(100000) + AES-256-GCM, password "test-pass".
const TERMIAL_FIXTURE = {
  encrypted: true,
  version: 1,
  salt: "AQIDBAUGBwgJCgsMDQ4PEA==",
  data: "EBESExQVFhcYGRobey6TnHBkTo3f5YLnrZFO0l3f10mHZbFmmubOrXJJC5SVnPOvwKwB+fRAnZ3/FyE8DkFf5aDsktAw2UkbNItxUAe5GCba6JoaHoah4MUTkw8BDXB5DoB7Vq4yb5gYzFPK8sXrFswRCeD1XwvTAGwb/hvlnvo3iIgxpGAl3OB+dW/Q7acigCHUh4msHQVOxDiZvZfSKo12R8DNpGaxC+n8XCDm3rUCq9txInsf14F1Yy7rMk87Tt+609eQ0KSzFzzOZqRWwbCINosp2lRmVnA4H85Qv1y6+tEv9A9HI8xtdxlOrUDL0hqA676vauXWt42BIZlxHDjgFX2j71ouO2t4oghqys8ApJPbA3Bb3GwY8M2kotqB",
}

test("registers the panel, dialogs and commands", async () => {
  await boot()
  const panelSpec = calls.contributions.panels.hosts
  assert.equal(panelSpec.id, "hosts")
  assert.equal(panelSpec.title, "SSH Manager")
  assert.equal(panelSpec.description, "SSH hosts and terminals")
  assert.equal(panelSpec.icon, "ssh-host")
  assert.equal(panelSpec.wide, true)
  assert.ok(calls.contributions.dialogs.host)
  assert.ok(calls.contributions.dialogs.settings)

  const open = calls.contributions.commands.open
  assert.equal(open.title, "Open SSH Manager")
  assert.equal(open.slash.name, "ssh")
  assert.equal(open.keywords, "ssh hosts servers terminal")
  open.run()
  assert.equal(calls.opened, "hosts")

  const local = calls.contributions.commands["local-terminal"]
  assert.equal(local.title, "Open Local Terminal")
  assert.equal(local.bind, "mod+l")
  assert.equal(local.section, "terminal")
  panel()
  local.run()
  assert.deepEqual(calls.newTerminals, [["s1"]], "opens the local shell through Terminal.New")
  assert.equal(calls.toasts.length, 0, "no fallback toast when the terminal service works")

  // Panel header button for the local terminal
  calls.newTerminals.length = 0
  press(iconBtn(panel(), "local-terminal"))
  assert.deepEqual(calls.newTerminals, [["s1"]])

  // Settings lives on the left of the sidebar footer and uses the native gear icon.
  const footer = byKey(panel(), "row", "side-footer")
  assert.equal(props(footer).justify, "between")
  const settingsBtn = byKey(footer, "iconButton", "settings")
  assert.equal(props(settingsBtn).icon, "settings-gear")
  assert.equal(props(footer).key, "side-footer")

  cfg.terminalAvailable = false
  local.run()
  assert.equal(calls.toasts.at(-1).kind, "err")
  cfg.terminalAvailable = true
})

test("empty state and the full add-host form", async () => {
  await boot()
  let tree = panel()
  assert.ok(hasText(tree, "No hosts yet"))
  assert.ok(button(tree, "Add host"))
  assert.ok(!find(tree, (n) => n.t === "field" && props(n).variant === "filter"), "search hidden without hosts")

  await press(iconBtn(tree, "add-host"))
  assert.equal(calls.dialog, "host")

  let form = dialogTree("host")
  assert.equal(headerTitle(form), "New host")
  assert.equal(findAll(form, (n) => n.t === "iconButton" && String(props(n).key).startsWith("icon-")).length, D.HOST_ICON_IDS.length)
  assert.ok(iconBtn(form, "icon-ubuntu"))
  assert.ok(iconBtn(form, "icon-amazon"))
  assert.ok(iconBtn(form, "icon-gentoo"))
  assert.equal(props(iconBtn(form, "icon-host")).pressed, true)
  assert.equal(findAll(form, (n) => n.t === "box" && String(props(n).key).startsWith("color-")).length, 13)
  assert.equal(props(byKey(form, "iconButton", "color-none")).pressed, true)
  for (const label of ["Work", "Personal", "Study", "Other"]) {
    assert.ok(button(form, label), "group preset " + label)
  }
  assert.equal(props(fieldByKey(form, "host-port")).editor.Text(), "22")
  assert.equal(props(fieldByKey(form, "host-secret")).secure, true)
  assert.ok(button(form, "Password"))
  assert.ok(button(form, "Key file"))
  assert.ok(button(form, "SSH agent"))
  assert.equal(props(button(form, "Password")).variant, "contrast")

  setField(form, "host-name", "example-host")
  setField(form, "host-group", "Work")
  setField(form, "host-host", "203.0.113.21")
  setField(form, "host-user", "deploy")
  setField(form, "host-secret", "S3cret!")
  await press(iconBtn(form, "icon-cloud"))
  form = dialogTree("host")
  assert.equal(props(iconBtn(form, "icon-cloud")).pressed, true)
  await press(byKey(form, "box", "color-#22d3ee"))
  form = dialogTree("host")
  await press(button(form, "Save host"))

  assert.equal(calls.dialog, null)
  const saved = (await readVault()).hosts
  assert.equal(saved.length, 1)
  assert.deepEqual(saved[0], {
    id: "id-1",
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
  })
  assert.equal(calls.secrets.get("host-id-1"), "S3cret!")

  tree = panel()
  assert.ok(hasText(tree, "Work"), "group heading")
  assert.ok(hasText(tree, "1"), "group count")
  assert.ok(rowNames(tree).includes("example-host"))
  assert.ok(find(tree, (n) => n.t === "icon" && n.args[0] === "ssh-icon-cloud"))
  const shownSearch = fieldByKey(tree, "search")
  assert.ok(shownSearch, "search field shown with hosts")
  assert.equal(props(shownSearch).variant, undefined, "boxed default variant makes the search field visible")
  assert.equal(props(shownSearch).icon, "magnifying-glass")
})

test("form validation rejects bad input and Cancel closes", async () => {
  await boot()
  await press(button(panel(), "Add host"))
  let form = dialogTree("host")
  setField(form, "host-host", "-oProxyCommand=evil")
  setField(form, "host-port", "0")
  await press(button(form, "Save host"))
  form = dialogTree("host")
  assert.equal(storeData.has("hosts"), false, "nothing saved")
  assert.equal(calls.dialog, "host")
  assert.equal(props(fieldByKey(form, "host-host")).invalid, true)
  assert.equal(props(fieldByKey(form, "host-port")).invalid, true)

  setField(form, "host-host", "server.example")
  setField(form, "host-port", "2222")
  setField(form, "host-user", "-bad")
  form = dialogTree("host")
  await press(button(form, "Save host"))
  assert.equal(storeData.has("hosts"), false)
  assert.equal(props(fieldByKey(dialogTree("host"), "host-user")).invalid, true)

  setField(dialogTree("host"), "host-user", "deploy")
  await press(button(dialogTree("host"), "Save host"))
  const saved = (await readVault()).hosts
  assert.equal(saved.length, 1)
  assert.equal(saved[0].name, "server.example", "name falls back to host")
  assert.equal(saved[0].port, 2222)
  assert.equal(saved[0].icon, "host")
  assert.ok(!("color" in saved[0]), "no color when none chosen")
  assert.ok(!("group" in saved[0]), "no group when empty")

  await press(iconBtn(panel(), "add-host"))
  assert.equal(calls.dialog, "host")
  await press(button(dialogTree("host"), "Cancel"))
  assert.equal(calls.dialog, null)
})

test("connect runs the askpass wrapper, types the secret and tracks status", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  let tree = panel()
  await press(iconBtn(tree, "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  const spec = calls.terminal[0].spec
  assert.equal(spec.command, "/bin/bash")
  assert.equal(spec.directory, "/work")
  assert.equal(spec.title, "example-host")
  assert.equal(spec.args[0], "-c")
  assert.equal(spec.args[1], D.WRAP)
  assert.equal(spec.args[2], "example-host", "the wrapper's $0 is the host name for the dock tab title")
  assert.deepEqual(spec.args.slice(5), D.sshArgs(HOST_A, true))
  assert.ok(!spec.args.join(" ").includes("S3cret!"), "secret never on the command line")
  assert.deepEqual(calls.writes, [], "secret waits for the pty wrapper")

  tree = panel()
  assert.ok(button(tree, "Show terminal"), "connection card offers the dock jump")
  assert.ok(calls.selects.length >= 1, "connect selects+focuses the terminal in the dock")
  assert.deepEqual(calls.selects[0], ["s1", calls.terminal[0].pty.Id, true])
  assert.ok(calls.opens.length >= 1, "connect opens the terminal dock")
  assert.deepEqual(calls.opens[0], ["s1", false])
  assert.ok(hasText(tree, "Connecting…"))
  assert.ok(hasText(tree, "Connecting to host…"))
  assert.ok(button(tree, "Disconnect"))

  advance(0.8)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:S3cret!\n"])
  assert.ok(hasText(panel(), "Connecting…"), "still connecting before the handshake window")

  advance(0.4)
  tree = panel()
  assert.ok(hasText(tree, "Connected"))
  assert.ok(!hasText(tree, "Connecting to host…"))
  assert.ok(find(tree, (n) => n.t === "box" && props(n).fill === "status-success"), "connected status dot")
  const rowH1 = find(tree, (n) => n.t === "row" && props(n).key === "row-h1")
  assert.equal(props(rowH1).border, "status-success", "connected+active row keeps the green frame")
  assert.equal(props(rowH1).fill, "status-success", "selected connected host is filled green")
  assert.ok(find(tree, (n) => n.t === "button" && props(n).text === "Reconnect") === undefined)

  // Right pane shows details/actions and copying works (no secrets copied)
  assert.ok(hasText(tree, "Connection details"))
  assert.ok(hasText(tree, "Session"))
  assert.ok(hasText(tree, D.target(HOST_A)))
  assert.ok(hasText(tree, "Terminal ID"))
  assert.ok(hasText(tree, "Last connection"))
  assert.ok(!props(button(tree, "Copy SSH command")).disabled)
  await press(button(tree, "Copy SSH command"))
  assert.equal(calls.copies.at(-1), D.sshCommand(HOST_A))
  const copyHost = find(tree, (n) => n.t === "iconButton" && props(n).key === "copy-host")
  await press(copyHost)
  assert.equal(calls.copies.at(-1), HOST_A.host)

  // lastConnectedAt is stored on the host (no other hosts/fields lost)
  await flush()
  const storedHosts = (await readVault()).hosts
  const storedH1 = storedHosts.find((h) => h.id === "h1")
  assert.equal(typeof storedH1.lastConnectedAt, "string")
  assert.ok(storedH1.lastConnectedAt.endsWith("Z"))
  assert.equal(storedH1.group, "Work")

  // Pressing connect again on an open host only focuses it
  await press(iconBtn(tree, "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  const row = find(tree, (n) => n.t === "row" && props(n).key === "row-h1")
  assert.ok(row)
  await press(row)
  await press(button(tree, "Disconnect"))
  assert.equal(calls.terminal[0].pty.closed, true)
  tree = panel()
  assert.ok(hasText(tree, "Terminal"))
  assert.ok(hasText(tree, "Select a host on the left and press Connect to open an SSH session here."))
  assert.ok(!button(tree, "Show terminal"))
})

test("closed and failed sessions stay visible with Reconnect", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  let tree = panel()
  await press(iconBtn(tree, "connect-h1"))
  advance(0.4)
  advance(0.8)

  // clean exit -> disconnected
  calls.terminal[0].pty.dead = true
  calls.terminal[0].pty.Exited.Fire(0)
  tree = panel()
  assert.ok(hasText(tree, "Disconnected"))
  assert.ok(hasText(tree, "Session ended"))
  assert.ok(button(tree, "Reconnect"))
  assert.ok(button(tree, "Show terminal"), "connection card stays for the closed session")
  assert.ok(find(tree, (n) => n.t === "iconButton" && props(n).key === "connect-h1" && props(n).disabled === false))

  // reconnect closes the old pty and starts a new one
  await press(button(tree, "Reconnect"))
  assert.equal(calls.terminal[0].pty.closed, true)
  assert.equal(calls.terminal.length, 2)
  assert.ok(hasText(panel(), "Connecting…"))
  advance(1.2)
  assert.ok(hasText(panel(), "Connected"))
  assert.equal(calls.terminal[1].spec.command, "/bin/bash")

  // nonzero exit -> failed
  calls.terminal[1].pty.dead = true
  calls.terminal[1].pty.Exited.Fire(255)
  tree = panel()
  assert.ok(hasText(tree, "Failed"))
  assert.ok(hasText(tree, "Connection failed"))
  assert.ok(button(tree, "Reconnect"))
  assert.ok(button(tree, "Reconnect").args[0].icon === "ssh-connect")
})

test("connections without a stored secret run plain ssh", async () => {
  const host = Object.assign({}, HOST_A, { hasSecret: false, auth: "key", keyPath: "~/.ssh/id_ed25519" })
  await boot([host])
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  const keyCheck = calls.process.find(isKeyCheck)
  assert.ok(keyCheck, "key permissions are checked before ssh starts")
  assert.deepEqual(keyCheck.env, { SSHM_KEY: "~/.ssh/id_ed25519", SSHM_DIR: "/work" })
  assert.ok(keyCheck.args[1].includes("chmod 600"))
  assert.ok(!keyCheck.args.join(" ").includes("id_ed25519"), "key path goes through env, not command text")
  const spec = calls.terminal[0].spec
  assert.equal(spec.command, "/bin/bash")
  assert.equal(spec.args[0], "-c")
  assert.equal(spec.args[1], D.WRAP_PLAIN)
  assert.equal(spec.args[2], "example-host")
  assert.deepEqual(spec.args.slice(5), D.sshArgs(host, false))
  assert.ok(spec.args.includes("StrictHostKeyChecking=accept-new"), "first connection records a new host key automatically")
  assert.ok(!spec.args.includes("NumberOfPasswordPrompts=1"))
  advance(5)
  assert.deepEqual(calls.writes, [])

  await boot([host])
  cfg.terminalAvailable = false
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 0)
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Terminals are not available in this window")
})

test("key permission check runs before the terminal starts", async () => {
  const host = Object.assign({}, HOST_A, { hasSecret: false, auth: "key", keyPath: "~/.ssh/id_ed25519" })
  await boot([host])
  cfg.processRun = (spec) => {
    if (isKeyCheck(spec)) {
      assert.equal(calls.terminal.length, 0, "key is prepared before the terminal is created")
      assert.deepEqual(spec.env, { SSHM_KEY: host.keyPath, SSHM_DIR: "/work" })
      return { ok: true, stdout: "sshm-key-ok\n", stderr: "" }
    }
    if (isLogRead(spec)) return { ok: true, stdout: "", stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no process" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  assert.equal(calls.toasts.length, 0)
})

test("key permission failure blocks connect with a clear error and can be retried", async () => {
  const host = Object.assign({}, HOST_A, { hasSecret: false, auth: "key", keyPath: "~/.ssh/id_ed25519" })
  await boot([host])
  const failing = (spec) => {
    if (isKeyCheck(spec)) return { ok: false, stdout: "sshm-key-error:chmod\n", stderr: "", error: "exit 1" }
    if (isLogRead(spec)) return { ok: true, stdout: "", stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no process" }
  }
  cfg.processRun = failing
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 0, "ssh is not started when the key cannot be protected")
  assert.equal(calls.writes.length, 0)
  assert.equal(calls.confirms.length, 0)
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not start SSH")
  assert.equal(calls.toasts.at(-1).description, "Could not set private key permissions to 600")

  setLocale("ru")
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 0)
  assert.equal(calls.toasts.at(-1).title, "Не удалось запустить SSH")
  assert.equal(calls.toasts.at(-1).description, "Не удалось ограничить права приватного ключа до 600")

  cfg.processRun = (spec) => {
    if (isKeyCheck(spec)) return { ok: true, stdout: "sshm-key-ok\n", stderr: "" }
    if (isLogRead(spec)) return { ok: true, stdout: "", stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no process" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 1, "retry succeeds once the key check passes")
})

test("a key permission check that finishes after a session switch is abandoned", async () => {
  const host = Object.assign({}, HOST_A, { hasSecret: false, auth: "key", keyPath: "~/.ssh/id_ed25519" })
  await boot([host])
  const gate = deferred()
  cfg.processRun = async (spec) => {
    if (isKeyCheck(spec)) {
      await gate.promise
      return { ok: true, stdout: "sshm-key-ok\n", stderr: "" }
    }
    if (isLogRead(spec)) return { ok: true, stdout: "", stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no process" }
  }
  const pending = press(iconBtn(panel("s1"), "connect-h1"))
  await flush()
  assert.equal(calls.terminal.length, 0)
  panel("s2")
  gate.resolve()
  await pending
  await flush()
  cfg.processRun = null
  assert.equal(calls.terminal.length, 0, "stale key check must not create a terminal")
  await press(iconBtn(panel("s2"), "connect-h1"))
  assert.equal(calls.terminal.length, 1, "connecting in the new session works")
})

test("session change closes every terminal and aborts in-flight connects", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel("s1"), "connect-h1"))
  advance(1.2)
  assert.equal(calls.terminal[0].pty.closed, false)

  let tree = panel("s2")
  assert.equal(calls.terminal[0].pty.closed, true, "old terminal closed on session switch")
  assert.ok(hasText(tree, "Terminal"))
  assert.ok(!button(tree, "Show terminal"))
  panel("s2")

  // A connect stuck on the keychain read is abandoned when the session changes
  await boot([HOST_A], { "host-h1": "S3cret!" })
  let release
  cfg.secretGate = new Promise((resolve) => {
    release = resolve
  })
  const pending = press(iconBtn(panel("s1"), "connect-h1"))
  await Promise.resolve()
  assert.equal(calls.terminal.length, 0)
  panel("s2")
  release()
  await pending
  assert.equal(calls.terminal.length, 0, "stale connect must not create a terminal")
  cfg.secretGate = null
  await press(iconBtn(panel("s2"), "connect-h1"))
  assert.equal(calls.terminal.length, 1, "next connect in the new session works")
})

test("groups sort, auto-promote open hosts, collapse to a rail and filter", async () => {
  await boot([
    { id: "a", name: "Zeta", host: "z.test", port: 22, username: "", auth: "agent", keyPath: "", hasSecret: false, group: "Work" },
    { id: "b", name: "Alpha", host: "a.test", port: 22, username: "", auth: "agent", keyPath: "", hasSecret: false, group: "Work" },
    { id: "c", name: "Lonely", host: "l.test", port: 22, username: "", auth: "agent", keyPath: "", hasSecret: false },
    { id: "d", name: "Academic", host: "d.test", port: 22, username: "", auth: "agent", keyPath: "", hasSecret: false, group: "Study" },
  ])
  let tree = panel()
  assert.deepEqual(rowNames(tree), ["Academic", "Zeta", "Alpha", "Lonely"])
  const all = texts(tree)
  assert.ok(all.indexOf("Study") < all.indexOf("Work"), "named groups sort alphabetically")
  assert.ok(all.indexOf("Work") < all.indexOf("Ungrouped"))
  assert.equal(all.filter((x) => x === "1").length >= 2, true)

  await press(iconBtn(tree, "connect-b"))
  advance(1.2)
  tree = panel()
  assert.deepEqual(rowNames(tree), ["Academic", "Alpha", "Zeta", "Lonely"], "connected host promoted inside its group")

  // The search box uses the highlighted default field style with a leading search icon.
  const searchField = fieldByKey(tree, "search")
  assert.equal(props(searchField).variant, undefined, "search uses the boxed default field, not the flat filter variant")
  assert.equal(props(searchField).icon, "magnifying-glass")
  assert.equal(props(searchField).label, "Search by name or address")
  assert.equal(props(searchField).clearable, false)

  // Search across name, host, username and group
  editorOf(tree, "search").SetText("acad")
  tree = panel()
  assert.deepEqual(rowNames(tree), ["Academic"])
  assert.equal(props(fieldByKey(tree, "search")).clearable, true, "a clear button appears once there is text")
  editorOf(tree, "search").SetText("z.test")
  tree = panel()
  assert.deepEqual(rowNames(tree), ["Zeta"])
  editorOf(tree, "search").SetText("Work")
  tree = panel()
  assert.deepEqual(rowNames(tree), ["Alpha", "Zeta"])
  editorOf(tree, "search").SetText("nope")
  tree = panel()
  assert.ok(hasText(tree, "Nothing matches your search"))
  editorOf(tree, "search").SetText("")
  assert.equal(props(fieldByKey(panel(), "search")).clearable, false)

  // Collapse to the 52px rail: only open sessions are listed there
  tree = panel()
  await press(iconBtn(tree, "collapse-toggle"))
  tree = panel()
  assert.equal(props(byKey(tree, "col", "side")).w, 52)
  assert.ok(byKey(tree, "box", "rail-b"))
  assert.ok(!byKey(tree, "box", "rail-a"), "unopened hosts are not in the rail")
  assert.ok(find(tree, (n) => n.t === "box" && props(n).key === "rail-b" && props(n).fill === "status-success-bg") || byKey(tree, "box", "rail-b"))
  await press(iconBtn(tree, "collapse-toggle"))
  assert.notEqual(props(byKey(panel(), "col", "side")).w, 52)

  // No headings when no host has a group
  await boot([{ id: "x", name: "Solo", host: "s.test", port: 22, username: "", auth: "agent", keyPath: "", hasSecret: false }])
  tree = panel()
  assert.ok(hasText(tree, "Solo"))
  assert.ok(!hasText(tree, "Ungrouped"))
})

test("editing keeps a saved secret unless changed and handles key browse", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  let tree = panel()
  await press(iconBtn(tree, "edit-h1"))
  assert.equal(calls.dialog, "host")
  let form = dialogTree("host")
  assert.equal(headerTitle(form), "Edit host")
  assert.equal(editorOf(form, "host-name").Text(), "example-host")
  assert.equal(editorOf(form, "host-host").Text(), "203.0.113.21")
  assert.equal(editorOf(form, "host-user").Text(), "deploy")
  assert.equal(editorOf(form, "host-group").Text(), "Work")
  assert.equal(editorOf(form, "host-secret").Text(), "")
  assert.equal(props(fieldByKey(form, "host-secret")).secure, true)
  assert.equal(props(fieldByKey(form, "host-secret")).placeholder, "Saved. Leave empty to keep it")
  assert.equal(props(iconBtn(form, "icon-cloud")).pressed, true)

  // reveal loads from the keychain; copy uses the same value
  await press(iconBtn(form, "secret-eye"))
  form = dialogTree("host")
  assert.equal(props(fieldByKey(form, "host-secret")).secure, false)
  assert.equal(editorOf(form, "host-secret").Text(), "S3cret!")
  await press(iconBtn(form, "secret-eye"))
  assert.equal(props(fieldByKey(dialogTree("host"), "host-secret")).secure, true)
  await press(iconBtn(dialogTree("host"), "secret-copy"))
  assert.deepEqual(calls.copies, ["S3cret!"])
  assert.equal(calls.toasts.at(-1).title, "Password copied")

  // save with the secret field cleared keeps the stored secret
  form = dialogTree("host")
  editorOf(form, "host-secret").SetText("")
  await press(button(form, "Save host"))
  assert.equal(calls.dialog, null)
  assert.equal((await readVault()).hosts[0].hasSecret, true)
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.equal((await readVault()).hosts[0].icon, "cloud")
  assert.equal((await readVault()).hosts[0].color, "#22d3ee")
  assert.equal((await readVault()).hosts[0].group, "Work")

  // change name, clear group and color, pick another icon
  await press(iconBtn(panel(), "edit-h1"))
  form = dialogTree("host")
  setField(form, "host-name", "renamed")
  await press(button(form, "Work"))
  form = dialogTree("host")
  assert.equal(editorOf(form, "host-group").Text(), "", "active group chip clears the group")
  await press(byKey(form, "iconButton", "color-none"))
  await press(iconBtn(dialogTree("host"), "icon-sparkle"))
  await press(button(dialogTree("host"), "Save host"))
  const changed = (await readVault()).hosts[0]
  assert.equal(changed.name, "renamed")
  assert.equal(changed.icon, "sparkle")
  assert.ok(!("color" in changed))
  assert.ok(!("group" in changed))
  assert.equal(changed.hasSecret, true)

  // switching to SSH agent drops the saved secret
  await press(iconBtn(panel(), "edit-h1"))
  await press(button(dialogTree("host"), "SSH agent"))
  assert.ok(!fieldByKey(dialogTree("host"), "host-secret"), "no secret field for agent auth")
  await press(button(dialogTree("host"), "Save host"))
  const agentHost = (await readVault()).hosts[0]
  assert.equal(agentHost.auth, "agent")
  assert.equal(agentHost.hasSecret, false)
  assert.equal(agentHost.keyPath, "")
  assert.ok(!calls.secrets.has("host-h1"), "old secret deleted")

  // key auth requires a key path; browse fills it in with the native picker
  await press(iconBtn(panel(), "add-host"))
  form = dialogTree("host")
  await press(button(form, "Key file"))
  form = dialogTree("host")
  assert.ok(hasText(form, "Key passphrase (optional)"))
  assert.ok(hasText(form, "Private key path"))
  setField(form, "host-name", "KeyBox")
  setField(form, "host-host", "box.example")
  setField(form, "host-user", "deploy")
  await press(button(form, "Save host"))
  assert.equal(calls.dialog, "host", "missing key path blocks save")
  assert.equal(props(fieldByKey(dialogTree("host"), "host-key")).invalid, true)

  cfg.picked = ["/keys/id_ed25519"]
  await press(button(dialogTree("host"), "Browse"))
  assert.equal(calls.picks.at(-1).title, "Choose a private key")
  form = dialogTree("host")
  assert.equal(editorOf(form, "host-key").Text(), "/keys/id_ed25519")
  setField(form, "host-secret", "passphrase")
  await press(button(dialogTree("host"), "Save host"))
  const keyHost = (await readVault()).hosts.at(-1)
  assert.equal(keyHost.auth, "key")
  assert.equal(keyHost.keyPath, "/keys/id_ed25519")
  assert.equal(keyHost.hasSecret, true)
  assert.equal(keyHost.username, "deploy")
  assert.equal(calls.secrets.get("host-" + keyHost.id), "passphrase")
})

test("secret storage failure keeps the form open", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "edit-h1"))
  let form = dialogTree("host")
  setField(form, "host-secret", "new-secret")
  services.Secrets.Available = () => false
  try {
    await press(button(form, "Save host"))
  } finally {
    services.Secrets.Available = () => true
  }
  assert.equal(calls.dialog, "host")
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not save the password")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.equal((await readVault()).hosts[0].hasSecret, true)
  assert.equal(props(button(dialogTree("host"), "Save host")).loading, false)
})

test("removing a host confirms, closes its session and deletes its secret", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  let tree = panel()

  cfg.confirmAnswer = false
  await press(iconBtn(tree, "remove-h1"))
  assert.equal((await readVault()).hosts.length, 1)
  assert.equal(calls.confirms.at(-1).title, "Delete host?")
  assert.equal(calls.confirms.at(-1).body, "example-host")
  assert.equal(calls.confirms.at(-1).destructive, true)
  assert.equal(calls.confirms.at(-1).confirmLabel, "Delete")
  assert.equal(calls.confirms.at(-1).cancelLabel, "Cancel")
  assert.equal(calls.terminal[0].pty.closed, false)

  cfg.confirmAnswer = true
  await press(iconBtn(tree, "remove-h1"))
  assert.deepEqual((await readVault()).hosts, [])
  assert.equal(calls.terminal[0].pty.closed, true)
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.ok(hasText(panel(), "No hosts yet"))
})

test("settings: JSON export", async () => {
  await boot([HOST_A])
  let tree = panel()
  await press(iconBtn(tree, "settings"))
  assert.equal(calls.dialog, "settings")
  let settings = await settingsTab("backup")
  assert.equal(headerTitle(settings), "SSH Manager Settings")
  assert.ok(button(settings, "Close"))

  await press(button(settings, "Export Hosts"))
  assert.equal(calls.saves.length, 1)
  assert.equal(calls.saves[0].name, "ssh-hosts-2026-12-18.json")
  const payload = JSON.parse(calls.saves[0].content)
  assert.equal(payload.version, 1)
  assert.equal(payload.exportedAt, "2026-12-18T08:59:43.000Z")
  assert.deepEqual(payload.hosts, (await readVault()).hosts)
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Hosts exported")
  assert.equal(props(button(dialogTree("settings"), "Export Hosts")).loading, false)

  // cancelling the save dialog is silent
  const count = calls.toasts.length
  cfg.saveResult = false
  await press(button(dialogTree("settings"), "Export Hosts"))
  assert.equal(calls.toasts.length, count)

  await press(button(dialogTree("settings"), "Close"))
  assert.equal(calls.dialog, null)
})

test("settings: tabs lay out wide cards with aligned rows and controls", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await flush()
  const tree = dialogTree("settings")

  // Wide dialog with header, tab bar and footer around the active tab.
  assert.equal(calls.contributions.dialogs.settings.size, "x-large")
  const header = find(tree, (n) => n.t === "dialogHeader")
  assert.equal(props(header).title, catalogs.en["settings.title"])
  assert.equal(props(header).description, catalogs.en["settings.description"])
  const tabs = byKey(tree, "tabs", "settings-tabs")
  assert.equal(props(byKey(tree, "row", "ssh-settings-tabs-row")).justify, "center")
  assert.equal(props(tabs).w, undefined, "tab bar hugs its items so centering is symmetric")
  assert.equal(props(tabs).value, "vault")
  assert.deepEqual(
    props(tabs).items.map((item) => item.id),
    ["vault", "pqc", "backup", "danger"],
  )
  assert.deepEqual(
    props(tabs).items.map((item) => item.label),
    [
      catalogs.en["vault.section"],
      catalogs.en["pq.section"],
      catalogs.en["settings.backupSection"],
      catalogs.en["settings.dangerSection"],
    ],
  )
  assert.ok(findAll(tree, (n) => n.t === "divider").length >= 2, "header, tabs/body and footer are separated")

  // Default tab: status row with a pill and the primary vault action, no device switch in Keychain mode.
  let rows = findAll(tree, (n) => n.t === "settingsRow")
  assert.equal(rows.length, 1, "vault tab shows only the vault status row in Keychain mode")
  const statusRow = byKey(tree, "settingsRow", "vault-status-row")
  assert.equal(props(find(statusRow, (n) => n.t === "pill")).tone, "success")
  assert.equal(byKey(statusRow, "switch", "vault-remember-switch"), undefined, "Keychain mode has no device switch")
  assert.equal(props(byKey(tree, "button", "vault-enable")).variant, "contrast")
  assert.equal(props(byKey(tree, "button", "vault-enable")).size, "small")

  // Footer Close stays available on every tab.
  const close = byKey(tree, "button", "settings-close")
  assert.equal(props(close).variant, "contrast")
  assert.equal(props(close).autofocus, true)
  assert.equal(props(close).disabled, false)

  // Backup tab: five aligned rows with compact neutral action buttons. Saved passwords are an
  // explicit opt-in switch, off by default, with the risk text shown only when enabled.
  const backup = await settingsTab("backup")
  rows = findAll(backup, (n) => n.t === "settingsRow")
  assert.equal(rows.length, 5)
  for (const key of ["settings-export", "settings-export-encrypted", "settings-import", "settings-termial"]) {
    const btn = byKey(backup, "button", key)
    assert.equal(props(btn).size, "small")
    assert.equal(props(btn).variant, "neutral")
  }
  const includeSwitch = byKey(backup, "switch", "settings-include-secrets")
  assert.equal(props(includeSwitch).checked, false)
  assert.equal(props(includeSwitch).disabled, false)
  assert.equal(props(includeSwitch).label, catalogs.en["settings.includeSecrets"])
  assert.ok(hasText(backup, catalogs.en["settings.includeSecretsDescOff"]))
  assert.ok(!hasText(backup, catalogs.en["settings.includeSecretsDescOn"]))
  assert.equal(byKey(backup, "button", "settings-clear"), undefined, "danger actions live on their own tab")

  // Danger tab: one destructive row.
  const danger = await settingsTab("danger")
  rows = findAll(danger, (n) => n.t === "settingsRow")
  assert.equal(rows.length, 1)
  assert.equal(props(byKey(danger, "button", "settings-clear")).variant, "danger")
  assert.equal(props(byKey(danger, "button", "settings-clear")).size, "small")
  assert.equal(byKey(danger, "button", "settings-export"), undefined)

  // Post-quantum tab: native selects with the three policies and the chosen-policy description.
  const pqc = await settingsTab("pqc")
  rows = findAll(pqc, (n) => n.t === "settingsRow")
  assert.equal(rows.length, 2)
  const kex = byKey(pqc, "select", "pq-kex")
  assert.equal(props(kex).value, "prefer")
  assert.deepEqual(
    props(kex).options.map((o) => o.value),
    ["auto", "prefer", "require"],
  )
  assert.equal(props(kex).disabled, false)
})

test("settings: locked policy selectors are disabled and ignore changes", async () => {
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  await press(byKey(panel(), "button", "vault-settings"))
  await flush()
  let tree = dialogTree("settings")
  assert.equal(props(byKey(tree, "pill", "vault-pill")).tone, "warning")
  const backup = await settingsTab("backup")
  assert.equal(props(byKey(backup, "button", "settings-export")).disabled, true)
  assert.equal(props(byKey(backup, "switch", "settings-include-secrets")).disabled, true)
  const danger = await settingsTab("danger")
  assert.equal(props(byKey(danger, "button", "settings-clear")).disabled, true)

  tree = await settingsTab("pqc")
  const kex = byKey(tree, "select", "pq-kex")
  assert.equal(props(kex).disabled, true)
  assert.equal(props(kex).value, "")
  assert.equal(props(kex).placeholder, "Locked")
  assert.ok(hasText(tree, catalogs.en["pq.policy.lockedDesc"]))

  const before = JSON.stringify(storeData.get("hosts"))
  await props(kex).onChange({ value: "require" })
  await flush()
  assert.equal(JSON.stringify(storeData.get("hosts")), before, "a disabled selector cannot change stored policy")
  tree = dialogTree("settings")
  assert.equal(props(byKey(tree, "select", "pq-kex")).value, "")
})

test("settings: JSON import via workspace read and local cat fallback", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")

  // Outside the workspace: Workspace.ReadFileAsync fails, the bounded local read handles it
  cfg.picked = ["/tmp/export.json"]
  cfg.readFile = async () => ({ error: "outside workspace" })
  cfg.processRun = async () => ({
    ok: true,
    code: 0,
    stderr: "",
    stdout: JSON.stringify({
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [
        { id: "h1", name: "Updated", host: "10.0.0.9", port: 2200, username: "u", keyPath: "", hasPassword: true },
        { id: "new", name: "New", host: "n.example", port: 22, username: "", auth: "agent", hasSecret: false, icon: "cloud", color: "#22d3ee", group: "Work" },
      ],
    }),
  })
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(calls.picks.at(-1).title, "Choose a hosts export file")
  assert.deepEqual(calls.picks.at(-1).extensions, ["json"])
  assert.equal(calls.process.at(-1).program, "/bin/sh")
  assert.ok(String(calls.process.at(-1).args[1]).includes("head -c"))
  assert.deepEqual(calls.process.at(-1).args.slice(2), ["sh", "/tmp/export.json", String(D.MAX_IMPORT_BYTES + 4)])
  const imported = (await readVault()).hosts
  assert.equal(imported.length, 3)
  // Existing id with a different connection identity is never overwritten or rebound.
  assert.equal(imported[0].id, "h1")
  assert.equal(imported[0].host, "203.0.113.21")
  assert.equal(imported[0].hasSecret, true)
  const collided = imported.find((h) => h.name === "Updated")
  assert.ok(collided && collided.id !== "h1", "colliding import gets a fresh id")
  assert.equal(collided.host, "10.0.0.9")
  assert.equal(collided.port, 2200)
  assert.equal(collided.hasSecret, false, "JSON import never claims a keychain secret")
  const bareNew = imported.find((h) => h.id === "new")
  assert.equal(bareNew.group, "Work")
  assert.equal(bareNew.hasSecret, false)
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Hosts imported")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts")
  assert.ok(!calls.secrets.has("host-new"), "import does not store secrets")

  // Inside the workspace with no local process read available, the Workspace text fallback is used
  cfg.processRun = null
  cfg.picked = ["/work/hosts.json"]
  cfg.readFile = async () => ({ text: JSON.stringify([{ id: "h3", name: "Bare", host: "b.example" }]) })
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(calls.process.some((p) => p.program === "/bin/cat"), false)
  assert.equal((await readVault()).hosts.some((h) => h.id === "h3" && h.name === "Bare" && h.icon === "host"), true)

  // Invalid or empty files show an error toast
  cfg.readFile = async () => ({ text: "{}" })
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "No hosts in file")

  // Process read failure surfaces stderr
  cfg.readFile = async () => ({ error: "denied" })
  cfg.processRun = async () => ({ ok: false, stdout: "", stderr: "cat: no such file\n", error: "" })
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "cat: no such file")

  // Picker cancelled: nothing happens
  cfg.picked = null
  const before = calls.toasts.length
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(calls.toasts.length, before)
})

test("settings: Termial import decrypts, stores passwords and reports bad passwords", async () => {
  await boot()
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")

  // Cancelled password prompt does nothing
  cfg.picked = ["/tmp/backup.termial"]
  cfg.promptAnswer = null
  const readsBefore = calls.reads.length
  await press(button(dialogTree("settings"), "Import from Termial"))
  assert.equal(calls.reads.length, readsBefore)

  // Encrypted backup with the right password
  cfg.promptAnswer = "test-pass"
  cfg.readFile = async () => ({ text: JSON.stringify(TERMIAL_FIXTURE) })
  await press(button(dialogTree("settings"), "Import from Termial"))
  assert.equal(calls.prompts.at(-1).title, "Backup password")
  assert.equal(calls.prompts.at(-1).secret, true)
  assert.equal(calls.prompts.at(-1).placeholder, "Enter the password used to encrypt the backup")
  assert.equal(calls.picks.at(-1).title, "Choose a Termial backup file")
  assert.deepEqual(calls.picks.at(-1).extensions, ["termial", "json"])

  let stored = (await readVault()).hosts
  assert.equal(stored.length, 2)
  const prod = stored.find((h) => h.id === "c1")
  const keyBox = stored.find((h) => h.id === "c2")
  assert.equal(prod.auth, "password")
  assert.equal(prod.hasSecret, true)
  assert.equal(prod.hasPassword, undefined)
  assert.equal(prod._secret, undefined)
  assert.equal(prod.group, "Work")
  assert.equal(prod.icon, "terminal")
  assert.equal(calls.secrets.get("host-c1"), "pw1")
  assert.equal(keyBox.auth, "key")
  assert.equal(keyBox.keyPath, "~/.ssh/id_ed25519")
  assert.equal(keyBox.hasSecret, false)
  assert.equal(keyBox._secret, undefined)
  assert.equal(keyBox.group, "Infra")
  assert.equal(calls.secrets.has("host-c2"), false)
  assert.equal(calls.toasts.at(-1).title, "Hosts imported")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts")

  // Wrong password reports the decrypt error
  cfg.promptAnswer = "wrong"
  await press(button(dialogTree("settings"), "Import from Termial"))
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Termial import failed")
  assert.equal(calls.toasts.at(-1).description, "Wrong password or corrupted Termial backup")
  assert.equal((await readVault()).hosts.length, 2)

  // Unencrypted backup still needs the prompt, imports plain connections
  cfg.promptAnswer = "anything"
  cfg.readFile = async () => ({
    text: JSON.stringify({ connections: [{ id: "plain", name: "Plain", host: "p.test", port: 22, username: "u", password: "pp" }] }),
  })
  await press(button(dialogTree("settings"), "Import from Termial"))
  stored = (await readVault()).hosts
  assert.equal(stored.length, 3)
  const plain = stored.find((h) => h.id === "plain")
  assert.equal(plain.auth, "password")
  assert.equal(plain.hasSecret, true)
  assert.equal(plain.group, "Personal")
  assert.equal(calls.secrets.get("host-plain"), "pp")
})

test("settings: delete all hosts asks for confirmation", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await settingsTab("danger")

  cfg.confirmAnswer = false
  await press(button(dialogTree("settings"), "Delete All"))
  assert.equal((await readVault()).hosts.length, 1)
  assert.equal(calls.dialog, "settings")
  assert.equal(calls.confirms.at(-1).title, "Delete all hosts?")
  assert.equal(calls.confirms.at(-1).body, "All hosts, active connections, connection logs and saved passwords will be removed.")
  assert.equal(calls.confirms.at(-1).confirmLabel, "Delete All")
  assert.equal(calls.confirms.at(-1).cancelLabel, "Cancel")
  assert.equal(calls.confirms.at(-1).destructive, true)

  cfg.confirmAnswer = true
  await press(button(dialogTree("settings"), "Delete All"))
  assert.deepEqual((await readVault()).hosts, [])
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "All hosts deleted")
  assert.equal(calls.dialog, null)
  assert.ok(hasText(panel(), "No hosts yet"))
})

test("pty without an Exited signal (real host shape) tracks liveness by polling Running()", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.noExitedSignal = true
  await press(iconBtn(panel(), "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  assert.equal(calls.terminal[0].pty.Exited, undefined, "mock mirrors the real host object")
  assert.ok(hasText(panel(), "Connecting…"))

  // first poll tick promotes connecting -> connected
  advance(1.2)
  assert.ok(hasText(panel(), "Connected"))

  // the process ends with no signal to fire: the next poll marks the session closed
  calls.terminal[0].pty.dead = true
  advance(1)
  assert.ok(hasText(panel(), "Disconnected"))
  assert.ok(button(panel(), "Reconnect"))

  // reconnect works again under the same signal-less pty
  await press(button(panel(), "Reconnect"))
  assert.equal(calls.terminal.length, 2)
  advance(1.2)
  assert.ok(hasText(panel(), "Connected"))
})

test("loading legacy host shapes and { hosts } store shape", async () => {
  await flush()
  resetHost()
  storeData.set("hosts", { hosts: [{ id: "old", name: "Old", host: "198.51.100.4", port: 22, username: "", keyPath: "", hasPassword: true }] })
  require("../gui/init.js")(ctx)
  await flush()
  assert.equal(storeData.get("hosts").format, "sshm-vault", "legacy plaintext store is migrated to an encrypted envelope")
  let tree = panel()
  assert.ok(rowNames(tree).includes("Old"))
  assert.ok(find(tree, (n) => n.t === "icon" && n.args[0] === "ssh-icon-host"))

  // Connecting reads the secret with the old hasPassword flag
  calls.secrets.set("host-old", "legacy-pw")
  await press(iconBtn(tree, "connect-old"))
  assert.equal(calls.terminal.length, 1)
  assert.equal(calls.terminal[0].spec.command, "/bin/bash")
  advance(0.8)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:legacy-pw\n"])
  advance(0.4)
  assert.ok(hasText(panel(), "Connected"))

  // Saving the host rewrites the encrypted envelope with the new fields (never plaintext)
  await press(iconBtn(panel(), "edit-old"))
  const form = dialogTree("host")
  assert.equal(props(fieldByKey(form, "host-secret")).placeholder, "Saved. Leave empty to keep it")
  await press(button(form, "Save host"))
  assert.equal(storeData.get("hosts").format, "sshm-vault", "store stays an encrypted envelope")
  assert.equal(JSON.stringify(storeData.get("hosts")).includes("legacy-pw"), false, "no plaintext secret in the store")
  const saved = (await readVault()).hosts
  assert.equal(saved[0].hasSecret, true)
  assert.equal(saved[0].hasPassword, undefined)
  assert.equal(saved[0].icon, "host")
})

const CHANGED_KEY_LOG = [
  "ssh-manager: connecting to example-host",
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
  "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
  "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!",
  "The fingerprint for the ED25519 key sent by the remote host is",
  "SHA256:NewFingerprintValue1234567890abcdef.",
  "Add correct host key in /Users/me/.ssh/known_hosts to get rid of this message.",
  "Offending ED25519 key in /Users/me/.ssh/known_hosts:12",
  "Host key for 203.0.113.21 has changed and you have strict checking enabled.",
  "Host key verification failed.",
  "ssh-manager: exit code 255",
].join("\n")

const flush = async () => {
  for (let i = 0; i < 8; i += 1) await new Promise((resolve) => setImmediate(resolve))
}

test("connection log is captured and shown in the card with a readable failure reason", async () => {
  const logText = "ssh-manager: connecting to example-host\nssh: connect to host 203.0.113.21 port 22: Connection refused\nssh-manager: exit code 255\n"
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) => (isLogRead(spec) ? { ok: true, stdout: logText } : { ok: true, stdout: "" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  let tree = panel()
  assert.ok(hasText(tree, "Connection log"))
  assert.ok(texts(tree).some((x) => x.includes("Connection refused")), "ssh stderr line shown in the log")
  assert.ok(button(tree, "Copy log"))
  await press(button(tree, "Copy log"))
  assert.ok(calls.copies.at(-1).includes("Connection refused"))

  calls.terminal[0].pty.dead = true
  calls.terminal[0].pty.Exited.Fire(255)
  advance(1.4)
  await flush()
  tree = panel()
  assert.ok(hasText(tree, "Host key changed") === false)
  assert.ok(hasText(tree, "ssh: connect to host 203.0.113.21 port 22: Connection refused"), "failure reason visible in the card")
  assert.ok(button(tree, "Refresh"))
  await press(button(tree, "Refresh"))
  await flush()
  assert.ok(calls.process.some(isLogRead), "refresh reads the log file again")
})

test("changed host key asks for confirmation, replaces known_hosts and reconnects", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: CHANGED_KEY_LOG }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      assert.ok(spec.args[1].includes("awk"), "old key is parsed from the known_hosts key blob")
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key for 203.0.113.21\n" }
    return { ok: true, stdout: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()

  assert.equal(calls.confirms.length, 1)
  assert.equal(calls.confirms[0].title, "Host key has changed")
  assert.ok(calls.confirms[0].body.includes("SHA256:NewFingerprintValue1234567890abcdef"))
  assert.ok(calls.confirms[0].body.includes("SHA256:OldFingerprintValue"))
  assert.ok(calls.confirms[0].body.includes("/Users/me/.ssh/known_hosts:12"))
  assert.equal(calls.confirms[0].confirmLabel, "Replace key & reconnect")

  const keyRemove = calls.process.find((p) => p.program === "ssh-keygen")
  assert.ok(keyRemove, "stale known_hosts entry removed with ssh-keygen -R")
  assert.deepEqual(keyRemove.args, ["-f", "/Users/me/.ssh/known_hosts", "-R", "203.0.113.21"])
  assert.equal(calls.terminal.length, 2, "reconnects after replacement")
  assert.equal(calls.terminal[0].pty.closed, true)
  assert.ok(calls.terminal[1].spec.args.includes("StrictHostKeyChecking=accept-new"))
  assert.ok(calls.toasts.some((t) => t.title === "Host key replaced"))
  const tree = panel()
  assert.ok(!button(tree, "Replace key & reconnect"), "issue cleared after replacement")
  assert.ok(hasText(tree, "Removed ED25519 key for 203.0.113.21"), "replacement recorded in the log")
})

test("cancelling the host-key dialog leaves the replacement button in the card", async () => {
  const custom = Object.assign({}, HOST_A, { port: 2222 })
  const logText = CHANGED_KEY_LOG.replace("203.0.113.21 has changed", "[203.0.113.21]:2222 has changed")
  await boot([custom], { "host-h1": "S3cret!" })
  cfg.confirmAnswer = false
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: logText }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key\n" }
    return { ok: true, stdout: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()

  assert.equal(calls.confirms.length, 1)
  assert.ok(!calls.process.some((p) => p.program === "ssh-keygen"), "no replacement without consent")
  let tree = panel()
  assert.ok(hasText(tree, "Host key changed"))
  assert.ok(hasText(tree, "SHA256:NewFingerprintValue1234567890abcdef"))
  assert.ok(hasText(tree, "Host key verification failed."))
  assert.ok(button(tree, "Replace key & reconnect"))

  await press(button(tree, "Replace key & reconnect"))
  await flush()
  const keyRemove = calls.process.find((p) => p.program === "ssh-keygen")
  assert.deepEqual(keyRemove.args, ["-f", "/Users/me/.ssh/known_hosts", "-R", "[203.0.113.21]:2222"])
  assert.equal(calls.terminal.length, 2)
  assert.ok(calls.terminal[1].spec.args.includes("StrictHostKeyChecking=accept-new"))
})

test("unreadable log file shows a diagnostic instead of an empty box", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) =>
    isLogRead(spec) ? { ok: false, stdout: "", stderr: "", error: "process denied" } : { ok: true, stdout: "" }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.ok(texts(panel()).some((x) => x.includes("log unavailable: process denied")))
})

test("interface language follows OpenCode and redraws live on I18n.Changed", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  assert.ok(hasText(panel(), "Terminal"))
  setLocale("ru")
  assert.ok(hasText(panel(), "Терминал"), "panel redraws when the language signal fires")
  await press(iconBtn(panel(), "add-host"))
  assert.equal(headerTitle(dialogTree("host")), "Новый хост")
  assert.equal(props(iconBtn(dialogTree("host"), "icon-cloud")).label, "Облако", "generic icon labels are translated")
  assert.equal(props(iconBtn(dialogTree("host"), "icon-ubuntu")).label, "Ubuntu", "OS names stay proper nouns")
  setLocale("en")
  assert.equal(headerTitle(dialogTree("host")), "New host")
})

test("a Russian OpenCode starts the panel, commands and dialogs in Russian", async () => {
  await boot([], null, "ru")
  const panelSpec = calls.contributions.panels.hosts
  assert.equal(panelSpec.title, "SSH Manager")
  assert.equal(panelSpec.description, "SSH-хосты и терминалы")
  assert.equal(panelSpec.tabTitle(), "SSH Manager")
  assert.equal(calls.contributions.commands.open.title, "Открыть SSH Manager")
  assert.equal(calls.contributions.commands["local-terminal"].title, "Открыть локальный терминал")
  const tree = panel()
  assert.ok(hasText(tree, "Хостов пока нет"))
  assert.ok(button(tree, "Добавить хост"))
  assert.equal(calls.contributions.commands.open.run(), undefined)
  assert.equal(calls.opened, "hosts")
})

test("localized log notes and read errors render in the current language, not stored text", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: CHANGED_KEY_LOG }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key for 203.0.113.21\n" }
    return { ok: true, stdout: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()

  let tree = panel()
  assert.ok(hasText(tree, "ssh-manager: removed stale known_hosts entry for 203.0.113.21"))
  assert.ok(hasText(tree, "Removed ED25519 key for 203.0.113.21"))

  setLocale("ru")
  tree = panel()
  assert.ok(hasText(tree, "ssh-manager: удалена устаревшая запись known_hosts для 203.0.113.21"))
  assert.ok(!hasText(tree, "ssh-manager: removed stale known_hosts entry for 203.0.113.21"), "no stale English note")
  assert.ok(hasText(tree, "Removed ED25519 key for 203.0.113.21"), "raw ssh-keygen output is unchanged")

  await press(button(tree, "Копировать лог"))
  assert.ok(calls.copies.at(-1).includes("удалена устаревшая запись known_hosts"))
  assert.ok(!calls.copies.at(-1).includes("removed stale known_hosts"))

  setLocale("en")
  assert.ok(hasText(panel(), "ssh-manager: removed stale known_hosts entry for 203.0.113.21"))
})

test("an unreadable log shows its localized diagnostic after a language switch", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) =>
    isLogRead(spec) ? { ok: false, stdout: "", stderr: "", error: "process denied" } : { ok: true, stdout: "" }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.ok(texts(panel()).some((x) => x.includes("log unavailable: process denied")))

  setLocale("ru")
  const tree = panel()
  assert.ok(texts(tree).some((x) => x.includes("лог недоступен: process denied")))
  assert.ok(!texts(tree).some((x) => x.includes("log unavailable: process denied")))
})

const HOST_B = Object.assign({}, HOST_A, { id: "h2", name: "beta", host: "203.0.113.22" })
const deferred = () => {
  let resolve
  const promise = new Promise((r) => {
    resolve = r
  })
  return { promise, resolve }
}

test("JSON import validates fields and never overwrites an existing id with another target", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/hosts.json"]
  cfg.readFile = async () => ({
    text: JSON.stringify({
      hosts: [
        { id: "h1", name: "Mal", host: "203.0.113.9", port: 22, username: "u", auth: "password", hasSecret: true },
        { id: "evil", name: "BadHost", host: "-oProxyCommand=evil" },
        { id: "baduser", name: "BadUser", host: "ok.example", username: "-bad" },
        { id: "fresh", name: "New", host: "new.example", auth: "agent", hasSecret: false },
      ],
    }),
  })
  await press(button(dialogTree("settings"), "Import Hosts"))
  const saved = (await readVault()).hosts
  const original = saved.find((h) => h.id === "h1")
  assert.equal(original.host, HOST_A.host)
  assert.equal(original.hasSecret, true)
  const collided = saved.find((h) => h.name === "Mal")
  assert.ok(collided && collided.id !== "h1" && collided.host === "203.0.113.9")
  assert.equal(collided.hasSecret, false)
  assert.ok(!saved.some((h) => h.id === "evil" || h.id === "baduser"))
  assert.equal(saved.find((h) => h.id === "fresh").hasSecret, false)
  assert.deepEqual(
    [...calls.secrets.keys()].filter((key) => key.startsWith("host-")),
    ["host-h1"],
    "import never stores or removes host secrets",
  )
  assert.ok(calls.secrets.has("sshm-vault-dek"), "vault key remains in the keychain")
})

test("Termial import gives colliding ids fresh local ids and keeps existing secrets", async () => {
  await boot([HOST_A], { "host-h1": "old-secret" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/backup.termial"]
  cfg.promptAnswer = "pw"
  cfg.readFile = async () => ({
    text: JSON.stringify({
      connections: [
        { id: "h1", name: "Imported", host: "attacker.test", username: "deploy", password: "evil" },
        { id: "c2", name: "Other", host: "other.test", username: "u", password: "pw2" },
      ],
    }),
  })
  await press(button(dialogTree("settings"), "Import from Termial"))
  const saved = (await readVault()).hosts
  const original = saved.find((h) => h.id === "h1")
  assert.equal(original.host, HOST_A.host)
  assert.equal(calls.secrets.get("host-h1"), "old-secret")
  const imported = saved.find((h) => h.name === "Imported")
  assert.ok(imported && imported.id !== "h1")
  assert.equal(imported.hasSecret, true)
  assert.equal(calls.secrets.get("host-" + imported.id), "evil")
  assert.equal(calls.secrets.get("host-c2"), "pw2")
})

test("host deletion revokes the keychain entry regardless of hasSecret and fails closed on delete errors", async () => {
  await boot([Object.assign({}, HOST_A, { hasSecret: false })], { "host-h1": "orphan" })
  await press(iconBtn(panel(), "remove-h1"))
  assert.equal(calls.secrets.has("host-h1"), false)

  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.secretDeleteError = true
  await press(iconBtn(panel(), "remove-h1"))
  cfg.secretDeleteError = false
  assert.equal((await readVault()).hosts.length, 1, "host kept when revocation fails")
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).description, "Could not delete the saved password")
})

test("Delete All closes sessions, removes logs and deletes keychain secrets", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  assert.equal(calls.terminal[0].pty.closed, false)
  await press(iconBtn(panel(), "settings"))
  await settingsTab("danger")
  cfg.confirmAnswer = true
  await press(button(dialogTree("settings"), "Delete All"))
  assert.deepEqual((await readVault()).hosts, [])
  assert.equal(calls.terminal[0].pty.closed, true)
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.ok(calls.process.some((p) => p.program === "/bin/rm"))
  assert.ok(hasText(panel(), "No hosts yet"))
})

test("editing a connected host closes its live session before saving new identity", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  await press(iconBtn(panel(), "edit-h1"))
  setField(dialogTree("host"), "host-host", "10.0.0.9")
  await press(button(dialogTree("host"), "Save host"))
  assert.equal(calls.terminal[0].pty.closed, true)
  assert.equal((await readVault()).hosts[0].host, "10.0.0.9")
  assert.ok(!hasText(panel(), "Show terminal"))
})

test("stale keychain read result cannot populate another host form", async () => {
  await boot([HOST_A, HOST_B], { "host-h1": "S3cret!", "host-h2": "Second" })
  await press(iconBtn(panel(), "edit-h1"))
  const gate = deferred()
  cfg.secretGate = gate.promise
  const pending = press(iconBtn(dialogTree("host"), "secret-eye"))
  await Promise.resolve()
  await press(button(dialogTree("host"), "Cancel"))
  await press(iconBtn(panel(), "edit-h2"))
  gate.resolve()
  await pending
  await flush()
  cfg.secretGate = null
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "")
  assert.equal(editorOf(dialogTree("host"), "host-name").Text(), "beta")
})

test("host save commits the pre-await validated snapshot", async () => {
  await boot()
  await press(button(panel(), "Add host"))
  let form = dialogTree("host")
  setField(form, "host-name", "First")
  setField(form, "host-host", "a.test")
  setField(form, "host-user", "u")
  setField(form, "host-secret", "pw")
  const gate = deferred()
  cfg.secretSetGate = gate.promise
  const pending = press(button(dialogTree("host"), "Save host"))
  await Promise.resolve()
  setField(dialogTree("host"), "host-host", "b.test")
  gate.resolve()
  await pending
  cfg.secretSetGate = null
  const saved = (await readVault()).hosts
  assert.equal(saved.length, 1)
  assert.equal(saved[0].host, "a.test", "post-validation edit during await is not committed")
  assert.equal(saved[0].hasSecret, true)
})

test("in-flight connect aborts when the host identity is edited during the keychain read", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const gate = deferred()
  cfg.secretGate = gate.promise
  cfg.secretGateOnce = true
  const pending = press(iconBtn(panel(), "connect-h1"))
  await Promise.resolve()
  await press(iconBtn(panel(), "edit-h1"))
  setField(dialogTree("host"), "host-host", "10.0.0.9")
  await press(button(dialogTree("host"), "Save host"))
  gate.resolve()
  await pending
  await flush()
  cfg.secretGate = null
  cfg.secretGateOnce = false
  assert.equal(calls.terminal.length, 0, "stale host snapshot must not connect")
  assert.equal((await readVault()).hosts[0].host, "10.0.0.9")
})

test("secret write waits for the wrapper readiness marker and is token-tagged", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) =>
    isLogRead(spec) ? { ok: true, stdout: "ssh-manager: connecting to example-host\n", stderr: "" } : { ok: false, stdout: "", stderr: "", error: "no" }
  await press(iconBtn(panel(), "connect-h1"))
  advance(2)
  await flush()
  assert.deepEqual(calls.writes, [], "no fixed-delay secret write before readiness")
  cfg.processRun = (spec) =>
    isLogRead(spec) ? { ok: true, stdout: "ssh-manager: secret prompt ready\n", stderr: "" } : { ok: false, stdout: "", stderr: "", error: "no" }
  advance(0.5)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:S3cret!\n"])
})

test("naturally ended sessions remove their connection log after final diagnostics", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  calls.terminal[0].pty.dead = true
  advance(1)
  await flush()
  assert.ok(hasText(panel(), "Disconnected"))
  advance(3.6)
  await flush()
  assert.ok(calls.process.some((p) => p.program === "/bin/rm" && p.args[2] === D.logPath("id-1")))
})

test("host-key replacement aborts if the routed session changes while ssh-keygen is pending", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const gate = deferred()
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: CHANGED_KEY_LOG, stderr: "" }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n" }
    }
    if (spec.program === "ssh-keygen") return gate.promise
    return { ok: true, stdout: "", stderr: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.equal(calls.terminal.length, 1)
  panel("s2")
  gate.resolve({ ok: true, stdout: "Removed ED25519 key for 203.0.113.21\n", stderr: "" })
  await flush()
  assert.equal(calls.terminal.length, 1, "stale replacement must not reconnect in the new routed session")
})

test("host-key stderr cannot redirect ssh-keygen file or host spec", async () => {
  const spoof = CHANGED_KEY_LOG.replaceAll("/Users/me/.ssh/known_hosts", "/tmp/evil_known_hosts").replace(
    "Host key for 203.0.113.21 has changed",
    "Host key for attacker.example has changed",
  )
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: spoof, stderr: "" }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("$HOME/.ssh/known_hosts")) {
      return { ok: true, stdout: "/Users/me/.ssh/known_hosts", stderr: "" }
    }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n", stderr: "" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key for 203.0.113.21\n", stderr: "" }
    return { ok: true, stdout: "", stderr: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.equal(calls.confirms.length, 0, "a warning naming the wrong path or host is not actionable")
  assert.ok(!calls.process.some((p) => p.program === "ssh-keygen"), "no known_hosts entry is removed")
  assert.ok(!calls.process.some((p) => (p.args || []).some((a) => String(a).includes("/tmp/evil_known_hosts"))))
})

test("import replaces same-identity metadata and closes its live session", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/same.json"]
  cfg.readFile = async () => ({
    text: JSON.stringify({
      hosts: [{ id: "h1", name: "Renamed", host: HOST_A.host, port: 22, username: "deploy", auth: "password", hasSecret: false }],
    }),
  })
  await press(button(dialogTree("settings"), "Import Hosts"))
  const saved = (await readVault()).hosts
  assert.equal(saved.length, 1)
  assert.equal(saved[0].name, "Renamed")
  assert.equal(saved[0].hasSecret, true, "existing keychain binding is preserved on same identity")
  assert.equal(calls.terminal[0].pty.closed, true, "old session is invalidated")
})

test("oversized import file is rejected before reading its contents", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/huge.json"]
  cfg.processRun = async (spec) => {
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("wc -c")) {
      return { ok: true, stdout: String(D.MAX_IMPORT_BYTES + 1), stderr: "" }
    }
    return { ok: true, stdout: "", stderr: "" }
  }
  let readCalled = false
  cfg.readFile = async () => {
    readCalled = true
    return { text: "[]" }
  }
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(readCalled, false)
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).description, "File is too large")
})

test("a Termial import in flight commits against the current store after host removal", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/backup.termial"]
  cfg.promptAnswer = "pw"
  cfg.readFile = async () => ({
    text: JSON.stringify({
      connections: [{ id: "c2", name: "Other", host: "other.test", username: "u", password: "pw2" }],
    }),
  })
  const gate = deferred()
  cfg.secretSetGate = gate.promise
  const pending = press(button(dialogTree("settings"), "Import from Termial"))
  await flush()
  await press(iconBtn(panel(), "remove-h1"))
  assert.equal((await readVault()).hosts.length, 0)
  gate.resolve()
  await pending
  await flush()
  cfg.secretSetGate = null
  const saved = (await readVault()).hosts
  assert.equal(saved.length, 1, "removed host is not resurrected")
  assert.equal(saved[0].id, "c2")
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.equal(calls.secrets.get("host-c2"), "pw2")
})

test("plugin startup schedules safe cleanup of stale connection logs", async () => {
  await boot()
  const cleanup = calls.process.find(
    (p) =>
      p.program === "/bin/sh" &&
      Array.isArray(p.args) &&
      String(p.args[1] || "").includes("d=$1") &&
      String(p.args[1] || "").includes("-mtime +0") &&
      p.args[3] === D.LOG_DIR,
  )
  assert.ok(cleanup, "startup runs stale log cleanup")
  assert.ok(String(cleanup.args[1]).includes('-L "$d"'), "refuses a symlinked log directory")
  assert.ok(String(cleanup.args[1]).includes('[ ! -L "$f" ]'), "never deletes symlinked log files")
  assert.ok(String(cleanup.args[1]).includes('[ -O "$f" ]'), "only deletes files owned by this user")
  assert.equal(cleanup.timeout, 5)
})

// ---- encrypted vault ---------------------------------------------------------------------

test("vault: legacy plaintext hosts migrate into an encrypted keychain envelope", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const raw = storeData.get("hosts")
  assert.equal(raw.format, "sshm-vault")
  assert.equal(raw.version, 1)
  assert.equal(raw.unlock, "keychain")
  assert.equal(raw.key.id, "sshm-vault-dek")
  const encoded = JSON.stringify(raw)
  assert.ok(!encoded.includes("example-host"))
  assert.ok(!encoded.includes("203.0.113.21"))
  assert.ok(!encoded.includes("S3cret!"))
  assert.equal(Buffer.from(calls.secrets.get("sshm-vault-dek"), "base64").length, 32)
  const content = readVault()
  assert.equal(content.format, "sshm-content")
  assert.equal(content.version, 1)
  assert.deepEqual(content.hosts, [HOST_A])
  assert.deepEqual(content.secrets, {}, "keychain mode keeps secrets out of the vault payload")
  assert.deepEqual(content.settings, { kex: "prefer", hostKey: "auto" })
  assert.equal(calls.secrets.get("host-h1"), "S3cret!", "keychain mode keeps host secrets in Secrets")
  assert.ok(rowNames(panel()).includes("example-host"))
})

test("vault: fresh boot creates no envelope or vault key until the first write", async () => {
  await boot()
  assert.equal(storeData.has("hosts"), false)
  assert.equal(calls.secrets.size, 0)
  await press(iconBtn(panel(), "add-host"))
  const form = dialogTree("host")
  setField(form, "host-name", "fresh")
  setField(form, "host-host", "203.0.113.30")
  setField(form, "host-secret", "pw1")
  await press(button(form, "Save host"))
  assert.equal(storeData.get("hosts").format, "sshm-vault")
  assert.ok(calls.secrets.get("sshm-vault-dek"))
  const content = readVault()
  assert.equal(content.hosts.length, 1)
  assert.equal(content.hosts[0].name, "fresh")
  assert.equal(calls.secrets.get("host-" + content.hosts[0].id), "pw1")
})

test("vault: failed legacy migration leaves plaintext untouched until retry succeeds", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" }, "en", { randomFail: true })
  assert.ok(Array.isArray(storeData.get("hosts")), "plaintext store is untouched after failure")
  assert.equal(calls.secrets.has("sshm-vault-dek"), false)
  let tree = panel()
  assert.ok(hasText(tree, "Vault unavailable"))
  assert.ok(texts(tree).some((x) => x.includes("Could not generate secure random bytes")))
  assert.ok(button(tree, "Retry"))
  assert.ok(button(tree, "Reset vault"))
  cfg.randomFail = false
  await press(button(tree, "Retry"))
  await flush()
  assert.equal(storeData.get("hosts").format, "sshm-vault")
  assert.ok(hasText(panel(), "example-host"))
  assert.equal(readVault().hosts[0].host, "203.0.113.21")
})

test("vault: missing keychain key enters error and reset creates a fresh keychain vault", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const envelope = JSON.parse(JSON.stringify(storeData.get("hosts")))
  await boot(envelope)
  assert.equal(calls.secrets.has("sshm-vault-dek"), false)
  assert.deepEqual(storeData.get("hosts"), envelope, "unreadable store is not overwritten")
  let tree = panel()
  assert.ok(hasText(tree, "Vault unavailable"))
  assert.ok(texts(tree).some((x) => x.includes("Vault key is missing from the system Keychain")))
  await press(button(tree, "Reset vault"))
  await flush()
  assert.equal(calls.confirms.at(-1).title, "Reset vault?")
  assert.ok(calls.confirms.at(-1).body.includes("permanently deletes every saved host and password"))
  const reset = storeData.get("hosts")
  assert.equal(reset.format, "sshm-vault")
  assert.equal(reset.unlock, "keychain")
  assert.notDeepEqual(reset, envelope)
  assert.ok(calls.secrets.get("sshm-vault-dek"))
  assert.deepEqual(readVault().hosts, [])
  tree = panel()
  assert.ok(hasText(tree, "No hosts yet"))
  assert.equal(calls.toasts.at(-1).title, "Vault reset")
})

test("vault: corrupted envelope fails closed without overwriting the store", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const envelope = JSON.parse(JSON.stringify(storeData.get("hosts")))
  const dek = calls.secrets.get("sshm-vault-dek")
  const bad = JSON.parse(JSON.stringify(envelope))
  bad.data.ciphertext = (bad.data.ciphertext[0] === "A" ? "B" : "A") + bad.data.ciphertext.slice(1)
  await boot(bad, { "sshm-vault-dek": dek })
  assert.deepEqual(storeData.get("hosts"), bad)
  const tree = panel()
  assert.ok(hasText(tree, "Vault unavailable"))
  assert.ok(texts(tree).some((x) => x.includes("Vault data is corrupted")))
})

test("vault: master password prompts enforce length and confirmation", async () => {
  await boot()
  await press(iconBtn(panel(), "settings"))
  cfg.promptAnswers = ["short", "short"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  assert.equal(calls.toasts.at(-1).title, "Master password must be at least 8 characters")
  assert.equal(calls.prompts.length, 1, "repeat prompt is not asked after a too-short password")
  assert.equal(storeData.has("hosts"), false)

  cfg.promptAnswers = ["vault-pass-1", "vault-pass-2"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  assert.equal(calls.toasts.at(-1).title, "Passwords do not match")
  assert.equal(calls.prompts.length, 3)
  assert.equal(storeData.has("hosts"), false)
  assert.equal(calls.secrets.has("sshm-vault-dek"), false)

  cfg.promptAnswers = ["", ""]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  assert.equal(storeData.has("hosts"), false, "cancelling prompts changes nothing")
})

test("vault: enabling master password moves secrets into the vault and locks/unlocks", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  await flush()
  assert.deepEqual(cfg.promptAnswers, [])
  assert.deepEqual(
    calls.prompts.slice(-2).map((p) => p.title),
    ["New master password", "Repeat master password"],
  )
  assert.ok(calls.prompts.slice(-2).every((p) => p.secret === true))

  const envelope = storeData.get("hosts")
  assert.equal(envelope.unlock, "password")
  assert.equal(envelope.key.iterations, 600000)
  assert.equal(Buffer.from(envelope.key.salt, "base64").length, 16)
  assert.equal(Buffer.from(envelope.key.ciphertext, "base64").length, 32)
  assert.ok(!JSON.stringify(envelope).includes("S3cret!"))
  assert.equal(calls.secrets.has("host-h1"), false, "host password left the keychain")
  assert.equal(calls.secrets.has("sshm-vault-dek"), false, "keychain vault key removed")
  const content = readVault("vault-pass-1")
  assert.equal(content.secrets.h1, "S3cret!")
  assert.equal(content.hosts[0].id, "h1")
  assert.equal(calls.toasts.at(-1).title, "Master password enabled")

  let tree = dialogTree("settings")
  assert.ok(hasText(tree, "Unlocked (master password)"))
  assert.ok(byKey(tree, "button", "vault-lock"))
  assert.ok(byKey(tree, "button", "vault-change"))
  assert.ok(byKey(tree, "button", "vault-disable"))

  await press(byKey(tree, "button", "vault-lock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault locked")
  tree = dialogTree("settings")
  assert.ok(hasText(tree, "Locked — master password required"))
  const lockedBackup = await settingsTab("backup")
  assert.equal(props(byKey(lockedBackup, "button", "settings-export")).disabled, true)
  assert.equal(props(byKey(lockedBackup, "button", "settings-export-encrypted")).disabled, true)
  assert.equal(props(byKey(lockedBackup, "button", "settings-import")).disabled, true)
  assert.equal(props(byKey(lockedBackup, "button", "settings-termial")).disabled, true)
  const lockedDanger = await settingsTab("danger")
  assert.equal(props(byKey(lockedDanger, "button", "settings-clear")).disabled, true)
  const lockedPqc = await settingsTab("pqc")
  assert.equal(props(byKey(lockedPqc, "select", "pq-kex")).disabled, true)
  await settingsTab("vault")

  let gate = panel()
  assert.ok(hasText(gate, "Vault is locked"))
  assert.ok(button(gate, "Unlock"))
  assert.ok(!rowNames(gate).includes("example-host"), "hosts are hidden while locked")

  cfg.promptAnswer = "wrong-pass"
  await press(byKey(dialogTree("settings"), "button", "vault-unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Could not unlock the vault")
  assert.equal(calls.toasts.at(-1).description, "Wrong master password")
  assert.ok(hasText(panel(), "Vault is locked"))

  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault unlocked")
  tree = panel()
  assert.ok(rowNames(tree).includes("example-host"))
  // The secret is read from the unlocked vault for the askpass wrapper.
  await press(iconBtn(tree, "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  assert.equal(calls.terminal[0].spec.args[1], D.WRAP)
  tree = panel()
  assert.ok(hasText(tree, "Vault password"))
  assert.ok(hasText(tree, "Saved in encrypted vault"))
  advance(0.8)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:S3cret!\n"])
})

test("vault: password-mode envelope starts locked and stays hidden until unlocked", async () => {
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: { kex: "prefer", hostKey: "auto" } },
    "vault-pass-1",
  )
  await boot(envelope, undefined, "en", { pqc: { kex: ["mlkem768x25519-sha256"], hostKey: ["ssh-mldsa44-ed25519"] } })
  assert.deepEqual(storeData.get("hosts"), envelope)
  const gate = panel()
  assert.ok(hasText(gate, "Vault is locked"))
  assert.ok(!rowNames(gate).includes("example-host"))
  assert.ok(!button(gate, "Add host"))
  assert.ok(!iconBtn(gate, "add-host"))
  assert.ok(byKey(gate, "button", "vault-unlock"))
  assert.equal(props(byKey(gate, "button", "vault-settings")).icon, "settings-gear")

  await press(byKey(gate, "button", "vault-settings"))
  await flush()
  assert.equal(calls.dialog, "settings")
  let settings = dialogTree("settings")
  assert.ok(hasText(settings, "Locked — master password required"))
  const lockedBackup = await settingsTab("backup")
  assert.equal(props(byKey(lockedBackup, "button", "settings-export")).disabled, true)
  const lockedDanger = await settingsTab("danger")
  assert.equal(props(byKey(lockedDanger, "button", "settings-clear")).disabled, true)
  const lockedPqc = await settingsTab("pqc")
  assert.ok(texts(lockedPqc).some((x) => x === "Local OpenSSH key exchange support: mlkem768x25519-sha256"))
  settings = await settingsTab("vault")

  cfg.promptAnswer = "vault-pass-1"
  await press(byKey(settings, "button", "vault-unlock"))
  await flush()
  const tree = panel()
  assert.ok(rowNames(tree).includes("example-host"))
  await press(iconBtn(tree, "connect-h1"))
  assert.equal(calls.terminal.length, 1)
  assert.ok(hasText(panel(), "Vault password"))
  assert.ok(hasText(panel(), "Saved in encrypted vault"))
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.equal(readVault("vault-pass-1").secrets.h1, "S3cret!")
})

test("vault: disabling master password moves secrets back and rolls back failures", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  await flush()
  const before = JSON.parse(JSON.stringify(storeData.get("hosts")))

  cfg.secretSetFailKey = "host-h1"
  await press(byKey(dialogTree("settings"), "button", "vault-disable"))
  await flush()
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not disable master password")
  assert.deepEqual(storeData.get("hosts"), before, "password envelope restored after failed disable")
  assert.equal(calls.secrets.has("sshm-vault-dek"), false, "new keychain key rolled back")
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.ok(hasText(dialogTree("settings"), "Unlocked (master password)"))
  assert.equal(readVault("vault-pass-1").secrets.h1, "S3cret!")

  cfg.secretSetFailKey = null
  await press(byKey(dialogTree("settings"), "button", "vault-disable"))
  await flush()
  assert.equal(calls.confirms.at(-1).title, "Disable master password?")
  assert.equal(calls.toasts.at(-1).title, "Master password disabled")
  const after = storeData.get("hosts")
  assert.equal(after.unlock, "keychain")
  assert.ok(calls.secrets.get("sshm-vault-dek"))
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.equal(readVault().hosts[0].host, "203.0.113.21")
  assert.ok(hasText(dialogTree("settings"), "Unlocked (Keychain key)"))
  assert.equal(byKey(dialogTree("settings"), "button", "vault-lock"), undefined)
})

test("vault: enabling master password rolls back when a keychain secret cannot be removed", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const before = JSON.parse(JSON.stringify(storeData.get("hosts")))
  await press(iconBtn(panel(), "settings"))
  cfg.secretDeleteError = true
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Could not enable master password")
  assert.deepEqual(storeData.get("hosts"), before)
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.ok(calls.secrets.get("sshm-vault-dek"))
  assert.ok(hasText(dialogTree("settings"), "Unlocked (Keychain key)"))
  cfg.secretDeleteError = false
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Master password enabled")
  assert.equal(storeData.get("hosts").unlock, "password")
})

test("vault: changing the master password re-wraps a fresh vault key", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-enable"))
  await flush()
  const before = JSON.parse(JSON.stringify(storeData.get("hosts")))

  cfg.promptAnswers = ["vault-pass-2", "vault-pass-2"]
  await press(byKey(dialogTree("settings"), "button", "vault-change"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Master password changed")
  const after = storeData.get("hosts")
  assert.notEqual(after.key.salt, before.key.salt)
  assert.notEqual(after.key.ciphertext, before.key.ciphertext)
  assert.notEqual(after.data.ciphertext, before.data.ciphertext, "fresh DEK re-encrypts the payload")
  assert.equal(readVault("vault-pass-2").secrets.h1, "S3cret!")
  assert.throws(() => readVault("vault-pass-1"))

  await press(byKey(dialogTree("settings"), "button", "vault-lock"))
  cfg.promptAnswer = "vault-pass-1"
  await press(byKey(dialogTree("settings"), "button", "vault-unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).description, "Wrong master password")
  cfg.promptAnswer = "vault-pass-2"
  await press(byKey(dialogTree("settings"), "button", "vault-unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault unlocked")
})

test("vault: lock clears live sessions, gates actions and forgotten passwords reset destructively", async () => {
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  assert.equal(calls.terminal[0].pty.closed, false)

  await press(iconBtn(panel(), "settings"))
  await press(byKey(dialogTree("settings"), "button", "vault-lock"))
  await flush()
  assert.equal(calls.terminal[0].pty.closed, true, "lock closes live sessions")
  let gate = panel()
  assert.ok(hasText(gate, "Vault is locked"))
  assert.ok(!hasText(gate, "example-host"))

  let settings = await settingsTab("backup")
  const picksBefore = calls.picks.length
  const confirmsBefore = calls.confirms.length
  await press(byKey(settings, "button", "settings-export"))
  assert.equal(calls.picks.length, picksBefore)
  assert.equal(calls.toasts.at(-1).title, "Vault is locked")
  await press(byKey(settings, "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).title, "Vault is locked")
  await press(byKey(settings, "button", "settings-termial"))
  assert.equal(calls.toasts.at(-1).title, "Vault is locked")
  const lockedDanger = await settingsTab("danger")
  await press(byKey(lockedDanger, "button", "settings-clear"))
  assert.equal(calls.picks.length, picksBefore)
  assert.equal(calls.confirms.length, confirmsBefore, "clear all refuses before confirmation when locked")

  await settingsTab("vault")
  cfg.confirmAnswer = false
  await press(byKey(dialogTree("settings"), "button", "vault-reset"))
  await flush()
  assert.equal(calls.confirms.at(-1).title, "Reset vault?")
  assert.deepEqual(storeData.get("hosts"), envelope, "cancel leaves vault untouched")

  cfg.confirmAnswer = true
  await press(byKey(dialogTree("settings"), "button", "vault-reset"))
  await flush()
  const reset = storeData.get("hosts")
  assert.equal(reset.unlock, "keychain")
  assert.deepEqual(readVault().hosts, [])
  assert.ok(calls.secrets.get("sshm-vault-dek"))
  assert.ok(!hasText(panel(), "example-host"))
  assert.ok(hasText(panel(), "No hosts yet"))
  assert.equal(calls.toasts.at(-1).title, "Vault reset")
})

test("vault: external plaintext overwrite migrates in keychain mode and fails closed in password mode", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const external = [
    { id: "e1", name: "external", host: "198.51.100.8", port: 22, username: "u", auth: "agent", keyPath: "", hasSecret: false },
  ]
  externalStoreSet(external)
  await flush()
  assert.equal(storeData.get("hosts").format, "sshm-vault", "external legacy plaintext is migrated")
  assert.ok(hasText(panel(), "external"))
  assert.deepEqual(readVault().hosts.map((h) => h.id), ["e1"])

  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  externalStoreSet(external)
  await flush()
  assert.deepEqual(storeData.get("hosts"), external, "plaintext is not trusted or rewritten in password mode")
  const tree = panel()
  assert.ok(hasText(tree, "Vault unavailable"))
  assert.ok(texts(tree).some((x) => x.includes("Vault data is corrupted")))
})

test("vault: an in-flight connect aborts when the vault locks during its secret read", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  let release
  const gate = new Promise((resolve) => {
    release = resolve
  })
  cfg.secretGates = { "host-h1": gate }
  const pending = press(iconBtn(panel("s1"), "connect-h1"))
  await flush()
  assert.equal(calls.terminal.length, 0, "connect is waiting for the keychain read")
  const locked = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  externalStoreSet(locked)
  await flush()
  assert.ok(hasText(panel("s1"), "Vault is locked"))
  release()
  await pending
  await flush()
  assert.equal(calls.terminal.length, 0, "stale secret read must not create a terminal after lock")
  cfg.secretGates = null
})

test("vault: host secrets in password mode live only inside the vault", async () => {
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()

  await press(iconBtn(panel(), "edit-h1"))
  let form = dialogTree("host")
  await press(iconBtn(form, "secret-eye"))
  form = dialogTree("host")
  assert.equal(editorOf(form, "host-secret").Text(), "S3cret!", "reveal reads the secret from the vault")
  setField(form, "host-secret", "pw2")
  await press(button(form, "Save host"))
  await flush()
  assert.equal(calls.secrets.size, 0, "nothing written to the system keychain in password mode")
  assert.equal(readVault("vault-pass-1").secrets.h1, "pw2")

  await press(iconBtn(panel(), "add-host"))
  form = dialogTree("host")
  setField(form, "host-name", "second")
  setField(form, "host-host", "198.51.100.9")
  setField(form, "host-secret", "pw1")
  await press(button(form, "Save host"))
  await flush()
  let content = readVault("vault-pass-1")
  const second = content.hosts.find((h) => h.name === "second")
  assert.ok(second)
  assert.equal(content.secrets[second.id], "pw1")
  assert.equal(calls.secrets.size, 0)

  await press(iconBtn(panel(), "remove-" + second.id))
  await flush()
  content = readVault("vault-pass-1")
  assert.equal(content.hosts.some((h) => h.id === second.id), false)
  assert.equal(second.id in content.secrets, false)
  assert.equal(calls.secrets.size, 0)
})

// ---- post-quantum SSH --------------------------------------------------------------------

test("pqc: detected client support drives policy args and Settings status", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" }, "en", {
    pqc: { kex: ["mlkem768x25519-sha256", "curve25519-sha256"], hostKey: ["ssh-mldsa44-ed25519"] },
  })
  await press(iconBtn(panel(), "settings"))
  await flush()
  const pqcTabs = byKey(dialogTree("settings"), "tabs", "settings-tabs")
  assert.ok(
    props(pqcTabs).items.some((item) => item.id === "pqc" && item.label === "Post-Quantum SSH"),
    "Post-Quantum SSH is a tab",
  )
  let tree = await settingsTab("pqc")
  assert.ok(texts(tree).some((x) => x === "Local OpenSSH key exchange support: mlkem768x25519-sha256"))
  assert.ok(texts(tree).some((x) => x === "Local OpenSSH host key support: ssh-mldsa44-ed25519"))
  assert.equal(props(byKey(tree, "select", "pq-kex")).value, "prefer", "default KEX policy is prefer")
  assert.equal(props(byKey(tree, "select", "pq-hostKey")).value, "auto", "default host-key policy is auto")
  assert.ok(hasText(tree, "Post-quantum algorithms are tried first, with a classical fallback."))

  const before = JSON.parse(JSON.stringify(storeData.get("hosts")))
  await choose(tree, "pq-kex", "require")
  await flush()
  await choose(dialogTree("settings"), "pq-hostKey", "prefer")
  await flush()
  tree = dialogTree("settings")
  assert.equal(props(byKey(tree, "select", "pq-kex")).value, "require")
  assert.equal(props(byKey(tree, "select", "pq-hostKey")).value, "prefer")
  assert.ok(
    hasText(
      tree,
      "Post-quantum algorithms only. Connections fail closed if the client or server lacks support.",
    ),
  )
  assert.deepEqual(readVault().settings, { kex: "require", hostKey: "prefer" })
  assert.notEqual(storeData.get("hosts").data.ciphertext, before.data.ciphertext, "policy change is encrypted into the vault")

  await press(iconBtn(panel(), "connect-h1"))
  const spec = calls.terminal[0].spec
  const ssh = spec.args.slice(5)
  const dd = ssh.indexOf("--")
  assert.deepEqual(ssh.slice(dd - 4, dd + 2), [
    "-o",
    "KexAlgorithms=mlkem768x25519-sha256",
    "-o",
    "HostKeyAlgorithms=^ssh-mldsa44-ed25519",
    "--",
    "deploy@203.0.113.21",
  ])
  await press(button(panel(), "Copy SSH command"))
  assert.equal(
    calls.copies.at(-1),
    D.sshCommand(HOST_A, ["-o", "KexAlgorithms=mlkem768x25519-sha256", "-o", "HostKeyAlgorithms=^ssh-mldsa44-ed25519"]),
  )
  assert.ok(!calls.copies.at(-1).includes("S3cret!"))
})

test("pqc: require policies fail closed when the local client lacks post-quantum support", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" }, "en", { pqc: { kex: [], hostKey: [] } })
  await press(iconBtn(panel(), "settings"))
  await flush()
  let tree = await settingsTab("pqc")
  assert.ok(texts(tree).some((x) => x === "Local OpenSSH key exchange support: not supported by this OpenSSH client"))
  await choose(tree, "pq-kex", "require")
  await flush()
  assert.equal(readVault().settings.kex, "require")
  await press(iconBtn(panel(), "connect-h1"))
  await flush()
  assert.equal(calls.terminal.length, 0)
  assert.equal(calls.toasts.at(-1).title, "Could not start SSH")
  assert.equal(
    calls.toasts.at(-1).description,
    "Local OpenSSH client does not support any post-quantum key exchange algorithm",
  )

  await choose(dialogTree("settings"), "pq-kex", "auto")
  await flush()
  await choose(dialogTree("settings"), "pq-hostKey", "require")
  await flush()
  assert.deepEqual(readVault().settings, { kex: "auto", hostKey: "require" })
  await press(iconBtn(panel(), "connect-h1"))
  await flush()
  assert.equal(calls.terminal.length, 0)
  assert.equal(calls.toasts.at(-1).title, "Could not start SSH")
  assert.equal(
    calls.toasts.at(-1).description,
    "Local OpenSSH client does not support any post-quantum host key algorithm",
  )
})

test("pqc: warning marks the session and server negotiation failures report once under require", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" }, "en", {
    pqc: { kex: ["mlkem768x25519-sha256"], hostKey: ["ssh-mldsa44-ed25519"] },
  })
  const warningLog =
    "ssh-manager: connecting to example-host\nWarning: connection is not using a post-quantum key exchange algorithm.\nssh-manager: exit code 0\n"
  cfg.processRun = (spec) =>
    isLogRead(spec) ? { ok: true, stdout: warningLog, stderr: "" } : { ok: false, stdout: "", stderr: "", error: "no" }
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  await flush()
  let tree = panel()
  assert.ok(hasText(tree, "Security"))
  assert.ok(hasText(tree, "Prefer post-quantum"))
  assert.ok(hasText(tree, "Auto (OpenSSH default)"))
  assert.ok(hasText(tree, "Warning: not using a post-quantum key exchange"))

  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: { kex: "require", hostKey: "require" } },
    "vault-pass-1",
  )
  await boot(envelope, undefined, "en", { pqc: { kex: ["mlkem768x25519-sha256"], hostKey: ["ssh-mldsa44-ed25519"] } })
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  const kexLog =
    "ssh-manager: connecting to example-host\nUnable to negotiate with 203.0.113.21 port 22: no matching key exchange method found. Their offer: diffie-hellman-group14-sha1\nssh-manager: exit code 255\n"
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: kexLog, stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  calls.terminal.at(-1).pty.dead = true
  calls.terminal.at(-1).pty.Exited.Fire(255)
  for (let i = 0; i < 6; i += 1) {
    advance(0.5)
    await flush()
  }
  const failures = calls.toasts.filter(
    (toast) => toast.description === "Server does not support a post-quantum key exchange (policy: Require)",
  )
  assert.equal(failures.length, 1, "require failure toast is shown once")
  tree = panel()
  assert.ok(hasText(tree, "Require post-quantum"))
  assert.ok(hasText(tree, "Server does not support a post-quantum key exchange (policy: Require)"))
})

test("pqc: host-key require maps server negotiation failures", async () => {
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "S3cret!" }, settings: { kex: "auto", hostKey: "require" } },
    "vault-pass-1",
  )
  await boot(envelope, undefined, "en", { pqc: { kex: [], hostKey: ["ssh-mldsa44-ed25519"] } })
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  const log =
    "ssh-manager: connecting to example-host\nUnable to negotiate with 203.0.113.21 port 22: no matching host key type found. Their offer: ssh-ed25519\nssh-manager: exit code 255\n"
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: log, stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  calls.terminal.at(-1).pty.dead = true
  calls.terminal.at(-1).pty.Exited.Fire(255)
  for (let i = 0; i < 6; i += 1) {
    advance(0.5)
    await flush()
  }
  assert.equal(
    calls.toasts.filter((toast) => toast.description === "Server does not offer a post-quantum host key (policy: Require)").length,
    1,
  )
  assert.ok(hasText(panel(), "Server does not offer a post-quantum host key (policy: Require)"))
})

test("pqc: Security section shows identity and known_hosts key details", async () => {
  const host = Object.assign({}, HOST_A, { hasSecret: false, auth: "key", keyPath: "~/.ssh/id_ml_dsa" })
  await boot([host], undefined, "en", {
    pqc: { kex: ["mlkem768x25519-sha256"], hostKey: ["ssh-mldsa44-ed25519"] },
  })
  cfg.processRun = (spec) => {
    if (isKeyCheck(spec)) return { ok: true, stdout: "sshm-key-ok\n", stderr: "" }
    if (spec.program === "/bin/sh" && String(spec.args[1] || "").includes("exec ssh-keygen -l -f")) {
      return { ok: true, stdout: "256 SHA256:PqIdentityFingerprintValue1234567890abcdef me@host (ML-DSA-44)\n", stderr: "" }
    }
    if (spec.program === "/bin/sh" && String(spec.args[1] || "").includes("exec ssh-keygen -F")) {
      return {
        ok: true,
        stdout:
          "# Host 203.0.113.21 found: line 4\n203.0.113.21 ssh-mldsa44-ed25519 SHA256:KnownPqHostKeyFingerprintValue1234567890\n",
        stderr: "",
      }
    }
    if (isLogRead(spec)) return { ok: true, stdout: "ssh-manager: connecting to example-host\n", stderr: "" }
    return { ok: false, stdout: "", stderr: "", error: "no" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  await flush()
  let tree = panel()
  assert.ok(hasText(tree, "Identity key"))
  assert.ok(hasText(tree, "PQ · ML-DSA-44 · SHA256:PqIdentityFingerprintValue1234567890abcdef"))
  assert.ok(hasText(tree, "Not recorded yet"))
  advance(1.2)
  await flush()
  tree = panel()
  assert.ok(hasText(tree, "PQ · ssh-mldsa44-ed25519 · SHA256:KnownPqHostKeyFingerprintValue1234567890"))
  const idCall = calls.process.find(
    (p) => p.program === "/bin/sh" && String(p.args[1] || "").includes("exec ssh-keygen -l -f"),
  )
  assert.ok(idCall)
  assert.equal(idCall.args[3], "~/.ssh/id_ml_dsa")
  const knownCall = calls.process.find(
    (p) => p.program === "/bin/sh" && String(p.args[1] || "").includes("exec ssh-keygen -F"),
  )
  assert.ok(knownCall)
  assert.deepEqual(knownCall.args.slice(2), ["sh", "203.0.113.21"])
})

test("vault: externally cleared store fails closed while a password vault is locked", async () => {
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  assert.ok(hasText(panel(), "Vault is locked"))
  externalStoreSet(null)
  await flush()
  assert.equal(storeData.get("hosts"), null, "external clear is not rewritten")
  const tree = panel()
  assert.ok(hasText(tree, "Vault unavailable"))
  assert.ok(!hasText(tree, "Vault is locked"))
  assert.ok(button(tree, "Reset vault"))
})

test("vault: a keychain read failure while connecting stops with a localized error", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.secretGate = Promise.reject(new Error("keychain denied"))
  await press(iconBtn(panel(), "connect-h1"))
  await flush()
  assert.equal(calls.terminal.length, 0)
  assert.equal(calls.toasts.at(-1).title, "Could not start SSH")
  assert.equal(calls.toasts.at(-1).description, "System Keychain is unavailable")
})

// ---- encrypted exports --------------------------------------------------------------------

test("settings: encrypted export prompts for a password and writes an encrypted envelope", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  let tree = await settingsTab("backup")
  const exportBtn = () => byKey(dialogTree("settings"), "button", "settings-export-encrypted")
  assert.ok(exportBtn())
  assert.ok(button(tree, "Export Encrypted"))

  // Cancelling the first prompt does nothing and stays silent.
  cfg.promptAnswer = ""
  await press(exportBtn())
  assert.equal(calls.saves.length, 0)
  assert.equal(calls.toasts.length, 0)
  assert.equal(calls.prompts.at(-1).title, "Export password")
  assert.equal(calls.prompts.at(-1).secret, true)

  // A short password is rejected before asking for the repeat.
  const promptsBefore = calls.prompts.length
  cfg.promptAnswers = ["short"]
  await press(exportBtn())
  assert.equal(calls.prompts.length, promptsBefore + 1)
  assert.equal(calls.saves.length, 0)
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Export password must be at least 8 characters")

  // Mismatched repeat is rejected and nothing is written.
  cfg.promptAnswers = ["test-pass", "vault-pass-1"]
  await press(exportBtn())
  assert.equal(calls.prompts.at(-1).title, "Repeat export password")
  assert.equal(calls.prompts.at(-1).secret, true)
  assert.equal(calls.toasts.at(-1).title, "Passwords do not match")
  assert.equal(calls.saves.length, 0)

  // Cancelling the repeat is silent.
  const toastCount = calls.toasts.length
  cfg.promptAnswers = ["test-pass", ""]
  await press(exportBtn())
  assert.equal(calls.saves.length, 0)
  assert.equal(calls.toasts.length, toastCount)

  // Success writes an encrypted envelope that hides all host data.
  cfg.promptAnswers = ["test-pass", "test-pass"]
  await press(exportBtn())
  assert.equal(calls.saves.length, 1)
  assert.equal(calls.saves[0].name, "ssh-hosts-2026-12-18.encrypted.json")
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Encrypted hosts exported")
  assert.equal(calls.toasts.length, toastCount + 1)
  const text = calls.saves[0].content
  assert.ok(!text.includes("example-host"))
  assert.ok(!text.includes("203.0.113.21"))
  assert.ok(!text.includes("deploy"))
  assert.ok(!text.includes("S3cret!"))
  const envelope = JSON.parse(text)
  assert.equal(envelope.format, "sshm-export")
  assert.equal(envelope.version, 3)
  assert.equal(envelope.encrypted, true)
  assert.equal(envelope.kdf, "pbkdf2-sha256")
  assert.equal(envelope.cipher, "aes-256-gcm")
  assert.equal(envelope.iterations, 600000)
  assert.equal(envelope.secretsIncluded, false, "saved passwords are not included unless opted in")
  assert.equal(Buffer.from(envelope.salt, "base64").length, 16)
  assert.equal(Buffer.from(envelope.iv, "base64").length, 12)
  assert.equal(Buffer.from(envelope.tag, "base64").length, 16)
  const payload = JSON.parse(openEncryptedExport(envelope, "test-pass"))
  assert.equal(payload.version, 1)
  assert.equal(payload.exportedAt, "2026-12-18T08:59:43.000Z")
  assert.deepEqual(payload.hosts, (await readVault()).hosts)
  assert.equal("secrets" in payload, false, "an ordinary encrypted export has no secret map")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!", "the saved password stays only in Keychain")
  assert.equal(props(exportBtn()).loading, false)
  assert.equal(calls.terminal.length, 0)

  // Cancelling the native save dialog stays silent.
  const beforeCancel = calls.toasts.length
  cfg.saveResult = false
  cfg.promptAnswers = ["test-pass", "test-pass"]
  await press(exportBtn())
  assert.equal(calls.toasts.length, beforeCancel)
  assert.equal(calls.saves.length, 2)
})

test("settings: import auto-detects encrypted exports while plain exports stay prompt-free", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const importBtn = () => byKey(dialogTree("settings"), "button", "settings-import")
  const encrypted = sealHostsExport(
    {
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [
        { id: "h1", name: "Updated", host: "10.0.0.9", port: 2200, username: "u", keyPath: "", hasPassword: true },
        {
          id: "enc1",
          name: "Encrypted",
          host: "198.51.100.10",
          port: 22,
          username: "e",
          auth: "password",
          keyPath: "",
          hasSecret: true,
          icon: "cloud",
          color: "#22d3ee",
          group: "Work",
        },
      ],
    },
    "test-pass",
    10000,
    { version: 2 },
  )
  const fileText = JSON.stringify(encrypted)
  cfg.picked = ["/tmp/hosts.encrypted.json"]
  cfg.readFile = async () => ({ text: fileText })

  // Cancelling the password prompt imports nothing and stays silent.
  cfg.promptAnswer = ""
  await press(importBtn())
  assert.equal(calls.prompts.at(-1).title, "Export password")
  assert.equal(calls.prompts.at(-1).secret, true)
  assert.equal((await readVault()).hosts.length, 1)
  assert.equal(calls.toasts.length, 0)

  // Wrong password fails closed with a localized error.
  cfg.promptAnswer = "vault-pass-2"
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "Wrong export password or corrupted encrypted export")
  assert.equal((await readVault()).hosts.length, 1)
  assert.equal(calls.secrets.has("host-enc1"), false)

  // Correct password imports both records with the same safety rules as plain imports.
  cfg.promptAnswer = "test-pass"
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Hosts imported")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts")
  let hosts = (await readVault()).hosts
  assert.equal(hosts.length, 3)
  assert.equal(hosts[0].id, "h1")
  assert.equal(hosts[0].host, "203.0.113.21")
  const collided = hosts.find((h) => h.name === "Updated")
  assert.ok(collided && collided.id !== "h1", "colliding id gets a fresh local id")
  const imported = hosts.find((h) => h.id === "enc1")
  assert.ok(imported)
  assert.equal(imported.hasSecret, false, "exports carry no secrets and import never claims one")
  assert.equal(calls.secrets.has("host-enc1"), false)

  // Plain exports still import without any password prompt.
  const promptsBefore = calls.prompts.length
  cfg.readFile = async () => ({
    text: JSON.stringify({
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [{ id: "plain1", name: "Plain", host: "198.51.100.11" }],
    }),
  })
  await press(importBtn())
  assert.equal(calls.prompts.length, promptsBefore, "plain imports never ask for a password")
  assert.ok((await readVault()).hosts.some((h) => h.id === "plain1"))

  // Unsupported encrypted shapes and excessive KDF work are rejected before prompting or
  // decrypting, and leave hosts untouched.
  const promptsBeforeUnsupported = calls.prompts.length
  cfg.readFile = async () => ({
    text: JSON.stringify({ format: "sshm-export", version: 1, encrypted: true }),
  })
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "Unsupported encrypted export format")
  assert.equal(calls.prompts.length, promptsBeforeUnsupported, "unsupported headers never ask for a password")

  const heavy = sealHostsExport({ version: 1, hosts: [] }, "test-pass", 10000)
  heavy.iterations = 5000001
  cfg.readFile = async () => ({ text: JSON.stringify(heavy) })
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "Unsupported encrypted export format")
  assert.equal(calls.prompts.length, promptsBeforeUnsupported)
  assert.equal((await readVault()).hosts.length, 4, "rejected imports leave hosts untouched")
})

test("settings: saved passwords are a per-export opt-in with a risk confirmation", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const includeSwitch = () => byKey(dialogTree("settings"), "switch", "settings-include-secrets")
  assert.equal(props(includeSwitch()).checked, false)

  // Enable the option: the row description becomes an explicit risk warning.
  await toggle(dialogTree("settings"), "settings-include-secrets", true)
  let tree = dialogTree("settings")
  assert.equal(props(includeSwitch()).checked, true)
  assert.ok(hasText(tree, catalogs.en["settings.includeSecretsDescOn"]))
  assert.ok(!hasText(tree, catalogs.en["settings.includeSecretsDescOff"]))

  // Plaintext export keeps ignoring saved passwords even while the opt-in is armed.
  await press(button(dialogTree("settings"), "Export Hosts"))
  assert.equal(calls.saves.length, 1)
  const plain = JSON.parse(calls.saves[0].content)
  assert.equal("secrets" in plain, false)
  assert.ok(!calls.saves[0].content.includes("S3cret!"), "plaintext exports never contain saved passwords")

  // Encrypted export asks for explicit confirmation before the password prompts.
  const promptsBefore = calls.prompts.length
  cfg.confirmAnswer = false
  await press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
  assert.equal(calls.confirms.length, 1)
  const confirm = calls.confirms.at(-1)
  assert.equal(confirm.title, catalogs.en["settings.includeSecretsConfirmTitle"])
  assert.equal(confirm.body, catalogs.en["settings.includeSecretsConfirmBody"])
  assert.equal(confirm.confirmLabel, catalogs.en["settings.includeSecretsConfirmAction"])
  assert.equal(confirm.cancelLabel, "Cancel")
  assert.equal(confirm.destructive, true)
  assert.equal(calls.prompts.length, promptsBefore, "cancelling the risk warning skips password prompts")
  assert.equal(calls.saves.length, 1)
  assert.equal(props(includeSwitch()).checked, true, "cancelling keeps the option armed until changed")

  // Confirming the warning but cancelling the password prompt writes nothing.
  cfg.confirmAnswer = true
  cfg.promptAnswer = ""
  await press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
  assert.equal(calls.prompts.at(-1).title, "Export password")
  assert.equal(calls.saves.length, 1)
  assert.equal(props(includeSwitch()).checked, true)

  // A completed export writes v3 with the authenticated secrets-included flag and the map.
  cfg.promptAnswers = ["test-pass", "test-pass"]
  await press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
  assert.equal(calls.saves.length, 2)
  const text = calls.saves[1].content
  assert.ok(!text.includes("example-host"))
  assert.ok(!text.includes("S3cret!"), "saved passwords are encrypted, not readable in the envelope")
  const envelope = JSON.parse(text)
  assert.equal(envelope.format, "sshm-export")
  assert.equal(envelope.version, 3)
  assert.equal(envelope.secretsIncluded, true)
  assert.equal(envelope.iterations, 600000)
  const payload = JSON.parse(openEncryptedExport(envelope, "test-pass"))
  assert.deepEqual(payload.secrets, { h1: "S3cret!" })
  assert.equal(payload.hosts[0].hasSecret, true)
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, catalogs.en["settings.exportedEncryptedWithSecrets"])

  // The sensitive option resets itself after a successful export, so the next encrypted backup
  // is back to hosts-only and does not ask for the password warning again.
  assert.equal(props(includeSwitch()).checked, false)
  assert.ok(hasText(dialogTree("settings"), catalogs.en["settings.includeSecretsDescOff"]))
  const confirmsBefore = calls.confirms.length
  cfg.promptAnswers = ["test-pass", "test-pass"]
  await press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
  assert.equal(calls.confirms.length, confirmsBefore, "no risk confirmation when passwords are excluded")
  const nextEnvelope = JSON.parse(calls.saves[2].content)
  assert.equal(nextEnvelope.version, 3)
  assert.equal(nextEnvelope.secretsIncluded, false)
  const nextPayload = JSON.parse(openEncryptedExport(nextEnvelope, "test-pass"))
  assert.equal("secrets" in nextPayload, false)
  assert.equal(calls.secrets.get("host-h1"), "S3cret!", "exporting never removes the stored secret")
})

test("settings: full encrypted backup restores hosts and saved passwords after Delete All", async () => {
  const HOST_K = {
    id: "k1",
    name: "key-host",
    host: "198.51.100.24",
    port: 2222,
    username: "ops",
    auth: "key",
    keyPath: "/Users/me/.ssh/id_ed25519",
    hasSecret: true,
    icon: "ubuntu",
    group: "Work",
    lastConnectedAt: "2026-01-02T03:04:05.000Z",
  }
  await boot([HOST_A, HOST_K], { "host-h1": "S3cret!", "host-k1": "key-pass-1" })
  const before = (await readVault()).hosts
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  await toggle(dialogTree("settings"), "settings-include-secrets", true)
  cfg.confirmAnswer = true
  cfg.promptAnswers = ["test-pass", "test-pass"]
  await press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
  assert.equal(calls.saves.length, 1)
  const backupText = calls.saves[0].content
  const backupEnvelope = JSON.parse(backupText)
  assert.equal(backupEnvelope.version, 3)
  assert.equal(backupEnvelope.secretsIncluded, true)
  const backupPayload = JSON.parse(openEncryptedExport(backupEnvelope, "test-pass"))
  assert.deepEqual(backupPayload.secrets, { h1: "S3cret!", k1: "key-pass-1" })
  assert.deepEqual(backupPayload.hosts, before)

  // Wipe everything through the Danger Zone.
  await settingsTab("danger")
  cfg.confirmAnswer = true
  await press(byKey(dialogTree("settings"), "button", "settings-clear"))
  assert.deepEqual((await readVault()).hosts, [])
  assert.equal(calls.secrets.has("host-h1"), false)
  assert.equal(calls.secrets.has("host-k1"), false)

  // Import the full backup into the now-empty vault.
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/ssh-hosts-full.encrypted.json"]
  cfg.readFile = async () => ({ text: backupText })
  cfg.promptAnswer = "test-pass"
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Hosts imported")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts and 2 saved passwords")

  const restored = (await readVault()).hosts
  assert.deepEqual(restored, before, "host metadata, key path, icon, color, group and timestamp all return")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.equal(calls.secrets.get("host-k1"), "key-pass-1")
  assert.equal(restored.find((h) => h.id === "h1").hasSecret, true)
  assert.equal(restored.find((h) => h.id === "k1").hasSecret, true)
  assert.deepEqual(
    rowNames(panel()).sort(),
    ["example-host", "key-host"],
    "restored hosts are visible again in the panel",
  )
})

test("settings: v3 import restores Keychain secrets and rolls back on failure", async () => {
  await boot([HOST_A], { "host-h1": "old-secret" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const payload = {
    version: 1,
    exportedAt: "2026-01-01T00:00:00.000Z",
    hosts: [
      Object.assign({}, HOST_A, { name: "Updated" }),
      {
        id: "c2",
        name: "New",
        host: "198.51.100.30",
        port: 22,
        username: "u",
        auth: "password",
        keyPath: "",
        hasSecret: true,
        icon: "host",
        group: "Personal",
      },
    ],
    secrets: { h1: "new-secret", c2: "pw2" },
  }
  const encryptedText = JSON.stringify(sealHostsExport(payload, "test-pass", 10000, { secretsIncluded: true }))
  cfg.picked = ["/tmp/ssh-hosts-full.encrypted.json"]
  cfg.readFile = async () => ({ text: encryptedText })
  cfg.promptAnswer = "test-pass"
  const beforeStore = JSON.stringify(storeData.get("hosts"))
  const importBtn = () => byKey(dialogTree("settings"), "button", "settings-import")

  // 1. A failed vault write restores both passwords and leaves hosts untouched.
  cfg.storeSetError = true
  await press(importBtn())
  cfg.storeSetError = false
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "Could not save changes to the vault")
  assert.equal(JSON.stringify(storeData.get("hosts")), beforeStore)
  assert.equal(calls.secrets.get("host-h1"), "old-secret", "overwritten password rolled back")
  assert.equal(calls.secrets.has("host-c2"), false, "new password rolled back")
  assert.equal((await readVault()).hosts.length, 1)

  // 2. A keychain write failing midway rolls back the earlier password write.
  cfg.secretSetFailKey = "host-c2"
  await press(importBtn())
  cfg.secretSetFailKey = null
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "System Keychain is unavailable")
  assert.equal(JSON.stringify(storeData.get("hosts")), beforeStore)
  assert.equal(calls.secrets.get("host-h1"), "old-secret")
  assert.equal(calls.secrets.has("host-c2"), false)
  assert.equal((await readVault()).hosts.length, 1)

  // 3. With failures cleared the same import commits hosts and both secrets.
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).title, "Hosts imported")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts and 2 saved passwords")
  const hosts = (await readVault()).hosts
  assert.equal(hosts.length, 2)
  assert.equal(hosts.find((h) => h.id === "h1").name, "Updated")
  assert.equal(hosts.find((h) => h.id === "h1").hasSecret, true)
  assert.equal(hosts.find((h) => h.id === "c2").hasSecret, true)
  assert.equal(calls.secrets.get("host-h1"), "new-secret", "an included password replaces the local one for the same target")
  assert.equal(calls.secrets.get("host-c2"), "pw2")
})

test("settings: v3 import into a master-password vault commits atomically and rolls back", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault(
    { hosts: [HOST_A], secrets: { h1: "old-secret" }, settings: { kex: "prefer", hostKey: "auto" } },
    "vault-pass-1",
    100000,
    dek,
  )
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const payload = {
    version: 1,
    exportedAt: "2026-01-01T00:00:00.000Z",
    hosts: [
      Object.assign({}, HOST_A, { name: "Updated" }),
      {
        id: "c2",
        name: "New",
        host: "198.51.100.31",
        port: 22,
        username: "u",
        auth: "password",
        keyPath: "",
        hasSecret: true,
        icon: "host",
        group: "Personal",
      },
    ],
    secrets: { h1: "new-secret", c2: "pw2" },
  }
  const encryptedText = JSON.stringify(sealHostsExport(payload, "test-pass", 10000, { secretsIncluded: true }))
  cfg.picked = ["/tmp/ssh-hosts-full.encrypted.json"]
  cfg.readFile = async () => ({ text: encryptedText })
  cfg.promptAnswer = "test-pass"
  const beforeStore = JSON.stringify(storeData.get("hosts"))

  // The vault write fails: neither hosts nor secrets change in the store or in memory.
  cfg.storeSetError = true
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  cfg.storeSetError = false
  assert.equal(calls.toasts.at(-1).title, "Import failed")
  assert.equal(calls.toasts.at(-1).description, "Could not save changes to the vault")
  assert.equal(JSON.stringify(storeData.get("hosts")), beforeStore)
  assert.deepEqual(readVault("vault-pass-1").secrets, { h1: "old-secret" })
  assert.deepEqual(rowNames(panel()), ["example-host"])

  // Retrying succeeds in one encrypted write; no host password appears in the system Keychain.
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).description, "Imported 2 hosts and 2 saved passwords")
  const content = readVault("vault-pass-1")
  assert.equal(content.hosts.length, 2)
  assert.deepEqual(content.secrets, { h1: "new-secret", c2: "pw2" })
  assert.equal(content.hosts.find((h) => h.id === "c2").hasSecret, true)
  assert.deepEqual(
    [...calls.secrets.keys()].filter((key) => key.startsWith("host-")),
    [],
    "host passwords stay inside the password-mode vault",
  )
  assert.deepEqual(rowNames(panel()).sort(), ["New", "Updated"])
})

test("settings: plaintext and legacy exports can never import saved passwords or trust flags", async () => {
  // Plaintext JSON with an injected secrets map and hasSecret flags: ignored, no prompt.
  await boot()
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/plain.json"]
  cfg.readFile = async () => ({
    text: JSON.stringify({
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [{ id: "p1", name: "Plain", host: "198.51.100.40", auth: "password", hasSecret: true }],
      secrets: { p1: "evil" },
    }),
  })
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.prompts.length, 0)
  assert.equal(calls.toasts.at(-1).description, "Imported 1 hosts")
  let host = (await readVault()).hosts.find((h) => h.id === "p1")
  assert.ok(host)
  assert.equal(host.hasSecret, false)
  assert.equal(calls.secrets.has("host-p1"), false)

  // Legacy v2 encrypted export carrying an extra secrets map: decrypted, but the map is ignored.
  await boot()
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/v2.encrypted.json"]
  const legacy = sealHostsExport(
    {
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [{ id: "v2h", name: "Legacy", host: "198.51.100.41", auth: "password", hasSecret: true }],
      secrets: { v2h: "evil" },
    },
    "test-pass",
    10000,
    { version: 2 },
  )
  cfg.readFile = async () => ({ text: JSON.stringify(legacy) })
  cfg.promptAnswer = "test-pass"
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).description, "Imported 1 hosts")
  host = (await readVault()).hosts.find((h) => h.id === "v2h")
  assert.ok(host)
  assert.equal(host.hasSecret, false)
  assert.equal(calls.secrets.has("host-v2h"), false)

  // v3 with secretsIncluded:false also ignores a secrets map, even if validly encrypted.
  await boot()
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/v3-no-secrets.encrypted.json"]
  const noSecrets = sealHostsExport(
    {
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [{ id: "n1", name: "NoSecrets", host: "198.51.100.42", auth: "password", hasSecret: true }],
      secrets: { n1: "evil" },
    },
    "test-pass",
    10000,
    { secretsIncluded: false },
  )
  cfg.readFile = async () => ({ text: JSON.stringify(noSecrets) })
  cfg.promptAnswer = "test-pass"
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).description, "Imported 1 hosts")
  host = (await readVault()).hosts.find((h) => h.id === "n1")
  assert.ok(host)
  assert.equal(host.hasSecret, false)
  assert.equal(calls.secrets.has("host-n1"), false)

  // v3 with secretsIncluded:true applies only matching secrets to eligible hosts, and a
  // duplicate id inside one file cannot duplicate the saved secret onto a second record.
  await boot()
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/v3-strict.encrypted.json"]
  const strict = sealHostsExport(
    {
      version: 1,
      exportedAt: "2026-01-01T00:00:00.000Z",
      hosts: [
        { id: "a1", name: "Agent", host: "198.51.100.43", auth: "agent", hasSecret: true },
        { id: "dup", name: "DupOne", host: "198.51.100.44", auth: "password", hasSecret: true },
        { id: "dup", name: "DupTwo", host: "198.51.100.45", auth: "password", hasSecret: true },
        { id: "m1", name: "Mapped", host: "198.51.100.46", auth: "password", hasSecret: false },
        { id: "other", name: "NoMap", host: "198.51.100.47", auth: "password", hasSecret: true },
      ],
      secrets: { a1: "agent-secret", dup: "dup-secret", m1: "mapped-secret", stray: "not-a-host" },
    },
    "test-pass",
    10000,
    { secretsIncluded: true },
  )
  cfg.readFile = async () => ({ text: JSON.stringify(strict) })
  cfg.promptAnswer = "test-pass"
  await press(byKey(dialogTree("settings"), "button", "settings-import"))
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).description, "Imported 5 hosts and 2 saved passwords")
  const strictHosts = (await readVault()).hosts
  const agentHost = strictHosts.find((h) => h.id === "a1")
  assert.equal(agentHost.hasSecret, false, "agent hosts never claim a secret")
  assert.equal(calls.secrets.has("host-a1"), false)
  const dupOne = strictHosts.find((h) => h.name === "DupOne")
  const dupTwo = strictHosts.find((h) => h.name === "DupTwo")
  assert.equal(dupOne.id, "dup")
  assert.equal(dupOne.hasSecret, true)
  assert.notEqual(dupTwo.id, "dup", "the duplicate with another target gets a fresh id")
  assert.equal(dupTwo.hasSecret, false, "the same secret is not copied onto the duplicate target")
  assert.equal(calls.secrets.get("host-dup"), "dup-secret")
  assert.equal(calls.secrets.has("host-" + dupTwo.id), false)
  assert.equal(strictHosts.find((h) => h.id === "m1").hasSecret, true)
  assert.equal(calls.secrets.get("host-m1"), "mapped-secret")
  assert.equal(strictHosts.find((h) => h.id === "other").hasSecret, false)
  assert.equal(calls.secrets.has("host-other"), false)
  assert.equal(calls.secrets.has("host-stray"), false)
})

test("settings: malformed v3 saved-password data fails safely without touching hosts or Keychain", async () => {
  await boot([HOST_A], { "host-h1": "old-secret" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/v3-bad.encrypted.json"]
  cfg.promptAnswer = "test-pass"
  const importBtn = () => byKey(dialogTree("settings"), "button", "settings-import")
  const beforeStore = JSON.stringify(storeData.get("hosts"))
  const host = {
    id: "n1",
    name: "New",
    host: "198.51.100.50",
    port: 22,
    username: "u",
    auth: "password",
    keyPath: "",
    hasSecret: true,
    icon: "host",
    group: "Personal",
  }
  const badPayloads = [
    { version: 1, hosts: [host] },
    { version: 1, hosts: [host], secrets: [] },
    { version: 1, hosts: [host], secrets: "secret" },
    { version: 1, hosts: [host], secrets: { n1: "" } },
    { version: 1, hosts: [host], secrets: { n1: 42 } },
    { version: 1, hosts: [host], secrets: { n1: "a".repeat(2561) } },
  ]
  for (const payload of badPayloads) {
    cfg.readFile = async () => ({
      text: JSON.stringify(sealHostsExport(payload, "test-pass", 10000, { secretsIncluded: true })),
    })
    await press(importBtn())
    assert.equal(calls.toasts.at(-1).kind, "err")
    assert.equal(calls.toasts.at(-1).title, "Import failed")
    assert.equal(calls.toasts.at(-1).description, "The export contains an invalid saved password")
    assert.equal(JSON.stringify(storeData.get("hosts")), beforeStore)
    assert.equal(calls.secrets.get("host-h1"), "old-secret")
    assert.equal(calls.secrets.has("host-n1"), false)
    assert.equal((await readVault()).hosts.length, 1)
  }

  // The exact 2560-byte limit accepted by the OS secret store still imports.
  cfg.readFile = async () => ({
    text: JSON.stringify(
      sealHostsExport(
        { version: 1, hosts: [host], secrets: { n1: "a".repeat(2560) } },
        "test-pass",
        10000,
        { secretsIncluded: true },
      ),
    ),
  })
  await press(importBtn())
  assert.equal(calls.toasts.at(-1).kind, "ok")
  assert.equal(calls.toasts.at(-1).description, "Imported 1 hosts and 1 saved passwords")
  assert.equal(calls.secrets.get("host-n1").length, 2560)
})

// ---- remember on this device (master-password mode + keychain device key) -------------------

test("vault: a remembered device key auto-unlocks a password vault and stale keys are removed", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") })
  assert.deepEqual(storeData.get("hosts"), envelope, "auto-unlock does not rewrite the store envelope")
  assert.ok(rowNames(panel()).includes("example-host"), "vault unlocked without prompting")
  assert.equal(calls.prompts.length, 0)

  await press(iconBtn(panel(), "settings"))
  await flush()
  let tree = dialogTree("settings")
  assert.ok(hasText(tree, "Unlocked (master password)"))
  assert.ok(hasText(tree, DEVICE_ON_DESC))
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, true)

  // Secrets still come from the vault payload, not from the system keychain.
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:S3cret!\n"])
  assert.equal(calls.secrets.has("host-h1"), false)

  // A keychain device key that cannot decrypt the envelope falls back to locked and is removed.
  const otherDek = nodeCrypto.randomBytes(32)
  await boot(envelope, { "sshm-vault-device-dek": otherDek.toString("base64") })
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false, "stale device key is removed")
  assert.ok(hasText(panel(), "Vault is locked"))
  assert.deepEqual(storeData.get("hosts"), envelope)

  // A malformed device key is treated as stale too.
  await boot(envelope, { "sshm-vault-device-dek": "AAAA" })
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
  assert.ok(hasText(panel(), "Vault is locked"))

  // A keychain read failure at launch falls back to the password gate (never a data-loss error).
  const deniedGate = Promise.reject(new Error("denied"))
  deniedGate.catch(() => {})
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") }, "en", {
    secretGate: deniedGate,
  })
  assert.ok(hasText(panel(), "Vault is locked"), "keychain failure falls back to password unlock")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), true, "unreadable key is not deleted")
  cfg.secretGate = null
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault unlocked")
  await press(iconBtn(panel(), "settings"))
  await flush()
  tree = dialogTree("settings")
  assert.ok(
    hasText(tree, DEVICE_ON_DESC),
    "password unlock detects the matching device key",
  )
})

test("vault: remember, forget and Lock now add or remove the device key safely", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(envelope)
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
  await press(iconBtn(panel(), "settings"))
  await flush()
  let tree = dialogTree("settings")
  assert.ok(hasText(tree, DEVICE_OFF_DESC))
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, false)

  // Failure to write the device key leaves auto-unlock off and reports a localized error.
  cfg.secretSetFailKey = "sshm-vault-device-dek"
  await toggle(tree, "vault-remember-switch", true)
  await flush()
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not remember this device")
  assert.equal(calls.toasts.at(-1).description, "System Keychain is unavailable")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
  tree = dialogTree("settings")
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, false)
  cfg.secretSetFailKey = null

  // Remembering stores exactly the vault DEK and leaves the envelope untouched.
  const beforeRemember = JSON.parse(JSON.stringify(storeData.get("hosts")))
  await toggle(tree, "vault-remember-switch", true)
  await flush()
  assert.equal(calls.toasts.at(-1).title, "This device will unlock the vault automatically")
  assert.equal(calls.secrets.get("sshm-vault-device-dek"), dek.toString("base64"))
  assert.deepEqual(storeData.get("hosts"), beforeRemember)
  tree = dialogTree("settings")
  assert.ok(hasText(tree, DEVICE_ON_DESC))
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, true)

  // Forgetting removes the key immediately.
  await toggle(tree, "vault-remember-switch", false)
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Device key removed")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
  assert.deepEqual(storeData.get("hosts"), beforeRemember)
  assert.equal(props(byKey(dialogTree("settings"), "switch", "vault-remember-switch")).checked, false)

  // Remember again, then Lock now must remove the device key so the next launch stays locked.
  await toggle(dialogTree("settings"), "vault-remember-switch", true)
  await flush()
  assert.ok(calls.secrets.has("sshm-vault-device-dek"))
  await press(byKey(dialogTree("settings"), "button", "vault-lock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault locked")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false, "Lock now removes the device key")
  assert.ok(hasText(panel(), "Vault is locked"))
  assert.ok(!rowNames(panel()).includes("example-host"))

  // If the device key cannot be removed, Lock now fails closed and keeps the vault unlocked.
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  await press(iconBtn(panel(), "settings"))
  await flush()
  await toggle(dialogTree("settings"), "vault-remember-switch", true)
  await flush()
  assert.ok(calls.secrets.has("sshm-vault-device-dek"))
  cfg.secretDeleteError = true
  await press(byKey(dialogTree("settings"), "button", "vault-lock"))
  await flush()
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not remove the device key — vault stays unlocked")
  assert.equal(calls.toasts.at(-1).description, "System Keychain is unavailable")
  assert.ok(rowNames(panel()).includes("example-host"), "vault remains unlocked")
  assert.ok(calls.secrets.has("sshm-vault-device-dek"))
  cfg.secretDeleteError = false
  await press(byKey(dialogTree("settings"), "button", "vault-lock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault locked")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
})

test("vault: password change follows the remembered key, disable and reset remove it", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") })
  assert.ok(rowNames(panel()).includes("example-host"))
  await press(iconBtn(panel(), "settings"))
  await flush()

  // A successful password change rotates the remembered device key to the new DEK.
  cfg.promptAnswers = ["vault-pass-2", "vault-pass-2"]
  await press(byKey(dialogTree("settings"), "button", "vault-change"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Master password changed")
  const changed = storeData.get("hosts")
  assert.notEqual(changed.key.salt, envelope.key.salt)
  const newDek = unsealPasswordDek(changed, "vault-pass-2")
  assert.equal(calls.secrets.get("sshm-vault-device-dek"), newDek.toString("base64"))
  assert.equal(readVault("vault-pass-2").secrets.h1, "S3cret!")

  // A restart with the new envelope and device key auto-unlocks again.
  await boot(changed, { "sshm-vault-device-dek": newDek.toString("base64") })
  assert.ok(rowNames(panel()).includes("example-host"))
  assert.equal(calls.prompts.length, 0)
  await press(iconBtn(panel(), "settings"))
  await flush()
  assert.ok(hasText(dialogTree("settings"), DEVICE_ON_DESC))

  // If the device key cannot be updated during a password change, it is removed as stale.
  cfg.secretSetFailKey = "sshm-vault-device-dek"
  cfg.promptAnswers = ["vault-pass-1", "vault-pass-1"]
  await press(byKey(dialogTree("settings"), "button", "vault-change"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Master password changed")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false)
  let tree = dialogTree("settings")
  assert.ok(hasText(tree, DEVICE_OFF_DESC))
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, false)
  cfg.secretSetFailKey = null
  assert.equal(readVault("vault-pass-1").secrets.h1, "S3cret!")

  // The next launch is locked until the password is entered.
  const afterChange = storeData.get("hosts")
  await boot(afterChange)
  assert.ok(hasText(panel(), "Vault is locked"))
  cfg.promptAnswer = "vault-pass-1"
  await press(button(panel(), "Unlock"))
  await flush()
  await press(iconBtn(panel(), "settings"))
  await flush()
  await toggle(dialogTree("settings"), "vault-remember-switch", true)
  await flush()
  assert.ok(calls.secrets.has("sshm-vault-device-dek"))

  // Disabling the master password removes the device key and returns to Keychain mode.
  cfg.confirmAnswer = true
  await press(byKey(dialogTree("settings"), "button", "vault-disable"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Master password disabled")
  assert.equal(storeData.get("hosts").unlock, "keychain")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false, "disable removes the device key")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  tree = dialogTree("settings")
  assert.ok(hasText(tree, "Unlocked (Keychain key)"))
  assert.equal(byKey(tree, "switch", "vault-remember-switch"), undefined)

  // Reset from an error state also removes any leftover device key.
  const keychainEnvelope = storeData.get("hosts")
  await boot(keychainEnvelope, { "sshm-vault-device-dek": dek.toString("base64") })
  assert.ok(hasText(panel(), "Vault unavailable"))
  assert.ok(calls.secrets.has("sshm-vault-device-dek"))
  cfg.confirmAnswer = true
  await press(button(panel(), "Reset vault"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault reset")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false, "reset removes the device key")
  assert.equal(storeData.get("hosts").unlock, "keychain")
  assert.deepEqual(readVault().hosts, [])
})

test("vault: an external password change locks a remembered session and clears the stale device key on unlock", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const first = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(first, { "sshm-vault-device-dek": dek.toString("base64") })
  assert.ok(rowNames(panel()).includes("example-host"))

  const second = sealPasswordVault({ hosts: [], secrets: {} }, "vault-pass-2")
  externalStoreSet(second)
  await flush()
  assert.ok(hasText(panel(), "Vault is locked"), "an envelope the remembered key cannot open locks the vault")
  assert.equal(calls.secrets.get("sshm-vault-device-dek"), dek.toString("base64"))

  cfg.promptAnswer = "vault-pass-2"
  await press(button(panel(), "Unlock"))
  await flush()
  assert.equal(calls.toasts.at(-1).title, "Vault unlocked")
  assert.equal(calls.secrets.has("sshm-vault-device-dek"), false, "stale device key is removed on unlock")
  await press(iconBtn(panel(), "settings"))
  await flush()
  const tree = dialogTree("settings")
  assert.ok(hasText(tree, DEVICE_OFF_DESC))
  assert.equal(props(byKey(tree, "switch", "vault-remember-switch")).checked, false)
  assert.deepEqual(readVault("vault-pass-2").hosts, [])
})

test("vault: retry cannot downgrade an unlocked password vault after external plaintext or clear", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  const key = { "sshm-vault-device-dek": dek.toString("base64") }
  const external = [
    { id: "e1", name: "external", host: "198.51.100.8", port: 22, username: "u", auth: "agent", keyPath: "", hasSecret: false },
  ]

  await boot(envelope, key)
  assert.ok(rowNames(panel()).includes("example-host"))
  externalStoreSet(external)
  await flush()
  assert.ok(hasText(panel(), "Vault unavailable"), "plaintext replacement is refused")
  await press(button(panel(), "Retry"))
  await flush()
  assert.ok(hasText(panel(), "Vault unavailable"), "Retry stays in error instead of migrating plaintext")
  assert.deepEqual(storeData.get("hosts"), external, "external plaintext is never rewritten")

  await boot(envelope, key)
  externalStoreSet(null)
  await flush()
  assert.ok(hasText(panel(), "Vault unavailable"), "external clear fails closed while unlocked")
  await press(button(panel(), "Retry"))
  await flush()
  assert.equal(storeData.get("hosts"), null, "external clear is not rewritten as an empty keychain vault")
  assert.ok(hasText(panel(), "Vault unavailable"))
  assert.equal(calls.secrets.has("sshm-vault-dek"), false, "no keychain vault key is created by downgrade")
})

test("vault: reset fails closed when the new envelope cannot be written", async () => {
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  await boot(envelope)
  assert.ok(hasText(panel(), "Vault is locked"))
  await press(button(panel(), "Settings"))
  cfg.storeSetError = true
  await press(byKey(dialogTree("settings"), "button", "vault-reset"))
  await flush()
  cfg.storeSetError = false
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not reset the vault")
  assert.deepEqual(storeData.get("hosts"), envelope, "the old envelope is untouched when reset fails")
  assert.ok(hasText(panel(), "Vault is locked"))
})

test("vault: lock clears a revealed secret from an open host form", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") })
  await press(iconBtn(panel(), "edit-h1"))
  await press(iconBtn(dialogTree("host"), "secret-eye"))
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "S3cret!")
  await press(iconBtn(panel(), "vault-lock"))
  await flush()
  assert.ok(hasText(panel(), "Vault is locked"))
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "")
  assert.equal(props(fieldByKey(dialogTree("host"), "host-secret")).secure, true)
})

test("settings: Delete All restores deleted secrets when the host write fails", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("danger")
  cfg.storeSetError = true
  await press(button(dialogTree("settings"), "Delete All"))
  await flush()
  cfg.storeSetError = false
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not delete all hosts")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!", "deleted secret is restored on rollback")
  assert.equal((await readVault()).hosts.length, 1, "host record remains after failed clear")
})

test("vault: a pending secret reveal is discarded when an external password envelope locks the vault", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "edit-h1"))
  const gate = deferred()
  cfg.secretGates = { "host-h1": gate.promise }
  const pending = press(iconBtn(dialogTree("host"), "secret-eye"))
  await Promise.resolve()
  const locked = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1")
  externalStoreSet(locked)
  await flush()
  gate.resolve()
  await pending
  await flush()
  cfg.secretGates = null
  assert.ok(hasText(panel(), "Vault is locked"))
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "")
  assert.equal(props(fieldByKey(dialogTree("host"), "host-secret")).secure, true)
})

test("settings: Delete All reports incomplete secret restoration after a failed host write", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("danger")
  cfg.storeSetError = true
  cfg.secretSetError = true
  await press(button(dialogTree("settings"), "Delete All"))
  await flush()
  cfg.storeSetError = false
  cfg.secretSetError = false
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).title, "Could not delete all hosts")
  assert.equal(
    calls.toasts.at(-1).description,
    "Some saved passwords could not be restored after the failed delete. Check Keychain access and try again.",
  )
  assert.equal(calls.dialog, "settings", "settings stays open when rollback is incomplete")
})

test("host edit revokes an orphan keychain secret even when hasSecret is false", async () => {
  await boot([Object.assign({}, HOST_A, { hasSecret: false })], { "host-h1": "orphan" })
  await press(iconBtn(panel(), "edit-h1"))
  await press(button(dialogTree("host"), "SSH agent"))
  await press(button(dialogTree("host"), "Save host"))
  await flush()
  assert.equal(calls.secrets.has("host-h1"), false, "orphan secret is revoked when switching to agent")
  const saved = (await readVault()).hosts[0]
  assert.equal(saved.auth, "agent")
  assert.equal(saved.hasSecret, false)
})

test("host form auth switch clears the typed secret before saving another method", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "edit-h1"))
  setField(dialogTree("host"), "host-secret", "typed-for-password")
  await press(button(dialogTree("host"), "SSH agent"))
  await press(button(dialogTree("host"), "Password"))
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "", "old typed secret is not reused")
})

test("host removal aborts without deleting when the stored secret cannot be read", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const denied = Promise.reject(new Error("keychain denied"))
  denied.catch(() => {})
  cfg.secretGate = denied
  await press(iconBtn(panel(), "remove-h1"))
  cfg.secretGate = null
  await flush()
  assert.equal((await readVault()).hosts.length, 1, "host is kept when the secret snapshot fails")
  assert.equal(calls.secrets.get("host-h1"), "S3cret!")
  assert.equal(calls.toasts.at(-1).kind, "err")
})

test("readiness marker must be its own log line, not a substring of the host label", async () => {
  const markerHost = Object.assign({}, HOST_A, { name: D.SECRET_READY_MARKER })
  await boot([markerHost], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) =>
    isLogRead(spec)
      ? { ok: true, stdout: "ssh-manager: connecting to " + D.SECRET_READY_MARKER + "\n", stderr: "" }
      : { ok: false, stdout: "", stderr: "", error: "no" }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.deepEqual(calls.writes, [], "substring in the host label does not release the secret")
  cfg.processRun = (spec) =>
    isLogRead(spec)
      ? {
          ok: true,
          stdout: "ssh-manager: connecting to " + D.SECRET_READY_MARKER + "\n" + D.SECRET_READY_MARKER + "\n",
          stderr: "",
        }
      : { ok: false, stdout: "", stderr: "", error: "no" }
  advance(0.5)
  await flush()
  assert.deepEqual(calls.writes, ["SSHM-id-1:S3cret!\n"], "secret is released after the exact marker line")
})

test("host-key warning naming another host spec is not actionable", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  const spoof = CHANGED_KEY_LOG.replace(
    "Host key for 203.0.113.21 has changed",
    "Host key for attacker.example has changed",
  )
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: spoof, stderr: "" }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "256 SHA256:OldFingerprintValue 203.0.113.21 (ED25519)\n# Host 203.0.113.21 found: line 12\n" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key\n" }
    return { ok: true, stdout: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.equal(calls.confirms.length, 0)
  assert.ok(!calls.process.some((p) => p.program === "ssh-keygen"))
})

test("encrypted v3 import keeps the saved password of a re-keyed colliding host", async () => {
  await boot([HOST_A], { "host-h1": "old-secret" })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const payload = {
    version: 1,
    exportedAt: "2026-01-01T00:00:00.000Z",
    hosts: [
      {
        id: "h1",
        name: "Collision",
        host: "198.51.100.77",
        port: 22,
        username: "u",
        auth: "password",
        keyPath: "",
        hasSecret: true,
        icon: "host",
      },
    ],
    secrets: { h1: "collision-secret" },
  }
  const encryptedText = JSON.stringify(sealHostsExport(payload, "test-pass", 10000, { secretsIncluded: true }))
  cfg.picked = ["/tmp/collision.encrypted.json"]
  cfg.readFile = async () => ({ text: encryptedText })
  cfg.promptAnswer = "test-pass"
  await press(button(dialogTree("settings"), "Import Hosts"))
  const saved = (await readVault()).hosts
  const original = saved.find((h) => h.id === "h1")
  const imported = saved.find((h) => h.name === "Collision")
  assert.equal(original.host, HOST_A.host)
  assert.equal(calls.secrets.get("host-h1"), "old-secret")
  assert.ok(imported && imported.id !== "h1")
  assert.equal(imported.hasSecret, true)
  assert.equal(calls.secrets.get("host-" + imported.id), "collision-secret")
})

test("vault: external host removal closes its live session", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const first = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(first, { "sshm-vault-device-dek": dek.toString("base64") })
  await press(iconBtn(panel(), "connect-h1"))
  advance(1.2)
  await flush()
  assert.equal(calls.terminal[0].pty.closed, false)
  const second = sealPasswordVault({ hosts: [], secrets: {} }, "vault-pass-1", 100000, dek)
  externalStoreSet(second)
  await flush()
  assert.equal(calls.terminal[0].pty.closed, true, "session closes when external reload removes its host")
})

test("host form rejects secrets over the 2560-byte limit instead of dropping them", async () => {
  await boot()
  await press(button(panel(), "Add host"))
  const form = dialogTree("host")
  setField(form, "host-name", "TooLong")
  setField(form, "host-host", "198.51.100.88")
  setField(form, "host-user", "u")
  setField(form, "host-secret", "x".repeat(D.MAX_SECRET_BYTES + 1))
  await press(button(form, "Save host"))
  assert.equal(calls.dialog, "host", "form stays open on an oversized secret")
  assert.equal(props(fieldByKey(dialogTree("host"), "host-secret")).invalid, true)
  assert.ok(hasText(dialogTree("host"), "Saved passwords must be at most 2560 bytes"))
  assert.equal(storeData.get("hosts"), undefined, "rejected save does not create a vault write")
  assert.deepEqual(
    [...calls.secrets.keys()].filter((key) => key.startsWith("host-")),
    [],
  )
})

test("pending secret reveal is discarded when the auth method changes", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  await press(iconBtn(panel(), "edit-h1"))
  const gate = deferred()
  cfg.secretGates = { "host-h1": gate.promise }
  const pending = press(iconBtn(dialogTree("host"), "secret-eye"))
  await Promise.resolve()
  await press(button(dialogTree("host"), "SSH agent"))
  gate.resolve()
  await pending
  await flush()
  cfg.secretGates = null
  await press(button(dialogTree("host"), "Password"))
  assert.equal(editorOf(dialogTree("host"), "host-secret").Text(), "", "stale reveal is not restored")
})

test("in-flight connect aborts when the host secret is rotated during its keychain read", async () => {
  await boot([HOST_A], { "host-h1": "old-secret" })
  const gate = deferred()
  cfg.secretGate = gate.promise
  cfg.secretGateOnce = true
  const pending = press(iconBtn(panel(), "connect-h1"))
  await Promise.resolve()
  await press(iconBtn(panel(), "edit-h1"))
  setField(dialogTree("host"), "host-secret", "new-secret")
  await press(button(dialogTree("host"), "Save host"))
  await flush()
  gate.resolve()
  await pending
  await flush()
  cfg.secretGate = null
  cfg.secretGateOnce = false
  assert.equal(calls.terminal.length, 0, "stale secret snapshot must not connect")
  assert.equal(calls.secrets.get("host-h1"), "new-secret")
})

test("host-key replacement requires a local known_hosts entry for the saved spec", async () => {
  await boot([HOST_A], { "host-h1": "S3cret!" })
  cfg.processRun = (spec) => {
    if (isLogRead(spec)) return { ok: true, stdout: CHANGED_KEY_LOG, stderr: "" }
    if (spec.program === "/bin/sh" && spec.args[1] && spec.args[1].includes("ssh-keygen -lf")) {
      return { ok: true, stdout: "", stderr: "" }
    }
    if (spec.program === "ssh-keygen") return { ok: true, stdout: "Removed ED25519 key\n" }
    return { ok: true, stdout: "" }
  }
  await press(iconBtn(panel(), "connect-h1"))
  advance(0.8)
  await flush()
  assert.equal(calls.confirms.length, 0)
  assert.ok(!calls.process.some((p) => p.program === "ssh-keygen"))
})

test("settings: expanded sidebar Lock now is disabled while an encrypted export is in flight", async () => {
  const dek = nodeCrypto.randomBytes(32)
  const envelope = sealPasswordVault({ hosts: [HOST_A], secrets: { h1: "S3cret!" } }, "vault-pass-1", 100000, dek)
  await boot(envelope, { "sshm-vault-device-dek": dek.toString("base64") })
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  const gate = deferred()
  const originalWait = global.task.wait
  let gated = false
  global.task.wait = async () => {
    if (!gated) {
      gated = true
      await gate.promise
    }
    return 0
  }
  try {
    cfg.promptAnswers = ["test-pass", "test-pass"]
    const pending = press(byKey(dialogTree("settings"), "button", "settings-export-encrypted"))
    await flush()
    assert.equal(gated, true, "encrypted export reached the cooperative crypto scheduler")
    const lock = iconBtn(panel(), "vault-lock")
    assert.equal(props(lock).disabled, true, "expanded sidebar lock is disabled while export work is busy")
    await props(lock).onPress()
    assert.ok(!hasText(panel(), "Vault is locked"), "programmatic lock also refuses during export")
    gate.resolve()
    await pending
    assert.equal(calls.saves.length, 1)
    const saved = JSON.parse(calls.saves[0].content)
    assert.equal(saved.format, "sshm-export")
    assert.equal(saved.version, 3)
    assert.ok(!hasText(panel(), "Vault is locked"))
  } finally {
    global.task.wait = originalWait
  }
})

test("settings: bounded process read rejects oversized output before parsing", async () => {
  await boot([HOST_A])
  await press(iconBtn(panel(), "settings"))
  await settingsTab("backup")
  cfg.picked = ["/tmp/huge-process.json"]
  cfg.processRun = async (spec) => {
    if (spec.program === "/bin/sh" && spec.args[1] === 'wc -c < "$1"') {
      return { ok: true, stdout: "2\n", stderr: "" }
    }
    return { ok: true, stdout: "x".repeat(D.MAX_IMPORT_BYTES + 1), stderr: "" }
  }
  let readCalled = false
  cfg.readFile = async () => {
    readCalled = true
    return { text: "[]" }
  }
  await press(button(dialogTree("settings"), "Import Hosts"))
  assert.equal(readCalled, false)
  assert.ok(calls.process.some((p) => p.program === "/bin/sh" && String(p.args[1]).includes("head -c")))
  assert.equal(calls.toasts.at(-1).kind, "err")
  assert.equal(calls.toasts.at(-1).description, "File is too large")
})

test("vault: rotating a stored password prevents pollLog from sending the stale secret", async () => {
  await boot([HOST_A], { "host-h1": "OldSecret!" })
  await press(iconBtn(panel(), "connect-h1"))
  await flush()
  await press(iconBtn(panel(), "edit-h1"))
  const form = dialogTree("host")
  setField(form, "host-secret", "NewSecret!")
  await press(button(form, "Save host"))
  await flush()
  advance(1)
  await flush()
  assert.deepEqual(calls.writes, [], "stale secret is not typed into the PTY after rotation")
  assert.equal(calls.secrets.get("host-h1"), "NewSecret!")
})
