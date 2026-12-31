"use strict"

// Structure and localization checks for the modular layout.

const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { createI18n } = require("../gui/i18n")

const GUI = path.join(__dirname, "..", "gui")

test("window half is split into focused modules", () => {
  for (const file of [
    "init.js",
    "i18n.js",
    "hosts.js",
    "sessions.js",
    "transfer.js",
    "panel.js",
    "form.js",
    "settings.js",
    "definition.js",
    "crypto.js",
    "vault.js",
    "pqc.js",
    "export.js",
  ]) {
    assert.ok(fs.existsSync(path.join(GUI, file)), file + " exists")
  }
  const init = fs.readFileSync(path.join(GUI, "init.js"), "utf8")
  assert.ok(init.includes('require("./hosts")'))
  assert.ok(init.includes('require("./sessions")'))
  assert.ok(init.includes('require("./transfer")'))
  assert.ok(init.includes('require("./i18n")'))
  assert.ok(init.includes('require("./vault")'))
  assert.ok(init.includes('require("./pqc")'))
  const transfer = fs.readFileSync(path.join(GUI, "transfer.js"), "utf8")
  assert.ok(transfer.includes('require("./export")'))
})

test("locale catalogs are flat and have the same keys", () => {
  const read = (name) => JSON.parse(fs.readFileSync(path.join(GUI, "locales", name + ".json"), "utf8"))
  const en = read("en")
  const ru = read("ru")
  const enKeys = Object.keys(en).sort()
  const ruKeys = Object.keys(ru).sort()
  assert.deepEqual(ruKeys, enKeys)
  for (const [name, catalog] of [["en", en], ["ru", ru]]) {
    for (const [key, value] of Object.entries(catalog)) {
      assert.equal(typeof value, "string", name + ":" + key + " is a string")
    }
  }
})

test("createI18n delegates T and bumps on I18n.Changed", () => {
  let bumpCount = 0
  const cbs = []
  const changed = {
    Connect: (cb) => {
      cbs.push(cb)
      return () => {}
    },
  }
  const ctx = {
    GetService: (name) => {
      assert.equal(name, "I18n")
      return { T: (key, params) => key + ":" + JSON.stringify(params || {}), Changed: changed }
    },
  }
  const { T } = createI18n(ctx, () => {
    bumpCount += 1
  })
  assert.equal(T("title"), "title:{}")
  assert.equal(T("count", { count: 2 }), "count:{\"count\":2}")
  assert.equal(cbs.length, 1)
  cbs[0]({ id: "ru" })
  assert.equal(bumpCount, 1)
})

test("createI18n tolerates a host without I18n.Changed", () => {
  const ctx = { GetService: () => ({ T: (key) => key }) }
  const { T } = createI18n(ctx, () => {
    throw new Error("must not fire")
  })
  assert.equal(T("title"), "title")
})
