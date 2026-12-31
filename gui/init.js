"use strict"

// SSH Manager for OpenCode Desktop 2.6.4+ (Psychoscript, plugin contract 1.22).
// Window entry point: gets the host services, builds shared state and wires the feature
// modules (`vault.js`, `pqc.js`, `hosts.js`, `sessions.js`, `transfer.js`) into the panel and
// dialogs.
//
// Saved hosts always live in an encrypted store envelope managed by `vault.js`. In the default
// keychain mode passwords and key passphrases stay in the OS keychain (Secrets); in the opt-in
// master-password mode they are moved inside the encrypted vault payload. Secrets reach ssh
// through a one-shot SSH_ASKPASS helper, never through the command line or a log file.

const plugin = require("@opencode/plugin")
const Panel = require("./panel")
const Form = require("./form")
const Settings = require("./settings")
const { createI18n } = require("./i18n")
const { createHosts } = require("./hosts")
const { createSessions } = require("./sessions")
const { createTransfer } = require("./transfer")
const { createVault } = require("./vault")
const { createPqc } = require("./pqc")

module.exports = plugin.defineWindow((ctx) => {
  // ---- services and signals ------------------------------------------------------------------

  const services = {
    I18n: ctx.GetService("I18n"),
    Store: ctx.GetService("Store"),
    Terminal: ctx.GetService("Terminal"),
    Dialog: ctx.GetService("Dialog"),
    Toast: ctx.GetService("Toast"),
    System: ctx.GetService("System"),
    Secrets: ctx.GetService("Secrets"),
    Workspace: ctx.GetService("Workspace"),
    Process: ctx.GetService("Process"),
    Sessions: ctx.GetService("Sessions"),
    Layout: ctx.GetService("Layout"),
  }

  const changed = ctx.CreateSignal()
  const bump = () => changed.Fire()
  const { T } = createI18n(ctx, bump)

  // ---- shared state --------------------------------------------------------------------------

  const state = {
    collapsed: false,
    sessions: [],
    activeId: null,
    connectingId: null,
    epoch: 0,
  }

  const form = {
    id: null,
    auth: "password",
    origAuth: "password",
    hasSecret: false,
    showSecret: false,
    touched: false,
    busy: false,
    icon: "host",
    color: "",
    generation: 0,
  }

  const settings = {
    tab: "vault",
    exportBusy: false,
    exportEncryptedBusy: false,
    includeSecrets: false,
    importBusy: false,
    termialBusy: false,
    clearBusy: false,
  }

  const searchEd = ctx.CreateEditor("")
  const nameEd = ctx.CreateEditor("")
  const hostEd = ctx.CreateEditor("")
  const portEd = ctx.CreateEditor("22")
  const userEd = ctx.CreateEditor("")
  const keyEd = ctx.CreateEditor("")
  const secretEd = ctx.CreateEditor("")
  const groupEd = ctx.CreateEditor("")

  const editors = { searchEd, nameEd, hostEd, portEd, userEd, keyEd, secretEd, groupEd }

  // The `env` object is shared with the view modules and also carries the actions between
  // feature modules (`findSession` / `closeSession` for host removal, `hosts` / `writeHosts`
  // for sessions and imports).
  const env = { T, directory: "", sessionId: "", state, form, settings, editors }

  const app = { env, services, state, form, settings, editors, bump }
  const vault = createVault(app)
  const pqc = createPqc(app)
  app.vault = vault
  app.pqc = pqc
  const hosts = createHosts(app)
  const sessions = createSessions(app)
  sessions.cleanupStaleLogs()
  const transfer = createTransfer(app)

  Object.assign(env, {
    vault,
    pqc,
    vaultMode: () => vault.state.mode,
    vaultLock: vault.lock,
    vaultUnlock: vault.unlock,
    vaultRetry: vault.retry,
    vaultReset: vault.reset,
    vaultEnablePassword: vault.enablePassword,
    vaultDisablePassword: vault.disablePassword,
    vaultChangePassword: vault.changePassword,
    vaultRememberDevice: vault.rememberDevice,
    vaultForgetDevice: vault.forgetDevice,
    setPqcPolicy: pqc.setPolicy,

    hosts: hosts.allHosts,
    writeHosts: hosts.writeHosts,
    addHost: hosts.addHost,
    editHost: hosts.editHost,
    removeHost: hosts.removeHost,
    setIcon: hosts.setIcon,
    setColor: hosts.setColor,
    setGroupText: hosts.setGroupText,
    setAuth: hosts.setAuth,
    toggleSecret: hosts.toggleSecret,
    copySecret: hosts.copySecret,
    browseKey: hosts.browseKey,
    save: hosts.saveForm,
    close: hosts.closeForm,
    formErrors: hosts.formErrors,

    findSession: sessions.findSession,
    closeSession: sessions.closeSession,
    resetSessions: sessions.resetSessions,
    connect: sessions.connect,
    reconnect: sessions.reconnect,
    disconnect: sessions.disconnect,
    focusTerminal: sessions.focusTerminal,
    selectHost: sessions.selectHost,
    toggleCollapsed: sessions.toggleCollapsed,
    openLocalTerminal: sessions.openLocalTerminal,
    copyText: sessions.copyText,
    copySshCommand: sessions.copySshCommand,
    copyLog: sessions.copyLog,
    sessionLog: sessions.sessionLog,
    refreshLog: sessions.refreshLog,
    replaceHostKey: sessions.replaceHostKey,

    // Opening Settings refreshes local OpenSSH post-quantum capability detection.
    openSettings: () => {
      pqc.ensureDetected()
      transfer.openSettings()
    },
    closeSettings: transfer.closeSettings,
    setSettingsTab: (tab) => {
      if (typeof tab !== "string" || settings.tab === tab) return
      settings.tab = tab
      bump()
    },
    exportHosts: transfer.exportHosts,
    exportEncryptedHosts: transfer.exportEncryptedHosts,
    setExportIncludeSecrets: (value) => {
      const next = value === true
      if (settings.includeSecrets === next) return
      settings.includeSecrets = next
      bump()
    },
    importHosts: transfer.importHosts,
    importTermial: transfer.importTermial,
    clearAll: transfer.clearAll,
  })

  // ---- panel ---------------------------------------------------------------------------------

  // Terminals belong to the routed session they were opened in; close them all when the
  // session under the panel changes.
  let lastSessionId = null
  let hasLastSession = false

  function trackSession(sessionId) {
    if (!hasLastSession) {
      hasLastSession = true
      lastSessionId = sessionId
      return
    }
    if (sessionId === lastSessionId) return
    lastSessionId = sessionId
    env.resetSessions()
  }

  function panelVersion(props) {
    const p = props || {}
    return [
      changed.Version(),
      searchEd.Version(),
      state.collapsed ? "c" : "e",
      state.activeId || "",
      state.connectingId || "",
      state.sessions
        .map(
          (session) =>
            session.hostId +
            ":" +
            session.status +
            ":" +
            (session.pty && session.pty.Id ? session.pty.Id : "") +
            ":" +
            (session.pqWarning ? "w" : "-") +
            ":" +
            (session.knownHostKey ? "k" : "-") +
            ":" +
            (session.identityKey ? "i" : "-"),
        )
        .join(","),
      vault.state.status,
      vault.state.mode,
      vault.state.busy ? "b" : "-",
      vault.state.operation,
      vault.state.errorKey,
      vault.epoch(),
      pqc.state.ready ? "pqr" : "pq-",
      vault.state.status === "unlocked" ? vault.getSettings().kex + "/" + vault.getSettings().hostKey : "",
      Math.round(Number(p.width) || 0),
      Math.round(Number(p.height) || 0),
      String(p.sessionId),
    ].join("|")
  }

  ctx.AddPanel({
    id: "hosts",
    title: T("title"),
    description: T("panel.description"),
    // Reactive tab title: the host calls it again when the interface language changes.
    tabTitle: () => T("title"),
    icon: "ssh-host",
    wide: true,
    render: (view, props) => {
      const p = props || {}
      env.directory = p.directory || ""
      env.sessionId = p.sessionId || ""
      trackSession(p.sessionId)

      return view.Memo("ssh-manager", panelVersion(p), () => Panel.render(env, p, view))
    },
  })

  // ---- host dialog ---------------------------------------------------------------------------

  function formVersion() {
    return [
      changed.Version(),
      nameEd.Version(),
      hostEd.Version(),
      portEd.Version(),
      userEd.Version(),
      keyEd.Version(),
      secretEd.Version(),
      groupEd.Version(),
      form.auth,
      form.origAuth,
      form.icon,
      form.color,
      form.showSecret ? "show" : "hide",
      form.busy ? "busy" : "idle",
      form.touched ? "touched" : "clean",
      form.hasSecret ? "has" : "none",
      form.id || "",
    ].join("|")
  }

  ctx.AddDialog({
    id: "host",
    size: "x-large",
    render: (view) => view.Memo("ssh-host-form", formVersion(), () => Form.render(env, view)),
  })

  // ---- settings dialog -----------------------------------------------------------------------

  function settingsVersion() {
    return [
      changed.Version(),
      settings.tab || "vault",
      settings.exportBusy ? "e" : "-",
      settings.exportEncryptedBusy ? "x" : "-",
      settings.includeSecrets ? "sec" : "-",
      settings.importBusy ? "i" : "-",
      settings.termialBusy ? "t" : "-",
      settings.clearBusy ? "d" : "-",
      vault.state.status,
      vault.state.mode,
      vault.state.busy ? vault.state.operation : "-",
      vault.state.deviceRemembered ? "remembered" : "-",
      vault.state.errorKey,
      pqc.state.ready ? "pqr" : "pq-",
      pqc.state.loading ? "pql" : "-",
      pqc.state.kex.join(","),
      pqc.state.hostKey.join(","),
      vault.state.status === "unlocked" ? vault.getSettings().kex + "/" + vault.getSettings().hostKey : "",
    ].join("|")
  }

  ctx.AddDialog({
    id: "settings",
    size: "x-large",
    render: (view) => view.Memo("ssh-settings", settingsVersion(), () => Settings.render(env, view)),
  })

  // ---- commands ------------------------------------------------------------------------------

  ctx.AddCommand({
    id: "open",
    title: T("command.open"),
    keywords: T("command.keywords"),
    slash: { name: "ssh" },
    run: () => services.Layout.OpenPanel("hosts"),
  })

  ctx.AddCommand({
    id: "local-terminal",
    title: T("localTerminal.title"),
    description: T("localTerminal.description"),
    section: "terminal",
    bind: "mod+l",
    run: () => env.openLocalTerminal(),
  })

  // ---- boot ----------------------------------------------------------------------------------

  // Starts asynchronously: migrates legacy plaintext hosts to the encrypted envelope (keychain
  // mode) or locks the vault (password mode) before the first panel interaction settles.
  const ready = vault.init()
  if (ready && typeof ready.catch === "function") {
    ready.catch((error) => console.error("ssh-manager vault init failed", error))
  }
})
