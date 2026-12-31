"use strict"

// Settings dialog: vault & encryption, post-quantum SSH policies, backups & migration and the
// danger zone, laid out as tabs in a wide fixed-size dialog. Native settings cards, rows,
// selects, switches and pills keep every control aligned and explanations secondary. State and
// the work itself live in vault.js / pqc.js / transfer.js; this module only lays out the view.

const ui = require("@opencode/ui")

const TABS = [
  { id: "vault", icon: "lock", titleKey: "vault.section" },
  { id: "pqc", icon: "shield", titleKey: "pq.section" },
  { id: "backup", icon: "archive", titleKey: "settings.backupSection" },
  { id: "danger", icon: "warning", titleKey: "settings.dangerSection" },
]
const TAB_IDS = TABS.map((tab) => tab.id)

function currentTab(env) {
  const tab = env.settings && env.settings.tab
  return TAB_IDS.includes(tab) ? tab : "vault"
}

function settingsRow(key, id, title, description, control) {
  return ui.settingsRow({ key, id, title, description, w: "full" }, control)
}

function actionButton(env, view, spec) {
  return ui.button({
    key: spec.key,
    text: env.T(spec.labelKey),
    icon: spec.icon,
    variant: spec.variant || "neutral",
    size: "small",
    loading: spec.loading,
    disabled: spec.disabled,
    onPress: view.Handler(spec.onPress),
  })
}

function actionRow(key, buttons) {
  if (!buttons.length) return null
  return ui.row({ key, w: "full", gap: 8, wrap: true, justify: "end", align: "center" }, buttons)
}

function vaultStatusText(env) {
  const T = env.T
  const state = env.vault.state
  if (state.status === "loading") return T("vault.state.loading")
  if (state.status === "locked") return T("vault.state.locked")
  if (state.status === "error") {
    const detail = state.errorKey ? T(state.errorKey) : T("error.unknown")
    return T("vault.state.error", { detail })
  }
  return T(state.mode === "password" ? "vault.state.unlockedPassword" : "vault.state.unlockedKeychain")
}

function vaultStatusDescription(env) {
  const T = env.T
  const state = env.vault.state
  if (state.status === "unlocked") {
    return T(state.mode === "password" ? "vault.status.passwordDesc" : "vault.status.keychainDesc")
  }
  if (state.status === "locked") return T("vault.status.lockedDesc")
  if (state.status === "error") {
    const base = T("vault.status.errorDesc")
    return state.errorDetail ? base + " — " + state.errorDetail : base
  }
  return T("vault.status.loadingDesc")
}

function vaultStatusPill(env) {
  const T = env.T
  const status = env.vault.state.status
  if (status === "unlocked") return ui.pill({ key: "vault-pill", text: T("vault.pill.unlocked"), tone: "success" })
  if (status === "locked") return ui.pill({ key: "vault-pill", text: T("vault.pill.locked"), tone: "warning" })
  if (status === "error") return ui.pill({ key: "vault-pill", text: T("vault.pill.error"), tone: "danger" })
  return ui.pill({ key: "vault-pill", text: T("vault.pill.loading"), tone: "accent" })
}

function vaultButtons(env, view, busy, anyDataBusy) {
  const state = env.vault.state
  const buttons = []
  if (state.status === "unlocked") {
    if (state.mode === "keychain") {
      buttons.push(
        actionButton(env, view, {
          key: "vault-enable",
          labelKey: "vault.enable",
          icon: "lock",
          variant: "contrast",
          loading: state.operation === "enable",
          disabled: busy || anyDataBusy,
          onPress: () => env.vaultEnablePassword(),
        }),
      )
    } else {
      buttons.push(
        actionButton(env, view, {
          key: "vault-change",
          labelKey: "vault.change",
          loading: state.operation === "change",
          disabled: busy || anyDataBusy,
          onPress: () => env.vaultChangePassword(),
        }),
        actionButton(env, view, {
          key: "vault-disable",
          labelKey: "vault.disable",
          loading: state.operation === "disable",
          disabled: busy || anyDataBusy,
          onPress: () => env.vaultDisablePassword(),
        }),
        actionButton(env, view, {
          key: "vault-lock",
          labelKey: "vault.lockNow",
          icon: "lock",
          variant: "contrast",
          loading: state.operation === "lock",
          disabled: busy || anyDataBusy,
          onPress: () => env.vaultLock(),
        }),
      )
    }
  } else if (state.status === "locked") {
    buttons.push(
      actionButton(env, view, {
        key: "vault-reset",
        labelKey: "vault.reset",
        variant: "danger",
        loading: state.operation === "reset",
        disabled: busy || anyDataBusy,
        onPress: () => env.vaultReset(),
      }),
      actionButton(env, view, {
        key: "vault-unlock",
        labelKey: "vault.unlockAction",
        icon: "lock",
        variant: "contrast",
        loading: state.operation === "unlock",
        disabled: busy || anyDataBusy,
        onPress: () => env.vaultUnlock(),
      }),
    )
  } else if (state.status === "error") {
    buttons.push(
      actionButton(env, view, {
        key: "vault-reset",
        labelKey: "vault.reset",
        variant: "danger",
        loading: state.operation === "reset",
        disabled: busy || anyDataBusy,
        onPress: () => env.vaultReset(),
      }),
      actionButton(env, view, {
        key: "vault-retry",
        labelKey: "vault.retry",
        icon: "refresh",
        variant: "contrast",
        loading: state.operation === "retry",
        disabled: busy || anyDataBusy,
        onPress: () => env.vaultRetry(),
      }),
    )
  }
  return buttons
}

function policyControl(env, view, key, current, disabled) {
  const T = env.T
  const options = ["auto", "prefer", "require"].map((value) => ({
    value,
    label: T("pq.policy." + value),
  }))
  return ui.select({
    key: "pq-" + key,
    label: T("pq." + key + ".label"),
    value: current || "",
    placeholder: T("pq.policy.lockedPlaceholder"),
    options,
    disabled,
    shrink: true,
    minW: 0,
    onChange: view.Handler((event) => {
      const next = event && event.value
      if (disabled || !next || next === current) return
      return env.setPqcPolicy(key, next)
    }),
  })
}

function policyRow(env, view, key, current, unlocked, disabled) {
  const T = env.T
  const value = unlocked ? current : ""
  const description = unlocked ? T("pq.policy." + current + "Desc") : T("pq.policy.lockedDesc")
  return settingsRow(
    "pq-" + key + "-row",
    "sshm-pq-" + key,
    T("pq." + key + ".label"),
    description,
    policyControl(env, view, key, value, disabled),
  )
}

function vaultTab(env, view) {
  const T = env.T
  const vault = env.vault
  const vstate = vault.state
  const unlocked = vstate.status === "unlocked"
  const workBusy =
    env.settings.exportBusy ||
    env.settings.exportEncryptedBusy ||
    env.settings.importBusy ||
    env.settings.termialBusy ||
    env.settings.clearBusy
  const anyBusy = workBusy || vstate.busy

  const rows = [
    settingsRow(
      "vault-status-row",
      "sshm-vault-status",
      vaultStatusText(env),
      vaultStatusDescription(env),
      vaultStatusPill(env),
    ),
  ]
  if (unlocked && vstate.mode === "password") {
    const remembered = !!vstate.deviceRemembered
    const deviceBusy = vstate.operation === "remember" || vstate.operation === "forget"
    const deviceControl = deviceBusy
      ? ui.loader({ key: "vault-device-loader", size: 16 })
      : ui.switch({
          key: "vault-remember-switch",
          label: T("vault.device.title"),
          checked: remembered,
          disabled: anyBusy,
          onChange: view.Handler((event) => {
            const next = event && typeof event.checked === "boolean" ? event.checked : !remembered
            return next ? env.vaultRememberDevice() : env.vaultForgetDevice()
          }),
        })
    rows.push(
      settingsRow(
        "vault-device-row",
        "sshm-vault-device",
        T("vault.device.title"),
        T(remembered ? "vault.device.descOn" : "vault.device.descOff"),
        deviceControl,
      ),
    )
  }

  const children = [ui.settingsList({ key: "settings-vault-list", w: "full" }, rows)]
  const actions = actionRow("vault-actions", vaultButtons(env, view, vstate.busy, workBusy))
  if (actions) children.push(actions)
  return children
}

function pqcTab(env, view, unlocked, policy, policyDisabled) {
  const T = env.T
  const caps = env.pqc ? env.pqc.state : { ready: false, kex: [], hostKey: [] }
  const kexEmpty = caps.ready && caps.kex.length === 0
  const hostKeyEmpty = caps.ready && caps.hostKey.length === 0
  const clientWarning = kexEmpty || hostKeyEmpty
  const kexList = caps.ready ? (caps.kex.length ? caps.kex.join(", ") : T("pq.clientNone")) : T("pq.clientChecking")
  const hostKeyList = caps.ready
    ? caps.hostKey.length
      ? caps.hostKey.join(", ")
      : T("pq.clientNone")
    : T("pq.clientChecking")

  const card = ui.settingsList({ key: "settings-pqc-list", w: "full" }, [
    policyRow(env, view, "kex", policy.kex, unlocked, policyDisabled),
    policyRow(env, view, "hostKey", policy.hostKey, unlocked, policyDisabled),
  ])
  const note = ui.row(
    {
      key: "pq-client-info",
      w: "full",
      gap: 8,
      align: "start",
      px: 12,
      py: 8,
      radius: 8,
      fill: "surface-1",
      border: "border-weak",
      borderWidth: 0.5,
    },
    [
      ui.icon("info", {
        size: 14,
        color: clientWarning ? "status-warning" : "icon-weak",
        mt: 1,
        shrink: false,
      }),
      ui.col({ gap: 2, grow: 1, minW: 0 }, [
        ui.text(T("pq.clientInfoTitle"), {
          size: 12,
          weight: "medium",
          lineHeight: 16,
          color: "text-weak",
        }),
        ui.text(T("pq.clientKex", { list: kexList }), {
          key: "pq-client-kex",
          size: 12,
          lineHeight: 16,
          color: kexEmpty ? "status-warning" : "text-weak",
          wrap: true,
        }),
        ui.text(T("pq.clientHostKey", { list: hostKeyList }), {
          key: "pq-client-hostkey",
          size: 12,
          lineHeight: 16,
          color: hostKeyEmpty ? "status-warning" : "text-weak",
          wrap: true,
        }),
      ]),
    ],
  )
  return [card, note]
}

function backupTab(env, view, dataBlocked) {
  const T = env.T
  const settings = env.settings
  const includeSecrets = settings.includeSecrets === true
  return [
    ui.settingsList({ key: "settings-backup-list", w: "full" }, [
      settingsRow(
        "settings-export-row",
        "sshm-export-plain",
        T("settings.exportRowTitle"),
        T("settings.exportRowDesc"),
        actionButton(env, view, {
          key: "settings-export",
          labelKey: "settings.export",
          icon: "download",
          loading: settings.exportBusy,
          disabled: dataBlocked,
          onPress: () => env.exportHosts(),
        }),
      ),
      settingsRow(
        "settings-export-encrypted-row",
        "sshm-export-encrypted",
        T("settings.exportEncryptedRowTitle"),
        T("settings.exportEncryptedRowDesc"),
        actionButton(env, view, {
          key: "settings-export-encrypted",
          labelKey: "settings.exportEncrypted",
          icon: "lock",
          loading: settings.exportEncryptedBusy,
          disabled: dataBlocked,
          onPress: () => env.exportEncryptedHosts(),
        }),
      ),
      settingsRow(
        "settings-include-secrets-row",
        "sshm-include-secrets",
        T("settings.includeSecrets"),
        T(includeSecrets ? "settings.includeSecretsDescOn" : "settings.includeSecretsDescOff"),
        ui.switch({
          key: "settings-include-secrets",
          label: T("settings.includeSecrets"),
          checked: includeSecrets,
          disabled: dataBlocked,
          onChange: view.Handler((event) => {
            const next = event && typeof event.checked === "boolean" ? event.checked : !includeSecrets
            return env.setExportIncludeSecrets(next)
          }),
        }),
      ),
      settingsRow(
        "settings-import-row",
        "sshm-import",
        T("settings.importRowTitle"),
        T("settings.importRowDesc"),
        actionButton(env, view, {
          key: "settings-import",
          labelKey: "settings.import",
          icon: "open-file",
          loading: settings.importBusy,
          disabled: dataBlocked,
          onPress: () => env.importHosts(),
        }),
      ),
      settingsRow(
        "settings-termial-row",
        "sshm-termial",
        T("settings.termialRowTitle"),
        T("settings.termialRowDesc"),
        actionButton(env, view, {
          key: "settings-termial",
          labelKey: "settings.termialImport",
          icon: "terminal",
          loading: settings.termialBusy,
          disabled: dataBlocked,
          onPress: () => env.importTermial(),
        }),
      ),
    ]),
  ]
}

function dangerTab(env, view, dataBlocked) {
  const T = env.T
  return [
    ui.settingsList({ key: "settings-danger-list", w: "full" }, [
      settingsRow(
        "settings-clear-row",
        "sshm-clear",
        T("settings.clearRowTitle"),
        T("settings.clearHint"),
        actionButton(env, view, {
          key: "settings-clear",
          labelKey: "settings.clear",
          icon: "trash",
          variant: "danger",
          disabled: dataBlocked,
          onPress: () => env.clearAll(),
        }),
      ),
    ]),
  ]
}

function render(env, view) {
  const T = env.T
  const settings = env.settings
  const vault = env.vault
  const vstate = vault.state
  const unlocked = vstate.status === "unlocked"
  const policy = unlocked ? vault.getSettings() : { kex: "", hostKey: "" }
  const workBusy =
    settings.exportBusy ||
    settings.exportEncryptedBusy ||
    settings.importBusy ||
    settings.termialBusy ||
    settings.clearBusy
  const anyBusy = workBusy || vstate.busy
  const dataBlocked = !unlocked || anyBusy
  const policyDisabled = !unlocked || anyBusy

  const tab = currentTab(env)
  let tabChildren
  if (tab === "pqc") tabChildren = pqcTab(env, view, unlocked, policy, policyDisabled)
  else if (tab === "backup") tabChildren = backupTab(env, view, dataBlocked)
  else if (tab === "danger") tabChildren = dangerTab(env, view, dataBlocked)
  else tabChildren = vaultTab(env, view)

  const tabsNode = ui.tabs({
    key: "settings-tabs",
    variant: "pill",
    size: "normal",
    value: tab,
    items: TABS.map((spec) => ({
      id: spec.id,
      label: T(spec.titleKey),
      icon: spec.icon,
    })),
    onChange: view.Handler((event) => {
      const next = event && event.value
      if (next && next !== tab) env.setSettingsTab(next)
    }),
  })

  return ui.col({ key: "ssh-settings-dialog", w: "full", h: "full", gap: 0 }, [
    ui.dialogHeader({
      key: "ssh-settings-header",
      title: T("settings.title"),
      description: T("settings.description"),
      closeLabel: T("close"),
      wrapTitle: false,
      shrink: false,
      w: "full",
    }),
    ui.divider({ key: "ssh-settings-header-divider", shrink: false }),
    ui.row(
      { key: "ssh-settings-tabs-row", w: "full", px: 16, pt: 12, pb: 4, shrink: false, justify: "center" },
      [tabsNode],
    ),
    ui.col(
      {
        key: "ssh-settings-body",
        w: "full",
        grow: 1,
        minW: 0,
        minH: 0,
        px: 16,
        pt: 8,
        pb: 16,
        scrollY: true,
      },
      [ui.col({ key: "settings-tab-" + tab, w: "full", gap: 8, shrink: false }, tabChildren)],
    ),
    ui.divider({ key: "ssh-settings-footer-divider", shrink: false }),
    ui.row({ key: "ssh-settings-footer", w: "full", px: 16, py: 12, gap: 8, justify: "end", align: "center", shrink: false }, [
      ui.button({
        key: "settings-close",
        text: T("close"),
        variant: "contrast",
        autofocus: true,
        shrink: false,
        disabled: anyBusy,
        onPress: view.Handler(() => env.closeSettings()),
      }),
    ]),
  ])
}

module.exports = { render }
