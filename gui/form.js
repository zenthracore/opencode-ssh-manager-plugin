"use strict"

// The Add / Edit host dialog: name, icon, color, group, host/port, username, auth and
// credentials. The form state and save logic live in hosts.js; this module only draws.

const ui = require("@opencode/ui")
const D = require("./definition")

const AUTHS = ["password", "key", "agent"]

// ---- layout helpers --------------------------------------------------------------------------

function label(text) {
  return ui.text(text, { size: 12, color: "text-weak" })
}

function fieldCol(text, node, extra) {
  return ui.col(Object.assign({ gap: 6, minW: 0 }, extra || {}), [label(text), node])
}

function errorsOf(env) {
  if (!env.form.touched) return { host: false, port: false, user: false, key: false, secret: false }
  return env.formErrors()
}

// ---- pickers ---------------------------------------------------------------------------------

function iconPicker(env, view) {
  const form = env.form
  const T = env.T
  const generic = []
  const os = []
  for (const id of D.HOST_ICON_IDS) {
    // OS / distro names are proper nouns; the generic palette is translated.
    const text = D.HOST_ICON_LABELS[id] || T("icon." + id)
    const item = ui.iconButton({
      key: "icon-" + id,
      icon: D.hostIconName(id),
      label: text,
      help: text,
      size: "small",
      variant: form.icon === id ? "contrast" : "ghost",
      pressed: form.icon === id,
      onPress: view.Handler(() => env.setIcon(id)),
    })
    if (D.HOST_ICON_LABELS[id]) os.push(item)
    else generic.push(item)
  }
  return ui.col({ key: "icon-picker", w: "full", gap: 8 }, [
    ui.row({ key: "icon-generic", w: "full", gap: 6, wrap: true, align: "center" }, generic),
    ui.col({ key: "icon-os", w: "full", gap: 6 }, [
      ui.text(env.T("field.icon.os"), { size: 11, color: "text-weaker" }),
      ui.row({ key: "icon-os-row", w: "full", gap: 6, wrap: true, align: "center" }, os),
    ]),
  ])
}

function colorPicker(env, view) {
  const form = env.form
  const T = env.T
  const isNone = form.color === ""
  const children = [
    ui.iconButton({
      key: "color-none",
      icon: "ssh-ban",
      label: T("color.none"),
      help: T("color.none"),
      size: "small",
      variant: isNone ? "contrast" : "ghost",
      pressed: isNone,
      onPress: view.Handler(() => env.setColor("")),
    }),
  ]
  for (const value of D.HOST_COLORS) {
    const active = form.color === value
    children.push(
      ui.box({
        key: "color-" + value,
        w: 26,
        h: 26,
        radius: 13,
        shrink: false,
        fill: ui.hex(value),
        border: active ? "border-strong" : "border-weak",
        borderWidth: active ? 3 : 1,
        outline: active ? "border-focus" : undefined,
        outlineWidth: active ? 1 : undefined,
        cursor: "pointer",
        role: "button",
        label: value,
        help: value,
        onPress: view.Handler(() => env.setColor(value)),
      }),
    )
  }
  return ui.row({ key: "color-picker", w: "full", gap: 8, wrap: true, align: "center" }, children)
}

function groupPresets(env, view) {
  const T = env.T
  const current = env.editors.groupEd.Text().trim().toLowerCase()
  return ui.row(
    { key: "group-presets", w: "full", gap: 6, wrap: true, align: "center" },
    D.GROUP_PRESETS.map((key) => {
      const text = T("group." + key)
      const active = current === text.toLowerCase()
      return ui.button({
        key: "group-" + key,
        text,
        size: "small",
        variant: active ? "contrast" : "neutral",
        pressed: active,
        onPress: view.Handler(() => env.setGroupText(active ? "" : text)),
      })
    }),
  )
}

function authPicker(env, view) {
  const form = env.form
  const T = env.T
  return ui.row(
    { key: "auth-picker", w: "full", gap: 8, align: "center" },
    AUTHS.map((id) =>
      ui.button({
        key: "auth-" + id,
        text: T("auth." + id),
        variant: form.auth === id ? "contrast" : "neutral",
        grow: 1,
        onPress: view.Handler(() => env.setAuth(id)),
      }),
    ),
  )
}

// ---- credential sections ---------------------------------------------------------------------

function secretSection(env, view, errors) {
  const form = env.form
  const T = env.T
  const isKey = form.auth === "key"
  const saved = form.hasSecret && form.auth === form.origAuth
  const placeholder = saved
    ? T("password.saved")
    : T(isKey ? "field.passphrase.placeholder" : "field.password.placeholder")
  const labelText = T(isKey ? "field.passphrase" : "field.password")
  const inVault = typeof env.vaultMode === "function" && env.vaultMode() === "password"
  const hintText = inVault ? T("hint.vault") : T(isKey ? "hint.passphrase" : "hint.password")
  const row = ui.row({ key: "secret-row", w: "full", gap: 6, align: "center" }, [
    ui.field({
      key: "host-secret",
      editor: env.editors.secretEd,
      secure: !form.showSecret,
      placeholder,
      invalid: errors.secret,
      grow: 1,
      minW: 0,
    }),
    ui.iconButton({
      key: "secret-eye",
      icon: form.showSecret ? "ssh-eye-off" : "ssh-eye",
      label: T(form.showSecret ? "password.hide" : "password.show"),
      help: T(form.showSecret ? "password.hide" : "password.show"),
      variant: "ghost",
      onPress: view.Handler(() => env.toggleSecret()),
    }),
    ui.iconButton({
      key: "secret-copy",
      icon: "ssh-copy",
      label: T("password.copy"),
      help: T("password.copy"),
      variant: "ghost",
      onPress: view.Handler(() => env.copySecret()),
    }),
  ])
  return ui.col({ key: "secret-section", w: "full", gap: 6, minW: 0 }, [
    label(labelText),
    row,
    errors.secret
      ? ui.text(T("field.secretTooLong"), { size: 12, color: "status-danger", wrap: true })
      : ui.text(hintText, { size: 12, color: "text-weaker", wrap: true }),
  ])
}

function keySection(env, view, errors) {
  const T = env.T
  return fieldCol(
    T("field.key"),
    ui.row({ key: "key-row", w: "full", gap: 8, align: "center" }, [
      ui.field({
        key: "host-key",
        editor: env.editors.keyEd,
        placeholder: T("field.key.placeholder"),
        invalid: errors.key,
        mono: true,
        grow: 1,
        minW: 0,
      }),
      ui.button({
        key: "browse-key",
        text: T("browse"),
        variant: "neutral",
        onPress: view.Handler(() => env.browseKey()),
      }),
    ]),
    { w: "full" },
  )
}

// ---- dialog ----------------------------------------------------------------------------------

function render(env, view) {
  const form = env.form
  const ed = env.editors
  const T = env.T
  const errors = errorsOf(env)

  const body = [
    fieldCol(
      T("field.name"),
      ui.field({
        key: "host-name",
        editor: ed.nameEd,
        placeholder: T("field.name.placeholder"),
        w: "full",
      }),
      { w: "full" },
    ),
    fieldCol(T("field.icon"), iconPicker(env, view), { w: "full" }),
    fieldCol(T("field.color"), colorPicker(env, view), { w: "full" }),
    ui.col({ key: "group-section", w: "full", gap: 6, minW: 0 }, [
      label(T("field.group")),
      ui.field({
        key: "host-group",
        editor: ed.groupEd,
        placeholder: T("field.group.placeholder"),
        w: "full",
      }),
      groupPresets(env, view),
    ]),
    ui.row({ key: "host-port-row", w: "full", gap: 10, align: "start" }, [
      fieldCol(
        T("field.host"),
        ui.field({
          key: "host-host",
          editor: ed.hostEd,
          placeholder: T("field.host.placeholder"),
          invalid: errors.host,
          w: "full",
        }),
        { grow: 1, shrink: true, minW: 0 },
      ),
      fieldCol(
        T("field.port"),
        ui.field({
          key: "host-port",
          editor: ed.portEd,
          invalid: errors.port,
          w: "full",
        }),
        { w: 96, shrink: false },
      ),
    ]),
    fieldCol(
      T("field.username"),
      ui.field({
        key: "host-user",
        editor: ed.userEd,
        placeholder: T("field.username.placeholder"),
        invalid: errors.user,
        w: "full",
      }),
      { w: "full" },
    ),
    fieldCol(T("field.auth"), authPicker(env, view), { w: "full" }),
  ]

  if (form.auth !== "agent") body.push(secretSection(env, view, errors))
  if (form.auth === "key") body.push(keySection(env, view, errors))

  const cancel = ui.button({
    key: "host-cancel",
    text: T("cancel"),
    variant: "neutral",
    disabled: form.busy,
    onPress: view.Handler(() => env.close()),
  })
  const save = ui.button({
    key: "host-save",
    text: T("save"),
    variant: "contrast",
    loading: form.busy,
    disabled: form.busy,
    onPress: view.Handler(() => env.save()),
  })

  return ui.col({ key: "host-form", w: "full", h: "full", gap: 0 }, [
    ui.dialogHeader({ key: "host-header", title: T(form.id ? "dialog.edit" : "dialog.add"), w: "full" }),
    ui.col(
      { key: "host-body", w: "full", grow: 1, minH: 0, px: 16, pt: 12, pb: 4, gap: 12, scrollY: true },
      body,
    ),
    ui.row({ key: "host-footer", w: "full", px: 16, py: 12, gap: 8, align: "center", shrink: false }, [
      ui.spacer(),
      cancel,
      save,
    ]),
  ])
}

module.exports = { render }
