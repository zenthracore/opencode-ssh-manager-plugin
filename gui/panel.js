"use strict"

// Renders the SSH Manager side panel: the host sidebar (grouped, collapsible to an icon rail)
// and the active connection card. The live SSH shell itself lives in OpenCode's terminal dock,
// opened by the sessions module; this view only reads state and calls handlers from `env`.

const ui = require("@opencode/ui")
const D = require("./definition")

// ---- status and formatting helpers -----------------------------------------------------------

function statusColor(status) {
  if (status === "connected") return "status-success"
  if (status === "connecting" || status === "hostkey") return "status-warning"
  if (status === "error") return "status-danger"
  return "icon-weaker"
}

function statusText(T, status) {
  if (status === "connected") return T("status.connected")
  if (status === "connecting") return T("status.connecting")
  if (status === "hostkey") return T("status.hostkey")
  if (status === "error") return T("status.error")
  return T("status.closed")
}

function fmtTime(value) {
  if (!value || typeof value !== "string") return ""
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return String(value)
  const d = new Date(ms)
  const pad = (n) => String(n).padStart(2, "0")
  return (
    d.getFullYear() +
    "-" +
    pad(d.getMonth() + 1) +
    "-" +
    pad(d.getDate()) +
    " " +
    pad(d.getHours()) +
    ":" +
    pad(d.getMinutes()) +
    ":" +
    pad(d.getSeconds())
  )
}

function fmtDuration(value, T) {
  if (!value || typeof value !== "string") return ""
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return ""
  let sec = Math.max(0, Math.floor((Date.now() - ms) / 1000))
  const h = Math.floor(sec / 3600)
  sec -= h * 3600
  const m = Math.floor(sec / 60)
  const s = sec - m * 60
  if (h > 0) return T("duration.hm", { h, m })
  if (m > 0) return T("duration.ms", { m, s })
  return T("duration.s", { s })
}

function authText(T, host) {
  if (!host) return "—"
  if (host.auth === "key") return T("auth.key")
  if (host.auth === "agent") return T("auth.agent")
  return T("auth.password")
}

function secretText(env, host) {
  const T = env.T
  if (!host) return "—"
  if (host.auth === "agent") return T("details.secret.agent")
  const inVault = env.vault && env.vault.state.mode === "password"
  if (!D.hasSecret(host)) return T("details.secret.no")
  return T(inVault ? "details.secretVault.yes" : "details.secret.yes")
}

function keyInfoText(T, info) {
  if (!info) return ""
  const parts = []
  if (info.pq) parts.push(T("pq.pqTag"))
  if (info.type) parts.push(info.type)
  if (info.fingerprint) parts.push(info.fingerprint)
  return parts.join(" · ")
}

// ---- host and session lookups ----------------------------------------------------------------

function sessionOf(state, hostId) {
  for (const session of state.sessions) {
    if (session.hostId === hostId) return session
  }
  return null
}

function hostFor(env, session) {
  const hosts = env.hosts()
  for (const host of hosts) {
    if (host.id === session.hostId) return host
  }
  return session.host
}

function iconProps(host) {
  const color = D.resolveHostColor(host && host.color)
  if (color) return { size: 16, color: ui.hex(color) }
  return { size: 16, color: "icon-base", opacity: 0.78 }
}

function filterHosts(hosts, query) {
  if (!query) return hosts
  return hosts.filter((h) => {
    const fields = [h.name || "", h.host || "", h.username || "", h.group || ""]
    return fields.some((value) => String(value).toLowerCase().includes(query))
  })
}

// Buckets hosts by group (named groups sorted, ungrouped last) and promotes hosts that are
// connected or connecting to the top of their group, as the old stylesheet's order:-1 did.
function groupedHosts(env, hosts) {
  const state = env.state
  const buckets = new Map()
  for (const host of hosts) {
    const key = typeof host.group === "string" ? host.group.trim() : ""
    const bucket = buckets.get(key)
    if (bucket) bucket.push(host)
    else buckets.set(key, [host])
  }
  const named = []
  for (const key of buckets.keys()) {
    if (key) named.push(key)
  }
  named.sort((a, b) => a.localeCompare(b))

  const groups = named.map((name) => ({ name, label: name, hosts: promoted(state, buckets.get(name)) }))
  const rest = buckets.get("")
  if (rest && rest.length) groups.push({ name: "", label: env.T("ungrouped"), hosts: promoted(state, rest) })
  return { groups, hasGroups: named.length > 0 }
}

function promoted(state, hosts) {
  const first = []
  const rest = []
  for (const host of hosts) {
    const session = sessionOf(state, host.id)
    const active = session && (session.status === "connected" || session.status === "connecting")
    if (active) first.push(host)
    else rest.push(host)
  }
  return first.concat(rest)
}

// ---- host list -------------------------------------------------------------------------------

function iconBox(host, size, radius, fill) {
  return ui.box(
    { w: size, h: size, radius, fill, center: true, shrink: false },
    [ui.icon(D.hostIconName(host && host.icon), iconProps(host))],
  )
}

// Shared compact action button used in host rows.
function actionButton(env, view, spec) {
  const T = env.T
  const props = {
    key: spec.key,
    icon: spec.icon,
    label: T(spec.labelKey),
    help: T(spec.labelKey),
    size: "small",
    variant: spec.variant || "ghost",
    onPress: view.Handler(spec.onPress),
  }
  if (spec.disabled !== undefined) props.disabled = spec.disabled
  if (spec.loading !== undefined) props.loading = spec.loading
  return ui.iconButton(props)
}

function hostAction(env, view, host, keyPrefix, icon, labelKey, disabled, handler) {
  return actionButton(env, view, {
    key: keyPrefix + "-" + host.id,
    icon,
    labelKey,
    disabled,
    onPress: () => handler(host),
  })
}

function hostRow(env, view, host) {
  const state = env.state
  const session = sessionOf(state, host.id)
  const open = !!session
  const active = state.activeId === host.id
  const connected = open && session.status === "connected"
  const connecting = open && session.status === "connecting"
  const solid = active && connected
  const busy = state.connectingId !== null

  // Row palette: idle, open, connecting, connected, and the selected/connected solid variant.
  let fill = "surface-1"
  let border = "border-weak"
  if (connected) {
    fill = "status-success-bg"
    border = "status-success"
  } else if (connecting) {
    fill = "status-warning-bg"
    border = "status-warning"
  } else if (open) {
    fill = "surface-2"
    border = "border-base"
  }
  // Every connected host keeps its green dot and frame; the selected one is filled green.
  if (active) {
    fill = solid ? "status-success" : "surface-selected"
    border = connected ? "status-success" : connecting ? "status-warning" : "border-strong"
  }
  const ink = solid ? "bg-base" : "text-strong"

  const children = [
    ui.box(
      {
        key: "icon-" + host.id,
        w: 30,
        h: 30,
        radius: 9,
        fill: solid ? "bg-base" : open ? "surface-3" : "surface-2",
        center: true,
        shrink: false,
      },
      [ui.icon(D.hostIconName(host.icon), solid ? { size: 16, color: "status-success" } : iconProps(host))],
    ),
  ]
  if (connected || connecting) {
    children.push(
      ui.box({
        key: "dot-" + host.id,
        w: 8,
        h: 8,
        radius: 4,
        fill: solid ? "bg-base" : statusColor(session.status),
        shrink: false,
      }),
    )
  }
  children.push(
    ui.col({ key: "main-" + host.id, grow: 1, shrink: true, minW: 0 }, [
      ui.text(D.displayName(host), { size: 13, weight: "medium", color: ink, truncate: true }),
    ]),
  )
  children.push(
    ui.row({ key: "actions-" + host.id, gap: 0, align: "center", shrink: false }, [
      hostAction(env, view, host, "connect", "ssh-connect", "connect", busy, env.connect),
      hostAction(env, view, host, "edit", "ssh-edit", "edit", undefined, env.editHost),
      hostAction(env, view, host, "remove", "ssh-trash", "remove", undefined, env.removeHost),
    ]),
  )

  return ui.row(
    {
      key: "row-" + host.id,
      w: "full",
      align: "center",
      gap: 8,
      px: 8,
      py: 7,
      radius: 10,
      fill,
      border,
      borderWidth: 1,
      hover: "surface-hover",
      press: "surface-press",
      role: "button",
      label: D.displayName(host),
      onPress: view.Handler(() => env.selectHost(host.id)),
    },
    children,
  )
}

function groupSection(env, view, group, hasGroups) {
  const children = []
  if (hasGroups) {
    children.push(
      ui.row({ key: "group-head-" + (group.name || "ungrouped"), w: "full", gap: 6, px: 6, pt: 2, align: "center" }, [
        ui.text(group.label, { size: 11, weight: "semibold", color: "text-weak", grow: 1, truncate: true }),
        ui.box({ px: 5, py: 2, radius: 999, fill: "surface-2", shrink: false }, [
          ui.text(String(group.hosts.length), { size: 10, weight: "medium", color: "text-weak" }),
        ]),
      ]),
    )
  }
  children.push(
    ui.col(
      { key: "group-rows-" + (group.name || "ungrouped"), w: "full", gap: 6, minW: 0 },
      group.hosts.map((host) => hostRow(env, view, host)),
    ),
  )
  return ui.col({ key: "group-" + (group.name || "ungrouped"), w: "full", gap: 6, minW: 0 }, children)
}

// ---- sidebar and collapsed rail --------------------------------------------------------------

function sidebar(env, view, listWidth) {
  const T = env.T
  const state = env.state
  const collapsed = state.collapsed === true
  const toggleLabel = T(collapsed ? "expand" : "collapse")
  const toggle = ui.iconButton({
    key: "collapse-toggle",
    icon: "ssh-host",
    label: toggleLabel,
    help: toggleLabel,
    variant: "neutral",
    onPress: view.Handler(() => env.toggleCollapsed()),
  })
  const workBusy = !!(
    env.settings &&
    (env.settings.exportBusy ||
      env.settings.exportEncryptedBusy ||
      env.settings.importBusy ||
      env.settings.termialBusy ||
      env.settings.clearBusy)
  )
  const lockDisabled = env.vault.state.busy || workBusy || !!(env.form && env.form.busy)

  if (collapsed) {
    const rail = []
    for (const session of state.sessions) {
      const host = hostFor(env, session)
      const active = state.activeId === session.hostId
      const connected = session.status === "connected"
      const connecting = session.status === "connecting"
      const name = D.displayName(host)
      const solid = active && connected
      let fill
      if (solid) fill = "status-success"
      else if (active) fill = "surface-selected"
      else if (connected) fill = "status-success-bg"
      else if (connecting) fill = "status-warning-bg"
      rail.push(
        ui.box(
          {
            key: "rail-" + session.hostId,
            w: 34,
            h: 34,
            radius: 10,
            shrink: false,
            center: true,
            fill,
            border: solid || connected ? "status-success" : active ? "border-strong" : connecting ? "status-warning" : undefined,
            borderWidth: active || connected || connecting ? 1 : undefined,
            hover: "surface-hover",
            role: "button",
            label: name,
            help: name,
            onPress: view.Handler(() => env.selectHost(session.hostId)),
          },
          [
            ui.icon(D.hostIconName(host.icon), solid ? { size: 16, color: "bg-base" } : iconProps(host)),
            ui.box({
              key: "rail-dot-" + session.hostId,
              pin: { right: 4, bottom: 4 },
              w: 6,
              h: 6,
              radius: 3,
              fill: solid ? "bg-base" : statusColor(session.status),
            }),
          ],
        ),
      )
    }
    const railChildren = [
      ui.row({ key: "side-head", w: "full", justify: "center", align: "center" }, [toggle]),
      ui.col(
        { key: "rail", w: "full", grow: 1, minH: 0, gap: 6, pt: 8, px: 8, align: "center", scrollY: true },
        rail,
      ),
    ]
    if (env.vault.state.mode === "password") {
      railChildren.push(
        ui.iconButton({
          key: "vault-lock-rail",
          icon: "ssh-lock",
          label: T("vault.lockNow"),
          help: T("vault.lockNow"),
          variant: "ghost",
          size: "small",
          disabled: lockDisabled,
          onPress: view.Handler(() => env.vaultLock()),
        }),
      )
    }
    return ui.col(
      { key: "side", w: 52, h: "full", fill: "bg-weak", align: "center", gap: 0, pt: 10, pb: 10, shrink: false },
      railChildren,
    )
  }

  const all = env.hosts()
  const query = env.editors.searchEd.Text().trim().toLowerCase()
  const filtered = filterHosts(all, query)
  const grouped = groupedHosts(env, filtered)

  const listChildren = []
  if (filtered.length > 0) {
    for (const group of grouped.groups) {
      listChildren.push(groupSection(env, view, group, grouped.hasGroups))
    }
  } else {
    const emptyChildren = [
      ui.text(T(all.length === 0 ? "empty" : "empty.search"), { size: 13, color: "text-weak" }),
    ]
    if (all.length === 0) {
      emptyChildren.push(
        ui.button({
          key: "empty-add",
          icon: "ssh-plus",
          text: T("add"),
          variant: "primary",
          onPress: view.Handler(() => env.addHost()),
        }),
      )
    }
    listChildren.push(
      ui.col({ key: "empty-list", w: "full", align: "center", gap: 12, px: 12, py: 36 }, emptyChildren),
    )
  }

  const headerChildren = [
    toggle,
    ui.text(T("title"), { size: 14, weight: "semibold", color: "text-strong", grow: 1, truncate: true }),
    ui.iconButton({
      key: "add-host",
      icon: "ssh-plus",
      label: T("add"),
      help: T("add"),
      variant: "neutral",
      size: "small",
      onPress: view.Handler(() => env.addHost()),
    }),
    ui.iconButton({
      key: "local-terminal",
      icon: "ssh-icon-terminal",
      label: T("localTerminal.tooltip"),
      help: T("localTerminal.tooltip"),
      variant: "neutral",
      size: "small",
      onPress: view.Handler(() => env.openLocalTerminal()),
    }),
  ]

  return ui.col({ key: "side", w: listWidth, h: "full", fill: "bg-weak", gap: 0, shrink: false }, [
    ui.row({ key: "side-head", w: "full", align: "center", gap: 8, px: 12, py: 10 }, headerChildren),
    all.length > 0
      ? ui.col({ key: "search-wrap", w: "full", px: 12, pb: 8 }, [
          ui.field({
            key: "search",
            editor: env.editors.searchEd,
            placeholder: T("search"),
            label: T("search"),
            icon: "magnifying-glass",
            clearable: query !== "",
            w: "full",
          }),
        ])
      : null,
    ui.col(
      { key: "host-list", grow: 1, minW: 0, minH: 0, px: 10, pb: 12, pt: 4, gap: 6, scrollY: true },
      listChildren,
    ),
    ui.box({ key: "footer-divider", w: "full", h: 0.5, fill: "border-weak", shrink: false }),
    ui.row({ key: "side-footer", w: "full", px: 12, py: 8, justify: "between", align: "center" }, [
      ui.iconButton({
        key: "settings",
        icon: "settings-gear",
        label: T("settings"),
        help: T("settings"),
        variant: "ghost",
        size: "small",
        onPress: view.Handler(() => env.openSettings()),
      }),
      env.vault.state.mode === "password"
        ? ui.iconButton({
            key: "vault-lock",
            icon: "ssh-lock",
            label: T("vault.lockNow"),
            help: T("vault.lockNow"),
            variant: "ghost",
            size: "small",
            disabled: lockDisabled,
            onPress: view.Handler(() => env.vaultLock()),
          })
        : null,
    ]),
  ])
}

// ---- connection card -------------------------------------------------------------------------

function emptyPane(env) {
  const T = env.T
  return ui.col(
    { key: "pane-empty", grow: 1, w: "full", minW: 0, h: "full", align: "center", justify: "center", gap: 8, px: 24, py: 24 },
    [
      ui.box({ w: 42, h: 42, radius: 12, fill: "surface-2", center: true, shrink: false }, [
        ui.icon("ssh-host", { size: 20, color: "icon-weaker" }),
      ]),
      ui.text(T("terminal.empty"), { size: 14, weight: "semibold", color: "text-strong" }),
      ui.text(T("terminal.empty.hint"), { size: 12, color: "text-weak", wrap: true, textAlign: "center", maxW: 320 }),
    ],
  )
}

function copyBtn(env, view, key, value, toastKey) {
  const disabled = value === undefined || value === null || String(value) === ""
  return ui.iconButton({
    key,
    icon: "ssh-copy",
    label: env.T("copy"),
    help: env.T("copy"),
    variant: "ghost",
    size: "small",
    disabled,
    onPress: view.Handler(() => env.copyText(value, toastKey)),
  })
}

function detailRow(env, view, key, label, value, copyValue, toastKey) {
  const text = value === undefined || value === null || String(value) === "" ? "—" : String(value)
  const children = [
    ui.text(label, { size: 12, color: "text-weak", w: 132, shrink: false }),
    ui.text(text, { key: key + "-val", size: 12, color: "text-strong", grow: 1, minW: 0, truncate: true }),
  ]
  if (copyValue !== undefined) children.push(copyBtn(env, view, "copy-" + key, copyValue, toastKey))
  return ui.row({ key, w: "full", gap: 10, align: "center", minW: 0, py: 4 }, children)
}

function section(titleKey, title, body) {
  return ui.col(
    { key: "section-" + titleKey, w: "full", gap: 8, px: 14, py: 12, radius: 12, fill: "surface-1", border: "border-weak", borderWidth: 1 },
    [
      ui.text(title, { key: "section-title-" + titleKey, size: 12, weight: "semibold", color: "text-strong" }),
      ui.col({ key: "section-body-" + titleKey, w: "full", gap: 2 }, body),
    ],
  )
}

function pane(env, view) {
  const T = env.T
  const state = env.state
  let active = null
  for (const session of state.sessions) {
    if (session.hostId === state.activeId) {
      active = session
      break
    }
  }
  if (!active) return emptyPane(env)

  const host = hostFor(env, active)
  const status = active.status
  const closed = status === "closed" || status === "error" || status === "hostkey"

  // `active.error` is raw ssh output; `active.errorKey` maps post-quantum negotiation failures
  // to a localized message, and the host-key note falls back to a localized string here.
  const lastError = active.errorKey
    ? T(active.errorKey)
    : active.error || (status === "hostkey" ? T("hostkey.detected") : "")
  let note = ""
  if (status === "connecting") note = T("terminal.connecting")
  else if (status === "hostkey") note = T("hostkey.detected")
  else if (status === "closed") note = T("terminal.closed")
  else if (status === "error") note = lastError || T("terminal.error")

  const headerChildren = [
    iconBox(host, 30, 9, "surface-2"),
    ui.col({ key: "pane-main", grow: 1, shrink: true, minW: 0, gap: 1 }, [
      ui.text(D.displayName(host), { size: 13, weight: "semibold", color: "text-strong", truncate: true }),
      ui.text(D.target(host), { size: 12, color: "text-weak", truncate: true }),
    ]),
    ui.row({ key: "pane-status", gap: 6, align: "center", shrink: false }, [
      ui.box({ key: "pane-dot", w: 7, h: 7, radius: 3.5, fill: statusColor(status) }),
      ui.text(statusText(T, status), { size: 12, color: "text-weak" }),
    ]),
  ]

  const actions = [
    ui.button({
      key: "focus-terminal",
      text: T("terminal.dock"),
      icon: "ssh-icon-terminal",
      variant: "primary",
      size: "small",
      disabled: status === "connecting",
      onPress: view.Handler(() => env.focusTerminal(active)),
    }),
    active.hostKeyIssue
      ? ui.button({
          key: "replace-hostkey",
          text: T("hostkey.replace"),
          icon: "ssh-key",
          size: "small",
          variant: "danger",
          loading: active.replacingKey,
          onPress: view.Handler(() => env.replaceHostKey(active, active.epoch)),
        })
      : closed
        ? ui.button({
            key: "reconnect",
            text: T("reconnect"),
            icon: "ssh-connect",
            size: "small",
            variant: "neutral",
            onPress: view.Handler(() => env.reconnect(host)),
          })
        : ui.button({
            key: "disconnect",
            text: T("disconnect"),
            size: "small",
            variant: "neutral",
            onPress: view.Handler(() => env.disconnect(active.hostId)),
          }),
    ui.button({
      key: "edit-host",
      text: T("edit"),
      icon: "ssh-edit",
      size: "small",
      variant: "ghost",
      onPress: view.Handler(() => env.editHost(host)),
    }),
    ui.button({
      key: "copy-ssh",
      text: T("actions.copySsh"),
      icon: "ssh-copy",
      size: "small",
      variant: "ghost",
      onPress: view.Handler(() => env.copySshCommand(host)),
    }),
  ]

  const target = D.target(host)
  const details = [
    detailRow(env, view, "host", T("details.host"), host.host, host.host),
    detailRow(env, view, "port", T("details.port"), String(host.port || 22), String(host.port || 22)),
    detailRow(env, view, "username", T("details.username"), host.username || "—", host.username || ""),
    detailRow(env, view, "target", T("details.target"), target, target),
    detailRow(env, view, "auth", T("details.auth"), authText(T, host)),
    detailRow(env, view, "group", T("details.group"), host.group || "—", host.group || ""),
  ]
  if (host.auth === "key") {
    details.push(detailRow(env, view, "keypath", T("details.keyPath"), host.keyPath || "—", host.keyPath || ""))
  }
  const secretLabel = env.vault && env.vault.state.mode === "password" ? T("details.secretVault") : T("details.secret")
  details.push(detailRow(env, view, "secret", secretLabel, secretText(env, host)))
  details.push(detailRow(env, view, "last", T("details.lastConnected"), fmtTime(host.lastConnectedAt) || "—"))

  const sessionRows = [
    detailRow(env, view, "connectedAt", T("session.connectedAt"), fmtTime(active.connectedAt) || "—"),
  ]
  const dur = fmtDuration(active.connectedAt, T)
  if (dur) sessionRows.push(detailRow(env, view, "duration", T("session.duration"), dur))
  sessionRows.push(detailRow(env, view, "terminalId", T("session.terminalId"), (active.pty && active.pty.Id) || "—", (active.pty && active.pty.Id) || ""))
  if (active.exitCode !== undefined && active.exitCode !== null) {
    sessionRows.push(detailRow(env, view, "exitCode", T("session.exitCode"), String(active.exitCode)))
  }
  if (lastError) {
    sessionRows.push(detailRow(env, view, "lastError", T("session.lastError"), lastError))
  }

  // Notes and raw ssh output are composed with the current language at render time.
  const fullLog = env.sessionLog(active) || ""
  const logLines = fullLog
    .split("\n")
    .filter((line) => line.trim())
    .slice(-30)
    .map((line, index) =>
      ui.text(line, { key: "log-line-" + index, size: 11, color: "text-weak", wrap: true }),
    )
  const logSection = section("log", T("log.title"), [
    ui.row({ key: "log-tools", w: "full", gap: 8, align: "center" }, [
      ui.button({
        key: "log-copy",
        text: T("log.copy"),
        icon: "ssh-copy",
        size: "small",
        variant: "ghost",
        disabled: !fullLog,
        onPress: view.Handler(() => env.copyLog(active)),
      }),
      ui.button({
        key: "log-refresh",
        text: T("log.refresh"),
        size: "small",
        variant: "ghost",
        onPress: view.Handler(() => env.refreshLog(active)),
      }),
    ]),
    ui.col(
      {
        key: "log-box",
        w: "full",
        gap: 2,
        px: 10,
        py: 8,
        radius: 8,
        fill: "bg-base",
        border: "border-weak",
        borderWidth: 1,
        scrollY: true,
      },
      logLines.length ? logLines : [ui.text(T("log.empty"), { size: 11, color: "text-weaker" })],
    ),
  ])

  const pq = active.pqc || { kex: "auto", hostKey: "auto" }
  const securityRows = [
    detailRow(env, view, "pq-kex-policy", T("details.pqKexPolicy"), T("pq.kex." + pq.kex)),
    detailRow(env, view, "pq-hostkey-policy", T("details.pqHostKeyPolicy"), T("pq.hostKey." + pq.hostKey)),
    detailRow(env, view, "pq-kex", T("details.pqKex"), active.pqWarning ? T("pq.kexWarning") : T("pq.kexOk")),
  ]
  if (host.auth === "key") {
    securityRows.push(
      detailRow(
        env,
        view,
        "pq-identity",
        T("details.pqIdentity"),
        active.identityKey ? keyInfoText(T, active.identityKey) : T("pq.keyPending"),
      ),
    )
  }
  const knownText = active.knownHostKey
    ? keyInfoText(T, active.knownHostKey)
    : status === "connected"
      ? T("pq.knownPending")
      : T("pq.knownNone")
  securityRows.push(detailRow(env, view, "pq-known", T("details.pqKnown"), knownText))

  const body = [
    ui.row({ key: "actions-row", w: "full", gap: 8, wrap: true, align: "center" }, actions),
    note
      ? ui.row({ key: "card-note", w: "full", px: 10, py: 8, radius: 8, fill: "surface-2", border: "border-weak", borderWidth: 1 }, [
          ui.text(note, { size: 12, color: "text-weak", wrap: true }),
        ])
      : null,
    active.hostKeyIssue && active.hostKeyIssue.newFingerprint
      ? ui.col({ key: "hostkey-fp", w: "full", gap: 2, px: 10, py: 8, radius: 8, fill: "status-warning-bg", border: "status-warning", borderWidth: 1 }, [
          ui.text(T("hostkey.title"), { size: 12, weight: "semibold", color: "text-strong" }),
          ui.text(active.hostKeyIssue.newFingerprint, { size: 11, color: "text-strong", wrap: true }),
        ])
      : null,
    section("details", T("details.title"), details),
    section("security", T("security.title"), securityRows),
    section("session", T("session.title"), sessionRows),
    logSection,
  ].filter(Boolean)

  return ui.col({ key: "pane", grow: 1, minW: 0, h: "full", gap: 0 }, [
    ui.row({ key: "pane-head", w: "full", align: "center", gap: 10, px: 12, py: 9, shrink: false }, headerChildren),
    ui.box({ key: "pane-divider", w: "full", h: 0.5, fill: "border-weak", shrink: false }),
    ui.col(
      { key: "term-wrap", w: "full", grow: 1, minW: 0, minH: 0, gap: 10, fill: "bg-base", px: 16, py: 14, scrollY: true },
      body,
    ),
  ])
}

// ---- vault gate (loading / locked / error) ---------------------------------------------------

function vaultGate(env, view) {
  const T = env.T
  const state = env.vault.state
  if (state.status === "unlocked") return null
  const workBusy = !!(
    env.settings &&
    (env.settings.exportBusy ||
      env.settings.exportEncryptedBusy ||
      env.settings.importBusy ||
      env.settings.termialBusy ||
      env.settings.clearBusy)
  )
  const blocked = state.busy || workBusy

  let icon = "ssh-shield"
  let title = T("vault.state.loading")
  let hint = ""
  const buttons = []

  if (state.status === "locked") {
    icon = "ssh-lock"
    title = T("vault.lockedTitle")
    hint = T("vault.lockedHint")
    buttons.push(
      ui.button({
        key: "vault-unlock",
        text: T("vault.unlockAction"),
        icon: "ssh-lock",
        variant: "contrast",
        loading: state.busy && state.operation === "unlock",
        disabled: blocked,
        onPress: view.Handler(() => env.vaultUnlock()),
      }),
    )
  } else if (state.status === "error") {
    icon = "ssh-ban"
    title = T("vault.errorTitle")
    const detail = state.errorKey ? T(state.errorKey) : ""
    hint = T("vault.errorHint") + (detail ? " " + detail : "")
    buttons.push(
      ui.button({
        key: "vault-retry",
        text: T("vault.retry"),
        variant: "contrast",
        loading: state.busy && state.operation === "retry",
        disabled: blocked,
        onPress: view.Handler(() => env.vaultRetry()),
      }),
    )
  }

  if (state.status === "error") {
    buttons.push(
      ui.button({
        key: "vault-reset",
        text: T("vault.reset"),
        variant: "danger",
        loading: state.busy && state.operation === "reset",
        disabled: blocked,
        onPress: view.Handler(() => env.vaultReset()),
      }),
    )
  }

  if (state.status === "locked" || state.status === "error") {
    buttons.push(
      ui.button({
        key: "vault-settings",
        text: T("settings"),
        icon: "settings-gear",
        variant: "neutral",
        disabled: blocked,
        onPress: view.Handler(() => env.openSettings()),
      }),
    )
  }

  const children = [
    ui.box({ w: 46, h: 46, radius: 14, fill: "surface-2", center: true, shrink: false }, [
      ui.icon(icon, { size: 22, color: "icon-weaker" }),
    ]),
    ui.text(title, { key: "vault-gate-title", size: 14, weight: "semibold", color: "text-strong" }),
  ]
  if (hint) {
    children.push(
      ui.text(hint, { key: "vault-gate-hint", size: 12, color: "text-weak", wrap: true, textAlign: "center", maxW: 360 }),
    )
  }
  if (buttons.length) {
    children.push(ui.row({ key: "vault-gate-actions", gap: 8, align: "center", wrap: true }, buttons))
  }
  return ui.col(
    { key: "vault-gate", grow: 1, w: "full", h: "full", minW: 0, align: "center", justify: "center", gap: 10, px: 24, py: 24 },
    children,
  )
}

// ---- root ------------------------------------------------------------------------------------

function render(env, props, view) {
  const gate = vaultGate(env, view)
  if (gate) {
    return ui.row(
      { key: "sshm", w: "full", h: "full", fill: "bg-base", gap: 0, align: "stretch" },
      [ui.col({ key: "sshm-gate-side", w: 52, h: "full", fill: "bg-weak", align: "center", gap: 0, pt: 10, pb: 10, shrink: false }, [
        ui.icon("ssh-host", { size: 16, color: "icon-weaker" }),
      ]), ui.box({ key: "side-divider", w: 1, h: "full", fill: "border-weak", shrink: false }), gate],
    )
  }
  const width = Number(props && props.width) || 780
  const listWidth = Math.max(240, Math.min(300, Math.floor(width * 0.36)))
  return ui.row({ key: "sshm", w: "full", h: "full", fill: "bg-base", gap: 0, align: "stretch" }, [
    sidebar(env, view, listWidth),
    ui.box({ key: "side-divider", w: 1, h: "full", fill: "border-weak", shrink: false }),
    pane(env, view),
  ])
}

module.exports = { render }
