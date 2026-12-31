"use strict"

// PTY sessions, connection lifecycle, the per-session connection log and the confirmed
// known_hosts host-key replacement flow.

const D = require("./definition")
const PQ = require("./pqc")

function createSessions(app) {
  const { env, services, state, bump, vault, pqc } = app
  const { Terminal, Dialog, Toast, System, Process, Sessions } = services
  const T = env.T

  function lockedToast() {
    Toast.Error(T("vault.lockedTitle"), T("vault.lockedHint"))
  }

  const allHosts = () => env.hosts()

  function findSession(hostId) {
    for (const session of state.sessions) {
      if (session.hostId === hostId) return session
    }
    return null
  }

  function removeLogFile(path) {
    if (!path) return
    try {
      const result = Process.RunAsync({ program: "/bin/rm", args: ["-f", "--", path], timeout: 5 })
      if (result && typeof result.catch === "function") result.catch(() => {})
    } catch (error) {
      console.warn("ssh-manager log cleanup failed", error)
    }
  }

  // Removes old per-session logs left behind by a crash or force-quit. Only regular files
  // owned by this user inside our own log directory, older than a day, and never symlinks.
  function cleanupStaleLogs() {
    try {
      const pending = Process.RunAsync({
        program: "/bin/sh",
        args: [
          "-c",
          'd=$1; [ -L "$d" ] && exit 0; [ ! -d "$d" ] && exit 0; [ -O "$d" ] || exit 0; for f in "$d"/*.log; do [ -f "$f" ] && [ ! -L "$f" ] && [ -O "$f" ] || continue; [ -n "$(find "$f" -prune -mtime +0 -print 2>/dev/null)" ] && rm -f -- "$f"; done',
          "sh",
          D.LOG_DIR,
        ],
        timeout: 5,
      })
      if (pending && typeof pending.catch === "function") {
        pending.catch((error) => console.warn("ssh-manager stale log cleanup failed", error))
      }
    } catch (error) {
      console.warn("ssh-manager stale log cleanup failed", error)
    }
  }

  function dropLogFile(session) {
    if (!session || !session.logPath) return
    const path = session.logPath
    session.logPath = ""
    removeLogFile(path)
  }

  // Remove a naturally closed session's log after trailing poll ticks have captured final
  // diagnostics into the in-memory session log.
  function scheduleLogCleanup(session, epoch, delay) {
    task.delay(delay, () => {
      if (epoch !== state.epoch) return
      if (findSession(session.hostId) !== session) return
      if (session.status === "closed" || session.status === "error" || session.status === "hostkey") {
        dropLogFile(session)
        bump()
      }
    })
  }

  function closeSession(hostId) {
    const index = state.sessions.findIndex((session) => session.hostId === hostId)
    if (index < 0) return

    const [session] = state.sessions.splice(index, 1)
    try {
      session.pty.Close()
    } catch (error) {
      console.warn("ssh-manager close failed", error)
    }
    dropLogFile(session)
    if (state.activeId === hostId) {
      state.activeId = state.sessions.length ? state.sessions[0].hostId : null
    }
    bump()
  }

  function disconnect(hostId) {
    closeSession(hostId)
  }

  function resetSessions() {
    state.epoch += 1
    const sessions = state.sessions
    state.sessions = []
    state.activeId = null
    state.connectingId = null
    for (const session of sessions) {
      try {
        session.pty.Close()
      } catch (error) {
        console.warn("ssh-manager close failed", error)
      }
      dropLogFile(session)
    }
    bump()
  }

  // Reveals the terminal dock for this session (OpenAsync is what opens it) and makes our
  // terminal the active/focused one so the dock shows the ssh tab.
  function revealTerminal(pty) {
    if (!pty || !pty.Id || !env.sessionId) return
    try {
      if (typeof Terminal.Select === "function") Terminal.Select(env.sessionId, pty.Id, true)
      if (typeof Terminal.OpenAsync === "function") {
        const pending = Terminal.OpenAsync(env.sessionId, false)
        if (pending && typeof pending.catch === "function") {
          pending.catch((error) => console.warn("ssh-manager terminal reveal failed", error))
        }
      }
    } catch (error) {
      console.warn("ssh-manager terminal reveal failed", error)
    }
  }

  function focusTerminal(session) {
    revealTerminal(session && session.pty)
  }

  function copyText(value, toastKey) {
    if (value === undefined || value === null || value === "") return
    try {
      System.CopyText(String(value))
      Toast.Info(T(toastKey || "copied"))
    } catch (error) {
      Toast.Error(D.errorText(error))
    }
  }

  async function copySshCommand(host) {
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    await pqc.ensureDetected()
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    const plan = pqc.plan(vault.getSettings())
    if (plan.errorKey) {
      Toast.Error(T("connect.failed"), T(plan.errorKey))
      return
    }
    copyText(D.sshCommand(host, plan.args), "ssh.copied")
  }

  function markLastConnected(hostId, expectedHost) {
    const at = D.isoUtc(Date.now())
    const hosts = allHosts()
    const current = hosts.find((host) => host && host.id === hostId)
    if (!current) return at
    if (expectedHost && !D.sameConnection(current, expectedHost)) return at
    if (current.lastConnectedAt !== at) {
      const pending = vault.touchHostConnected(hostId, expectedHost, at)
      if (pending && typeof pending.catch === "function") {
        pending.catch((error) => console.warn("ssh-manager last-connected save failed", error))
      }
    }
    return at
  }

  // Looks up the identity key (at connect time) and the known_hosts entry (after a successful
  // handshake) for the connection card's Security section. Results are stale-checked.
  function refreshKeyInfo(session, epoch, includeKnown) {
    if (!session) return
    const still = () => epoch === state.epoch && findSession(session.hostId) === session
    const source = session.host || {}
    if (!session.identityKey && source.auth === "key" && D.validKeyPath(source.keyPath)) {
      pqc
        .identityKey(source.keyPath)
        .then((info) => {
          if (!still() || !info) return
          session.identityKey = info
          bump()
        })
        .catch((error) => console.warn("ssh-manager identity key info failed", error))
    }
    if (includeKnown && !session.knownHostKey) {
      const spec = D.knownHostsKeySpec(source)
      if (spec) {
        pqc
          .knownHostKey(spec)
          .then((info) => {
            if (!still() || !info) return
            session.knownHostKey = info
            bump()
          })
          .catch((error) => console.warn("ssh-manager known host key info failed", error))
      }
    }
  }

  function markConnected(session, epoch) {
    if (epoch !== state.epoch) return
    if (findSession(session.hostId) !== session) return
    if (session.status === "connected") return
    if (!vault.isUnlocked()) return
    session.status = "connected"
    session.connectedAt = markLastConnected(session.hostId, session.host)
    session.error = ""
    session.errorKey = ""
    session.exitCode = undefined
    bump()
    tickDuration(epoch)
    refreshKeyInfo(session, epoch, true)
  }

  // Refreshes the panel every minute so the connected-session duration stays current.
  function tickDuration(epoch) {
    task.delay(60, () => {
      if (epoch !== state.epoch) return
      const hasConnected = state.sessions.some((session) => session.status === "connected")
      if (!hasConnected) return
      bump()
      tickDuration(epoch)
    })
  }

  // Watches one terminal's liveness. This build exposes no `Exited` signal on PtySession, so
  // poll `Running()`: the first tick (after the handshake window) promotes connecting to
  // connected, later ticks notice the process ending and mark the session closed. Stops on
  // session switch (epoch), on the session being closed/replaced, and once it has ended.
  function watchPty(session, epoch) {
    const step = (delay) => {
      task.delay(delay, () => {
        if (epoch !== state.epoch) return
        if (findSession(session.hostId) !== session) return
        let running = true
        try {
          running = typeof session.pty.Running === "function" ? !!session.pty.Running() : true
        } catch (error) {
          running = false
        }
        if (!running) {
          if (session.status === "connecting" || session.status === "connected") {
            session.status = "closed"
            scheduleLogCleanup(session, epoch, 3.5)
            bump()
          }
          return
        }
        if (session.status === "connecting") markConnected(session, epoch)
        step(1)
      })
    }
    step(1.2)
  }

  // ---- connection log ------------------------------------------------------------------------

  // Session state keeps only raw ssh output and structured notes (`{ key, params }` or raw
  // `{ text }`). Localized text is composed at render/copy time with the current language, so
  // switching the OpenCode language never leaves stale translations in saved session state.
  function noteText(T, note) {
    return note.text !== undefined ? note.text : T(note.key, note.params)
  }

  function sessionLog(session) {
    if (!session) return ""
    const lines = []
    for (const note of session.notes || []) lines.push(noteText(T, note))
    if (session.log) lines.push(session.log)
    if (session.logError) {
      const detail = session.logError === "unknown" ? T("error.unknown") : session.logError
      lines.push(T("log.unavailable", { detail }))
    }
    return D.cleanLog(lines.join("\n"))
  }

  // Returns `{ text, error }`: `text` is the raw ssh stderr, `error` a raw process error.
  async function readLogFile(path) {
    if (!path) return { text: "", error: "" }
    if (!D.validLogPath(path)) return { text: "", error: "invalid log path" }
    try {
      // Only read a bounded tail of a regular file in our log directory; never follow a
      // symlink or read a peer-controlled multi-megabyte log.
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: [
          "-c",
          'd=${1%/*}; if [ -L "$d" ] || [ ! -d "$d" ] || [ ! -O "$d" ] || [ -L "$1" ] || [ ! -f "$1" ] || [ ! -O "$1" ]; then exit 2; fi; exec tail -c "$2" -- "$1"',
          "sh",
          path,
          String(D.LOG_READ_BYTES),
        ],
        timeout: 10,
      })
      if (output && output.ok) return { text: typeof output.stdout === "string" ? output.stdout : "", error: "" }
      const detail = (output && (output.error || (output.stderr && output.stderr.trim()))) || "unknown"
      return { text: "", error: String(detail) }
    } catch (error) {
      console.warn("ssh-manager log read failed", error)
      return { text: "", error: D.errorText(error) }
    }
  }

  async function refreshLog(session) {
    if (!session || !session.logPath) return
    const result = await readLogFile(session.logPath)
    if (findSession(session.hostId) === session) applyLog(session, result)
  }

  function copyLog(session) {
    const text = sessionLog(session)
    if (text) copyText(text, "log.copied")
  }

  function applyLog(session, result) {
    if (result.error) {
      if (session.logError !== result.error) {
        session.logError = result.error
        bump()
      }
      return
    }
    if (session.logError) {
      session.logError = ""
      bump()
    }
    const clean = D.cleanLog(result.text)
    if (clean !== session.log) {
      session.log = clean
      bump()
    }
    const warning = PQ.hasPqcWarning(clean)
    if (!!session.pqWarning !== warning) {
      session.pqWarning = warning
      bump()
    }
    const issue = D.parseHostKeyError(clean)
    if (issue && !session.hostKeyIssue && session.status !== "hostkey" && session.status !== "connected") {
      handleHostKeyChange(session, session.epoch, issue)
      return
    }
    if (session.status === "error" || session.status === "closed") {
      const reason = D.parseFailureReason(clean)
      const failureKey = PQ.pqcFailureKey(clean, session.pqc)
      if (reason && session.error !== reason) {
        session.error = reason
        bump()
      }
      if (session.errorKey !== failureKey) {
        session.errorKey = failureKey
        bump()
      }
      if (failureKey && !session.pqFailureReported) {
        session.pqFailureReported = true
        Toast.Error(T("connect.failed"), T(failureKey))
      }
    }
  }

  function hasSecretReadyMarker(text) {
    return String(text || "")
      .split(/\r?\n/)
      .some((line) => line.trim() === D.SECRET_READY_MARKER)
  }

  // Polls the stderr log captured by the bash wrapper. The stored secret is typed into the PTY
  // only after the wrapper has disabled echo and written its readiness marker; the tagged line
  // also prevents early keyboard input from being mistaken for the secret.
  function pollLog(session, epoch, pendingSecret, vaultEpoch) {
    let trailing = 0
    let secret = pendingSecret || ""
    const secretStillCurrent = () =>
      vault.isUnlocked() && (vaultEpoch === undefined || vault.epoch() === vaultEpoch)
    const tick = async () => {
      if (epoch !== state.epoch) return
      if (findSession(session.hostId) !== session) return
      if (!session.logPath) return
      if (secret && !secretStillCurrent()) {
        // The vault epoch changed (for example the host password was rotated) or the vault was
        // locked after connect captured the secret. Never type the stale credential into the PTY.
        secret = ""
        session.secretSent = true
        bump()
      }
      const result = await readLogFile(session.logPath)
      if (epoch !== state.epoch) return
      if (findSession(session.hostId) !== session) return
      applyLog(session, result)
      if (secret && !session.secretSent && result.error === "" && hasSecretReadyMarker(result.text)) {
        if (epoch !== state.epoch || findSession(session.hostId) !== session) return
        if (!secretStillCurrent()) {
          secret = ""
          session.secretSent = true
          bump()
          return
        }
        session.secretSent = true
        try {
          session.pty.Write(D.secretLine(session.logToken, secret))
        } catch (error) {
          console.warn("ssh-manager secret write failed", error)
        }
        secret = ""
      }
      if (session.status === "hostkey" || session.hostKeyIssue) return
      const waitingSecret = !!secret && !session.secretSent && session.status !== "closed" && session.status !== "error"
      if (session.status === "connecting" || waitingSecret) {
        task.delay(waitingSecret ? 0.5 : 1, tick)
      } else if (trailing < 6) {
        trailing += 1
        task.delay(0.5, tick)
      }
    }
    task.delay(0.8, tick)
  }

  // ---- known_hosts host-key replacement ------------------------------------------------------

  async function localKnownHostEntry(file, spec) {
    const empty = { fingerprint: "", keyType: "", line: 0 }
    if (!D.validKnownHostsPath(file) || !spec) return empty
    try {
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: [
          "-c",
          'out=$(ssh-keygen -F "$1" -f "$2" 2>/dev/null) || exit 1; printf "%s\n" "$out" | sed -n "2p" | awk "{print \\$2, \\$3}" | ssh-keygen -lf -; printf "%s\n" "$out" | sed -n "1p"',
          "sh",
          spec,
          file,
        ],
        timeout: 10,
      })
      if (output && output.ok && typeof output.stdout === "string") {
        const match = /(SHA256:[A-Za-z0-9+/=]+|\b\d{2,4}:[0-9a-fA-F:]{10,})/.exec(output.stdout)
        const typeMatch = /\(([^()]+)\)/.exec(output.stdout)
        const lineMatch = /found: line (\d+)/.exec(output.stdout)
        return {
          fingerprint: match ? match[1] : "",
          keyType: typeMatch ? typeMatch[1] : "",
          line: lineMatch ? Number(lineMatch[1]) : 0,
        }
      }
    } catch (error) {
      console.warn("ssh-manager known_hosts fingerprint lookup failed", error)
    }
    return empty
  }

  async function knownHostsPath() {
    try {
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: ["-c", 'printf "%s" "$HOME/.ssh/known_hosts"'],
        timeout: 10,
      })
      const homePath = output && output.ok && typeof output.stdout === "string" ? output.stdout.trim() : ""
      if (D.validKnownHostsPath(homePath)) return homePath
    } catch (error) {
      console.warn("ssh-manager known_hosts path failed", error)
    }
    return ""
  }

  // Termius-style confirmation: show the new (and when available, old) fingerprint, and only
  // remove the stale known_hosts entry if the user explicitly agrees.
  async function handleHostKeyChange(session, epoch, issue) {
    if (epoch !== state.epoch) return
    if (findSession(session.hostId) !== session) return
    if (session.hostKeyIssue || session.hostKeyChecking) return
    session.hostKeyChecking = true
    try {
      const file = await knownHostsPath()
      const expectedSpec = D.knownHostsKeySpec(session.host)
      const matchesWarningFile = file && (issue.offendingFile === file || issue.knownHostsFile === file)
      const matchesHostSpec = !!expectedSpec && issue.hostSpec === expectedSpec
      const entry =
        matchesWarningFile && matchesHostSpec
          ? await localKnownHostEntry(file, expectedSpec)
          : { fingerprint: "", keyType: "", line: 0 }
      const old = entry.fingerprint
      if (epoch !== state.epoch || findSession(session.hostId) !== session) return
      const lineMatches = entry.line > 0 && issue.offendingLine === entry.line
      const typeMatches = !issue.keyType || !entry.keyType || issue.keyType === entry.keyType
      // A warning is only actionable when it names the local known_hosts path, the saved host
      // spec, the exact local entry line and key type, and that path actually contains a readable
      // entry. Remote banner text alone cannot satisfy the local entry-line binding.
      if (!file || !matchesWarningFile || !matchesHostSpec || !old || !lineMatches || !typeMatches) {
        session.hostKeyChecking = false
        session.status = "error"
        session.error = D.parseFailureReason(session.log) || ""
        try {
          if (session.pty && typeof session.pty.Close === "function") session.pty.Close()
        } catch (closeError) {
          console.warn("ssh-manager close failed", closeError)
        }
        dropLogFile(session)
        bump()
        return
      }
      session.hostKeyIssue = issue
      session.status = "hostkey"
      session.error = D.parseFailureReason(session.log) || ""
      try {
        session.pty.Close()
      } catch (error) {
        console.warn("ssh-manager close failed", error)
      }
      dropLogFile(session)
      session.hostKeyChecking = false
      bump()

      const ok = await Dialog.ConfirmAsync({
        title: T("hostkey.title"),
        body: T("hostkey.body", {
          name: D.displayName(session.host),
          fingerprint: issue.newFingerprint || T("hostkey.unknownFingerprint"),
          old: old || T("hostkey.unknownFingerprint"),
          file: (file || "~/.ssh/known_hosts") + ":" + issue.offendingLine,
        }),
        confirmLabel: T("hostkey.replace"),
        cancelLabel: T("cancel"),
        destructive: true,
      })
      if (!ok) {
        bump()
        return
      }
      await replaceHostKey(session, epoch)
    } catch (error) {
      console.warn("ssh-manager host key check failed", error)
      if (epoch === state.epoch && findSession(session.hostId) === session) {
        session.hostKeyChecking = false
        bump()
      }
    }
  }

  // Removes every known_hosts entry for this host/port with ssh-keygen -R, then reconnects.
  // Every connection uses StrictHostKeyChecking=accept-new, so the new key is recorded automatically.
  async function replaceHostKey(session, epoch) {
    if (!session || !session.hostKeyIssue || session.replacingKey) return
    if (epoch !== state.epoch || findSession(session.hostId) !== session) return
    session.replacingKey = true
    bump()
    const stale = () => epoch !== state.epoch || findSession(session.hostId) !== session
    try {
      const issue = session.hostKeyIssue
      const spec = D.knownHostsKeySpec(session.host)
      if (!spec || !D.validHost(session.host && session.host.host)) throw new Error(T("error.hostKeyRemove"))
      const file = await knownHostsPath(issue)
      if (stale()) {
        session.replacingKey = false
        return
      }
      const output = await Process.RunAsync({
        program: "ssh-keygen",
        args: file ? ["-f", file, "-R", spec] : ["-R", spec],
        timeout: 15,
      })
      if (stale()) {
        session.replacingKey = false
        return
      }
      if (!output || !output.ok) {
        const detail = (output && (output.error || (output.stderr && output.stderr.trim()))) || ""
        throw new Error(String(detail))
      }
      session.hostKeyIssue = null
      session.replacingKey = false
      session.status = "closed"
      session.error = ""
      const detail = output.stdout && output.stdout.trim()
      const notes = [
        { key: "hostkey.removedLog", params: { key: spec } },
        detail ? { text: detail } : { key: "hostkey.removedDesc", params: { key: spec } },
      ]
      bump()
      Toast.Success(T("hostkey.replaced"), T("hostkey.replacedDesc", { key: spec }))
      const current = allHosts().find((item) => item.id === session.hostId)
      if (!current || !D.sameConnection(current, session.host)) return
      reconnect(current, { notes })
    } catch (error) {
      if (stale()) return
      // Keep only raw process detail in session state; the generic fallback is localized at
      // display time.
      const detail = error && error.message ? String(error.message) : ""
      session.replacingKey = false
      session.error = detail
      bump()
      Toast.Error(T("hostkey.failed"), detail || T("error.hostKeyRemove"))
    }
  }

  // ---- connect / reconnect -------------------------------------------------------------------

  // Repairs an over-permissive private key file before ssh starts, never copying the key.
  // Returns "" on success or a localization key for a clear pre-connect error.
  async function prepareKeyFile(keyPath, directory) {
    try {
      const output = await Process.RunAsync({
        program: "/bin/sh",
        args: ["-c", D.KEY_PERM_SCRIPT, "sh"],
        env: { SSHM_KEY: keyPath, SSHM_DIR: directory || "" },
        timeout: 10,
      })
      return D.keyPermissionErrorKey(output)
    } catch (error) {
      console.warn("ssh-manager key permission check failed", error)
      return "error.keyPermission"
    }
  }

  async function connect(host, options) {
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    if (vault.state.busy) return
    if (state.connectingId !== null) return

    const existing = findSession(host.id)
    if (existing) {
      state.activeId = host.id
      bump()
      return
    }

    if (!Terminal.Available()) {
      Toast.Error(T("terminal.unavailable"))
      return
    }

    const epoch = state.epoch
    const vaultEpoch = vault.epoch()
    state.connectingId = host.id
    bump()

    const stale = () => epoch !== state.epoch || !vault.isUnlocked() || vault.epoch() !== vaultEpoch

    try {
      const directory = env.directory
      let secret = ""

      if (D.hasSecret(host) && host.auth !== "agent" && !D.isWindowsPath(directory)) {
        secret = (await vault.getSecret(host.id)) || ""
      }

      if (stale()) return
      const currentHost = allHosts().find((item) => item.id === host.id)
      if (!currentHost) return
      if (!D.sameConnection(currentHost, host)) return
      if (D.hasSecret(currentHost) !== D.hasSecret(host)) return
      // A line-oriented PTY wrapper cannot transport embedded line breaks/NULs; fall back to
      // the plain interactive path rather than mis-framing such a secret.
      if (/[\r\n\x00]/.test(secret)) secret = ""

      if (
        currentHost.auth === "key" &&
        D.validKeyPath(currentHost.keyPath) &&
        !D.isWindowsPath(directory) &&
        !D.isWindowsPath(currentHost.keyPath)
      ) {
        const keyError = await prepareKeyFile(currentHost.keyPath, directory)
        if (stale()) return
        if (findSession(host.id)) return
        const latest = allHosts().find((item) => item.id === host.id)
        if (!latest || !D.sameConnection(latest, host)) return
        if (keyError) {
          Toast.Error(T("connect.failed"), T(keyError))
          return
        }
      }

      // Resolve post-quantum policy against locally detected OpenSSH capabilities. `require`
      // fails closed here when the local client lacks the needed algorithms.
      await pqc.ensureDetected()
      if (stale()) return
      if (findSession(host.id)) return
      const latestHost = allHosts().find((item) => item.id === host.id)
      if (!latestHost || !D.sameConnection(latestHost, host)) return
      if (D.hasSecret(latestHost) !== D.hasSecret(host)) return
      const policy = vault.getSettings()
      const plan = pqc.plan(policy)
      if (plan.errorKey) {
        Toast.Error(T("connect.failed"), T(plan.errorKey))
        return
      }

      const args = D.sshArgs(host, secret !== "", plan.args)
      const label =
        String(host.name || host.host || "")
          .replace(/[\x00-\x1f\x7f]/g, " ")
          .slice(0, 80) || "SSH"
      let logToken = String(System.RandomId())
      if (!D.validLogToken(logToken)) logToken = logToken.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 128) || "ssh"
      const logPath = D.logPath(logToken)
      const notes = options && Array.isArray(options.notes) ? options.notes.slice() : []
      const wrapArgs = ["-c", secret ? D.WRAP : D.WRAP_PLAIN, label, D.LOG_DIR, logToken].concat(args)
      const spec = { directory, title: label, command: "/bin/bash", args: wrapArgs }
      const pty = Terminal.Create(spec)
      const session = {
        hostId: host.id,
        host,
        pty,
        epoch,
        status: "connecting",
        error: "",
        errorKey: "",
        pqc: { kex: plan.policy.kex, hostKey: plan.policy.hostKey },
        pqWarning: false,
        pqFailureReported: false,
        identityKey: null,
        knownHostKey: null,
        logToken,
        logPath,
        log: "",
        logError: "",
        notes,
        secretSent: false,
        hostKeyIssue: null,
        hostKeyChecking: false,
      }
      state.sessions.push(session)
      state.activeId = host.id
      refreshKeyInfo(session, epoch, false)

      // Adopted terminals render in the terminal dock; select+focus it so the dock reveals the
      // ssh tab and takes the keyboard.
      revealTerminal(pty)

      // This build's PtySession object carries no `Exited` signal (only Id/sessionId/Title/
      // Running/Close/Write), so liveness is tracked by polling `Running()`. Take the signal
      // too when a future build attaches it, for instant exit events.
      if (pty.Exited && typeof pty.Exited.Connect === "function") {
        pty.Exited.Connect((code) => {
          if (epoch !== state.epoch) return
          if (findSession(host.id) !== session) return
          if (session.status === "connecting" || session.status === "connected") {
            session.exitCode = code
            session.status = code === 0 || code === undefined ? "closed" : "error"
            scheduleLogCleanup(session, epoch, 3.5)
          }
          bump()
        })
      }

      watchPty(session, epoch)
      pollLog(session, epoch, secret, vaultEpoch)
      bump()
    } catch (error) {
      console.error("ssh-manager connect failed", error)
      Toast.Error(T("connect.failed"), vault.errorMessage(error))
    } finally {
      if (epoch === state.epoch) {
        state.connectingId = null
        bump()
      }
    }
  }

  function reconnect(host, options) {
    if (state.connectingId !== null) return
    if (findSession(host.id)) closeSession(host.id)
    return connect(host, options)
  }

  function selectHost(hostId) {
    if (!findSession(hostId)) return
    if (state.activeId === hostId) return
    state.activeId = hostId
    bump()
  }

  function toggleCollapsed() {
    state.collapsed = !state.collapsed
    bump()
  }

  // ---- local terminal ------------------------------------------------------------------------

  function openLocalTerminal() {
    if (!Terminal.Available()) {
      Toast.Error(T("terminal.unavailable"))
      return
    }
    // `Commands.Run` is denied to third-party plugins (they may only run their own commands),
    // so open the local shell through the Terminal service directly.
    try {
      if (typeof Terminal.New === "function") {
        const routed = Sessions && typeof Sessions.Routed === "function" ? Sessions.Routed() : null
        Terminal.New((routed && routed.id) || env.sessionId || undefined)
        return
      }
    } catch (error) {
      console.warn("ssh-manager local terminal failed", error)
    }
    Toast.Info(T("localTerminal.noCommand"))
  }

  return {
    cleanupStaleLogs,
    findSession,
    closeSession,
    disconnect,
    resetSessions,
    focusTerminal,
    copyText,
    copySshCommand,
    refreshLog,
    copyLog,
    sessionLog,
    replaceHostKey,
    connect,
    reconnect,
    selectHost,
    toggleCollapsed,
    openLocalTerminal,
  }
}

module.exports = { createSessions }
