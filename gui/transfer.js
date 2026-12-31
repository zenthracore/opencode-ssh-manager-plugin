"use strict"

// Settings actions: JSON export/import, Termial backup import and "delete all hosts".

const D = require("./definition")
const Crypto = require("./crypto")
const Export = require("./export")

// Technical errors thrown by the pure crypto module and import validation are mapped to
// localized messages only when shown; nothing translated is stored in host or settings state.
const ERROR_KEYS = {
  "Wrong password or corrupted Termial backup": "error.badTermialPassword",
  "Unsupported Termial backup format": "error.unsupportedTermial",
  "Wrong password or corrupted export": "error.badExportPassword",
  "Unsupported encrypted export format": "error.unsupportedExport",
  "Invalid saved password in export": "error.invalidExportSecret",
  "Could not generate secure random bytes": "error.random",
  "Invalid random byte count": "error.random",
  "No hosts in file": "error.noHostsInFile",
  "No hosts found in backup": "error.noHostsFoundInBackup",
  "Could not read the selected file": "error.readFile",
  "Too many hosts": "error.tooManyHosts",
  "File is too large": "error.fileTooLarge",
}

function createTransfer(app) {
  const { env, services, settings, bump, vault } = app
  const { Dialog, Toast, System, Workspace, Process } = services
  const T = env.T

  const allHosts = () => env.hosts()

  function shownError(error) {
    const raw = D.errorText(error)
    const key = ERROR_KEYS[raw]
    if (key) return T(key)
    if (error && error.vaultKey) return vault.errorMessage(error)
    return raw
  }

  function lockedGuard() {
    if (vault.isUnlocked()) return false
    Toast.Error(T("vault.lockedTitle"), T("vault.lockedHint"))
    return true
  }

  function requireImportBounds(text) {
    if (typeof text !== "string") throw new Error("Could not read the selected file")
    if (text.length > D.MAX_IMPORT_BYTES || Crypto.utf8Encode(text).length > D.MAX_IMPORT_BYTES) {
      throw new Error("File is too large")
    }
    return text
  }

  function planError(message) {
    const error = new Error(message)
    error.preserve = true
    return error
  }

  function freshId(taken) {
    for (let attempt = 0; attempt < 64; attempt += 1) {
      const id = System.RandomId()
      if (D.validHostId(id) && !taken.has(id)) return id
    }
    throw new Error("No hosts in file")
  }

  function openSettings() {
    // Never clear busy flags of an operation that is still running.
    bump()
    Dialog.Open("settings")
  }

  function closeSettings() {
    if (anyBusy()) return
    Dialog.Close()
  }

  // Reads a file chosen in the native picker with a hard byte cap on the read itself. The
  // workspace API returns a complete string, so the bounded local process read is tried first
  // and any oversized result is rejected before UTF-8 re-encoding or parsing. A workspace read is
  // used only as a fallback when the local process cannot read the selected path.
  async function readTextFile(path) {
    await guardFileSize(path)
    const windows = D.isWindowsPath(path)
    const limit = D.MAX_IMPORT_BYTES + 4
    let text = null
    let processError = "Could not read the selected file"
    try {
      const output = windows
        ? await Process.RunAsync({
            program: "powershell",
            args: [
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $limit = [int]$env:SSHM_LIMIT; $fs = [System.IO.File]::Open($env:SSHM_FILE, 'Open', 'Read', 'ReadWrite'); try { $b = New-Object byte[] $limit; $total = 0; while ($total -lt $limit) { $n = $fs.Read($b, $total, $limit - $total); if ($n -le 0) { break }; $total += $n }; if ($total -gt 0) { [Console]::OpenStandardOutput().Write($b, 0, $total) } } finally { $fs.Dispose() }",
            ],
            env: { SSHM_FILE: path, SSHM_LIMIT: String(limit) },
            timeout: 30,
          })
        : await Process.RunAsync({
            program: "/bin/sh",
            args: ["-c", 'head -c "$2" -- "$1"', "sh", path, String(limit)],
            timeout: 30,
          })
      if (output && output.ok) {
        text = typeof output.stdout === "string" ? output.stdout : ""
      } else {
        processError = (output && (output.error || (output.stderr && output.stderr.trim()))) || processError
      }
    } catch (error) {
      processError = D.errorText(error) || processError
    }

    if (text === null) {
      // The workspace read materializes the whole file, so re-check the size immediately
      // before it: the earlier probe is advisory only and a file swapped in after it may
      // exceed the cap.
      await guardFileSize(path)
      try {
        const result = await Workspace.ReadFileAsync(path)
        if (result && typeof result.text === "string") text = result.text
        else if (result && result.error) console.warn("ssh-manager workspace read failed", result.error)
      } catch (error) {
        console.warn("ssh-manager workspace read failed", error)
      }
    }
    if (text === null) throw new Error(String(processError))
    if (text.length > D.MAX_IMPORT_BYTES) throw new Error("File is too large")
    return requireImportBounds(text)
  }

  async function guardFileSize(path) {
    const windows = D.isWindowsPath(path)
    let output
    try {
      output = windows
        ? await Process.RunAsync({
            program: "powershell",
            args: [
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              "[string](Get-Item -LiteralPath $env:SSHM_FILE).Length",
            ],
            env: { SSHM_FILE: path },
            timeout: 10,
          })
        : await Process.RunAsync({
            program: "/bin/sh",
            args: ["-c", 'wc -c < "$1"', "sh", path],
            timeout: 10,
          })
    } catch (error) {
      throw new Error("Could not read the selected file")
    }
    if (!output || !output.ok || typeof output.stdout !== "string") {
      throw new Error("Could not read the selected file")
    }
    const size = Number(output.stdout.trim())
    if (!Number.isFinite(size) || size < 0) throw new Error("Could not read the selected file")
    if (size > D.MAX_IMPORT_BYTES) throw new Error("File is too large")
  }

  const anyBusy = () =>
    settings.exportBusy ||
    settings.exportEncryptedBusy ||
    settings.importBusy ||
    settings.termialBusy ||
    settings.clearBusy ||
    vault.state.busy

  // Chunked pure-JS PBKDF2/AES-GCM yields to the frame clock so a large export/import cannot
  // trip the host watchdog. Random bytes come from the OS via the process capability.
  const exportScheduler = () => ({
    wait: () => task.wait(),
    now: () => System.Now(),
    active: true,
  })

  function exportRandom(count) {
    const windows = typeof process !== "undefined" && !!process && process.platform === "win32"
    return Crypto.randomBytesAsync(count, (spec) => Process.RunAsync(spec), { windows })
  }

  async function promptExportPassword() {
    const first = await Dialog.PromptAsync({
      title: T("settings.exportPassword"),
      placeholder: T("settings.exportPasswordPlaceholder"),
      secret: true,
    })
    if (!first) return ""
    if (first.length < Export.MIN_EXPORT_PASSWORD) {
      Toast.Error(T("settings.exportPasswordTooShort"))
      return ""
    }
    const second = await Dialog.PromptAsync({
      title: T("settings.exportPasswordRepeat"),
      placeholder: T("settings.exportPasswordRepeatPlaceholder"),
      secret: true,
    })
    if (!second) return ""
    if (first !== second) {
      Toast.Error(T("settings.exportPasswordMismatch"))
      return ""
    }
    return first
  }

  // Reads the stored password / key passphrase for every exported host that claims one. Only
  // called for encrypted exports after the user explicitly enables "Include saved passwords";
  // plaintext exports never touch secrets.
  async function collectExportSecrets(hosts) {
    const secrets = new Map()
    for (const host of hosts) {
      if (!host || !D.hasSecret(host) || host.auth === "agent") continue
      const value = await vault.getSecret(host.id)
      if (typeof value === "string" && value !== "") secrets.set(host.id, value)
    }
    return secrets
  }

  async function exportHosts() {
    if (anyBusy()) return
    if (lockedGuard()) return
    settings.exportBusy = true
    bump()
    try {
      const now = System.Now()
      const hosts = allHosts()
      const payload = JSON.stringify({ version: 1, exportedAt: D.isoUtc(now), hosts }, null, 2)
      const name = "ssh-hosts-" + D.isoUtc(now).slice(0, 10) + ".json"
      const ok = await Workspace.SaveFileAsAsync(name, payload)
      if (ok) Toast.Success(T("settings.exported"))
    } catch (error) {
      Toast.Error(T("settings.exportFailed"), shownError(error))
    } finally {
      settings.exportBusy = false
      bump()
    }
  }

  async function exportEncryptedHosts() {
    if (anyBusy()) return
    if (lockedGuard()) return
    const includeSecrets = settings.includeSecrets === true
    if (includeSecrets) {
      const confirmed = await Dialog.ConfirmAsync({
        title: T("settings.includeSecretsConfirmTitle"),
        body: T("settings.includeSecretsConfirmBody"),
        confirmLabel: T("settings.includeSecretsConfirmAction"),
        cancelLabel: T("cancel"),
        destructive: true,
      })
      if (!confirmed) return
      if (anyBusy()) return
      if (lockedGuard()) return
    }
    const password = await promptExportPassword()
    if (!password) return
    if (anyBusy()) return
    if (lockedGuard()) return
    settings.exportEncryptedBusy = true
    const exportEpoch = vault.epoch()
    const exportAborted = () => {
      if (vault.isUnlocked() && vault.epoch() === exportEpoch) return false
      Toast.Error(T("vault.lockedTitle"), T("vault.lockedHint"))
      return true
    }
    bump()
    try {
      const now = System.Now()
      const exportedAt = D.isoUtc(now)
      const hosts = allHosts()
      const payload = { version: 1, exportedAt, hosts }
      if (includeSecrets) payload.secrets = Object.fromEntries(await collectExportSecrets(hosts))
      if (exportAborted()) return
      const plain = JSON.stringify(payload)
      const envelope = await Export.encryptExportAsync(plain, password, {
        random: exportRandom,
        sched: exportScheduler(),
        includeSecrets,
      })
      if (exportAborted()) return
      const name = "ssh-hosts-" + exportedAt.slice(0, 10) + ".encrypted.json"
      const ok = await Workspace.SaveFileAsAsync(name, JSON.stringify(envelope, null, 2))
      if (ok) {
        Toast.Success(T(includeSecrets ? "settings.exportedEncryptedWithSecrets" : "settings.exportedEncrypted"))
      }
    } catch (error) {
      Toast.Error(T("settings.exportFailed"), shownError(error))
    } finally {
      // The sensitive option is opt-in per export: never leave it armed for the next backup once
      // an encrypted export has actually started, even if it was aborted by a lock.
      if (includeSecrets) settings.includeSecrets = false
      settings.exportEncryptedBusy = false
      bump()
    }
  }

  async function importHosts() {
    if (anyBusy()) return
    if (lockedGuard()) return
    const picked = await Workspace.PickFileAsync({ title: T("settings.importTitle"), extensions: ["json"] })
    const path = picked && picked[0]
    if (!path) return
    if (anyBusy()) return
    if (lockedGuard()) return
    const importEpoch = vault.epoch()

    settings.importBusy = true
    bump()
    try {
      const text = await readTextFile(path)
      // Let the busy state paint before the parse; JSON.parse itself is native and fast.
      await task.wait()
      let data = JSON.parse(text)
      let header = null
      if (Export.isEncryptedExport(data)) {
        // Reject unsupported/weak/oversized KDF headers before asking for a password.
        header = Export.parseEncryptedExport(data)
        if (!header) throw new Error("Unsupported encrypted export format")
        const password = await Dialog.PromptAsync({
          title: T("settings.importPassword"),
          placeholder: T("settings.importPasswordPlaceholder"),
          secret: true,
        })
        if (!password) return
        if (lockedGuard()) return
        data = await Export.decryptExportAsync(data, password, exportScheduler())
        if (!vault.isUnlocked()) {
          lockedGuard()
          return
        }
        if (vault.state.busy || vault.epoch() !== importEpoch) return
      }
      const raw = Array.isArray(data) ? data : data && Array.isArray(data.hosts) ? data.hosts : []
      if (raw.length > D.MAX_IMPORT_HOSTS) throw new Error("Too many hosts")
      const imported = []
      for (let index = 0; index < raw.length; index += 1) {
        const record = D.normalizeImportedHost(raw[index])
        if (record) imported.push(record)
        // Very large exports must not hold the program hostage between awaits.
        if (index % 256 === 255) await task.wait()
      }
      if (!imported.length) throw new Error("No hosts in file")

      // Secrets are honoured only from an authenticated version 3 encrypted export whose header
      // says they were included. Plaintext files and legacy v2 exports can never smuggle them in.
      const secretsAllowed =
        !!header && header.version === Export.EXPORT_VERSION && header.secretsIncluded === true
      let rawSecrets = null
      if (secretsAllowed) {
        const value =
          data && typeof data === "object" && !Array.isArray(data) ? data.secrets : undefined
        if (!value || typeof value !== "object" || Array.isArray(value)) {
          throw new Error("Invalid saved password in export")
        }
        rawSecrets = value
      }

      // Build the merge against the live host list each time commitImport evaluates it. In
      // Keychain mode commitImport awaits keychain writes and re-evaluates this plan so a host
      // removed or edited during those awaits is never resurrected from an earlier snapshot.
      const assignedIds = new Map()
      function buildPlan(existing) {
        const byId = new Map(existing.map((host) => [host.id, host]))
        const taken = new Set(byId.keys())
        const replacedIds = new Set()
        const secretUpdates = new Map()
        const usedSourceSecrets = new Set()
        for (let index = 0; index < imported.length; index += 1) {
          const sourceRecord = imported[index]
          const record = Object.assign({}, sourceRecord)
          const sourceId = sourceRecord.id
          let secret = ""
          if (rawSecrets && !usedSourceSecrets.has(sourceId) && Object.prototype.hasOwnProperty.call(rawSecrets, sourceId)) {
            // A duplicate id inside one file must not hand the same saved secret to two records.
            usedSourceSecrets.add(sourceId)
            const value = rawSecrets[sourceId]
            if (
              typeof value !== "string" ||
              value === "" ||
              value.length > D.MAX_SECRET_BYTES ||
              Crypto.utf8Encode(value).length > D.MAX_SECRET_BYTES
            ) {
              throw planError("Invalid saved password in export")
            }
            secret = value
          }
          const usableSecret = secret !== "" && record.auth !== "agent"
          const previous = byId.get(record.id)
          if (previous && D.sameConnection(previous, record)) {
            // Same identity: keep the existing keychain/vault binding unless the backup carries a
            // password for this host, in which case the backup value is restored.
            record.hasSecret = usableSecret || D.hasSecret(previous)
            replacedIds.add(record.id)
          } else if (previous) {
            // Different connection identity: never let an imported record reuse host-<id>.
            // Cache the fresh id per imported record so repeated plan evaluations are stable.
            let fresh = assignedIds.get(index)
            if (!fresh || taken.has(fresh)) {
              fresh = freshId(taken)
              assignedIds.set(index, fresh)
            }
            record.id = fresh
            record.hasSecret = usableSecret
          } else {
            // No local host: trust only a secret that actually arrived inside the encrypted file,
            // never a bare hasSecret flag from the file.
            record.hasSecret = usableSecret
          }
          if (usableSecret) secretUpdates.set(record.id, secret)
          byId.set(record.id, record)
          taken.add(record.id)
        }
        if (byId.size > D.MAX_HOSTS) throw planError("Too many hosts")
        return {
          hosts: [...byId.values()],
          secretUpdates,
          meta: { replacedIds, restored: secretUpdates.size, rotateEpoch: secretUpdates.size > 0 },
        }
      }
      if (!vault.isUnlocked()) {
        lockedGuard()
        return
      }
      if (vault.state.busy || vault.epoch() !== importEpoch) return
      const committed = await vault.commitImport(buildPlan)
      if (!committed || !committed.ok) {
        const error = (committed && committed.error) || new Error("Could not save changes to the vault")
        if (committed && committed.rollbackIncomplete) error.rollbackIncomplete = true
        throw error
      }
      // Replacing a host record invalidates any live session bound to its old metadata.
      for (const id of committed.replacedIds || []) {
        if (env.findSession(id)) env.closeSession(id)
      }
      bump()
      const restored = committed.restored || 0
      Toast.Success(
        T("settings.imported"),
        restored > 0
          ? T("settings.importedSecretsCount", { hosts: imported.length, secrets: restored })
          : T("settings.importedCount", { count: imported.length }),
      )
    } catch (error) {
      Toast.Error(
        T("settings.importFailed"),
        error && error.rollbackIncomplete ? T("settings.importRollbackFailed") : shownError(error),
      )
    } finally {
      settings.importBusy = false
      bump()
    }
  }

  async function importTermial() {
    if (anyBusy()) return
    if (lockedGuard()) return
    const picked = await Workspace.PickFileAsync({ title: T("settings.termialImportTitle"), extensions: ["termial", "json"] })
    const path = picked && picked[0]
    if (!path) return
    if (anyBusy()) return
    if (lockedGuard()) return

    const password = await Dialog.PromptAsync({
      title: T("settings.termialPassword"),
      placeholder: T("settings.termialPasswordPlaceholder"),
      secret: true,
    })
    if (!password) return
    if (anyBusy()) return
    if (lockedGuard()) return
    const termialEpoch = vault.epoch()

    settings.termialBusy = true
    bump()
    try {
      const text = await readTextFile(path)
      // The pure-JS decrypt (PBKDF2 100k + AES-GCM) runs chunked and yields to the frame
      // clock between chunks; a single synchronous pass would trip the host's watchdog and
      // abort the whole plugin half.
      await task.wait()
      const data = await Crypto.decryptTermialAsync(text, password, {
        wait: () => task.wait(),
        now: () => System.Now(),
      })
      const extracted = D.termialHosts(data, () => System.RandomId(), D.MAX_IMPORT_HOSTS)
      if (!extracted.length) throw new Error("No hosts found in backup")
      const incoming = extracted.map((source) => {
        const record = Object.assign({}, source)
        const secret = record._secret
        delete record._secret
        return { record, secret }
      })

      // Colliding ids always receive a fresh local id; secrets are committed atomically with
      // the host list through commitImport (one encrypted vault write in password mode, and
      // snapshot/rollback in Keychain mode). The plan is re-evaluated after keychain awaits so
      // concurrent host changes are preserved.
      const termialAssignedIds = new Map()
      function buildTermialPlan(existing) {
        const byId = new Map(existing.map((host) => [host.id, host]))
        const reserved = new Set(byId.keys())
        const secretUpdates = new Map()
        for (let index = 0; index < incoming.length; index += 1) {
          const item = incoming[index]
          const record = Object.assign({}, item.record)
          if (!D.validHostId(record.id) || reserved.has(record.id)) {
            let fresh = termialAssignedIds.get(index)
            if (!fresh || reserved.has(fresh)) {
              fresh = freshId(reserved)
              termialAssignedIds.set(index, fresh)
            }
            record.id = fresh
          }
          reserved.add(record.id)
          if (record.auth === "key" && !D.validKeyPath(record.keyPath)) {
            record.auth = "agent"
            record.keyPath = ""
          }
          let usable = false
          if (record.auth === "password" && item.secret) {
            const value = item.secret
            if (
              typeof value !== "string" ||
              value === "" ||
              value.length > D.MAX_SECRET_BYTES ||
              Crypto.utf8Encode(value).length > D.MAX_SECRET_BYTES
            ) {
              throw planError("Invalid saved password in export")
            }
            usable = true
            secretUpdates.set(record.id, value)
          }
          record.hasSecret = usable
          byId.set(record.id, record)
        }
        if (byId.size > D.MAX_HOSTS) throw planError("Too many hosts")
        return {
          hosts: [...byId.values()],
          secretUpdates,
          meta: { count: incoming.length, rotateEpoch: secretUpdates.size > 0 },
        }
      }

      if (!vault.isUnlocked()) {
        lockedGuard()
        return
      }
      if (vault.state.busy || vault.epoch() !== termialEpoch) return
      const committed = await vault.commitImport(buildTermialPlan)
      if (!committed || !committed.ok) {
        const error = (committed && committed.error) || new Error("Could not save changes to the vault")
        if (committed && committed.rollbackIncomplete) error.rollbackIncomplete = true
        throw error
      }
      bump()
      Toast.Success(T("settings.imported"), T("settings.importedCount", { count: committed.count || incoming.length }))
    } catch (error) {
      Toast.Error(
        T("settings.termialImportFailed"),
        error && error.rollbackIncomplete ? T("settings.importRollbackFailed") : shownError(error),
      )
    } finally {
      settings.termialBusy = false
      bump()
    }
  }

  async function clearAll() {
    if (anyBusy()) return
    if (lockedGuard()) return
    const ok = await Dialog.ConfirmAsync({
      title: T("settings.clearConfirm"),
      body: T("settings.clearConfirmDesc"),
      confirmLabel: T("settings.clear"),
      cancelLabel: T("cancel"),
      destructive: true,
    })
    if (!ok) return
    if (anyBusy()) return
    if (lockedGuard()) return

    settings.clearBusy = true
    bump()
    try {
      const result = await vault.clearAllHosts()
      if (!result || !result.ok) {
        const detail = result && result.rollbackIncomplete
          ? T("settings.clearRollbackFailed")
          : vault.errorMessage((result && result.error) || new Error("Could not save changes to the vault"))
        Toast.Error(T("settings.clearFailed"), detail)
        return
      }
      env.resetSessions()
      if (result.kept && result.kept.length) {
        Toast.Error(T("settings.clearFailed"), T("settings.clearFailedDesc", { count: result.kept.length }))
      } else {
        Toast.Success(T("settings.cleared"))
      }
      Dialog.Close()
    } finally {
      settings.clearBusy = false
      bump()
    }
  }

  return {
    openSettings,
    closeSettings,
    exportHosts,
    exportEncryptedHosts,
    importHosts,
    importTermial,
    clearAll,
  }
}

module.exports = { createTransfer }
