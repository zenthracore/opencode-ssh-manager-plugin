"use strict"

// Host store, host CRUD and the Add / Edit host form. Host data and credentials go through the
// encrypted vault (`vault.js`): in keychain mode secrets stay in the OS keychain (`host-<id>`),
// in password mode they live inside the encrypted vault payload.

const D = require("./definition")
const Crypto = require("./crypto")

function createHosts(app) {
  const { env, services, form, editors, bump, vault } = app
  const { Dialog, Toast, System, Workspace } = services
  const T = env.T

  const allHosts = () => vault.allHosts()

  function writeHosts(list) {
    return vault.writeHosts(list)
  }

  function lockedToast() {
    Toast.Error(T("vault.lockedTitle"), T("vault.lockedHint"))
  }

  function secretFailed(result) {
    return !!(result && result.error && result.error.vaultKey === "vault.error.locked")
  }

  // ---- host form -----------------------------------------------------------------------------

  function openForm(host) {
    if (form.busy) return
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    form.generation = (Number(form.generation) || 0) + 1
    form.id = host ? host.id : null
    form.auth =
      host && (host.auth === "key" || host.auth === "agent" || host.auth === "password")
        ? host.auth
        : host && host.keyPath
          ? "key"
          : "password"
    form.origAuth = form.auth
    form.origHost = host ? Object.assign({}, host) : null
    form.hasSecret = D.hasSecret(host)
    form.showSecret = false
    form.touched = false
    form.busy = false
    form.icon = D.resolveHostIcon(host && host.icon)
    form.color = D.resolveHostColor(host && host.color)

    editors.nameEd.SetText(host ? host.name || "" : "")
    editors.hostEd.SetText(host ? host.host || "" : "")
    editors.portEd.SetText(String(host && host.port ? host.port : 22))
    editors.userEd.SetText(host ? host.username || "" : "")
    editors.keyEd.SetText(host ? host.keyPath || "" : "")
    editors.secretEd.SetText("")
    editors.groupEd.SetText(host && typeof host.group === "string" ? host.group : "")

    bump()
    Dialog.Open("host")
  }

  function closeForm() {
    if (form.busy) return
    form.showSecret = false
    editors.secretEd.SetText("")
    Dialog.Close()
  }

  const savedSecretUsable = () => form.hasSecret && form.auth === form.origAuth

  // Shared by saveForm() and the form view (which hides errors until the user tried to save).
  function formErrors() {
    const secret = editors.secretEd.Text()
    const secretTooLong =
      secret.length > D.MAX_SECRET_BYTES || Crypto.utf8Encode(secret).length > D.MAX_SECRET_BYTES
    return {
      host: !D.validHost(editors.hostEd.Text().trim()),
      port: !D.validPort(Number(editors.portEd.Text())),
      user: !D.validUser(editors.userEd.Text().trim()),
      key: form.auth === "key" && !D.validKeyPath(editors.keyEd.Text().trim()),
      secret: secretTooLong,
    }
  }

  // Returns null when the form/pre-await host changed while the secret read was pending.
  async function readSecret() {
    if (!vault.isUnlocked()) {
      form.showSecret = false
      editors.secretEd.SetText("")
      return null
    }
    if (editors.secretEd.Text()) return editors.secretEd.Text()
    if (!form.id || !savedSecretUsable()) return ""
    const hostId = form.id
    const generation = form.generation
    const auth = form.auth
    const origAuth = form.origAuth
    const hadSecret = !!form.hasSecret
    const vaultEpoch = vault.epoch()
    let value = ""
    try {
      value = (await vault.getSecret(hostId)) || ""
    } catch (error) {
      console.warn("ssh-manager secret read failed", error)
      return null
    }
    if (
      form.id !== hostId ||
      form.generation !== generation ||
      form.auth !== auth ||
      form.origAuth !== origAuth ||
      !!form.hasSecret !== hadSecret ||
      !savedSecretUsable() ||
      !vault.isUnlocked() ||
      vault.epoch() !== vaultEpoch
    ) {
      return null
    }
    if (value) editors.secretEd.SetText(value)
    return value || ""
  }

  async function toggleSecret() {
    if (!vault.isUnlocked()) return
    const wasShown = form.showSecret
    if (!wasShown) {
      const value = await readSecret()
      if (value === null || !vault.isUnlocked()) return
    }
    form.showSecret = !wasShown
    bump()
  }

  async function copySecret() {
    if (!vault.isUnlocked()) return
    const epoch = vault.epoch()
    const value = await readSecret()
    if (!value || !vault.isUnlocked() || vault.epoch() !== epoch) return
    System.CopyText(value)
    Toast.Success(T("password.copied"))
  }

  async function browseKey() {
    try {
      const generation = form.generation
      const picked = await Workspace.PickFileAsync({ title: T("browse.title") })
      if (form.generation !== generation || form.busy) return
      const path = picked && picked[0]
      if (path) {
        editors.keyEd.SetText(path)
        bump()
      }
    } catch (error) {
      console.warn("ssh-manager key browse failed", error)
    }
  }

  async function saveForm() {
    if (form.busy) return
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    form.touched = true
    const errors = formErrors()

    if (errors.host || errors.port || errors.user || errors.key || errors.secret) {
      bump()
      return
    }

    // Snapshot every validated field before awaiting any secret operation. UI edits during the
    // transaction cannot change what this save commits.
    const generation = form.generation
    const formHostId = form.id
    const id = formHostId || System.RandomId()
    const auth = form.auth
    const origAuth = form.origAuth
    const hadSecret = !!form.hasSecret
    const secret = editors.secretEd.Text()
    const host = editors.hostEd.Text().trim()
    const record = {
      id,
      name: editors.nameEd.Text().trim() || host,
      host,
      port: Number(editors.portEd.Text()),
      username: editors.userEd.Text().trim(),
      auth,
      keyPath: auth === "key" ? editors.keyEd.Text().trim() : "",
      hasSecret: false,
      icon: D.resolveHostIcon(form.icon),
    }
    const color = D.resolveHostColor(form.color)
    if (color) record.color = color
    const group = editors.groupEd.Text().trim()
    if (group) record.group = group

    const keep = hadSecret && auth === origAuth
    const revoke = auth === "agent" || (secret === "" && !keep)
    const hasSecret = auth !== "agent" && (keep || secret !== "")
    const expectedOrig = form.origHost ? Object.assign({}, form.origHost) : null

    function hostPlan(existingHosts) {
      const list = existingHosts.slice()
      const nextRecord = Object.assign({}, record, { hasSecret })
      if (formHostId) {
        const index = list.findIndex((item) => item.id === formHostId)
        if (index < 0) throw new Error("Host no longer exists")
        const current = list[index]
        if (
          expectedOrig &&
          (!D.sameConnection(current, expectedOrig) || D.hasSecret(current) !== D.hasSecret(expectedOrig))
        ) {
          throw new Error("Host changed while saving")
        }
        list[index] = nextRecord
      } else {
        if (list.some((item) => item.id === id)) throw new Error("Host id already exists")
        list.push(nextRecord)
      }
      const secretUpdates = new Map()
      const secretDeletes = new Set()
      if (auth !== "agent" && secret !== "") secretUpdates.set(id, secret)
      else if (formHostId && revoke) secretDeletes.add(formHostId)
      return {
        hosts: list,
        secretUpdates,
        secretDeletes,
        meta: { rotateEpoch: secretUpdates.size > 0 },
      }
    }

    form.busy = true
    bump()

    try {
      // The vault serializes host-list and Keychain secret changes in one fenced transaction,
      // reads/restores the previous secret itself, and rejects stale form snapshots before
      // touching a credential.
      const stored = await vault.commitImport(hostPlan)
      if (!stored || !stored.ok) {
        const error = (stored && stored.error) || new Error("Could not save changes to the vault")
        if (error && error.vaultKey === "vault.error.locked") lockedToast()
        else
          Toast.Error(
            T("password.failed"),
            stored && stored.rollbackIncomplete ? T("settings.importRollbackFailed") : vault.errorMessage(error),
          )
        return
      }
      if (formHostId) {
        const saved = allHosts().find((item) => item.id === formHostId)
        const changed =
          !!saved &&
          ((expectedOrig && (!D.sameConnection(expectedOrig, saved) || D.hasSecret(expectedOrig) !== D.hasSecret(saved))) ||
            form.generation !== generation ||
            form.id !== formHostId)
        if (changed && env.findSession(formHostId)) env.closeSession(formHostId)
      }
      bump()
      Dialog.Close()
    } catch (error) {
      console.error("ssh-manager save failed", error)
      Toast.Error(T("password.failed"), vault.errorMessage(error))
    } finally {
      form.busy = false
      bump()
    }
  }

  function setIcon(id) {
    if (form.busy) return
    form.icon = D.resolveHostIcon(id)
    bump()
  }

  function setColor(value) {
    if (form.busy) return
    form.color = D.resolveHostColor(value)
    bump()
  }

  function setGroupText(text) {
    if (form.busy) return
    editors.groupEd.SetText(text)
    bump()
  }

  function setAuth(auth) {
    if (form.busy) return
    const next = auth === "key" || auth === "agent" ? auth : "password"
    if (next !== form.auth) {
      form.generation = (Number(form.generation) || 0) + 1
      editors.secretEd.SetText("")
      form.showSecret = false
    }
    form.auth = next
    bump()
  }

  // ---- host actions --------------------------------------------------------------------------

  function addHost() {
    openForm(null)
  }

  function editHost(host) {
    openForm(host)
  }

  async function removeHost(host) {
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }
    const ok = await Dialog.ConfirmAsync({
      title: T("remove.title"),
      body: D.displayName(host),
      confirmLabel: T("remove.confirm"),
      cancelLabel: T("cancel"),
      destructive: true,
    })
    if (!ok) return
    if (!vault.isUnlocked()) {
      lockedToast()
      return
    }

    const expected = Object.assign({}, host)
    function removePlan(existingHosts) {
      const current = existingHosts.find((item) => item.id === host.id)
      if (!current || !D.sameConnection(current, expected)) throw new Error("Host changed while removing")
      const hosts = existingHosts.filter((item) => item.id !== host.id)
      const secretDeletes = new Set()
      if (host && host.id) secretDeletes.add(host.id)
      return { hosts, secretUpdates: new Map(), secretDeletes, meta: {} }
    }

    // Serialized host+secret transaction: reads the old credential (failing closed on a read
    // error), deletes it, writes the host list, and conditionally restores the old credential if
    // the host write fails.
    const removed = await vault.commitImport(removePlan)
    if (!removed || !removed.ok) {
      const error = (removed && removed.error) || new Error("Could not save changes to the vault")
      const detail = secretFailed(error)
        ? vault.errorMessage(error)
        : removed && removed.rollbackIncomplete
          ? T("settings.importRollbackFailed")
          : T("password.deleteFailed")
      Toast.Error(T("password.failed"), detail)
      bump()
      return
    }

    if (env.findSession(host.id)) env.closeSession(host.id)
    bump()
  }

  return {
    allHosts,
    writeHosts,
    closeForm,
    formErrors,
    toggleSecret,
    copySecret,
    browseKey,
    saveForm,
    setIcon,
    setColor,
    setGroupText,
    setAuth,
    addHost,
    editHost,
    removeHost,
  }
}

module.exports = { createHosts }
