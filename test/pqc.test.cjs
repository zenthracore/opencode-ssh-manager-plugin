"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const P = require("../gui/pqc")

test("buildPlan turns policies and local capabilities into explicit ssh options", () => {
  const caps = {
    kex: ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"],
    hostKey: ["ssh-mldsa44-ed25519"],
  }
  assert.deepEqual(P.buildPlan({ kex: "auto", hostKey: "auto" }, caps).args, [])

  const prefer = P.buildPlan({ kex: "prefer", hostKey: "prefer" }, caps)
  assert.deepEqual(prefer.kexArgs, [
    "-o",
    "KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
  ])
  assert.deepEqual(prefer.hostKeyArgs, ["-o", "HostKeyAlgorithms=^ssh-mldsa44-ed25519"])
  assert.equal(prefer.errorKey, "")
  assert.equal(prefer.kexSupported, true)
  assert.equal(prefer.hostKeySupported, true)

  const strict = P.buildPlan({ kex: "require", hostKey: "require" }, caps)
  assert.deepEqual(strict.kexArgs, [
    "-o",
    "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
  ])
  assert.deepEqual(strict.hostKeyArgs, ["-o", "HostKeyAlgorithms=ssh-mldsa44-ed25519"])
  assert.deepEqual(strict.args, [...strict.kexArgs, ...strict.hostKeyArgs])

  // Unknown ssh -Q names are ignored and candidate order stays stable.
  const filtered = P.buildPlan(
    { kex: "prefer", hostKey: "prefer" },
    { kex: ["sntrup761x25519-sha512", "curve25519-sha256"], hostKey: ["ssh-ed25519"] },
  )
  assert.deepEqual(filtered.args, ["-o", "KexAlgorithms=^sntrup761x25519-sha512"])

  // Without local support prefer/auto add nothing; require fails closed.
  const none = { kex: [], hostKey: [] }
  assert.deepEqual(P.buildPlan({ kex: "prefer", hostKey: "prefer" }, none).args, [])
  const missingKex = P.buildPlan({ kex: "require", hostKey: "auto" }, none)
  assert.equal(missingKex.errorKey, "error.pqClient")
  assert.deepEqual(missingKex.args, [])
  const missingHostKey = P.buildPlan({ kex: "auto", hostKey: "require" }, { kex: caps.kex, hostKey: [] })
  assert.equal(missingHostKey.errorKey, "error.pqHostKeyClient")
  assert.deepEqual(missingHostKey.args, [])

  assert.deepEqual(P.normalizePolicy({ kex: "bogus", hostKey: 42 }), { kex: "prefer", hostKey: "auto" })
})

test("parseKnownHostKey returns the last non-comment match and tags ML-DSA as PQ", () => {
  const classical =
    "# Host 203.0.113.21 found: line 3\n203.0.113.21 ssh-ed25519 SHA256:OldClassicalFingerprintValue1234567890\n"
  assert.deepEqual(P.parseKnownHostKey(classical), {
    type: "ssh-ed25519",
    fingerprint: "SHA256:OldClassicalFingerprintValue1234567890",
    pq: false,
  })
  const changed = [
    "# Host 203.0.113.21 found: line 1",
    "203.0.113.21 ssh-mldsa44-ed25519 SHA256:NewPqFingerprintValue1234567890abcd",
    "203.0.113.21 ssh-ed25519 SHA256:NewClassicalFingerprintValue",
  ].join("\n")
  const last = P.parseKnownHostKey(changed)
  assert.equal(last.type, "ssh-ed25519", "the last entry is the effective known_hosts key")
  assert.equal(last.pq, false)
  assert.deepEqual(
    P.parseKnownHostKey("203.0.113.21 ssh-mldsa44-ed25519-cert SHA256:PqCertFingerprintValue1234567890\n"),
    { type: "ssh-mldsa44-ed25519-cert", fingerprint: "SHA256:PqCertFingerprintValue1234567890", pq: true },
  )
  assert.equal(P.parseKnownHostKey(""), null)
  assert.equal(P.parseKnownHostKey("# Host 203.0.113.21 found: line 1\n"), null)
})

test("parseIdentityKey reads ssh-keygen -l output and recognizes ML-DSA variants", () => {
  assert.deepEqual(P.parseIdentityKey("256 SHA256:IdentityFingerprintValue1234567890 me@host (ED25519)\n"), {
    type: "ED25519",
    fingerprint: "SHA256:IdentityFingerprintValue1234567890",
    pq: false,
  })
  assert.deepEqual(P.parseIdentityKey("256 SHA256:PqIdentityFingerprintValue123456 me@host (ML-DSA-44)\n"), {
    type: "ML-DSA-44",
    fingerprint: "SHA256:PqIdentityFingerprintValue123456",
    pq: true,
  })
  assert.deepEqual(P.parseIdentityKey("256 SHA256:PqIdentityFingerprintValue123456 me@host (MLDSA44)\n"), {
    type: "MLDSA44",
    fingerprint: "SHA256:PqIdentityFingerprintValue123456",
    pq: true,
  })
  assert.equal(P.parseIdentityKey("not a key"), null)
})

test("failure mapping only applies when the matching policy requires PQ", () => {
  const kexFail = "no matching key exchange method found"
  const hostFail = "no matching host key type found"
  assert.equal(P.pqcFailureKey(kexFail, { kex: "prefer", hostKey: "auto" }), "")
  assert.equal(P.pqcFailureKey(hostFail, { kex: "auto", hostKey: "prefer" }), "")
  assert.equal(P.pqcFailureKey(kexFail, { kex: "require", hostKey: "auto" }), "error.pqKexServer")
  assert.equal(P.pqcFailureKey(hostFail, { kex: "require", hostKey: "require" }), "error.pqHostKeyServer")
  assert.equal(P.pqcFailureKey(hostFail, { kex: "auto", hostKey: "require" }), "error.pqHostKeyServer")
  assert.equal(P.pqcFailureKey("other error", { kex: "require", hostKey: "require" }), "")
  assert.equal(P.pqcFailureKey(kexFail, null), "")
})

test("post-quantum warning detection matches OpenSSH output", () => {
  assert.equal(P.hasPqcWarning("Warning: connection is not using a post-quantum key exchange algorithm."), true)
  assert.equal(P.hasPqcWarning("debug1: kex: algorithm: mlkem768x25519-sha256"), false)
})
