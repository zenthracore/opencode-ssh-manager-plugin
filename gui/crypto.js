"use strict"

// Pure JavaScript PBKDF2-HMAC-SHA256 + AES-256-GCM. Used to open encrypted Termial backups
// (`{ encrypted: true, version: 1, salt, data }`: base64 salt, data = IV(12) | tag(16) |
// ciphertext, key = PBKDF2(password, salt, 100000, SHA-256, 32)) and as the cryptographic core
// of the host-store vault (AES-256-GCM with AAD, PBKDF2 600000 for master-passphrase wrapping).
// The plugin window runtime has no Node modules and no WebCrypto, so the primitives live here.

// ---- base64 / UTF-8 -------------------------------------------------------------------------

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

function b64Encode(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes || [])
  let out = ""
  for (let i = 0; i < data.length; i += 3) {
    const b0 = data[i]
    const b1 = i + 1 < data.length ? data[i + 1] : 0
    const b2 = i + 2 < data.length ? data[i + 2] : 0
    out += B64[b0 >> 2] + B64[((b0 & 3) << 4) | (b1 >> 4)]
    out += i + 1 < data.length ? B64[((b1 & 15) << 2) | (b2 >> 6)] : "="
    out += i + 2 < data.length ? B64[b2 & 63] : "="
  }
  return out
}

function b64Decode(text) {
  const clean = String(text || "").replace(/[^A-Za-z0-9+/=]/g, "")
  const out = new Uint8Array((clean.length * 3) >> 2)
  let n = 0
  let buffer = 0
  let bits = 0
  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i]
    if (ch === "=") break
    const value = B64.indexOf(ch)
    if (value < 0) continue
    buffer = (buffer << 6) | value
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[n++] = (buffer >> bits) & 0xff
    }
  }
  return out.subarray(0, n)
}

function utf8Encode(text) {
  const str = String(text)
  const out = []
  for (let i = 0; i < str.length; i += 1) {
    let code = str.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00)
        i += 1
      }
    }
    if (code < 0x80) out.push(code)
    else if (code < 0x800) out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f))
    else if (code < 0x10000) out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f))
    else out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f))
  }
  return Uint8Array.from(out)
}

function utf8Decode(bytes) {
  let out = ""
  let i = 0
  while (i < bytes.length) {
    const b0 = bytes[i]
    let code
    if (b0 < 0x80) {
      code = b0
      i += 1
    } else if (b0 >= 0xc0 && b0 < 0xe0 && i + 1 < bytes.length) {
      code = ((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f)
      i += 2
    } else if (b0 >= 0xe0 && b0 < 0xf0 && i + 2 < bytes.length) {
      code = ((b0 & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)
      i += 3
    } else if (b0 >= 0xf0 && i + 3 < bytes.length) {
      code = ((b0 & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f)
      i += 4
    } else {
      code = 0xfffd
      i += 1
    }
    if (code > 0xffff) {
      code -= 0x10000
      out += String.fromCharCode(0xd800 + (code >> 10), 0xdc00 + (code & 0x3ff))
    } else {
      out += String.fromCharCode(code)
    }
  }
  return out
}

// ---- SHA-256 --------------------------------------------------------------------------------

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

const W = new Uint32Array(64)

// Compresses one 64-byte block at `offset` into state `h` (8 words).
function compress(h, block, offset) {
  for (let i = 0; i < 16; i += 1) {
    const p = offset + i * 4
    W[i] = ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0
  }
  for (let i = 16; i < 64; i += 1) {
    const a = W[i - 15]
    const b = W[i - 2]
    const s0 = (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) >>> 0
    const s1 = (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10)) >>> 0
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0
  }

  let a = h[0]
  let b = h[1]
  let c = h[2]
  let d = h[3]
  let e = h[4]
  let f = h[5]
  let g = h[6]
  let hh = h[7]

  for (let i = 0; i < 64; i += 1) {
    const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0
    const ch = (e & f) ^ (~e & g)
    const t1 = (hh + S1 + ch + K[i] + W[i]) >>> 0
    const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0
    const maj = (a & b) ^ (a & c) ^ (b & c)
    const t2 = (S0 + maj) >>> 0
    hh = g
    g = f
    f = e
    e = (d + t1) >>> 0
    d = c
    c = b
    b = a
    a = (t1 + t2) >>> 0
  }

  h[0] = (h[0] + a) >>> 0
  h[1] = (h[1] + b) >>> 0
  h[2] = (h[2] + c) >>> 0
  h[3] = (h[3] + d) >>> 0
  h[4] = (h[4] + e) >>> 0
  h[5] = (h[5] + f) >>> 0
  h[6] = (h[6] + g) >>> 0
  h[7] = (h[7] + hh) >>> 0
}

function sha256(data) {
  const h = new Uint32Array(IV)
  const len = data.length
  let pos = 0
  while (pos + 64 <= len) {
    compress(h, data, pos)
    pos += 64
  }
  const rem = len - pos
  const blocks = rem >= 56 ? 2 : 1
  const bits = len * 8
  const hi = Math.floor(bits / 0x100000000)
  const lo = bits >>> 0
  const final = new Uint8Array(blocks * 64)
  for (let i = 0; i < rem; i += 1) final[i] = data[pos + i]
  final[rem] = 0x80
  const fb = blocks * 64
  final[fb - 8] = (hi >>> 24) & 0xff
  final[fb - 7] = (hi >>> 16) & 0xff
  final[fb - 6] = (hi >>> 8) & 0xff
  final[fb - 5] = hi & 0xff
  final[fb - 4] = (lo >>> 24) & 0xff
  final[fb - 3] = (lo >>> 16) & 0xff
  final[fb - 2] = (lo >>> 8) & 0xff
  final[fb - 1] = lo & 0xff
  compress(h, final, 0)
  if (blocks === 2) compress(h, final, 64)
  const out = new Uint8Array(32)
  for (let i = 0; i < 8; i += 1) {
    out[i * 4] = (h[i] >>> 24) & 0xff
    out[i * 4 + 1] = (h[i] >>> 16) & 0xff
    out[i * 4 + 2] = (h[i] >>> 8) & 0xff
    out[i * 4 + 3] = h[i] & 0xff
  }
  return out
}

// ---- HMAC-SHA256 with precomputed pad states (PBKDF2 calls it 100000 times) -----------------

const PAD = new Uint8Array(64)

function hmacContext(key) {
  let k = key
  if (k.length > 64) k = sha256(k)
  const ipad = new Uint8Array(64)
  const opad = new Uint8Array(64)
  for (let i = 0; i < 64; i += 1) {
    const b = i < k.length ? k[i] : 0
    ipad[i] = b ^ 0x36
    opad[i] = b ^ 0x5c
  }
  const ipadState = new Uint32Array(IV)
  compress(ipadState, ipad, 0)
  const opadState = new Uint32Array(IV)
  compress(opadState, opad, 0)
  return {
    ipadState,
    opadState,
    state: new Uint32Array(8),
    inner: new Uint8Array(32),
    block: new Uint8Array(64),
  }
}

function copyState(dst, src) {
  dst[0] = src[0]
  dst[1] = src[1]
  dst[2] = src[2]
  dst[3] = src[3]
  dst[4] = src[4]
  dst[5] = src[5]
  dst[6] = src[6]
  dst[7] = src[7]
}

function stateToBytes(state, out) {
  for (let i = 0; i < 8; i += 1) {
    const v = state[i]
    out[i * 4] = (v >>> 24) & 0xff
    out[i * 4 + 1] = (v >>> 16) & 0xff
    out[i * 4 + 2] = (v >>> 8) & 0xff
    out[i * 4 + 3] = v & 0xff
  }
}

function fillPad(block, msgOffset, totalBytes) {
  // block already holds the message prefix; append 0x80, zeros and the 64-bit bit length.
  block[msgOffset] = 0x80
  for (let i = msgOffset + 1; i < 56; i += 1) block[i] = 0
  const bits = totalBytes * 8
  const hi = Math.floor(bits / 0x100000000)
  const lo = bits >>> 0
  block[56] = (hi >>> 24) & 0xff
  block[57] = (hi >>> 16) & 0xff
  block[58] = (hi >>> 8) & 0xff
  block[59] = hi & 0xff
  block[60] = (lo >>> 24) & 0xff
  block[61] = (lo >>> 16) & 0xff
  block[62] = (lo >>> 8) & 0xff
  block[63] = lo & 0xff
}

// HMAC over a 32-byte message (PBKDF2's repeated U). Returns the 32-byte output in `out`.
function hmac32(ctx, msg, out) {
  const state = ctx.state
  const block = ctx.block
  copyState(state, ctx.ipadState)
  for (let i = 0; i < 32; i += 1) block[i] = msg[i]
  fillPad(block, 32, 64 + 32)
  compress(state, block, 0)
  stateToBytes(state, ctx.inner)
  copyState(state, ctx.opadState)
  for (let i = 0; i < 32; i += 1) block[i] = ctx.inner[i]
  fillPad(block, 32, 64 + 32)
  compress(state, block, 0)
  stateToBytes(state, out)
}

function hmacGeneric(ctx, msg, out) {
  const state = ctx.state
  const block = ctx.block
  copyState(state, ctx.ipadState)
  let pos = 0
  const len = msg.length
  while (pos + 64 <= len) {
    compress(state, msg, pos)
    pos += 64
  }
  const rem = len - pos
  for (let i = 0; i < rem; i += 1) block[i] = msg[pos + i]
  // For messages that leave a partial block, total length is 64 + len.
  if (rem <= 55) {
    fillPad(block, rem, 64 + len)
    compress(state, block, 0)
  } else {
    block[rem] = 0x80
    for (let i = rem + 1; i < 64; i += 1) block[i] = 0
    compress(state, block, 0)
    fillPadZeroLength(block, 64 + len)
    compress(state, block, 0)
  }
  stateToBytes(state, ctx.inner)
  copyState(state, ctx.opadState)
  for (let i = 0; i < 32; i += 1) block[i] = ctx.inner[i]
  fillPad(block, 32, 64 + 32)
  compress(state, block, 0)
  stateToBytes(state, out)
}

function fillPadZeroLength(block, totalBytes) {
  const bits = totalBytes * 8
  const hi = Math.floor(bits / 0x100000000)
  const lo = bits >>> 0
  for (let i = 0; i < 56; i += 1) block[i] = 0
  block[56] = (hi >>> 24) & 0xff
  block[57] = (hi >>> 16) & 0xff
  block[58] = (hi >>> 8) & 0xff
  block[59] = hi & 0xff
  block[60] = (lo >>> 24) & 0xff
  block[61] = (lo >>> 16) & 0xff
  block[62] = (lo >>> 8) & 0xff
  block[63] = lo & 0xff
}

function pbkdf2Sha256(password, salt, iterations, dkLen) {
  const ctx = hmacContext(password)
  const out = new Uint8Array(dkLen)
  const block = new Uint8Array(salt.length + 4)
  block.set(salt)
  const u = new Uint8Array(32)
  const t = new Uint8Array(32)
  let offset = 0
  let index = 1
  while (offset < dkLen) {
    block[salt.length] = (index >>> 24) & 0xff
    block[salt.length + 1] = (index >>> 16) & 0xff
    block[salt.length + 2] = (index >>> 8) & 0xff
    block[salt.length + 3] = index & 0xff
    hmacGeneric(ctx, block, u)
    t.set(u)
    for (let i = 1; i < iterations; i += 1) {
      hmac32(ctx, u, u)
      for (let j = 0; j < 32; j += 1) t[j] ^= u[j]
    }
    const take = Math.min(32, dkLen - offset)
    out.set(t.subarray(0, take), offset)
    offset += take
    index += 1
  }
  return out
}

// ---- AES-256 (block cipher; GCM uses the forward cipher only) -------------------------------

const xtime = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff

const SBOX = new Uint8Array(256)
const MUL2 = new Uint8Array(256)
const MUL3 = new Uint8Array(256)
;(function initTables() {
  const exp = new Uint8Array(255)
  const log = new Uint8Array(256)
  let p = 1
  for (let i = 0; i < 255; i += 1) {
    exp[i] = p
    log[p] = i
    p ^= xtime(p)
  }
  const rotl8 = (x, n) => ((x << n) | (x >>> (8 - n))) & 0xff
  for (let i = 0; i < 256; i += 1) {
    const inv = i === 0 ? 0 : exp[(255 - log[i]) % 255]
    SBOX[i] = (inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63) & 0xff
    MUL2[i] = xtime(i)
    MUL3[i] = xtime(i) ^ i
  }
})()

function aesExpandKey(key) {
  const w = new Uint8Array(240)
  w.set(key)
  let rcon = 1
  for (let i = 8; i < 60; i += 1) {
    let t0 = w[(i - 1) * 4]
    let t1 = w[(i - 1) * 4 + 1]
    let t2 = w[(i - 1) * 4 + 2]
    let t3 = w[(i - 1) * 4 + 3]
    if (i % 8 === 0) {
      const tmp = t0
      t0 = SBOX[t1] ^ rcon
      t1 = SBOX[t2]
      t2 = SBOX[t3]
      t3 = SBOX[tmp]
      rcon = xtime(rcon)
    } else if (i % 8 === 4) {
      t0 = SBOX[t0]
      t1 = SBOX[t1]
      t2 = SBOX[t2]
      t3 = SBOX[t3]
    }
    w[i * 4] = w[(i - 8) * 4] ^ t0
    w[i * 4 + 1] = w[(i - 8) * 4 + 1] ^ t1
    w[i * 4 + 2] = w[(i - 8) * 4 + 2] ^ t2
    w[i * 4 + 3] = w[(i - 8) * 4 + 3] ^ t3
  }
  return w
}

const AES_S = new Uint8Array(16)

function aesEncryptBlock(rk, input, out) {
  const s = AES_S
  for (let i = 0; i < 16; i += 1) s[i] = input[i] ^ rk[i]

  for (let round = 1; round <= 14; round += 1) {
    for (let i = 0; i < 16; i += 1) s[i] = SBOX[s[i]]

    let t = s[1]
    s[1] = s[5]
    s[5] = s[9]
    s[9] = s[13]
    s[13] = t
    t = s[2]
    s[2] = s[10]
    s[10] = t
    t = s[6]
    s[6] = s[14]
    s[14] = t
    t = s[15]
    s[15] = s[11]
    s[11] = s[7]
    s[7] = s[3]
    s[3] = t

    if (round !== 14) {
      for (let c = 0; c < 4; c += 1) {
        const i = c * 4
        const a0 = s[i]
        const a1 = s[i + 1]
        const a2 = s[i + 2]
        const a3 = s[i + 3]
        s[i] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        s[i + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        s[i + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        s[i + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
      }
    }

    const base = round * 16
    for (let i = 0; i < 16; i += 1) s[i] ^= rk[base + i]
  }
  for (let i = 0; i < 16; i += 1) out[i] = s[i]
}

// ---- AES-256-GCM ----------------------------------------------------------------------------

function ghashMul(x, h) {
  let z0 = 0
  let z1 = 0
  let z2 = 0
  let z3 = 0
  let v0 = h[0]
  let v1 = h[1]
  let v2 = h[2]
  let v3 = h[3]
  for (let i = 0; i < 128; i += 1) {
    const bit = (x[i >> 5] >>> (31 - (i & 31))) & 1
    if (bit) {
      z0 ^= v0
      z1 ^= v1
      z2 ^= v2
      z3 ^= v3
    }
    const lsb = v3 & 1
    v3 = ((v3 >>> 1) | ((v2 & 1) << 31)) >>> 0
    v2 = ((v2 >>> 1) | ((v1 & 1) << 31)) >>> 0
    v1 = ((v1 >>> 1) | ((v0 & 1) << 31)) >>> 0
    v0 = v0 >>> 1
    if (lsb) v0 = (v0 ^ 0xe1000000) >>> 0
  }
  x[0] = z0 >>> 0
  x[1] = z1 >>> 0
  x[2] = z2 >>> 0
  x[3] = z3 >>> 0
}

function ghashBlock(x, h, block, offset) {
  x[0] ^= ((block[offset] << 24) | (block[offset + 1] << 16) | (block[offset + 2] << 8) | block[offset + 3]) >>> 0
  x[1] ^= ((block[offset + 4] << 24) | (block[offset + 5] << 16) | (block[offset + 6] << 8) | block[offset + 7]) >>> 0
  x[2] ^= ((block[offset + 8] << 24) | (block[offset + 9] << 16) | (block[offset + 10] << 8) | block[offset + 11]) >>> 0
  x[3] ^= ((block[offset + 12] << 24) | (block[offset + 13] << 16) | (block[offset + 14] << 8) | block[offset + 15]) >>> 0
  ghashMul(x, h)
}

function inc32(counter) {
  for (let i = 15; i >= 12; i -= 1) {
    counter[i] = (counter[i] + 1) & 0xff
    if (counter[i] !== 0) break
  }
}

// ---- cooperative chunking -------------------------------------------------------------------
//
// Psychoscript aborts a program that runs longer than 250ms without awaiting, and the abort
// kills the whole plugin half (uncatchable). The pure-JS crypto below is far heavier than that
// (PBKDF2 alone is ~100000 HMAC-SHA256 iterations), so the async entry points run it in
// adaptively sized synchronous chunks and hand control back to the host frame clock between
// chunks with `wait` (typically `() => task.wait()`).

function makeScheduler(control) {
  const wait = control && typeof control.wait === "function" ? control.wait : null
  const now = control && typeof control.now === "function" ? control.now : () => 0
  return { wait, now, active: !!wait }
}

// Runs `step(from, to)` over [0, total) in chunks. `step` may return the next position (when it
// overshoots `to` to finish a multi-unit item) or `false` to stop early. Between chunks the
// scheduler's `wait` is awaited, and the chunk size adapts to the measured step time.
async function runChunked(sched, total, step) {
  if (total <= 0 || !sched || typeof sched.wait !== "function") {
    step(0, total)
    return
  }
  let chunk = 4096
  let pos = 0
  while (pos < total) {
    const started = sched.now()
    const target = Math.min(pos + chunk, total)
    const next = step(pos, target)
    if (next === false) return
    pos = typeof next === "number" ? next : target
    const elapsed = sched.now() - started
    if (elapsed < 40) chunk = Math.min(chunk * 2, 1 << 16)
    else if (elapsed > 120) chunk = Math.max(Math.floor((chunk * 120) / Math.max(elapsed, 1)), 64)
    await sched.wait()
  }
}

async function b64DecodeAsync(text, sched) {
  const clean = String(text || "").replace(/[^A-Za-z0-9+/=]/g, "")
  const out = new Uint8Array((clean.length * 3) >> 2)
  let n = 0
  let buffer = 0
  let bits = 0
  await runChunked(sched, clean.length, (from, to) => {
    for (let i = from; i < to; i += 1) {
      const ch = clean[i]
      if (ch === "=") return false
      const value = B64.indexOf(ch)
      if (value < 0) continue
      buffer = (buffer << 6) | value
      bits += 6
      if (bits >= 8) {
        bits -= 8
        out[n++] = (buffer >> bits) & 0xff
      }
    }
    return to
  })
  return out.subarray(0, n)
}

async function utf8DecodeAsync(bytes, sched) {
  let out = ""
  let i = 0
  // A chunk may overshoot `target` by up to 3 bytes to finish a multi-byte sequence; the
  // returned position keeps the stream continuous across chunks.
  await runChunked(sched, bytes.length, (from, target) => {
    i = from
    while (i < bytes.length && i < target + 3) {
      const b0 = bytes[i]
      let code
      if (b0 < 0x80) {
        code = b0
        i += 1
      } else if (b0 >= 0xc0 && b0 < 0xe0 && i + 1 < bytes.length) {
        code = ((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f)
        i += 2
      } else if (b0 >= 0xe0 && b0 < 0xf0 && i + 2 < bytes.length) {
        code = ((b0 & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)
        i += 3
      } else if (b0 >= 0xf0 && i + 3 < bytes.length) {
        code = ((b0 & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f)
        i += 4
      } else {
        code = 0xfffd
        i += 1
      }
      if (code > 0xffff) {
        code -= 0x10000
        out += String.fromCharCode(0xd800 + (code >> 10), 0xdc00 + (code & 0x3ff))
      } else {
        out += String.fromCharCode(code)
      }
    }
    return i
  })
  return out
}

async function pbkdf2Sha256Async(password, salt, iterations, dkLen, sched) {
  const ctx = hmacContext(password)
  const out = new Uint8Array(dkLen)
  const block = new Uint8Array(salt.length + 4)
  block.set(salt)
  const u = new Uint8Array(32)
  const t = new Uint8Array(32)
  let offset = 0
  let index = 1
  while (offset < dkLen) {
    block[salt.length] = (index >>> 24) & 0xff
    block[salt.length + 1] = (index >>> 16) & 0xff
    block[salt.length + 2] = (index >>> 8) & 0xff
    block[salt.length + 3] = index & 0xff
    hmacGeneric(ctx, block, u)
    t.set(u)
    const rounds = iterations - 1
    await runChunked(sched, rounds, (from, to) => {
      for (let i = from; i < to; i += 1) {
        hmac32(ctx, u, u)
        for (let j = 0; j < 32; j += 1) t[j] ^= u[j]
      }
    })
    const take = Math.min(32, dkLen - offset)
    out.set(t.subarray(0, take), offset)
    offset += take
    index += 1
  }
  return out
}

// Shared GCM state so the sync and chunked paths, and decryption/encryption, run the same
// block loop. `aad` is optional additional authenticated data (a Uint8Array or a UTF-8 string);
// when present it is authenticated but not encrypted, exactly like OpenSSH/AES-GCM expects.
function gcmInit(key, iv, length, aad) {
  const rk = aesExpandKey(key)
  const zero = new Uint8Array(16)
  const hBlock = new Uint8Array(16)
  aesEncryptBlock(rk, zero, hBlock)
  const h = [
    ((hBlock[0] << 24) | (hBlock[1] << 16) | (hBlock[2] << 8) | hBlock[3]) >>> 0,
    ((hBlock[4] << 24) | (hBlock[5] << 16) | (hBlock[6] << 8) | hBlock[7]) >>> 0,
    ((hBlock[8] << 24) | (hBlock[9] << 16) | (hBlock[10] << 8) | hBlock[11]) >>> 0,
    ((hBlock[12] << 24) | (hBlock[13] << 16) | (hBlock[14] << 8) | hBlock[15]) >>> 0,
  ]

  const j0 = new Uint8Array(16)
  j0.set(iv.subarray(0, 12))
  j0[15] = 1

  const state = {
    rk,
    h,
    j0,
    counter: new Uint8Array(j0),
    stream: new Uint8Array(16),
    out: new Uint8Array(length),
    x: new Uint32Array(4),
    block: new Uint8Array(16),
    aadBytes: 0,
  }

  if (aad && aad.length) {
    const bytes = aad instanceof Uint8Array ? aad : utf8Encode(aad)
    state.aadBytes = bytes.length
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const n = Math.min(16, bytes.length - offset)
      for (let i = 0; i < 16; i += 1) state.block[i] = i < n ? bytes[offset + i] : 0
      ghashBlock(state.x, h, state.block, 0)
    }
  }
  return state
}

// Encrypts (`encrypting` true: plaintext in, ciphertext out, GHASH over the output) or decrypts
// (ciphertext in, plaintext out, GHASH over the input) whole 16-byte blocks [from, to).
function gcmBlocks(state, input, from, to, encrypting) {
  const { rk, h, counter, stream, out, x, block } = state
  for (let b = from; b < to; b += 1) {
    const offset = b * 16
    inc32(counter)
    aesEncryptBlock(rk, counter, stream)
    const end = Math.min(offset + 16, input.length)
    const n = end - offset
    for (let i = 0; i < n; i += 1) {
      const value = input[offset + i] ^ stream[i]
      out[offset + i] = value
      block[i] = encrypting ? value : input[offset + i]
    }
    for (let i = n; i < 16; i += 1) block[i] = 0
    ghashBlock(x, h, block, 0)
  }
}

// Final GHASH block (64-bit AAD bit length followed by 64-bit ciphertext bit length), then
// E_K(J0) XOR GHASH. Returns the 16-byte authentication tag without modifying the plaintext.
function gcmTag(state, ciphertextLength) {
  const { x, block, rk, stream, h, j0 } = state
  const aadBits = state.aadBytes * 8
  const aHi = Math.floor(aadBits / 0x100000000)
  const aLo = aadBits >>> 0
  const bits = ciphertextLength * 8
  const hi = Math.floor(bits / 0x100000000)
  const lo = bits >>> 0
  block[0] = (aHi >>> 24) & 0xff
  block[1] = (aHi >>> 16) & 0xff
  block[2] = (aHi >>> 8) & 0xff
  block[3] = aHi & 0xff
  block[4] = (aLo >>> 24) & 0xff
  block[5] = (aLo >>> 16) & 0xff
  block[6] = (aLo >>> 8) & 0xff
  block[7] = aLo & 0xff
  block[8] = (hi >>> 24) & 0xff
  block[9] = (hi >>> 16) & 0xff
  block[10] = (hi >>> 8) & 0xff
  block[11] = hi & 0xff
  block[12] = (lo >>> 24) & 0xff
  block[13] = (lo >>> 16) & 0xff
  block[14] = (lo >>> 8) & 0xff
  block[15] = lo & 0xff
  ghashBlock(x, h, block, 0)

  aesEncryptBlock(rk, j0, stream)
  const tag = new Uint8Array(16)
  for (let i = 0; i < 4; i += 1) {
    const word =
      (x[i] ^
        ((stream[i * 4] << 24) | (stream[i * 4 + 1] << 16) | (stream[i * 4 + 2] << 8) | stream[i * 4 + 3])) >>>
      0
    tag[i * 4] = (word >>> 24) & 0xff
    tag[i * 4 + 1] = (word >>> 16) & 0xff
    tag[i * 4 + 2] = (word >>> 8) & 0xff
    tag[i * 4 + 3] = word & 0xff
  }
  return tag
}

// Constant-time comparison so a wrong tag cannot be probed byte by byte.
function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i]
  return diff === 0
}

function gcmFinish(state, ciphertext, tag, errorText) {
  const computed = gcmTag(state, ciphertext.length)
  if (!equalBytes(computed, tag)) throw new Error(errorText || "Wrong password or corrupted Termial backup")
  return state.out
}

function aes256GcmDecrypt(key, iv, ciphertext, tag, aad, errorText) {
  const state = gcmInit(key, iv, ciphertext.length, aad)
  gcmBlocks(state, ciphertext, 0, Math.ceil(ciphertext.length / 16), false)
  return gcmFinish(state, ciphertext, tag, errorText)
}

async function aes256GcmDecryptAsync(key, iv, ciphertext, tag, sched, aad, errorText) {
  const state = gcmInit(key, iv, ciphertext.length, aad)
  await runChunked(sched, Math.ceil(ciphertext.length / 16), (from, to) => {
    gcmBlocks(state, ciphertext, from, to, false)
  })
  return gcmFinish(state, ciphertext, tag, errorText)
}

// Returns `{ ciphertext, tag }`. `aad` is optional additional authenticated data.
function aes256GcmEncrypt(key, iv, plaintext, aad) {
  const state = gcmInit(key, iv, plaintext.length, aad)
  gcmBlocks(state, plaintext, 0, Math.ceil(plaintext.length / 16), true)
  const tag = gcmTag(state, plaintext.length)
  return { ciphertext: state.out, tag }
}

async function aes256GcmEncryptAsync(key, iv, plaintext, aad, sched) {
  const state = gcmInit(key, iv, plaintext.length, aad)
  await runChunked(sched, Math.ceil(plaintext.length / 16), (from, to) => {
    gcmBlocks(state, plaintext, from, to, true)
  })
  const tag = gcmTag(state, plaintext.length)
  return { ciphertext: state.out, tag }
}

// ---- OS-backed CSPRNG -----------------------------------------------------------------------

// Builds the helper command that reads cryptographically secure random bytes from the OS. The
// plugin runtime has no WebCrypto/Node crypto, so vault keys and IVs come from /dev/urandom on
// POSIX systems or RNGCryptoServiceProvider on Windows — never from Math.random/RandomId.
function randomBytesCommand(count, windows) {
  if (windows) {
    return {
      program: "powershell",
      args: [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$b = New-Object byte[] " +
          count +
          "; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)",
      ],
      timeout: 10,
    }
  }
  return {
    program: "/bin/sh",
    args: ["-c", 'dd if=/dev/urandom bs=1 count="$1" 2>/dev/null | base64', "sh", String(count)],
    timeout: 10,
  }
}

// Requests `count` secure random bytes through `run(spec)` (services.Process.RunAsync). Throws on
// any helper failure or malformed output — there is deliberately no weak fallback.
async function randomBytesAsync(count, run, options) {
  if (!Number.isInteger(count) || count < 1 || count > 256) throw new Error("Invalid random byte count")
  if (typeof run !== "function") throw new Error("Could not generate secure random bytes")
  const output = await run(randomBytesCommand(count, !!(options && options.windows)))
  const text = output && output.ok && typeof output.stdout === "string" ? output.stdout.replace(/\s+/g, "") : ""
  if (!text || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw new Error("Could not generate secure random bytes")
  const bytes = b64Decode(text)
  if (bytes.length !== count) throw new Error("Could not generate secure random bytes")
  return bytes
}

// Opens a Termial backup (plain or encrypted) and returns the parsed JSON.
function decryptTermial(text, password) {
  const parsed = JSON.parse(text)
  if (!parsed || !parsed.encrypted) return parsed
  if (parsed.version !== 1 || !parsed.salt || !parsed.data) throw new Error("Unsupported Termial backup format")
  if (typeof parsed.salt !== "string" || parsed.salt.length > 128) throw new Error("Unsupported Termial backup format")

  const salt = b64Decode(parsed.salt)
  if (salt.length < 1 || salt.length > 64) throw new Error("Unsupported Termial backup format")
  const payload = b64Decode(parsed.data)
  if (payload.length < 28) throw new Error("Encrypted data too short")

  const iv = payload.subarray(0, 12)
  const tag = payload.subarray(12, 28)
  const ciphertext = payload.subarray(28)
  const key = pbkdf2Sha256(utf8Encode(password), salt, 100000, 32)
  const plain = aes256GcmDecrypt(key, iv, ciphertext, tag)
  return JSON.parse(utf8Decode(plain))
}

// Async variant that keeps every synchronous stretch far below the host's 250ms watchdog by
// chunking the heavy pure-JS work and yielding to the frame clock between chunks. Pass
// `{ wait: () => task.wait(), now: () => System.Now() }` from the plugin half; without a `wait`
// the whole computation runs synchronously (same as decryptTermial).
async function decryptTermialAsync(text, password, control) {
  const sched = makeScheduler(control)
  const parsed = JSON.parse(text)
  if (!parsed || !parsed.encrypted) return parsed
  if (parsed.version !== 1 || !parsed.salt || !parsed.data) throw new Error("Unsupported Termial backup format")
  if (typeof parsed.salt !== "string" || parsed.salt.length > 128) throw new Error("Unsupported Termial backup format")

  const salt = await b64DecodeAsync(parsed.salt, sched)
  if (salt.length < 1 || salt.length > 64) throw new Error("Unsupported Termial backup format")
  const payload = await b64DecodeAsync(parsed.data, sched)
  if (payload.length < 28) throw new Error("Encrypted data too short")

  const iv = payload.subarray(0, 12)
  const tag = payload.subarray(12, 28)
  const ciphertext = payload.subarray(28)
  const key = await pbkdf2Sha256Async(utf8Encode(password), salt, 100000, 32, sched)
  const plain = await aes256GcmDecryptAsync(key, iv, ciphertext, tag, sched)
  const json = await utf8DecodeAsync(plain, sched)
  return JSON.parse(json)
}

// Public surface: the two backup entry points, vault/export primitives (AES-GCM
// encryption/decryption with optional AAD, PBKDF2, OS-backed random bytes) and test helpers.
module.exports = {
  decryptTermial,
  decryptTermialAsync,
  pbkdf2Sha256Async,
  aes256GcmDecrypt,
  aes256GcmDecryptAsync,
  aes256GcmEncrypt,
  aes256GcmEncryptAsync,
  randomBytesCommand,
  randomBytesAsync,
  b64Encode,
  b64Decode,
  b64DecodeAsync,
  utf8Encode,
  utf8Decode,
  utf8DecodeAsync,
}
