// Pure-JS BIP-340 Schnorr (secp256k1) + Nostr NIP-01 multi-relay client
// Used ONLY for E2EE WebRTC signaling & room discovery without needing any self-hosted server.

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const enc = new TextEncoder();

export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://relay.snort.social',
];

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m = P) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

function modInv(a, m = P) {
  return modPow(a, m - 2n, m);
}

// Jacobian coordinates [X, Y, Z] where affine (x, y) = (X/Z^2, Y/Z^3)
function jacDouble([X1, Y1, Z1]) {
  if (Z1 === 0n || Y1 === 0n) return [0n, 1n, 0n];
  const Y1sq = mod(Y1 * Y1);
  const S = mod(4n * X1 * Y1sq);
  const M = mod(3n * X1 * X1);
  const X3 = mod(M * M - 2n * S);
  const Y3 = mod(M * (S - X3) - 8n * Y1sq * Y1sq);
  const Z3 = mod(2n * Y1 * Z1);
  return [X3, Y3, Z3];
}

function jacAdd([X1, Y1, Z1], [X2, Y2, Z2]) {
  if (Z1 === 0n) return [X2, Y2, Z2];
  if (Z2 === 0n) return [X1, Y1, Z1];
  const Z1sq = mod(Z1 * Z1);
  const Z2sq = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2sq);
  const U2 = mod(X2 * Z1sq);
  const S1 = mod(Y1 * Z2sq * Z2);
  const S2 = mod(Y2 * Z1sq * Z1);
  if (U1 === U2) {
    if (S1 !== S2) return [0n, 1n, 0n];
    return jacDouble([X1, Y1, Z1]);
  }
  const H = mod(U2 - U1);
  const R = mod(S2 - S1);
  const H2 = mod(H * H);
  const H3 = mod(H * H2);
  const U1H2 = mod(U1 * H2);
  const X3 = mod(R * R - H3 - 2n * U1H2);
  const Y3 = mod(R * (U1H2 - X3) - S1 * H3);
  const Z3 = mod(H * Z1 * Z2);
  return [X3, Y3, Z3];
}

function pointMul(k, px = GX, py = GY) {
  let acc = [0n, 1n, 0n];
  let cur = [px, py, 1n];
  let scalar = mod(k, N);
  while (scalar > 0n) {
    if (scalar & 1n) acc = jacAdd(acc, cur);
    cur = jacDouble(cur);
    scalar >>= 1n;
  }
  if (acc[2] === 0n) return null;
  const zInv = modInv(acc[2]);
  const zInv2 = mod(zInv * zInv);
  const zInv3 = mod(zInv2 * zInv);
  return {
    x: mod(acc[0] * zInv2),
    y: mod(acc[1] * zInv3),
  };
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function bigIntTo32Bytes(n) {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

const tagCache = new Map();
async function taggedHash(tag, msgBytes) {
  let tagHash = tagCache.get(tag);
  if (!tagHash) {
    tagHash = await sha256(enc.encode(tag));
    tagCache.set(tag, tagHash);
  }
  const combined = new Uint8Array(64 + msgBytes.length);
  combined.set(tagHash, 0);
  combined.set(tagHash, 32);
  combined.set(msgBytes, 64);
  return sha256(combined);
}

export function generateNostrKeypair() {
  let d0;
  let priv;
  while (true) {
    priv = crypto.getRandomValues(new Uint8Array(32));
    d0 = bytesToBigInt(priv);
    if (d0 >= 1n && d0 < N) break;
  }
  const pt = pointMul(d0);
  return {
    privBytes: priv,
    pubHex: bytesToHex(bigIntTo32Bytes(pt.x)),
  };
}

export async function signSchnorr(privBytes, msg32Bytes, auxRand32 = null) {
  const d0 = bytesToBigInt(privBytes);
  if (d0 < 1n || d0 >= N) throw new Error('Invalid private key');
  const Ppt = pointMul(d0);
  const d = (Ppt.y & 1n) === 0n ? d0 : N - d0;
  const px = bigIntTo32Bytes(Ppt.x);

  const aux = auxRand32 || crypto.getRandomValues(new Uint8Array(32));
  const auxHash = await taggedHash('BIP0340/aux', aux);
  const t = d ^ bytesToBigInt(auxHash);
  const tBytes = bigIntTo32Bytes(t);

  const nonceInput = new Uint8Array(96);
  nonceInput.set(tBytes, 0);
  nonceInput.set(px, 32);
  nonceInput.set(msg32Bytes, 64);
  const rand = await taggedHash('BIP0340/nonce', nonceInput);
  const k0 = mod(bytesToBigInt(rand), N);
  if (k0 === 0n) throw new Error('Invalid nonce');

  const Rpt = pointMul(k0);
  const k = (Rpt.y & 1n) === 0n ? k0 : N - k0;
  const rx = bigIntTo32Bytes(Rpt.x);

  const chalInput = new Uint8Array(96);
  chalInput.set(rx, 0);
  chalInput.set(px, 32);
  chalInput.set(msg32Bytes, 64);
  const e = mod(bytesToBigInt(await taggedHash('BIP0340/challenge', chalInput)), N);
  const s = mod(k + e * d, N);

  const sig = new Uint8Array(64);
  sig.set(rx, 0);
  sig.set(bigIntTo32Bytes(s), 32);
  return bytesToHex(sig);
}

export async function verifySchnorr(pubHex, msg32Bytes, sigHex) {
  const pxBytes = hexToBytes(pubHex);
  const px = bytesToBigInt(pxBytes);
  if (px >= P) return false;
  const y2 = mod(modPow(px, 3n) + 7n);
  const y = modPow(y2, (P + 1n) / 4n);
  if (mod(y * y) !== y2) return false;
  const py = (y & 1n) === 0n ? y : P - y;

  const sig = hexToBytes(sigHex);
  if (sig.length !== 64) return false;
  const rxBytes = sig.subarray(0, 32);
  const r = bytesToBigInt(rxBytes);
  const s = bytesToBigInt(sig.subarray(32));
  if (r >= P || s >= N) return false;

  const chalInput = new Uint8Array(96);
  chalInput.set(rxBytes, 0);
  chalInput.set(pxBytes, 32);
  chalInput.set(msg32Bytes, 64);
  const e = mod(bytesToBigInt(await taggedHash('BIP0340/challenge', chalInput)), N);

  const sG = pointMul(s);
  const eP = pointMul(e, px, py);
  if (!eP) return false;
  const negEP = [eP.x, mod(P - eP.y), 1n];
  const sGjac = sG ? [sG.x, sG.y, 1n] : [0n, 1n, 0n];
  const Rjac = jacAdd(sGjac, negEP);
  if (Rjac[2] === 0n) return false;

  const zInv = modInv(Rjac[2]);
  const zInv2 = mod(zInv * zInv);
  const zInv3 = mod(zInv2 * zInv);
  const Rx = mod(Rjac[0] * zInv2);
  const Ry = mod(Rjac[1] * zInv3);
  return (Ry & 1n) === 0n && Rx === r;
}

export async function deriveNostrRoomTag(roomId, passphrase) {
  const digest = await sha256(
    enc.encode(`whisperlink-nostr-tag-v1:${roomId.toLowerCase()}:${passphrase}`)
  );
  return bytesToHex(digest).slice(0, 32);
}

export async function buildSignedNostrEvent(keypair, { kind, tags, content, created_at }) {
  const ts = created_at ?? Math.floor(Date.now() / 1000);
  const serialized = JSON.stringify([0, keypair.pubHex, ts, kind, tags, content]);
  const idBytes = await sha256(enc.encode(serialized));
  const id = bytesToHex(idBytes);
  const sig = await signSchnorr(keypair.privBytes, idBytes);
  return {
    id,
    pubkey: keypair.pubHex,
    created_at: ts,
    kind,
    tags,
    content,
    sig,
  };
}

export class NostrSignalingPool {
  constructor({ relays = DEFAULT_NOSTR_RELAYS, roomTag, onEvent, onStatus }) {
    this.relays = relays;
    this.roomTag = roomTag;
    this.onEvent = onEvent;
    this.onStatus = onStatus;
    this.sockets = new Map();
    this.seenIds = new Set();
    this.closed = false;
    this.subId = 'wl_' + Math.random().toString(36).slice(2, 10);
  }

  connect() {
    this.closed = false;
    for (const url of this.relays) {
      this._connectOne(url);
    }
  }

  _emitStatus() {
    let open = 0;
    for (const st of this.sockets.values()) {
      if (st.readyState === WebSocket.OPEN) open++;
    }
    this.onStatus?.(open, this.relays.length);
  }

  _connectOne(url) {
    if (this.closed) return;
    let ws;
    try {
      ws = new WebSocket(url);
    } catch {
      return;
    }
    this.sockets.set(url, ws);

    ws.onopen = () => {
      this._emitStatus();
      const since = Math.floor(Date.now() / 1000) - 180;
      ws.send(
        JSON.stringify([
          'REQ',
          this.subId,
          { kinds: [21078, 30078], '#t': [this.roomTag], since },
        ])
      );
    };

    ws.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'EVENT' && msg[2]?.id) {
        const event = msg[2];
        if (this.seenIds.has(event.id)) return;
        this.seenIds.add(event.id);
        if (this.seenIds.size > 1000) {
          const first = this.seenIds.values().next().value;
          this.seenIds.delete(first);
        }
        this.onEvent?.(event);
      }
    };

    ws.onclose = () => {
      this._emitStatus();
      if (!this.closed) {
        setTimeout(() => this._connectOne(url), 4000);
      }
    };

    ws.onerror = () => {
      // handled by onclose
    };
  }

  publish(event) {
    const frame = JSON.stringify(['EVENT', event]);
    let sent = 0;
    for (const ws of this.sockets.values()) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(frame);
        sent++;
      }
    }
    return sent;
  }

  close() {
    this.closed = true;
    for (const ws of this.sockets.values()) {
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
    this.sockets.clear();
    this._emitStatus();
  }
}
