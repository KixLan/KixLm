const enc = new TextEncoder();
const dec = new TextDecoder();

const SAFETY_EMOJIS = [
  '🦊', '🌙', '🔐', '💎', '🌊', '🔥', '🌸', '🦉',
  '⭐', '🍀', '🦋', '🎧', '🚀', '🌈', '❄️', '🍒',
  '🫧', '🪐', '🎹', '🕊️', '🧭', '⚡', '🌿', '🧸',
  '🎨', '🪻', '🍓', '🐚', '🦄', '🐝', '🌞', '🎭',
];

export function toBase64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function toHex(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function checkCryptoAvailable() {
  return Boolean(window.crypto && window.crypto.subtle);
}

export async function deriveRoomSecrets(roomId, passphrase) {
  const normRoom = String(roomId || '').trim().toLowerCase();
  const normPass = String(passphrase || '');

  // Auth verifier sent to server (server hashes it again with SHA-256)
  const authDigest = await crypto.subtle.digest(
    'SHA-256',
    enc.encode(`whisperlink-auth-v1:${normRoom}:${normPass}`)
  );
  const authHash = toHex(authDigest);

  // Import passphrase for PBKDF2
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(normPass),
    'PBKDF2',
    false,
    ['deriveBits', 'deriveKey']
  );

  const salt = await crypto.subtle.digest(
    'SHA-256',
    enc.encode(`whisperlink-salt-v1:${normRoom}`)
  );

  const masterBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt,
      iterations: 210000,
    },
    baseKey,
    256
  );

  const hkdfMaster = await crypto.subtle.importKey('raw', masterBits, 'HKDF', false, ['deriveKey', 'deriveBits']);

  const roomKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`room:${normRoom}`),
      info: enc.encode('whisperlink-room-aes-v1'),
    },
    hkdfMaster,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const ecdhAuthKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`room:${normRoom}`),
      info: enc.encode('whisperlink-ecdh-hmac-v1'),
    },
    hkdfMaster,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify']
  );

  return { roomId: normRoom, authHash, roomKey, ecdhAuthKey };
}

function canonicalPubString(jwk) {
  return `${jwk.kty || ''}|${jwk.crv || ''}|${jwk.x || ''}|${jwk.y || ''}`;
}

export async function generateEphemeralIdentity(ecdhAuthKey) {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const pubJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const sig = await crypto.subtle.sign(
    'HMAC',
    ecdhAuthKey,
    enc.encode(canonicalPubString(pubJwk))
  );
  return {
    privateKey: keyPair.privateKey,
    pubJwk,
    hmacB64: toBase64(sig),
  };
}

export async function derivePeerSession(
  myPrivateKey,
  myPubJwk,
  peerPubJwk,
  peerHmacB64,
  ecdhAuthKey,
  roomId
) {
  if (!peerPubJwk || !peerHmacB64) {
    throw new Error('Отсутствует открытый ключ собеседника');
  }

  const valid = await crypto.subtle.verify(
    'HMAC',
    ecdhAuthKey,
    fromBase64(peerHmacB64),
    enc.encode(canonicalPubString(peerPubJwk))
  );
  if (!valid) {
    throw new Error('Несовпадение подписи ключа (возможна подмена или другая фраза)');
  }

  const peerPublicKey = await crypto.subtle.importKey(
    'jwk',
    peerPubJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    myPrivateKey,
    256
  );

  const hkdf = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ]);

  const signalKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`signal:${roomId}`),
      info: enc.encode('whisperlink-signal-v1'),
    },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const mediaKeyBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`media:${roomId}`),
      info: enc.encode('whisperlink-media-frame-v1'),
    },
    hkdf,
    256
  );

  // Safety code (identical on both peers regardless of who joined first)
  const keys = [canonicalPubString(myPubJwk), canonicalPubString(peerPubJwk)].sort();
  const fpDigest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', enc.encode(`${roomId}|${keys[0]}|${keys[1]}`))
  );

  const emojis = [
    SAFETY_EMOJIS[fpDigest[0] % SAFETY_EMOJIS.length],
    SAFETY_EMOJIS[fpDigest[1] % SAFETY_EMOJIS.length],
    SAFETY_EMOJIS[fpDigest[2] % SAFETY_EMOJIS.length],
    SAFETY_EMOJIS[fpDigest[3] % SAFETY_EMOJIS.length],
  ].join('');
  const hexCode = toHex(fpDigest.subarray(4, 7)).toUpperCase();

  return {
    signalKey,
    mediaKeyBytes: new Uint8Array(mediaKeyBits),
    safetyCode: `${emojis} · ${hexCode}`,
  };
}

export async function encryptJson(key, obj, aadText = '') {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = enc.encode(JSON.stringify(obj));
  const params = { name: 'AES-GCM', iv };
  if (aadText) params.additionalData = enc.encode(aadText);
  const ct = await crypto.subtle.encrypt(params, key, plaintext);
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(ct),
  };
}

export async function decryptJson(key, ivB64, ctB64, aadText = '') {
  const iv = fromBase64(ivB64);
  const ct = fromBase64(ctB64);
  const params = { name: 'AES-GCM', iv };
  if (aadText) params.additionalData = enc.encode(aadText);
  const pt = await crypto.subtle.decrypt(params, key, ct);
  return JSON.parse(dec.decode(pt));
}

export async function encryptBytes(key, rawBytes, aadText = '') {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: 'AES-GCM', iv };
  if (aadText) params.additionalData = enc.encode(aadText);
  const ct = new Uint8Array(await crypto.subtle.encrypt(params, key, rawBytes));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

export async function decryptBytes(key, packedBytes, aadText = '') {
  const bytes = packedBytes instanceof Uint8Array ? packedBytes : new Uint8Array(packedBytes);
  if (bytes.length < 28) throw new Error('Corrupted encrypted blob');
  const iv = bytes.subarray(0, 12);
  const ct = bytes.subarray(12);
  const params = { name: 'AES-GCM', iv };
  if (aadText) params.additionalData = enc.encode(aadText);
  const pt = await crypto.subtle.decrypt(params, key, ct);
  return new Uint8Array(pt);
}
