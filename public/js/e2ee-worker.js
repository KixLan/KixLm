// WebRTC Encoded Transform worker for AES-256-GCM per-frame media E2EE.
// Supports both standard RTCRtpScriptTransform (onrtctransform) and legacy createEncodedStreams.

let aesKey = null;
const ivSalt = crypto.getRandomValues(new Uint8Array(4));
let frameCounter = 0n;

async function importKey(rawBytes) {
  if (!rawBytes) {
    aesKey = null;
    return;
  }
  aesKey = await crypto.subtle.importKey(
    'raw',
    rawBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
}

function nextIv() {
  const iv = new Uint8Array(12);
  iv.set(ivSalt, 0);
  frameCounter += 1n;
  const view = new DataView(iv.buffer);
  view.setBigUint64(4, frameCounter, false);
  return iv;
}

async function encryptFrame(frame, controller) {
  if (!aesKey || !frame.data || frame.data.byteLength === 0) {
    controller.enqueue(frame);
    return;
  }
  try {
    const iv = nextIv();
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, frame.data)
    );
    const out = new Uint8Array(2 + 12 + encrypted.byteLength);
    out[0] = 0x57; // 'W'
    out[1] = 0x4c; // 'L'
    out.set(iv, 2);
    out.set(encrypted, 14);
    frame.data = out.buffer;
    controller.enqueue(frame);
  } catch {
    // Drop frame on transient encryption failure
  }
}

async function decryptFrame(frame, controller) {
  if (!aesKey || !frame.data || frame.data.byteLength === 0) {
    controller.enqueue(frame);
    return;
  }
  const bytes = new Uint8Array(frame.data);
  if (bytes.byteLength < 30 || bytes[0] !== 0x57 || bytes[1] !== 0x4c) {
    // Drop unencrypted/malformed frame when E2EE is active
    return;
  }
  try {
    const iv = bytes.subarray(2, 14);
    const ct = bytes.subarray(14);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
    frame.data = pt;
    controller.enqueue(frame);
  } catch {
    // Drop frames from wrong/rotating key gracefully
  }
}

function createTransform(operation) {
  return new TransformStream({
    transform: operation === 'encrypt' ? encryptFrame : decryptFrame,
  });
}

// Standard W3C RTCRtpScriptTransform handler
self.onrtctransform = (event) => {
  const transformer = event.transformer;
  const opts = transformer.options || {};
  const ready = opts.keyBytes ? importKey(opts.keyBytes) : Promise.resolve();
  ready.then(() => {
    transformer.readable
      .pipeThrough(createTransform(opts.operation))
      .pipeTo(transformer.writable)
      .catch(() => {});
  });
};

// Legacy createEncodedStreams + key rotation handler
self.onmessage = async (event) => {
  const data = event.data;
  if (!data) return;

  if (data.type === 'set-key') {
    await importKey(data.keyBytes);
    return;
  }

  if (data.operation && data.readable && data.writable) {
    if (data.keyBytes) {
      await importKey(data.keyBytes);
    }
    data.readable
      .pipeThrough(createTransform(data.operation))
      .pipeTo(data.writable)
      .catch(() => {});
  }
};
