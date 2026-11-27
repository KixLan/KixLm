// IndexedDB local encrypted storage for serverless P2P mode.
// Stores only encrypted envelopes & encrypted binary blobs (never plaintext).

const DB_NAME = 'whisperlink-p2p-v1';
const DB_VERSION = 1;

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('messages')) {
        const msgStore = db.createObjectStore('messages', { keyPath: 'key' });
        msgStore.createIndex('byRoom', 'roomId', { unique: false });
      }
      if (!db.objectStoreNames.contains('blobs')) {
        const blobStore = db.createObjectStore('blobs', { keyPath: 'key' });
        blobStore.createIndex('byRoom', 'roomId', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

function reqPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function saveMessage(roomId, envelope) {
  const db = await openDb();
  const tx = db.transaction('messages', 'readwrite');
  tx.objectStore('messages').put({
    key: `${roomId}:${envelope.id}`,
    roomId,
    ts: envelope.ts,
    envelope,
  });
  await txDone(tx);
}

export async function getRoomMessages(roomId) {
  const db = await openDb();
  const tx = db.transaction('messages', 'readonly');
  const idx = tx.objectStore('messages').index('byRoom');
  const rows = await reqPromise(idx.getAll(roomId));
  rows.sort((a, b) => (a.ts || 0) - (b.ts || 0));
  return rows.map((r) => r.envelope);
}

export async function deleteMessage(roomId, msgId) {
  const db = await openDb();
  const tx = db.transaction(['messages', 'blobs'], 'readwrite');
  const store = tx.objectStore('messages');
  const existing = await reqPromise(store.get(`${roomId}:${msgId}`));
  store.delete(`${roomId}:${msgId}`);
  if (existing?.envelope?.blobId) {
    tx.objectStore('blobs').delete(`${roomId}:${existing.envelope.blobId}`);
  }
  await txDone(tx);
}

export async function saveBlob(roomId, blobId, uint8Array) {
  const db = await openDb();
  const tx = db.transaction('blobs', 'readwrite');
  const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
  tx.objectStore('blobs').put({
    key: `${roomId}:${blobId}`,
    roomId,
    blobId,
    data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  });
  await txDone(tx);
}

export async function getBlob(roomId, blobId) {
  const db = await openDb();
  const tx = db.transaction('blobs', 'readonly');
  const row = await reqPromise(tx.objectStore('blobs').get(`${roomId}:${blobId}`));
  return row ? new Uint8Array(row.data) : null;
}

export async function hasBlob(roomId, blobId) {
  const db = await openDb();
  const tx = db.transaction('blobs', 'readonly');
  const key = await reqPromise(tx.objectStore('blobs').getKey(`${roomId}:${blobId}`));
  return Boolean(key);
}
