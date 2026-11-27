import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const MAX_HISTORY_MESSAGES = 500;

function sanitizeRoomId(roomId) {
  return String(roomId || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 48);
}

function sanitizeId(id) {
  return String(id || '')
    .replace(/[^a-zA-Z0-9_-]/g, '')
    .slice(0, 64);
}

export class EncryptedStore {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.roomsDir = path.join(dataDir, 'rooms');
    this.blobsDir = path.join(dataDir, 'blobs');
    fs.mkdirSync(this.roomsDir, { recursive: true });
    fs.mkdirSync(this.blobsDir, { recursive: true });
  }

  _roomFile(roomId) {
    const safe = sanitizeRoomId(roomId);
    if (!safe) throw new Error('Invalid room ID');
    return path.join(this.roomsDir, `${safe}.json`);
  }

  _blobPath(roomId, blobId) {
    const safeRoom = sanitizeRoomId(roomId);
    const safeBlob = sanitizeId(blobId);
    if (!safeRoom || !safeBlob) throw new Error('Invalid blob path');
    const dir = path.join(this.blobsDir, safeRoom);
    fs.mkdirSync(dir, { recursive: true });
    return path.join(dir, `${safeBlob}.enc`);
  }

  _hashVerifier(authHash) {
    return crypto.createHash('sha256').update(String(authHash)).digest('hex');
  }

  _readRoom(roomId) {
    const file = this._roomFile(roomId);
    if (!fs.existsSync(file)) return null;
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      return null;
    }
  }

  _writeRoom(roomId, data) {
    const file = this._roomFile(roomId);
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmp, file);
  }

  verifyOrCreateRoom(roomId, authHash) {
    const safe = sanitizeRoomId(roomId);
    if (!safe || !authHash || typeof authHash !== 'string' || authHash.length < 32) {
      return { ok: false, reason: 'Invalid room ID or auth verifier' };
    }
    const verifier = this._hashVerifier(authHash);
    const existing = this._readRoom(safe);
    if (!existing) {
      const created = {
        roomId: safe,
        authVerifier: verifier,
        createdAt: Date.now(),
        messages: [],
      };
      this._writeRoom(safe, created);
      return { ok: true, created: true, roomId: safe };
    }

    const a = Buffer.from(existing.authVerifier, 'hex');
    const b = Buffer.from(verifier, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { ok: false, reason: 'Неверная секретная фраза для этой комнаты' };
    }
    return { ok: true, created: false, roomId: safe };
  }

  verifyRoomAuth(roomId, authHash) {
    const safe = sanitizeRoomId(roomId);
    if (!safe || !authHash) return false;
    const existing = this._readRoom(safe);
    if (!existing) return false;
    const verifier = this._hashVerifier(authHash);
    const a = Buffer.from(existing.authVerifier, 'hex');
    const b = Buffer.from(verifier, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  appendMessage(roomId, encryptedEnvelope) {
    const safe = sanitizeRoomId(roomId);
    const room = this._readRoom(safe);
    if (!room) return;
    room.messages.push(encryptedEnvelope);
    if (room.messages.length > MAX_HISTORY_MESSAGES) {
      const removed = room.messages.splice(0, room.messages.length - MAX_HISTORY_MESSAGES);
      for (const msg of removed) {
        if (msg.blobId) this.deleteBlob(safe, msg.blobId);
      }
    }
    this._writeRoom(safe, room);
  }

  updateMessage(roomId, msgId, updater) {
    const safe = sanitizeRoomId(roomId);
    const room = this._readRoom(safe);
    if (!room) return false;
    const idx = room.messages.findIndex((m) => m.id === msgId);
    if (idx === -1) return false;
    const updated = updater(room.messages[idx]);
    if (updated === null) {
      const [removed] = room.messages.splice(idx, 1);
      if (removed?.blobId) this.deleteBlob(safe, removed.blobId);
    } else {
      room.messages[idx] = updated;
    }
    this._writeRoom(safe, room);
    return true;
  }

  getHistory(roomId) {
    const safe = sanitizeRoomId(roomId);
    const room = this._readRoom(safe);
    return room ? room.messages : [];
  }

  saveBlob(roomId, blobId, buffer) {
    const p = this._blobPath(roomId, blobId);
    fs.writeFileSync(p, buffer);
  }

  readBlob(roomId, blobId) {
    const p = this._blobPath(roomId, blobId);
    if (!fs.existsSync(p)) return null;
    return fs.readFileSync(p);
  }

  deleteBlob(roomId, blobId) {
    try {
      const p = this._blobPath(roomId, blobId);
      if (fs.existsSync(p)) fs.unlinkSync(p);
    } catch {
      // ignore
    }
  }
}
