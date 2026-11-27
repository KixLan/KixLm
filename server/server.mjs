import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from './ws.mjs';
import { EncryptedStore } from './store.mjs';
import { ensureLocalCert } from './cert.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.join(ROOT_DIR, 'data');

function loadEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadEnv(path.join(ROOT_DIR, '.env'));

const PORT = Number(process.env.PORT || 3000);
const HTTPS_PORT = Number(process.env.HTTPS_PORT || 3443);
const ENABLE_HTTPS = (process.env.ENABLE_HTTPS || 'true').toLowerCase() !== 'false';
const HOST = process.env.HOST || '0.0.0.0';
const ACCESS_CODE = (process.env.ACCESS_CODE || '').trim();
const MAX_FILE_MB = Number(process.env.MAX_FILE_MB || 100);
const MAX_BLOB_BYTES = MAX_FILE_MB * 1024 * 1024;

function buildIceServers() {
  const servers = [
    { urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] },
    { urls: 'stun:stun.cloudflare.com:3478' },
  ];
  const turnUrls = (process.env.TURN_URLS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (turnUrls.length > 0) {
    servers.push({
      urls: turnUrls,
      username: process.env.TURN_USERNAME || undefined,
      credential: process.env.TURN_CREDENTIAL || undefined,
    });
  }
  return servers;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
};

const store = new EncryptedStore(DATA_DIR);
const rooms = new Map(); // roomId -> Map<peerId, PeerEntry>

function getRoomPeers(roomId) {
  let map = rooms.get(roomId);
  if (!map) {
    map = new Map();
    rooms.set(roomId, map);
  }
  return map;
}

function broadcastRoom(roomId, payload, exceptPeerId = null) {
  const map = rooms.get(roomId);
  if (!map) return;
  const text = JSON.stringify(payload);
  for (const [pid, entry] of map.entries()) {
    if (pid === exceptPeerId) continue;
    entry.ws.send(text);
  }
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function safeCheckAccessCode(provided) {
  if (!ACCESS_CODE) return true;
  if (!provided || typeof provided !== 'string') return false;
  const a = crypto.createHash('sha256').update(ACCESS_CODE).digest();
  const b = crypto.createHash('sha256').update(provided).digest();
  return crypto.timingSafeEqual(a, b);
}

function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function handleRequest(req, res) {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = decodeURIComponent(url.pathname);

  // Basic security headers
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (pathname === '/api/config' && req.method === 'GET') {
    return sendJson(res, 200, {
      iceServers: buildIceServers(),
      maxFileMb: MAX_FILE_MB,
      requiresAccessCode: Boolean(ACCESS_CODE),
    });
  }

  // Encrypted binary blob upload / download
  const blobMatch = pathname.match(/^\/api\/blob\/([a-zA-Z0-9_-]{1,48})\/([a-zA-Z0-9_-]{1,64})$/);
  if (blobMatch) {
    const [, roomId, blobId] = blobMatch;
    const authHash = req.headers['x-room-auth'];
    const accessCode = req.headers['x-access-code'] || '';
    if (!safeCheckAccessCode(String(accessCode)) || !store.verifyRoomAuth(roomId, authHash)) {
      return sendJson(res, 403, { error: 'Forbidden' });
    }

    if (req.method === 'POST') {
      try {
        const body = await readRawBody(req, MAX_BLOB_BYTES);
        store.saveBlob(roomId, blobId, body);
        return sendJson(res, 200, { ok: true, size: body.length });
      } catch (err) {
        if (err.message === 'PAYLOAD_TOO_LARGE') {
          return sendJson(res, 413, { error: `File exceeds ${MAX_FILE_MB} MB limit` });
        }
        return sendJson(res, 500, { error: 'Upload failed' });
      }
    }

    if (req.method === 'GET') {
      const data = store.readBlob(roomId, blobId);
      if (!data) return sendJson(res, 404, { error: 'Not found' });
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': data.length,
        'Cache-Control': 'private, max-age=86400',
      });
      res.end(data);
      return;
    }

    return sendJson(res, 405, { error: 'Method not allowed' });
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(res, 405, { error: 'Method not allowed' });
  }

  // Static files
  let relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relPath);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    // Fallback to index.html for clean URLs
    const fallback = path.join(PUBLIC_DIR, 'index.html');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-cache',
    });
    if (req.method === 'HEAD') return res.end();
    return fs.createReadStream(fallback).pipe(res);
  }

  const ext = path.extname(resolved).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const cacheControl = ext === '.html' || relPath === 'sw.js' ? 'no-cache' : 'public, max-age=3600';
  res.writeHead(200, {
    'Content-Type': mime,
    'Cache-Control': cacheControl,
  });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(resolved).pipe(res);
}

const wss = new WebSocketServer();

wss.on('connection', (ws) => {
  let joinedRoomId = null;
  let joinedPeerId = null;

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'join') {
      if (!safeCheckAccessCode(msg.accessCode)) {
        ws.send(JSON.stringify({ type: 'error', code: 'BAD_ACCESS_CODE', message: 'Неверный код доступа сервера' }));
        ws.close(4003, 'Bad access code');
        return;
      }

      const check = store.verifyOrCreateRoom(msg.roomId, msg.authHash);
      if (!check.ok) {
        ws.send(JSON.stringify({ type: 'error', code: 'BAD_PASSPHRASE', message: check.reason }));
        ws.close(4003, 'Unauthorized');
        return;
      }

      const roomId = check.roomId;
      const peerId = String(msg.peerId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
      if (!peerId) {
        ws.send(JSON.stringify({ type: 'error', code: 'BAD_PEER', message: 'Invalid peerId' }));
        return;
      }

      const roomMap = getRoomPeers(roomId);
      // Replace stale socket with same peerId if reconnecting
      const existing = roomMap.get(peerId);
      if (existing && existing.ws !== ws) {
        existing.ws.close(4000, 'Replaced by new connection');
        roomMap.delete(peerId);
      }

      if (roomMap.size >= 4) {
        ws.send(JSON.stringify({ type: 'error', code: 'ROOM_FULL', message: 'В комнате уже слишком много подключений' }));
        ws.close(4008, 'Room full');
        return;
      }

      joinedRoomId = roomId;
      joinedPeerId = peerId;

      const peerInfo = {
        peerId,
        displayName: String(msg.displayName || 'Участник').slice(0, 32),
        ecdhPubJwk: msg.ecdhPubJwk || null,
        ecdhHmac: msg.ecdhHmac || null,
        supportsFrameE2EE: Boolean(msg.supportsFrameE2EE),
        joinedAt: Date.now(),
      };

      const existingPeers = [...roomMap.values()].map((p) => p.info);
      roomMap.set(peerId, { ws, info: peerInfo });

      ws.send(
        JSON.stringify({
          type: 'joined',
          roomId,
          peerId,
          created: check.created,
          peers: existingPeers,
          history: store.getHistory(roomId),
        })
      );

      broadcastRoom(roomId, { type: 'peer-joined', peer: peerInfo }, peerId);
      return;
    }

    if (!joinedRoomId || !joinedPeerId) {
      ws.send(JSON.stringify({ type: 'error', code: 'NOT_JOINED', message: 'Join a room first' }));
      return;
    }

    const roomMap = getRoomPeers(joinedRoomId);

    if (msg.type === 'key-announce') {
      const me = roomMap.get(joinedPeerId);
      if (me) {
        me.info.ecdhPubJwk = msg.ecdhPubJwk || null;
        me.info.ecdhHmac = msg.ecdhHmac || null;
        me.info.supportsFrameE2EE = Boolean(msg.supportsFrameE2EE);
        broadcastRoom(
          joinedRoomId,
          { type: 'peer-updated', peer: me.info },
          joinedPeerId
        );
      }
      return;
    }

    if (msg.type === 'signal') {
      const envelope = {
        type: 'signal',
        fromPeerId: joinedPeerId,
        iv: msg.iv,
        ciphertext: msg.ciphertext,
      };
      if (msg.toPeerId) {
        const target = roomMap.get(msg.toPeerId);
        if (target) target.ws.send(JSON.stringify(envelope));
      } else {
        broadcastRoom(joinedRoomId, envelope, joinedPeerId);
      }
      return;
    }

    if (msg.type === 'chat-msg') {
      const entry = {
        id: String(msg.id || crypto.randomUUID()),
        kind: msg.kind === 'react' ? 'react' : 'msg',
        targetId: msg.targetId ? String(msg.targetId) : undefined,
        ts: Date.now(),
        senderId: joinedPeerId,
        iv: String(msg.iv || ''),
        ciphertext: String(msg.ciphertext || ''),
        blobId: msg.blobId ? String(msg.blobId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) : undefined,
      };
      store.appendMessage(joinedRoomId, entry);
      broadcastRoom(joinedRoomId, { type: 'chat-msg', message: entry });
      return;
    }

    if (msg.type === 'chat-delete') {
      const msgId = String(msg.msgId || '');
      if (store.updateMessage(joinedRoomId, msgId, () => null)) {
        broadcastRoom(joinedRoomId, { type: 'chat-deleted', msgId });
      }
      return;
    }

    if (msg.type === 'ephemeral') {
      broadcastRoom(
        joinedRoomId,
        {
          type: 'ephemeral',
          fromPeerId: joinedPeerId,
          iv: msg.iv,
          ciphertext: msg.ciphertext,
        },
        joinedPeerId
      );
    }
  });

  ws.on('close', () => {
    if (!joinedRoomId || !joinedPeerId) return;
    const roomMap = rooms.get(joinedRoomId);
    if (!roomMap) return;
    const current = roomMap.get(joinedPeerId);
    if (current && current.ws === ws) {
      roomMap.delete(joinedPeerId);
      broadcastRoom(joinedRoomId, { type: 'peer-left', peerId: joinedPeerId });
      if (roomMap.size === 0) rooms.delete(joinedRoomId);
    }
  });
});

function attachUpgrade(srv) {
  srv.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname === '/ws') {
      wss.handleUpgrade(req, socket, head);
    } else {
      socket.destroy();
    }
  });
}

function getLanAddresses() {
  const out = [];
  for (const list of Object.values(os.networkInterfaces())) {
    if (!list) continue;
    for (const item of list) {
      if (item.family === 'IPv4' && !item.internal) out.push(item.address);
    }
  }
  return out;
}

const httpServer = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => {
    console.error(err);
    if (!res.headersSent) res.writeHead(500);
    res.end('Internal Server Error');
  });
});
attachUpgrade(httpServer);

httpServer.listen(PORT, HOST, () => {
  console.log('\n=======================================================');
  console.log('  WhisperLink E2EE Messenger is running!');
  console.log('=======================================================');
  console.log(`  Local HTTP  : http://localhost:${PORT}`);
  for (const ip of getLanAddresses()) {
    console.log(`  LAN HTTP    : http://${ip}:${PORT}`);
  }
  console.log(`\n  Internet Tunnel (Cloudflare):`);
  console.log(`    cloudflared tunnel --url http://127.0.0.1:${PORT}`);
});

if (ENABLE_HTTPS) {
  try {
    const { cert, key, ips } = ensureLocalCert(path.join(DATA_DIR, 'certs'));
    const httpsServer = https.createServer({ cert, key }, (req, res) => {
      handleRequest(req, res).catch((err) => {
        console.error(err);
        if (!res.headersSent) res.writeHead(500);
        res.end('Internal Server Error');
      });
    });
    attachUpgrade(httpsServer);
    httpsServer.listen(HTTPS_PORT, HOST, () => {
      console.log(`\n  Local HTTPS : https://localhost:${HTTPS_PORT}`);
      for (const ip of ips.filter((i) => i !== '127.0.0.1')) {
        console.log(`  LAN HTTPS   : https://${ip}:${HTTPS_PORT}  (for phone mic/cam on Wi-Fi)`);
      }
      console.log('=======================================================\n');
    });
  } catch (err) {
    console.warn('HTTPS local server disabled:', err.message);
  }
}
