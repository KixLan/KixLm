import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024; // 2 MB per WS message

function buildFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let header;

  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  return Buffer.concat([header, payload]);
}

export class WebSocketClient extends EventEmitter {
  constructor(socket, req) {
    super();
    this.socket = socket;
    this.req = req;
    this.closed = false;
    this.isAlive = true;
    this._buffer = Buffer.alloc(0);
    this._fragOpcode = null;
    this._fragChunks = [];
    this._fragSize = 0;

    socket.setNoDelay(true);

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('error', (err) => {
      if (!this.closed) {
        this.closed = true;
        this.emit('error', err);
        this.emit('close', 1006, '');
      }
    });
    socket.on('close', () => {
      if (!this.closed) {
        this.closed = true;
        this.emit('close', 1000, '');
      }
    });
  }

  send(data) {
    if (this.closed || this.socket.destroyed) return false;
    const isBinary = Buffer.isBuffer(data);
    const frame = buildFrame(isBinary ? 0x2 : 0x1, isBinary ? data : Buffer.from(String(data), 'utf8'));
    try {
      this.socket.write(frame);
      return true;
    } catch {
      return false;
    }
  }

  ping() {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(buildFrame(0x9, Buffer.alloc(0)));
    } catch {
      // ignore
    }
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    this.closed = true;
    try {
      const reasonBuf = Buffer.from(reason, 'utf8');
      const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
      payload.writeUInt16BE(code, 0);
      reasonBuf.copy(payload, 2);
      if (!this.socket.destroyed) {
        this.socket.end(buildFrame(0x8, payload));
      }
    } catch {
      this.socket.destroy();
    }
    this.emit('close', code, reason);
  }

  _onData(chunk) {
    this._buffer = this._buffer.length === 0 ? chunk : Buffer.concat([this._buffer, chunk]);
    if (this._buffer.length > MAX_PAYLOAD_BYTES * 2) {
      this.close(1009, 'Message too large');
      return;
    }

    while (this._buffer.length >= 2) {
      const first = this._buffer[0];
      const second = this._buffer[1];
      const fin = (first & 0x80) !== 0;
      const opcode = first & 0x0f;
      const masked = (second & 0x80) !== 0;
      let payloadLen = second & 0x7f;
      let offset = 2;

      if (!masked) {
        this.close(1002, 'Client frames must be masked');
        return;
      }

      if (payloadLen === 126) {
        if (this._buffer.length < offset + 2) return;
        payloadLen = this._buffer.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLen === 127) {
        if (this._buffer.length < offset + 8) return;
        const bigLen = this._buffer.readBigUInt64BE(offset);
        if (bigLen > BigInt(MAX_PAYLOAD_BYTES)) {
          this.close(1009, 'Message too large');
          return;
        }
        payloadLen = Number(bigLen);
        offset += 8;
      }

      if (payloadLen > MAX_PAYLOAD_BYTES) {
        this.close(1009, 'Message too large');
        return;
      }

      const totalLen = offset + 4 + payloadLen;
      if (this._buffer.length < totalLen) return;

      const maskKey = this._buffer.subarray(offset, offset + 4);
      const maskedPayload = this._buffer.subarray(offset + 4, totalLen);
      const payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = maskedPayload[i] ^ maskKey[i & 3];
      }

      this._buffer = this._buffer.subarray(totalLen);

      if (opcode >= 0x8) {
        // Control frame (can arrive interleaved between fragmented frames)
        if (opcode === 0x8) {
          const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1000;
          const reason = payload.length > 2 ? payload.subarray(2).toString('utf8') : '';
          this.close(code, reason);
          return;
        }
        if (opcode === 0x9) {
          this.isAlive = true;
          if (!this.closed && !this.socket.destroyed) {
            this.socket.write(buildFrame(0xA, payload));
          }
        } else if (opcode === 0xA) {
          this.isAlive = true;
        }
        continue;
      }

      if (opcode !== 0x0) {
        if (this._fragOpcode !== null) {
          this.close(1002, 'Unexpected new frame during fragmentation');
          return;
        }
        if (fin) {
          this.emit('message', opcode === 0x1 ? payload.toString('utf8') : payload, opcode === 0x2);
        } else {
          this._fragOpcode = opcode;
          this._fragChunks = [payload];
          this._fragSize = payload.length;
        }
      } else {
        if (this._fragOpcode === null) {
          this.close(1002, 'Unexpected continuation frame');
          return;
        }
        this._fragSize += payload.length;
        if (this._fragSize > MAX_PAYLOAD_BYTES) {
          this.close(1009, 'Fragmented message too large');
          return;
        }
        this._fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(this._fragChunks);
          const origOpcode = this._fragOpcode;
          this._fragOpcode = null;
          this._fragChunks = [];
          this._fragSize = 0;
          this.emit('message', origOpcode === 0x1 ? full.toString('utf8') : full, origOpcode === 0x2);
        }
      }
    }
  }
}

export class WebSocketServer extends EventEmitter {
  constructor() {
    super();
    this.clients = new Set();
    this._pingTimer = setInterval(() => {
      for (const client of this.clients) {
        if (!client.isAlive) {
          client.socket.destroy();
          this.clients.delete(client);
          continue;
        }
        client.isAlive = false;
        client.ping();
      }
    }, 25000);
    this._pingTimer.unref();
  }

  handleUpgrade(req, socket, head) {
    const upgrade = (req.headers['upgrade'] || '').toLowerCase();
    const key = req.headers['sec-websocket-key'];
    if (upgrade !== 'websocket' || !key) {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }

    const accept = crypto
      .createHash('sha1')
      .update(String(key).trim() + WS_GUID)
      .digest('base64');

    const headers = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '',
      '',
    ].join('\r\n');

    socket.write(headers);

    const client = new WebSocketClient(socket, req);
    this.clients.add(client);
    client.on('close', () => {
      this.clients.delete(client);
    });

    if (head && head.length > 0) {
      client._onData(head);
    }

    this.emit('connection', client, req);
  }

  close() {
    clearInterval(this._pingTimer);
    for (const client of this.clients) {
      client.close(1001, 'Server shutting down');
    }
    this.clients.clear();
  }
}
