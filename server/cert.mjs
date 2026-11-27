import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';

// Minimal ASN.1 DER encoder for generating a self-signed ECDSA P-256 X.509 v3 certificate
// with SubjectAltName (localhost, 127.0.0.1, local LAN IPv4s) so browsers accept it for LAN HTTPS.

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, ...parts) {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function derSeq(...parts) {
  return derTag(0x30, ...parts);
}

function derSet(...parts) {
  return derTag(0x31, ...parts);
}

function derInt(bufOrNum) {
  let b = typeof bufOrNum === 'number'
    ? (() => {
        if (bufOrNum === 0) return Buffer.from([0]);
        const arr = [];
        let n = bufOrNum;
        while (n > 0) {
          arr.unshift(n & 0xff);
          n >>= 8;
        }
        return Buffer.from(arr);
      })()
    : Buffer.from(bufOrNum);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return derTag(0x02, b);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.from([0x00]), buf);
}

function derOctet(buf) {
  return derTag(0x04, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const bytes = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      bytes.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...bytes);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derGeneralizedTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const s =
    date.getUTCFullYear() +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    'Z';
  return derTag(0x18, Buffer.from(s, 'ascii'));
}

function ipToBuffer(ip) {
  return Buffer.from(ip.split('.').map(Number));
}

function getLocalLanIps() {
  const ips = new Set(['127.0.0.1']);
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    if (!list) continue;
    for (const item of list) {
      if (item.family === 'IPv4' && !item.internal) {
        ips.add(item.address);
      }
    }
  }
  return [...ips];
}

function buildSelfSignedCert(ips) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2'));

  // CN=WhisperLink Local
  const name = derSeq(
    derSet(derSeq(derOid('2.5.4.3'), derUtf8('WhisperLink Local')))
  );

  const now = new Date();
  const notBefore = new Date(now.getTime() - 24 * 3600 * 1000);
  const notAfter = new Date(now.getTime() + 825 * 24 * 3600 * 1000);
  const validity = derSeq(derGeneralizedTime(notBefore), derGeneralizedTime(notAfter));

  // SubjectAltName: dNSName (0x82) + iPAddress (0x87)
  const sanEntries = [
    derTag(0x82, Buffer.from('localhost', 'ascii')),
    ...ips.map((ip) => derTag(0x87, ipToBuffer(ip))),
  ];
  const sanExt = derSeq(derOid('2.5.29.17'), derOctet(derSeq(...sanEntries)));
  const basicConstraints = derSeq(
    derOid('2.5.29.19'),
    Buffer.from([0x01, 0x01, 0xff]), // critical = TRUE
    derOctet(derSeq())
  );
  const extensions = derTag(0xa3, derSeq(basicConstraints, sanExt));

  const tbsCertificate = derSeq(
    derTag(0xa0, derInt(2)), // version v3
    derInt(serial),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
    extensions
  );

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSeq(tbsCertificate, sigAlg, derBitString(signature));

  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;

  return { certPem, keyPem };
}

export function ensureLocalCert(certDir) {
  fs.mkdirSync(certDir, { recursive: true });
  const certPath = path.join(certDir, 'cert.pem');
  const keyPath = path.join(certDir, 'key.pem');
  const ipsPath = path.join(certDir, 'ips.json');
  const ips = getLocalLanIps();

  let needsRegen = !fs.existsSync(certPath) || !fs.existsSync(keyPath);
  if (!needsRegen && fs.existsSync(ipsPath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(ipsPath, 'utf8'));
      if (JSON.stringify(prev) !== JSON.stringify(ips)) {
        needsRegen = true;
      }
    } catch {
      needsRegen = true;
    }
  }

  if (needsRegen) {
    const { certPem, keyPem } = buildSelfSignedCert(ips);
    fs.writeFileSync(certPath, certPem, 'utf8');
    fs.writeFileSync(keyPath, keyPem, 'utf8');
    fs.writeFileSync(ipsPath, JSON.stringify(ips), 'utf8');
  }

  return {
    cert: fs.readFileSync(certPath, 'utf8'),
    key: fs.readFileSync(keyPath, 'utf8'),
    ips,
  };
}
