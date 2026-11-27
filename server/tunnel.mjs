import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT || 3000);
const LOCAL_CF = path.join(ROOT_DIR, 'cloudflared.exe');
const URL_REGEX = /https:\/\/[a-z0-9.-]+\.(?:trycloudflare\.com|lhr\.life|serveo\.net|serveousercontent\.com)/i;

function findCloudflared() {
  const candidates = [
    LOCAL_CF,
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe'),
  ];
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return p;
  }
  const probe = spawnSync('where', ['cloudflared'], { encoding: 'utf8', shell: false });
  if (probe.status === 0 && probe.stdout) {
    const first = probe.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
    if (first && fs.existsSync(first)) return first;
  }
  return null;
}

async function isServerRunning() {
  try {
    const res = await fetch(`http://127.0.0.1:${PORT}/api/config`, {
      signal: AbortSignal.timeout(1200),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function ensureServer() {
  if (await isServerRunning()) {
    console.log(`Сервер уже запущен на порту ${PORT}.`);
    return null;
  }
  console.log(`Запускаю сервер WhisperLink на порту ${PORT}...`);
  const srv = spawn(process.execPath, [path.join(ROOT_DIR, 'server', 'server.mjs')], {
    cwd: ROOT_DIR,
    stdio: 'inherit',
  });
  await new Promise((r) => setTimeout(r, 1200));
  return srv;
}

function tryTunnel({ bin, args, label, timeoutMs = 16000 }) {
  return new Promise((resolve) => {
    console.log(`\nПробую ${label}...`);
    let gotUrl = null;
    let settled = false;

    const child = spawn(bin, args, {
      cwd: ROOT_DIR,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const timer = setTimeout(() => {
      if (!gotUrl && !settled) {
        settled = true;
        console.log(`${label}: не удалось получить ссылку за ${timeoutMs / 1000}с, пробую следующий вариант...`);
        child.kill();
        resolve({ ok: false });
      }
    }, timeoutMs);

    const onOutput = (chunk, isErr) => {
      const text = chunk.toString('utf8');
      if (isErr) process.stderr.write(chunk);
      else process.stdout.write(chunk);

      if (!gotUrl) {
        const match = text.match(URL_REGEX);
        if (match) {
          gotUrl = match[0];
          clearTimeout(timer);
          console.log('\n=======================================================');
          console.log(`  ТУННЕЛЬ ЗАПУЩЕН (${label})`);
          console.log(`  Ссылка: ${gotUrl}`);
          console.log('  Открой её в браузере, войди и отправь девушке через 🔗');
          console.log('=======================================================\n');
        }
      }
    };

    child.stdout.on('data', (d) => onOutput(d, false));
    child.stderr.on('data', (d) => onOutput(d, true));

    child.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        console.log(`${label} ошибка запуска: ${err.message}`);
        resolve({ ok: false });
      }
    });

    child.on('exit', (code) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        resolve({ ok: Boolean(gotUrl), code: code ?? 0 });
      }
    });
  });
}

async function main() {
  console.log('===============================================');
  console.log('  WhisperLink — Автозапуск сервера и туннеля');
  console.log('===============================================');

  const srv = await ensureServer();
  const cfBin = findCloudflared();

  const providers = [];
  if (cfBin) {
    providers.push({
      bin: cfBin,
      args: ['tunnel', '--url', `http://127.0.0.1:${PORT}`],
      label: 'Cloudflare Tunnel',
    });
  }
  providers.push({
    bin: 'ssh',
    args: [
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'BatchMode=yes',
      '-o', 'ConnectTimeout=10',
      '-o', 'ServerAliveInterval=30',
      '-R', `80:127.0.0.1:${PORT}`,
      'nokey@localhost.run',
    ],
    label: 'SSH localhost.run',
  });
  providers.push({
    bin: 'ssh',
    args: [
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'BatchMode=yes',
      '-o', 'ConnectTimeout=10',
      '-o', 'ServerAliveInterval=30',
      '-R', `80:127.0.0.1:${PORT}`,
      'serveo.net',
    ],
    label: 'SSH serveo.net',
  });

  const forced = (process.env.TUNNEL_MODE || '').toLowerCase();
  const ordered =
    forced === 'localhost'
      ? providers.filter((p) => p.label.includes('localhost'))
      : forced === 'serveo'
        ? providers.filter((p) => p.label.includes('serveo'))
        : providers;

  let succeeded = false;
  for (const p of ordered) {
    const res = await tryTunnel(p);
    if (res.ok) {
      succeeded = true;
      break;
    }
  }

  if (!succeeded) {
    console.error('\nНе удалось автоматически поднять ни один туннель.');
    console.error('Проверь подключение к интернету / VPN или используй локальный HTTPS из вывода выше.');
  }

  if (srv) srv.kill();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
