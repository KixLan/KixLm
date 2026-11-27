const CACHE_NAME = 'whisperlink-shell-v3';
const SHELL_ASSETS = [
  './',
  './index.html',
  './styles.css',
  './icon.svg',
  './manifest.json',
  './js/app.mjs',
  './js/crypto.mjs',
  './js/db.mjs',
  './js/nostr.mjs',
  './js/rtc.mjs',
  './js/sound.mjs',
  './js/qr.mjs',
  './js/e2ee-worker.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.includes('/api/') || url.pathname.endsWith('/ws')) {
    return;
  }
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
