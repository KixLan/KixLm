import {
  checkCryptoAvailable,
  deriveRoomSecrets,
  generateEphemeralIdentity,
  derivePeerSession,
  encryptJson,
  decryptJson,
  encryptBytes,
  decryptBytes,
} from './crypto.mjs';
import {
  saveMessage,
  getRoomMessages,
  deleteMessage as dbDeleteMessage,
  saveBlob,
  getBlob,
  hasBlob,
} from './db.mjs';
import {
  DEFAULT_NOSTR_RELAYS,
  generateNostrKeypair,
  deriveNostrRoomTag,
  buildSignedNostrEvent,
  NostrSignalingPool,
} from './nostr.mjs';
import { RtcCallManager, detectFrameE2EESupport } from './rtc.mjs';
import {
  playMessageSound,
  playConnectedSound,
  playHangupSound,
  startRingtone,
  stopRingtone,
} from './sound.mjs';
import { generateQrSvg } from './qr.mjs';

const $ = (id) => document.getElementById(id);

const DEFAULT_ICE_SERVERS = [
  { urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] },
  { urls: 'stun:stun.cloudflare.com:3478' },
];

const SVG_ICONS = {
  micOn:
    '<svg class="ico" viewBox="0 0 24 24"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>',
  micOff:
    '<svg class="ico" viewBox="0 0 24 24"><line x1="2" y1="2" x2="22" y2="22"/><path d="M18.89 13.23A7.12 7.12 0 0 0 19 12v-2"/><path d="M5 10v2a7 7 0 0 0 12 5"/><path d="M15 9.34V5a3 3 0 0 0-5.68-1.33"/><path d="M9 9v3a3 3 0 0 0 5.12 2.12"/><line x1="12" y1="19" x2="12" y2="22"/></svg>',
  reply:
    '<svg class="ico sm" viewBox="0 0 24 24"><polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/></svg>',
  copy:
    '<svg class="ico sm" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  trash:
    '<svg class="ico sm" viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
};

const state = {
  mode: 'p2p', // 'p2p' | 'server'
  role: 'host', // 'host' | 'guest'
  config: { iceServers: DEFAULT_ICE_SERVERS, maxFileMb: 100, requiresAccessCode: false },
  roomId: '',
  passphrase: '',
  accessCode: '',
  displayName: '',
  peerId: '',
  secrets: null,
  identity: null,
  peers: new Map(),
  activePeerId: null,

  // Server mode
  ws: null,
  reconnectTimer: null,
  intentionalClose: false,

  // Nostr serverless signaling mode
  nostrPool: null,
  nostrKeypair: null,
  nostrRoomTag: '',
  nostrAnnounceTimer: null,
  nostrRelaysOpen: 0,
  nostrRelaysTotal: DEFAULT_NOSTR_RELAYS.length,

  // Chat & storage
  messages: new Map(),
  reactions: new Map(),
  blobCache: new Map(),
  pendingBlobWaiters: new Map(),
  lastRenderedDate: '',
  lastRenderedSender: '',
  replyTo: null,
  typingTimer: null,
  lastTypingSent: 0,

  // WebRTC
  rtc: null,
  p2pConnected: false,
  callActive: false,
  callId: null,
  callDirection: null,
  callStartTs: 0,
  callTimerHandle: null,
  pendingIncomingCall: null,
  preferFrameE2EE: true,

  // Voice recording
  mediaRecorder: null,
  recChunks: [],
  recStartTs: 0,
  recTimerHandle: null,
};

function showToast(message, type = 'info') {
  const container = $('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function randomId(len = 12) {
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  return Array.from(bytes, (b) => (b % 36).toString(36)).join('');
}

function getOrCreatePeerId() {
  let id = localStorage.getItem('wl_persistent_peer_id');
  if (!id) {
    id = 'p_' + randomId(12);
    localStorage.setItem('wl_persistent_peer_id', id);
  }
  return id;
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatDateLabel(ts) {
  const d = new Date(ts);
  const now = new Date();
  const key = d.toDateString();
  if (key === now.toDateString()) return 'Сегодня';
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (key === yesterday.toDateString()) return 'Вчера';
  return d.toLocaleDateString('ru-RU', { day: 'numeric', month: 'long' });
}

function formatDuration(sec) {
  const m = String(Math.floor(sec / 60)).padStart(2, '0');
  const s = String(sec % 60).padStart(2, '0');
  return `${m}:${s}`;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function getInitial(name) {
  const s = String(name || '').trim();
  return s ? s[0].toUpperCase() : '?';
}

function getFileExt(name) {
  const idx = String(name || '').lastIndexOf('.');
  if (idx === -1) return 'FILE';
  return name.slice(idx + 1, idx + 5).toUpperCase() || 'FILE';
}

function initTheme() {
  const saved = localStorage.getItem('wl_theme') || 'dark';
  if (saved === 'light') document.documentElement.setAttribute('data-theme', 'light');
}

function toggleTheme() {
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  const next = isLight ? 'dark' : 'light';
  if (next === 'light') document.documentElement.setAttribute('data-theme', 'light');
  else document.documentElement.removeAttribute('data-theme');
  localStorage.setItem('wl_theme', next);
}

function setAuthMode(mode) {
  state.mode = mode;
  document.querySelectorAll('#mode-switch .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === mode);
  });
  $('role-wrap').classList.toggle('hidden', mode !== 'p2p');
  $('mode-hint').textContent =
    mode === 'p2p'
      ? 'Работает напрямую телефон-телефон. Связь устанавливается через зашифрованные публичные Nostr-реле или вручную по QR.'
      : 'Подключение через запущенный локальный Node-сервер (WebSocket + хранение на ПК).';
  $('access-code-wrap').classList.toggle(
    'hidden',
    mode !== 'server' || !state.config.requiresAccessCode
  );
  localStorage.setItem('wl_mode', mode);
}

function setAuthRole(role) {
  state.role = role;
  document.querySelectorAll('#role-switch .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.role === role);
  });
  localStorage.setItem('wl_role', role);
}

async function initApp() {
  initTheme();
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }

  if (!checkCryptoAvailable()) {
    $('insecure-warning').classList.remove('hidden');
    $('insecure-warning').textContent =
      'WebCrypto API недоступен в этом контексте. Откройте страницу по HTTPS или localhost.';
  } else if (
    location.protocol !== 'https:' &&
    location.hostname !== 'localhost' &&
    location.hostname !== '127.0.0.1'
  ) {
    $('insecure-warning').classList.remove('hidden');
  }

  // Probe optional local server config (404 on static hosting is expected & fine)
  try {
    const res = await fetch('./api/config');
    if (res.ok) {
      const cfg = await res.json();
      if (cfg.iceServers?.length) state.config = cfg;
    }
  } catch {
    // static serverless hosting
  }

  const savedMode = localStorage.getItem('wl_mode') || 'p2p';
  const savedRole = localStorage.getItem('wl_role') || 'host';
  setAuthMode(savedMode);
  setAuthRole(savedRole);

  const savedName = localStorage.getItem('wl_name') || '';
  if (savedName) $('input-name').value = savedName;
  const savedRoom = localStorage.getItem('wl_room') || '';
  if (savedRoom) $('input-room').value = savedRoom;

  if (location.hash.length > 1) {
    const params = new URLSearchParams(location.hash.slice(1));
    if (params.get('room')) $('input-room').value = params.get('room');
    if (params.get('key')) $('input-pass').value = params.get('key');
    if (params.get('mode') === 'p2p' || params.get('mode') === 'server') {
      setAuthMode(params.get('mode'));
    }
    if (params.get('role') === 'guest' || params.get('role') === 'host') {
      setAuthRole(params.get('role'));
    }
  }

  bindEvents();
}

function bindEvents() {
  document.querySelectorAll('#mode-switch .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => setAuthMode(btn.dataset.mode));
  });
  document.querySelectorAll('#role-switch .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => setAuthRole(btn.dataset.role));
  });

  $('btn-gen-room').addEventListener('click', () => {
    $('input-room').value = 'room-' + randomId(6);
  });

  $('btn-toggle-pass').addEventListener('click', () => {
    const inp = $('input-pass');
    inp.type = inp.type === 'password' ? 'text' : 'password';
  });

  $('btn-gen-pass').addEventListener('click', () => {
    const words = [
      'north', 'velvet', 'river', 'orbit', 'cedar', 'silver',
      'harbor', 'ember', 'ocean', 'stone', 'atlas', 'polar',
    ];
    const pick = () => words[crypto.getRandomValues(new Uint32Array(1))[0] % words.length];
    const pin = (crypto.getRandomValues(new Uint16Array(1))[0] % 9000) + 1000;
    $('input-pass').value = `${pick()}-${pick()}-${pin}`;
    $('input-pass').type = 'text';
  });

  $('join-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    await handleJoinSubmit();
  });

  $('btn-theme').addEventListener('click', toggleTheme);
  $('btn-leave').addEventListener('click', leaveRoom);

  document.querySelectorAll('.close-modal').forEach((btn) => {
    btn.addEventListener('click', () => {
      $(btn.dataset.close).classList.add('hidden');
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach((bg) => {
    bg.addEventListener('click', (e) => {
      if (e.target === bg) bg.classList.add('hidden');
    });
  });

  $('btn-invite').addEventListener('click', openInviteModal);
  $('chk-include-key').addEventListener('change', updateInviteLink);
  $('btn-copy-invite').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('invite-url-input').value);
      $('btn-copy-invite').textContent = 'Скопировано';
      setTimeout(() => ($('btn-copy-invite').textContent = 'Копировать'), 1500);
    } catch {
      $('invite-url-input').select();
      document.execCommand('copy');
    }
  });

  $('btn-safety').addEventListener('click', openSecurityModal);
  $('chk-frame-e2ee').addEventListener('change', (e) => {
    state.preferFrameE2EE = e.target.checked;
    refreshCallEncryption();
  });

  // Manual P2P modal
  $('btn-p2p-manual').addEventListener('click', () => {
    $('manual-p2p-modal').classList.remove('hidden');
  });
  $('btn-manual-create-offer').addEventListener('click', handleManualCreateOffer);
  $('btn-manual-copy-offer').addEventListener('click', () => copyTextarea('manual-offer-out'));
  $('btn-manual-accept-offer').addEventListener('click', handleManualAcceptOffer);
  $('btn-manual-copy-answer').addEventListener('click', () => copyTextarea('manual-answer-out'));
  $('btn-manual-finish').addEventListener('click', handleManualFinish);

  // Chat composer
  const msgInput = $('msg-input');
  msgInput.addEventListener('input', () => {
    msgInput.style.height = 'auto';
    msgInput.style.height = Math.min(msgInput.scrollHeight, 120) + 'px';
    sendTypingIndicator();
  });

  msgInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      $('composer').requestSubmit();
    }
  });

  msgInput.addEventListener('paste', async (e) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.kind === 'file') {
        const file = item.getAsFile();
        if (file) await sendEncryptedFile(file);
      }
    }
  });

  $('composer').addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = msgInput.value.trim();
    if (!text) return;
    msgInput.value = '';
    msgInput.style.height = 'auto';
    await sendTextMessage(text);
  });

  $('btn-cancel-reply').addEventListener('click', () => {
    state.replyTo = null;
    $('reply-preview').classList.add('hidden');
  });

  $('btn-attach').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    for (const f of files) await sendEncryptedFile(f);
  });

  const chatPanel = document.querySelector('.chat-panel');
  chatPanel.addEventListener('dragover', (e) => {
    e.preventDefault();
    $('drop-overlay').classList.remove('hidden');
  });
  chatPanel.addEventListener('dragleave', (e) => {
    if (!chatPanel.contains(e.relatedTarget)) {
      $('drop-overlay').classList.add('hidden');
    }
  });
  chatPanel.addEventListener('drop', async (e) => {
    e.preventDefault();
    $('drop-overlay').classList.add('hidden');
    const files = Array.from(e.dataTransfer?.files || []);
    for (const f of files) await sendEncryptedFile(f);
  });

  $('btn-voice-note').addEventListener('click', startVoiceRecording);
  $('btn-rec-cancel').addEventListener('click', () => stopVoiceRecording(false));
  $('btn-rec-send').addEventListener('click', () => stopVoiceRecording(true));

  $('btn-call-audio').addEventListener('click', () => initiateCall({ video: false }));
  $('btn-call-video').addEventListener('click', () => initiateCall({ video: true }));
  $('btn-call-screen').addEventListener('click', () => initiateCall({ video: false, screen: true }));

  $('btn-decline-call').addEventListener('click', declineIncomingCall);
  $('btn-accept-audio').addEventListener('click', () => acceptIncomingCall(false));
  $('btn-accept-video').addEventListener('click', () => acceptIncomingCall(true));

  $('btn-ctrl-mute').addEventListener('click', toggleMuteUi);
  $('btn-mini-mute').addEventListener('click', toggleMuteUi);
  $('btn-ctrl-cam').addEventListener('click', toggleCamUi);
  $('btn-flip-cam').addEventListener('click', async () => {
    if (!state.rtc) return;
    try {
      const stream = await state.rtc.flipCamera();
      if (stream) $('local-video').srcObject = stream;
    } catch (err) {
      showToast('Не удалось переключить камеру: ' + err.message, 'error');
    }
  });
  $('btn-ctrl-screen').addEventListener('click', toggleScreenShareUi);
  $('btn-ctrl-hangup').addEventListener('click', () => hangupCall(true));
  $('btn-mini-hangup').addEventListener('click', () => hangupCall(true));

  $('btn-minimize-call').addEventListener('click', () => {
    $('call-stage').classList.add('hidden');
    $('mini-call-bar').classList.remove('hidden');
  });
  $('btn-mini-expand').addEventListener('click', () => {
    $('mini-call-bar').classList.add('hidden');
    $('call-stage').classList.remove('hidden');
  });
  $('btn-fullscreen-call').addEventListener('click', () => {
    const el = $('call-stage');
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    else el.requestFullscreen?.().catch(() => {});
  });
}

async function copyTextarea(id) {
  const el = $(id);
  try {
    await navigator.clipboard.writeText(el.value);
    showToast('Код скопирован', 'success');
  } catch {
    el.select();
    document.execCommand('copy');
  }
}

async function handleJoinSubmit() {
  const name = $('input-name').value.trim();
  const room = $('input-room').value.trim().toLowerCase();
  const pass = $('input-pass').value;
  const accessCode = $('input-access').value;

  const errEl = $('auth-error');
  errEl.classList.add('hidden');

  if (!name || !room || !pass) return;
  if (!/^[a-z0-9_-]{2,48}$/.test(room)) {
    errEl.textContent = 'Название комнаты: латиница, цифры, - и _ (от 2 символов).';
    errEl.classList.remove('hidden');
    return;
  }

  $('btn-join').disabled = true;
  $('btn-join').textContent = 'Генерация ключей...';

  try {
    state.displayName = name;
    state.roomId = room;
    state.passphrase = pass;
    state.accessCode = accessCode;
    state.peerId = getOrCreatePeerId();

    localStorage.setItem('wl_name', name);
    localStorage.setItem('wl_room', room);

    state.secrets = await deriveRoomSecrets(room, pass);
    state.identity = await generateEphemeralIdentity(state.secrets.ecdhAuthKey);

    if (location.hash) {
      history.replaceState(null, '', location.pathname + location.search);
    }

    if (state.mode === 'p2p') {
      await startP2PMode();
    } else {
      await connectWebSocket();
    }
  } catch (err) {
    errEl.textContent = err.message || 'Ошибка подключения';
    errEl.classList.remove('hidden');
    $('btn-join').disabled = false;
    $('btn-join').textContent = 'Войти в комнату';
  }
}

// ==================== SERVERLESS P2P MODE ====================

async function startP2PMode() {
  state.intentionalClose = false;
  state.p2pConnected = false;
  state.peers.clear();
  state.activePeerId = null;

  $('auth-view').classList.add('hidden');
  $('main-view').classList.remove('hidden');
  $('btn-join').disabled = false;
  $('btn-join').textContent = 'Войти в комнату';
  $('room-name-label').textContent = state.roomId;
  $('topbar-avatar-char').textContent = getInitial(state.roomId);
  $('btn-p2p-manual').classList.remove('hidden');
  $('p2p-link-label').textContent = 'P2P';
  $('intro-banner').textContent =
    state.role === 'host'
      ? 'Режим главного телефона (без сервера): зашифрованная история хранится здесь и синхронизируется напрямую с собеседником.'
      : 'Режим собеседника (без сервера): прямое зашифрованное P2P-соединение с главным телефоном.';

  if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission().catch(() => {});
  }

  // Load local encrypted history from IndexedDB
  await loadLocalHistory();

  // Prepare persistent P2P WebRTC manager
  ensureP2PRtcManager();

  // Connect to public Nostr relays for serverless room discovery & signaling
  state.nostrKeypair = generateNostrKeypair();
  state.nostrRoomTag = await deriveNostrRoomTag(state.roomId, state.passphrase);

  state.nostrPool = new NostrSignalingPool({
    relays: DEFAULT_NOSTR_RELAYS,
    roomTag: state.nostrRoomTag,
    onStatus: (open, total) => {
      state.nostrRelaysOpen = open;
      state.nostrRelaysTotal = total;
      refreshPeerStatusUi();
    },
    onEvent: handleNostrEvent,
  });
  state.nostrPool.connect();

  // Announce encrypted presence on connect & periodically
  setTimeout(() => publishNostrPresence(30078).catch(() => {}), 450);
  setTimeout(() => publishNostrPresence(21078).catch(() => {}), 900);
  clearInterval(state.nostrAnnounceTimer);
  state.nostrAnnounceTimer = setInterval(() => {
    if (!state.p2pConnected) {
      publishNostrPresence(21078).catch(() => {});
    }
  }, 8000);
}

async function loadLocalHistory() {
  state.messages.clear();
  state.reactions.clear();
  state.lastRenderedDate = '';
  state.lastRenderedSender = '';

  const list = $('messages-list');
  const intro = $('intro-banner');
  list.innerHTML = '';
  if (intro) list.appendChild(intro);

  const history = await getRoomMessages(state.roomId);
  for (const item of history) {
    await processIncomingChatEnvelope(item, false, false);
  }
  scrollToBottom();
}

async function publishNostrEncrypted(kind, payload, extraTags = []) {
  if (!state.nostrPool || !state.nostrKeypair || !state.secrets) return;
  const enc = await encryptJson(
    state.secrets.roomKey,
    payload,
    `${state.roomId}|nostr|${kind}`
  );
  const tags = [['t', state.nostrRoomTag], ...extraTags];
  const event = await buildSignedNostrEvent(state.nostrKeypair, {
    kind,
    tags,
    content: JSON.stringify(enc),
  });
  state.nostrPool.publish(event);
}

async function publishNostrPresence(kind = 21078) {
  const frameSup = detectFrameE2EESupport();
  const payload = {
    type: 'hello',
    peerId: state.peerId,
    displayName: state.displayName,
    role: state.role,
    ecdhPubJwk: state.identity.pubJwk,
    ecdhHmac: state.identity.hmacB64,
    supportsFrameE2EE: frameSup.supported,
    ts: Date.now(),
  };
  const tags = kind === 30078 ? [['d', state.peerId]] : [];
  await publishNostrEncrypted(kind, payload, tags);
}

async function handleNostrEvent(event) {
  if (!state.secrets || !event?.content) return;
  let enc;
  try {
    enc = JSON.parse(event.content);
  } catch {
    return;
  }
  let payload;
  try {
    payload = await decryptJson(
      state.secrets.roomKey,
      enc.iv,
      enc.ciphertext,
      `${state.roomId}|nostr|${event.kind}`
    );
  } catch {
    return; // Event for a different passphrase or malformed
  }

  if (!payload || payload.peerId === state.peerId) return;

  if (payload.type === 'hello') {
    const isNewPeer = !state.peers.has(payload.peerId);
    await registerPeer(payload);
    refreshPeerStatusUi();
    if (isNewPeer) {
      await publishNostrPresence(21078);
    }
    // Deterministic initiator opens DataChannel if not already open
    if (!state.p2pConnected && state.rtc) {
      const iShouldInitiate = state.peerId.localeCompare(payload.peerId) < 0;
      if (iShouldInitiate && !state.rtc.dc) {
        state.rtc.initDataConnection();
      }
    }
    return;
  }

  if (payload.type === 'signal' && payload.toPeerId === state.peerId) {
    const peer = state.peers.get(payload.fromPeerId);
    if (!peer?.session) return;
    try {
      const sig = await decryptJson(
        peer.session.signalKey,
        payload.iv,
        payload.ciphertext,
        `${state.roomId}|sig`
      );
      ensureP2PRtcManager();
      await state.rtc.handleSignal(sig);
    } catch (err) {
      console.warn('P2P Nostr signal error:', err);
    }
    return;
  }

  if (payload.type === 'ephemeral' && payload.toPeerId === state.peerId) {
    const peer = state.peers.get(payload.fromPeerId);
    if (!peer?.session) return;
    try {
      const eph = await decryptJson(
        peer.session.signalKey,
        payload.iv,
        payload.ciphertext,
        `${state.roomId}|eph`
      );
      await handleEphemeralEvent(payload.fromPeerId, eph);
    } catch {
      // ignore
    }
  }
}

function ensureP2PRtcManager() {
  if (state.rtc) return state.rtc;
  const peer = getActivePeer();

  const rtc = new RtcCallManager({
    iceServers: state.config.iceServers,
    onSignal: async (payload) => {
      const p = getActivePeer();
      // Prefer open DataChannel for renegotiation (works even in 100% offline manual QR mode!)
      if (rtc.isDataOpen()) {
        const key = p?.session?.signalKey || state.secrets.roomKey;
        const enc = await encryptJson(key, payload, `${state.roomId}|sig`);
        rtc.sendDataJson({ kind: 'rtc-signal', ...enc });
        return;
      }
      if (state.mode === 'p2p' && p?.session) {
        const enc = await encryptJson(p.session.signalKey, payload, `${state.roomId}|sig`);
        await publishNostrEncrypted(21078, {
          type: 'signal',
          fromPeerId: state.peerId,
          toPeerId: p.info.peerId,
          ...enc,
        });
      } else if (state.mode === 'server' && p?.session && state.ws?.readyState === 1) {
        const enc = await encryptJson(p.session.signalKey, payload, `${state.roomId}|sig`);
        state.ws.send(JSON.stringify({ type: 'signal', toPeerId: p.info.peerId, ...enc }));
      }
    },
    onDataOpen: async () => {
      state.p2pConnected = true;
      $('p2p-link-label').textContent = 'P2P OK';
      $('btn-p2p-manual').classList.add('verified');
      refreshPeerStatusUi();
      showToast('Прямое P2P-соединение установлено', 'success');

      // Exchange peer identity over DataChannel (handles manual QR mode too!)
      const frameSup = detectFrameE2EESupport();
      rtc.sendDataJson({
        kind: 'dc-hello',
        peer: {
          peerId: state.peerId,
          displayName: state.displayName,
          role: state.role,
          ecdhPubJwk: state.identity.pubJwk,
          ecdhHmac: state.identity.hmacB64,
          supportsFrameE2EE: frameSup.supported,
        },
      });

      // Request history sync
      rtc.sendDataJson({
        kind: 'sync-request',
        knownIds: [...state.messages.keys()],
      });
    },
    onDataClose: () => {
      state.p2pConnected = false;
      $('p2p-link-label').textContent = 'P2P';
      $('btn-p2p-manual').classList.remove('verified');
      refreshPeerStatusUi();
    },
    onDataJson: handleDataChannelJson,
    onBlobReceived: async (blobId, bytes) => {
      await saveBlob(state.roomId, blobId, bytes);
      const waiters = state.pendingBlobWaiters.get(blobId);
      if (waiters) {
        state.pendingBlobWaiters.delete(blobId);
        waiters.forEach((resolve) => resolve(bytes));
      }
    },
    onRemoteStream: (stream) => {
      const video = $('remote-video');
      video.srcObject = stream;
      const hasVideo = stream.getVideoTracks().some((t) => t.readyState === 'live');
      video.classList.toggle('has-video', hasVideo);
      $('audio-avatar-stage').classList.toggle('hidden', hasVideo);
    },
    onStateChange: (iceState) => {
      const labels = {
        new: 'Подготовка',
        checking: 'Соединение P2P',
        connected: 'В эфире',
        completed: 'В эфире',
        disconnected: 'Переподключение',
        failed: 'Восстановление',
      };
      if (state.callActive) {
        $('call-state-badge').textContent = labels[iceState] || iceState;
        if (iceState === 'connected' || iceState === 'completed') {
          stopRingtone();
          $('call-substatus').textContent = 'Соединение защищено';
          if (!state.callStartTs) {
            state.callStartTs = Date.now();
            startCallTimer();
          }
        }
      }
    },
    onStats: ({ rttMs, kbps }) => {
      if (!state.callActive) return;
      const el = $('call-stats-badge');
      el.classList.remove('hidden');
      const parts = [];
      if (rttMs !== null) parts.push(`${rttMs} ms`);
      if (kbps !== null) parts.push(`${kbps} kbps`);
      el.textContent = parts.join(' · ') || 'P2P';
    },
    onAudioLevel: (lvl) => {
      if (!state.callActive) return;
      const ring = $('remote-avatar-ring');
      const spread = Math.round(lvl * 18);
      ring.style.boxShadow = `0 0 0 ${spread}px rgba(59, 130, 246, 0.32)`;
    },
    onEnded: (why) => {
      if (why === 'screen-stopped') {
        $('btn-ctrl-screen').classList.remove('active');
      }
    },
  });

  if (peer) {
    rtc.setPolite(state.peerId.localeCompare(peer.info.peerId) < 0);
    rtc.setEncryption(
      peer.session?.mediaKeyBytes,
      peer.info.supportsFrameE2EE,
      state.preferFrameE2EE
    );
  }
  state.rtc = rtc;
  updateCallE2EEBadge();
  return rtc;
}

async function handleDataChannelJson(msg) {
  if (!msg || !msg.kind) return;

  if (msg.kind === 'dc-hello' && msg.peer) {
    await registerPeer(msg.peer);
    refreshPeerStatusUi();
    return;
  }

  if (msg.kind === 'rtc-signal') {
    const peer = getActivePeer();
    const key = peer?.session?.signalKey || state.secrets.roomKey;
    try {
      const payload = await decryptJson(key, msg.iv, msg.ciphertext, `${state.roomId}|sig`);
      await state.rtc?.handleSignal(payload);
    } catch (err) {
      console.warn('DC signal decrypt error:', err);
    }
    return;
  }

  if (msg.kind === 'ephemeral') {
    const peer = getActivePeer();
    const key = peer?.session?.signalKey || state.secrets.roomKey;
    try {
      const payload = await decryptJson(key, msg.iv, msg.ciphertext, `${state.roomId}|eph`);
      await handleEphemeralEvent(peer?.info?.peerId || 'peer', payload);
    } catch {
      // ignore
    }
    return;
  }

  if (msg.kind === 'chat-msg' && msg.envelope) {
    await processIncomingChatEnvelope(msg.envelope, true, true);
    return;
  }

  if (msg.kind === 'chat-delete' && msg.msgId) {
    await applyLocalDelete(msg.msgId);
    return;
  }

  if (msg.kind === 'sync-request') {
    const peerKnown = new Set(msg.knownIds || []);
    const all = await getRoomMessages(state.roomId);
    for (const env of all) {
      if (!peerKnown.has(env.id)) {
        if (env.blobId) {
          const blobBytes = await getBlob(state.roomId, env.blobId);
          if (blobBytes) {
            await state.rtc?.sendBlobBytes(env.blobId, blobBytes);
          }
        }
        state.rtc?.sendDataJson({ kind: 'chat-msg', envelope: env });
      }
    }
    return;
  }

  if (msg.kind === 'blob-request' && msg.blobId) {
    const blobBytes = await getBlob(state.roomId, msg.blobId);
    if (blobBytes) {
      await state.rtc?.sendBlobBytes(msg.blobId, blobBytes);
    }
  }
}

// Manual QR / Token exchange (zero relays)
async function handleManualCreateOffer() {
  try {
    const rtc = ensureP2PRtcManager();
    const offer = await rtc.createManualOffer();
    const enc = await encryptJson(state.secrets.roomKey, offer, `${state.roomId}|manual`);
    const token = 'wl1:' + btoa(JSON.stringify(enc));
    $('manual-offer-out').value = token;
    $('manual-offer-out').classList.remove('hidden');
    $('btn-manual-copy-offer').classList.remove('hidden');
  } catch (err) {
    showToast('Ошибка создания кода: ' + err.message, 'error');
  }
}

async function handleManualAcceptOffer() {
  const raw = $('manual-offer-in').value.trim();
  if (!raw.startsWith('wl1:')) {
    showToast('Нужен код вида wl1:...', 'error');
    return;
  }
  try {
    const enc = JSON.parse(atob(raw.slice(4)));
    const offer = await decryptJson(state.secrets.roomKey, enc.iv, enc.ciphertext, `${state.roomId}|manual`);
    const rtc = ensureP2PRtcManager();
    const answer = await rtc.acceptManualOffer(offer);
    const ansEnc = await encryptJson(state.secrets.roomKey, answer, `${state.roomId}|manual`);
    const token = 'wl2:' + btoa(JSON.stringify(ansEnc));
    $('manual-answer-out').value = token;
    $('manual-answer-out').classList.remove('hidden');
    $('btn-manual-copy-answer').classList.remove('hidden');
  } catch (err) {
    showToast('Не удалось расшифровать код (проверьте фразу): ' + err.message, 'error');
  }
}

async function handleManualFinish() {
  const raw = $('manual-answer-in').value.trim();
  if (!raw.startsWith('wl2:')) {
    showToast('Нужен ответный код вида wl2:...', 'error');
    return;
  }
  try {
    const enc = JSON.parse(atob(raw.slice(4)));
    const answer = await decryptJson(state.secrets.roomKey, enc.iv, enc.ciphertext, `${state.roomId}|manual`);
    await state.rtc?.completeManualAnswer(answer);
    $('manual-p2p-modal').classList.add('hidden');
    showToast('Соединяемся напрямую P2P...', 'info');
  } catch (err) {
    showToast('Ошибка ответа: ' + err.message, 'error');
  }
}

// ==================== OPTIONAL PC SERVER MODE ====================

function connectWebSocket() {
  return new Promise((resolve, reject) => {
    state.intentionalClose = false;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    state.ws = ws;
    let settled = false;

    ws.onopen = () => {
      const frameSup = detectFrameE2EESupport();
      ws.send(
        JSON.stringify({
          type: 'join',
          roomId: state.secrets.roomId,
          authHash: state.secrets.authHash,
          accessCode: state.accessCode,
          peerId: state.peerId,
          displayName: state.displayName,
          ecdhPubJwk: state.identity.pubJwk,
          ecdhHmac: state.identity.hmacB64,
          supportsFrameE2EE: frameSup.supported,
        })
      );
    };

    ws.onmessage = async (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }

      if (msg.type === 'error') {
        if (!settled) {
          settled = true;
          reject(new Error(msg.message || 'Ошибка доступа'));
        }
        return;
      }

      if (msg.type === 'joined') {
        if (!settled) {
          settled = true;
          resolve();
        }
        await onJoinedServerRoom(msg);
        return;
      }

      await handleWsMessage(msg);
    };

    ws.onclose = (ev) => {
      if (!settled) {
        settled = true;
        reject(new Error(ev.reason || 'Сервер ПК недоступен'));
        return;
      }
      if (!state.intentionalClose && state.secrets) {
        updatePeerStatus(false, 'Переподключение...');
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = setTimeout(() => {
          connectWebSocket().catch(() => {});
        }, 2500);
      }
    };
  });
}

async function onJoinedServerRoom(msg) {
  $('auth-view').classList.add('hidden');
  $('main-view').classList.remove('hidden');
  $('btn-join').disabled = false;
  $('btn-join').textContent = 'Войти в комнату';
  $('room-name-label').textContent = state.roomId;
  $('topbar-avatar-char').textContent = getInitial(state.roomId);
  $('btn-p2p-manual').classList.add('hidden');
  $('intro-banner').textContent =
    'Переписка и файлы шифруются в браузере (AES-256-GCM). Сервер ПК хранит только зашифрованные данные.';

  if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission().catch(() => {});
  }

  state.peers.clear();
  for (const p of msg.peers || []) {
    await registerPeer(p);
  }
  refreshPeerStatusUi();

  state.messages.clear();
  state.reactions.clear();
  state.lastRenderedDate = '';
  state.lastRenderedSender = '';

  const list = $('messages-list');
  const intro = $('intro-banner');
  list.innerHTML = '';
  if (intro) list.appendChild(intro);

  for (const item of msg.history || []) {
    await processIncomingChatEnvelope(item, false, false);
  }
  scrollToBottom();
}

async function handleWsMessage(msg) {
  if (msg.type === 'peer-joined' || msg.type === 'peer-updated') {
    await registerPeer(msg.peer);
    refreshPeerStatusUi();
    return;
  }

  if (msg.type === 'peer-left') {
    state.peers.delete(msg.peerId);
    if (state.activePeerId === msg.peerId) state.activePeerId = null;
    refreshPeerStatusUi();
    if (state.callActive && state.peers.size === 0) hangupCall(false);
    return;
  }

  if (msg.type === 'chat-msg') {
    await processIncomingChatEnvelope(msg.message, true, false);
    return;
  }

  if (msg.type === 'chat-deleted') {
    await applyLocalDelete(msg.msgId);
    return;
  }

  if (msg.type === 'signal') {
    const peer = state.peers.get(msg.fromPeerId);
    if (!peer?.session) return;
    try {
      const payload = await decryptJson(
        peer.session.signalKey,
        msg.iv,
        msg.ciphertext,
        `${state.roomId}|sig`
      );
      if (state.rtc) await state.rtc.handleSignal(payload);
    } catch (err) {
      console.warn('Failed to decrypt signal:', err);
    }
    return;
  }

  if (msg.type === 'ephemeral') {
    const peer = state.peers.get(msg.fromPeerId);
    if (!peer?.session) return;
    try {
      const payload = await decryptJson(
        peer.session.signalKey,
        msg.iv,
        msg.ciphertext,
        `${state.roomId}|eph`
      );
      await handleEphemeralEvent(msg.fromPeerId, payload);
    } catch {
      // ignore
    }
  }
}

// ==================== COMMON PEER & SECURITY ====================

async function registerPeer(peerInfo) {
  if (!peerInfo || peerInfo.peerId === state.peerId) return;
  let session = null;
  try {
    session = await derivePeerSession(
      state.identity.privateKey,
      state.identity.pubJwk,
      peerInfo.ecdhPubJwk,
      peerInfo.ecdhHmac,
      state.secrets.ecdhAuthKey,
      state.roomId
    );
  } catch (err) {
    console.warn('Key verification failed:', err.message);
  }
  state.peers.set(peerInfo.peerId, { info: peerInfo, session });
  state.activePeerId = peerInfo.peerId;
  if (state.rtc && session) {
    state.rtc.setPolite(state.peerId.localeCompare(peerInfo.peerId) < 0);
  }
  refreshCallEncryption();
}

function getActivePeer() {
  if (state.activePeerId && state.peers.has(state.activePeerId)) {
    return state.peers.get(state.activePeerId);
  }
  const first = state.peers.values().next();
  return first.done ? null : first.value;
}

function refreshPeerStatusUi() {
  const peer = getActivePeer();
  const safetyBtn = $('btn-safety');

  if (!peer) {
    const relayText =
      state.mode === 'p2p'
        ? `Ожидание собеседника · реле ${state.nostrRelaysOpen}/${state.nostrRelaysTotal}`
        : 'Ожидание собеседника';
    updatePeerStatus(false, relayText);
    $('topbar-avatar-char').textContent = getInitial(state.roomId);
    $('safety-code-label').textContent = 'E2EE';
    safetyBtn.classList.remove('verified');
    return;
  }

  const name = peer.info.displayName || 'Собеседник';
  $('topbar-avatar-char').textContent = getInitial(name);

  if (peer.session) {
    const suffix =
      state.mode === 'p2p'
        ? state.p2pConnected
          ? 'P2P прямое'
          : `поиск P2P · реле ${state.nostrRelaysOpen}/${state.nostrRelaysTotal}`
        : 'в сети';
    updatePeerStatus(true, `${name} · ${suffix}`);
    const hexPart = peer.session.safetyCode.split('·').pop()?.trim() || 'OK';
    $('safety-code-label').textContent = hexPart;
    safetyBtn.classList.add('verified');
  } else {
    updatePeerStatus(false, `${name} · ошибка ключа`);
    $('safety-code-label').textContent = 'Ошибка ключа';
    safetyBtn.classList.remove('verified');
  }
}

function updatePeerStatus(online, text) {
  const dot = $('peer-dot');
  dot.classList.toggle('online', online);
  dot.classList.toggle('offline', !online);
  $('peer-status-text').textContent = text;
}

function refreshCallEncryption() {
  const peer = getActivePeer();
  if (!state.rtc || !peer?.session) return;
  state.rtc.setEncryption(
    peer.session.mediaKeyBytes,
    peer.info.supportsFrameE2EE,
    state.preferFrameE2EE
  );
  updateCallE2EEBadge();
}

function updateCallE2EEBadge() {
  const el = $('call-e2ee-badge');
  if (!state.rtc) {
    el.textContent = 'E2EE';
    return;
  }
  el.textContent = state.rtc.useFrameE2EE ? 'AES-GCM + DTLS' : 'DTLS-SRTP';
}

async function sendEphemeral(payload) {
  const peer = getActivePeer();
  if (state.mode === 'p2p') {
    const key = peer?.session?.signalKey || state.secrets?.roomKey;
    if (!key) return;
    const enc = await encryptJson(key, payload, `${state.roomId}|eph`);
    if (state.rtc?.isDataOpen()) {
      state.rtc.sendDataJson({ kind: 'ephemeral', ...enc });
      return;
    }
    if (peer) {
      await publishNostrEncrypted(21078, {
        type: 'ephemeral',
        fromPeerId: state.peerId,
        toPeerId: peer.info.peerId,
        ...enc,
      });
    }
    return;
  }

  if (!peer?.session || !state.ws || state.ws.readyState !== 1) return;
  const enc = await encryptJson(peer.session.signalKey, payload, `${state.roomId}|eph`);
  state.ws.send(JSON.stringify({ type: 'ephemeral', ...enc }));
}

async function handleEphemeralEvent(fromPeerId, payload) {
  if (payload.kind === 'typing') {
    $('typing-text').textContent = `${payload.name || 'Собеседник'} печатает`;
    $('typing-indicator').classList.remove('hidden');
    clearTimeout(state.typingTimer);
    state.typingTimer = setTimeout(() => {
      $('typing-indicator').classList.add('hidden');
    }, 2200);
    return;
  }

  if (payload.kind === 'call-invite') {
    if (state.callActive) {
      await sendEphemeral({ kind: 'call-busy', callId: payload.callId });
      return;
    }
    state.pendingIncomingCall = {
      fromPeerId,
      callId: payload.callId,
      mode: payload.mode,
      callerName: payload.callerName || 'Собеседник',
    };
    $('incoming-caller').textContent = state.pendingIncomingCall.callerName;
    $('incoming-type').textContent =
      payload.mode === 'video'
        ? 'Зашифрованный видеозвонок'
        : payload.mode === 'screen'
          ? 'Демонстрация экрана и голос'
          : 'Зашифрованный голосовой звонок';
    $('incoming-modal').classList.remove('hidden');
    startRingtone(false);

    if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
      new Notification('WhisperLink — Входящий звонок', {
        body: `${state.pendingIncomingCall.callerName} звонит вам`,
        icon: '/icon.svg',
      });
    }
    return;
  }

  if (payload.kind === 'call-accept') {
    if (state.callActive && state.callId === payload.callId) {
      stopRingtone();
      playConnectedSound();
      $('call-substatus').textContent = 'Соединение установлено';
    }
    return;
  }

  if (payload.kind === 'call-decline' || payload.kind === 'call-busy') {
    if (state.callActive && state.callId === payload.callId) {
      stopRingtone();
      playHangupSound();
      showToast(payload.kind === 'call-busy' ? 'Собеседник занят' : 'Звонок отклонён');
      hangupCall(false);
    }
    return;
  }

  if (payload.kind === 'call-hangup') {
    if (state.pendingIncomingCall?.callId === payload.callId) {
      stopRingtone();
      state.pendingIncomingCall = null;
      $('incoming-modal').classList.add('hidden');
    } else if (state.callActive && state.callId === payload.callId) {
      playHangupSound();
      hangupCall(false);
    }
  }
}

// ==================== CHAT & FILES ====================

async function sendTextMessage(text) {
  const id = crypto.randomUUID();
  const payload = {
    type: 'text',
    author: state.displayName,
    text,
    replyTo: state.replyTo,
  };
  state.replyTo = null;
  $('reply-preview').classList.add('hidden');

  const aad = `${state.roomId}|${id}|${state.peerId}`;
  const enc = await encryptJson(state.secrets.roomKey, payload, aad);

  if (state.mode === 'p2p') {
    const envelope = {
      id,
      kind: 'msg',
      ts: Date.now(),
      senderId: state.peerId,
      iv: enc.iv,
      ciphertext: enc.ciphertext,
    };
    await processIncomingChatEnvelope(envelope, true, true);
    if (state.rtc?.isDataOpen()) {
      state.rtc.sendDataJson({ kind: 'chat-msg', envelope });
    } else {
      showToast('Сохранено локально — отправится при P2P-подключении', 'info');
    }
    return;
  }

  if (!state.ws || state.ws.readyState !== 1) {
    showToast('Нет соединения с сервером', 'error');
    return;
  }
  state.ws.send(JSON.stringify({ type: 'chat-msg', id, iv: enc.iv, ciphertext: enc.ciphertext }));
}

async function sendEncryptedFile(file, overrideType = null) {
  const maxBytes = state.config.maxFileMb * 1024 * 1024;
  if (file.size > maxBytes) {
    showToast(`Файл слишком большой (лимит ${state.config.maxFileMb} МБ)`, 'error');
    return;
  }

  const id = crypto.randomUUID();
  const blobId = 'b_' + randomId(16);
  const rawBytes = new Uint8Array(await file.arrayBuffer());
  const encryptedBlob = await encryptBytes(
    state.secrets.roomKey,
    rawBytes,
    `${state.roomId}|blob|${blobId}`
  );

  const isImg = overrideType ? false : file.type.startsWith('image/');
  const isVoice = overrideType === 'voice';
  const payload = {
    type: isVoice ? 'voice' : isImg ? 'image' : 'file',
    author: state.displayName,
    blobId,
    name: file.name || (isVoice ? 'voice-note.webm' : 'file'),
    mime: file.type || 'application/octet-stream',
    size: file.size,
    replyTo: state.replyTo,
  };
  state.replyTo = null;
  $('reply-preview').classList.add('hidden');

  const aad = `${state.roomId}|${id}|${state.peerId}`;
  const enc = await encryptJson(state.secrets.roomKey, payload, aad);

  if (state.mode === 'p2p') {
    await saveBlob(state.roomId, blobId, encryptedBlob);
    const envelope = {
      id,
      kind: 'msg',
      blobId,
      ts: Date.now(),
      senderId: state.peerId,
      iv: enc.iv,
      ciphertext: enc.ciphertext,
    };
    await processIncomingChatEnvelope(envelope, true, true);
    if (state.rtc?.isDataOpen()) {
      await state.rtc.sendBlobBytes(blobId, encryptedBlob);
      state.rtc.sendDataJson({ kind: 'chat-msg', envelope });
    } else {
      showToast('Файл сохранён локально — передастся при подключении P2P', 'info');
    }
    return;
  }

  const res = await fetch(`./api/blob/${encodeURIComponent(state.roomId)}/${blobId}`, {
    method: 'POST',
    headers: {
      'X-Room-Auth': state.secrets.authHash,
      'X-Access-Code': state.accessCode || '',
    },
    body: encryptedBlob,
  });

  if (!res.ok) {
    showToast('Не удалось загрузить файл', 'error');
    return;
  }

  state.ws.send(
    JSON.stringify({
      type: 'chat-msg',
      id,
      blobId,
      iv: enc.iv,
      ciphertext: enc.ciphertext,
    })
  );
}

async function processIncomingChatEnvelope(env, isLive, persistToDb) {
  if (!env || !env.id) return;
  const aad = `${state.roomId}|${env.id}|${env.senderId}`;
  let data;
  try {
    data = await decryptJson(state.secrets.roomKey, env.iv, env.ciphertext, aad);
  } catch {
    return;
  }

  if (persistToDb && state.mode === 'p2p') {
    await saveMessage(state.roomId, env);
  }

  if (env.kind === 'react' && env.targetId) {
    applyReaction(env.targetId, data.emoji, env.senderId);
    return;
  }

  if (state.messages.has(env.id)) return;
  const record = { ...data, id: env.id, ts: env.ts, senderId: env.senderId };
  state.messages.set(env.id, record);
  renderMessage(record);

  if (isLive) {
    scrollToBottom();
    if (env.senderId !== state.peerId) {
      playMessageSound();
      if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
        const preview = record.type === 'text' ? record.text : 'Вложение';
        new Notification(record.author || 'Новое сообщение', {
          body: preview.slice(0, 80),
          icon: './icon.svg',
        });
      }
    }
  }
}

async function applyLocalDelete(msgId) {
  state.messages.delete(msgId);
  if (state.mode === 'p2p') {
    await dbDeleteMessage(state.roomId, msgId);
  }
  const el = document.querySelector(`[data-msg-id="${CSS.escape(msgId)}"]`);
  if (el) el.remove();
}

function applyReaction(targetId, emoji, senderId) {
  let map = state.reactions.get(targetId);
  if (!map) {
    map = new Map();
    state.reactions.set(targetId, map);
  }
  let users = map.get(emoji);
  if (!users) {
    users = new Set();
    map.set(emoji, users);
  }
  users.add(senderId);

  const container = document.querySelector(`[data-react-for="${CSS.escape(targetId)}"]`);
  if (!container) return;
  container.innerHTML = '';
  for (const [em, set] of map.entries()) {
    const chip = document.createElement('span');
    chip.className = 'react-chip';
    chip.textContent = set.size > 1 ? `${em} ${set.size}` : em;
    container.appendChild(chip);
  }
}

async function sendReaction(targetId, emoji) {
  const id = crypto.randomUUID();
  const aad = `${state.roomId}|${id}|${state.peerId}`;
  const enc = await encryptJson(state.secrets.roomKey, { emoji }, aad);

  if (state.mode === 'p2p') {
    const envelope = {
      id,
      kind: 'react',
      targetId,
      ts: Date.now(),
      senderId: state.peerId,
      iv: enc.iv,
      ciphertext: enc.ciphertext,
    };
    await processIncomingChatEnvelope(envelope, false, true);
    state.rtc?.sendDataJson({ kind: 'chat-msg', envelope });
    return;
  }

  if (!state.ws || state.ws.readyState !== 1) return;
  state.ws.send(
    JSON.stringify({
      type: 'chat-msg',
      kind: 'react',
      targetId,
      id,
      iv: enc.iv,
      ciphertext: enc.ciphertext,
    })
  );
}

async function loadDecryptedBlobUrl(blobId, mime) {
  if (state.blobCache.has(blobId)) return state.blobCache.get(blobId);

  let encrypted;
  if (state.mode === 'p2p') {
    encrypted = await getBlob(state.roomId, blobId);
    if (!encrypted && state.rtc?.isDataOpen()) {
      encrypted = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Blob timeout')), 15000);
        const list = state.pendingBlobWaiters.get(blobId) || [];
        list.push((bytes) => {
          clearTimeout(timer);
          resolve(bytes);
        });
        state.pendingBlobWaiters.set(blobId, list);
        state.rtc.sendDataJson({ kind: 'blob-request', blobId });
      });
    }
    if (!encrypted) throw new Error('Blob not found locally yet');
  } else {
    const res = await fetch(`./api/blob/${encodeURIComponent(state.roomId)}/${blobId}`, {
      headers: {
        'X-Room-Auth': state.secrets.authHash,
        'X-Access-Code': state.accessCode || '',
      },
    });
    if (!res.ok) throw new Error('Blob load failed');
    encrypted = new Uint8Array(await res.arrayBuffer());
  }

  const plain = await decryptBytes(
    state.secrets.roomKey,
    encrypted,
    `${state.roomId}|blob|${blobId}`
  );
  const blob = new Blob([plain], { type: mime || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  state.blobCache.set(blobId, url);
  return url;
}

function renderMessage(msg) {
  const list = $('messages-list');
  const dateKey = new Date(msg.ts).toDateString();
  if (state.lastRenderedDate !== dateKey) {
    state.lastRenderedDate = dateKey;
    state.lastRenderedSender = '';
    const div = document.createElement('div');
    div.className = 'date-divider';
    div.textContent = formatDateLabel(msg.ts);
    list.appendChild(div);
  }

  const isMe = msg.senderId === state.peerId;
  const isGrouped = state.lastRenderedSender === msg.senderId;
  state.lastRenderedSender = msg.senderId;

  const row = document.createElement('div');
  row.className = `msg-row ${isMe ? 'me' : 'peer'}${isGrouped ? ' grouped' : ''}`;
  row.dataset.msgId = msg.id;

  if (!isMe && !isGrouped) {
    const authorEl = document.createElement('div');
    authorEl.className = 'msg-author';
    authorEl.textContent = msg.author || 'Собеседник';
    row.appendChild(authorEl);
  }

  const bubble = document.createElement('div');
  bubble.className = 'msg-bubble';

  if (msg.replyTo) {
    const quote = document.createElement('div');
    quote.className = 'msg-quote';
    quote.textContent = `${msg.replyTo.author}: ${msg.replyTo.snippet}`;
    bubble.appendChild(quote);
  }

  if (msg.type === 'text') {
    const p = document.createElement('div');
    p.className = 'msg-text';
    p.textContent = msg.text;
    bubble.appendChild(p);
  } else if (msg.type === 'image') {
    const img = document.createElement('img');
    img.className = 'msg-image';
    img.alt = msg.name || 'Фото';
    bubble.appendChild(img);
    loadDecryptedBlobUrl(msg.blobId, msg.mime)
      .then((url) => {
        img.src = url;
        img.addEventListener('click', () => {
          $('lightbox-img').src = url;
          $('lightbox-download').href = url;
          $('lightbox-download').download = msg.name || 'photo.png';
          $('lightbox-modal').classList.remove('hidden');
        });
      })
      .catch(() => {
        img.alt = 'Ожидание загрузки фото по P2P...';
      });
  } else if (msg.type === 'voice') {
    const audio = document.createElement('audio');
    audio.className = 'msg-audio';
    audio.controls = true;
    bubble.appendChild(audio);
    loadDecryptedBlobUrl(msg.blobId, msg.mime)
      .then((url) => {
        audio.src = url;
      })
      .catch(() => {});
  } else if (msg.type === 'file') {
    const card = document.createElement('a');
    card.className = 'msg-file-card';
    card.href = '#';
    const badge = document.createElement('div');
    badge.className = 'file-ext-badge';
    badge.textContent = getFileExt(msg.name);
    const meta = document.createElement('div');
    meta.className = 'msg-file-meta';
    const nameEl = document.createElement('span');
    nameEl.className = 'msg-file-name';
    nameEl.textContent = msg.name || 'file';
    const sizeEl = document.createElement('span');
    sizeEl.className = 'msg-file-size';
    sizeEl.textContent = `${formatBytes(msg.size || 0)} · Скачать`;
    meta.append(nameEl, sizeEl);
    card.append(badge, meta);
    card.addEventListener('click', async (e) => {
      e.preventDefault();
      try {
        const url = await loadDecryptedBlobUrl(msg.blobId, msg.mime);
        const a = document.createElement('a');
        a.href = url;
        a.download = msg.name || 'file';
        a.click();
      } catch {
        showToast('Файл ещё не синхронизирован по P2P', 'error');
      }
    });
    bubble.appendChild(card);
  }

  row.appendChild(bubble);

  const reacts = document.createElement('div');
  reacts.className = 'reactions-row';
  reacts.dataset.reactFor = msg.id;
  row.appendChild(reacts);

  const footer = document.createElement('div');
  footer.className = 'msg-footer';
  const timeEl = document.createElement('span');
  timeEl.className = 'mono';
  timeEl.textContent = formatTime(msg.ts);

  const actions = document.createElement('div');
  actions.className = 'msg-actions';

  for (const em of ['❤️', '👍', '😂']) {
    const b = document.createElement('button');
    b.className = 'mini-act';
    b.textContent = em;
    b.title = 'Реакция';
    b.addEventListener('click', () => sendReaction(msg.id, em));
    actions.appendChild(b);
  }

  const replyBtn = document.createElement('button');
  replyBtn.className = 'mini-act';
  replyBtn.innerHTML = SVG_ICONS.reply;
  replyBtn.title = 'Ответить';
  replyBtn.addEventListener('click', () => {
    const snippet = msg.type === 'text' ? msg.text.slice(0, 60) : msg.name || 'Вложение';
    state.replyTo = { id: msg.id, author: msg.author || 'Собеседник', snippet };
    $('reply-author').textContent = state.replyTo.author;
    $('reply-snippet').textContent = snippet;
    $('reply-preview').classList.remove('hidden');
    $('msg-input').focus();
  });
  actions.appendChild(replyBtn);

  if (msg.type === 'text') {
    const copyBtn = document.createElement('button');
    copyBtn.className = 'mini-act';
    copyBtn.innerHTML = SVG_ICONS.copy;
    copyBtn.title = 'Копировать';
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(msg.text);
        showToast('Скопировано', 'success');
      } catch {
        // ignore
      }
    });
    actions.appendChild(copyBtn);
  }

  if (isMe) {
    const delBtn = document.createElement('button');
    delBtn.className = 'mini-act';
    delBtn.innerHTML = SVG_ICONS.trash;
    delBtn.title = 'Удалить';
    delBtn.addEventListener('click', async () => {
      if (state.mode === 'p2p') {
        await applyLocalDelete(msg.id);
        state.rtc?.sendDataJson({ kind: 'chat-delete', msgId: msg.id });
      } else if (state.ws && state.ws.readyState === 1) {
        state.ws.send(JSON.stringify({ type: 'chat-delete', msgId: msg.id }));
      }
    });
    actions.appendChild(delBtn);
  }

  footer.append(timeEl, actions);
  row.appendChild(footer);

  list.appendChild(row);
}

function scrollToBottom() {
  const list = $('messages-list');
  list.scrollTop = list.scrollHeight;
}

function sendTypingIndicator() {
  const now = Date.now();
  if (now - state.lastTypingSent < 1500) return;
  state.lastTypingSent = now;
  sendEphemeral({ kind: 'typing', name: state.displayName }).catch(() => {});
}

// ==================== VOICE NOTES ====================

async function startVoiceRecording() {
  if (state.mediaRecorder) return;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mimeType = MediaRecorder.isTypeSupported('audio/webm;codecs=opus')
      ? 'audio/webm;codecs=opus'
      : '';
    const recorder = new MediaRecorder(stream, mimeType ? { mimeType } : undefined);
    state.mediaRecorder = recorder;
    state.recChunks = [];
    state.recStartTs = Date.now();

    recorder.ondataavailable = (e) => {
      if (e.data.size > 0) state.recChunks.push(e.data);
    };

    recorder.start(200);
    $('composer').classList.add('hidden');
    $('recording-bar').classList.remove('hidden');
    $('rec-timer').textContent = '00:00';
    state.recTimerHandle = setInterval(() => {
      const sec = Math.floor((Date.now() - state.recStartTs) / 1000);
      $('rec-timer').textContent = formatDuration(sec);
    }, 300);
  } catch (err) {
    showToast('Нет доступа к микрофону: ' + err.message, 'error');
  }
}

function stopVoiceRecording(shouldSend) {
  const recorder = state.mediaRecorder;
  if (!recorder) return;
  clearInterval(state.recTimerHandle);
  $('recording-bar').classList.add('hidden');
  $('composer').classList.remove('hidden');

  recorder.onstop = async () => {
    recorder.stream.getTracks().forEach((t) => t.stop());
    const chunks = state.recChunks;
    state.mediaRecorder = null;
    state.recChunks = [];
    if (!shouldSend || chunks.length === 0) return;
    const blob = new Blob(chunks, { type: recorder.mimeType || 'audio/webm' });
    const file = new File([blob], `voice-${Date.now()}.webm`, { type: blob.type });
    await sendEncryptedFile(file, 'voice');
  };
  recorder.stop();
}

// ==================== WEBRTC CALLS ====================

function setupServerRtcManager() {
  const peer = getActivePeer();
  if (!peer) throw new Error('Собеседник сейчас не в сети');
  if (state.rtc) state.rtc.close();

  const rtc = new RtcCallManager({
    iceServers: state.config.iceServers,
    onSignal: async (payload) => {
      const p = getActivePeer();
      if (!p?.session || !state.ws || state.ws.readyState !== 1) return;
      const enc = await encryptJson(p.session.signalKey, payload, `${state.roomId}|sig`);
      state.ws.send(JSON.stringify({ type: 'signal', toPeerId: p.info.peerId, ...enc }));
    },
    onRemoteStream: (stream) => {
      const video = $('remote-video');
      video.srcObject = stream;
      const hasVideo = stream.getVideoTracks().some((t) => t.readyState === 'live');
      video.classList.toggle('has-video', hasVideo);
      $('audio-avatar-stage').classList.toggle('hidden', hasVideo);
    },
    onStateChange: (iceState) => {
      const labels = {
        new: 'Подготовка',
        checking: 'Соединение P2P',
        connected: 'В эфире',
        completed: 'В эфире',
        disconnected: 'Переподключение',
        failed: 'Восстановление',
      };
      $('call-state-badge').textContent = labels[iceState] || iceState;
      if (iceState === 'connected' || iceState === 'completed') {
        stopRingtone();
        $('call-substatus').textContent = 'Соединение защищено';
        if (!state.callStartTs) {
          state.callStartTs = Date.now();
          startCallTimer();
        }
      }
    },
    onStats: ({ rttMs, kbps }) => {
      const el = $('call-stats-badge');
      el.classList.remove('hidden');
      const parts = [];
      if (rttMs !== null) parts.push(`${rttMs} ms`);
      if (kbps !== null) parts.push(`${kbps} kbps`);
      el.textContent = parts.join(' · ') || 'P2P';
    },
    onAudioLevel: (lvl) => {
      const ring = $('remote-avatar-ring');
      const spread = Math.round(lvl * 18);
      ring.style.boxShadow = `0 0 0 ${spread}px rgba(59, 130, 246, 0.32)`;
    },
    onEnded: (why) => {
      if (why === 'screen-stopped') $('btn-ctrl-screen').classList.remove('active');
    },
  });

  rtc.setPolite(state.peerId.localeCompare(peer.info.peerId) < 0);
  rtc.setEncryption(
    peer.session?.mediaKeyBytes,
    peer.info.supportsFrameE2EE,
    state.preferFrameE2EE
  );
  state.rtc = rtc;
  updateCallE2EEBadge();
  return rtc;
}

async function initiateCall({ video = false, screen = false } = {}) {
  if (state.callActive) {
    if (screen) await toggleScreenShareUi();
    return;
  }
  const peer = getActivePeer();
  if (!peer && !state.p2pConnected) {
    showToast('Собеседник ещё не подключился. Отправьте ссылку или используйте кнопку P2P.', 'error');
    return;
  }

  try {
    const rtc = state.mode === 'p2p' ? ensureP2PRtcManager() : setupServerRtcManager();
    const localStream = await rtc.startLocalMedia({ video });
    $('local-video').srcObject = localStream;
    $('local-pip').classList.toggle('hidden', !video);

    state.callActive = true;
    state.callId = randomId(10);
    state.callDirection = 'out';
    state.callStartTs = 0;

    const peerName = peer?.info?.displayName || 'Собеседник';
    $('remote-call-name').textContent = peerName;
    $('remote-avatar-letter').textContent = getInitial(peerName);
    $('call-substatus').textContent = 'Вызов...';
    $('call-timer').textContent = '00:00';
    $('mini-call-bar').classList.add('hidden');
    $('call-stage').classList.remove('hidden');
    resetMuteUi();
    updateCallButtonsUi();

    await sendEphemeral({
      kind: 'call-invite',
      callId: state.callId,
      mode: screen ? 'screen' : video ? 'video' : 'audio',
      callerName: state.displayName,
    });
    startRingtone(true);

    if (screen) {
      await rtc.startScreenShare();
      $('btn-ctrl-screen').classList.add('active');
    }
  } catch (err) {
    showToast('Не удалось начать звонок: ' + err.message, 'error');
    hangupCall(false);
  }
}

async function acceptIncomingCall(withVideo) {
  const inc = state.pendingIncomingCall;
  if (!inc) return;
  stopRingtone();
  $('incoming-modal').classList.add('hidden');
  state.pendingIncomingCall = null;

  try {
    const rtc = state.mode === 'p2p' ? ensureP2PRtcManager() : setupServerRtcManager();
    const localStream = await rtc.startLocalMedia({ video: withVideo });
    $('local-video').srcObject = localStream;
    $('local-pip').classList.toggle('hidden', !withVideo);

    state.callActive = true;
    state.callId = inc.callId;
    state.callDirection = 'in';
    state.callStartTs = Date.now();
    startCallTimer();

    $('remote-call-name').textContent = inc.callerName;
    $('remote-avatar-letter').textContent = getInitial(inc.callerName);
    $('call-substatus').textContent = 'Подключение...';
    $('mini-call-bar').classList.add('hidden');
    $('call-stage').classList.remove('hidden');
    resetMuteUi();
    updateCallButtonsUi();

    await sendEphemeral({ kind: 'call-accept', callId: inc.callId, withVideo });
    playConnectedSound();
  } catch (err) {
    showToast('Не удалось принять звонок: ' + err.message, 'error');
    hangupCall(true);
  }
}

async function declineIncomingCall() {
  const inc = state.pendingIncomingCall;
  stopRingtone();
  $('incoming-modal').classList.add('hidden');
  state.pendingIncomingCall = null;
  if (inc) {
    await sendEphemeral({ kind: 'call-decline', callId: inc.callId });
  }
}

function hangupCall(notifyPeer) {
  stopRingtone();
  clearInterval(state.callTimerHandle);
  if (notifyPeer && state.callId) {
    sendEphemeral({ kind: 'call-hangup', callId: state.callId }).catch(() => {});
  }
  if (state.rtc) {
    if (state.mode === 'p2p') {
      // Keep the P2P DataChannel alive for chat & files!
      state.rtc.stopCallMediaOnly();
    } else {
      state.rtc.close();
      state.rtc = null;
    }
  }
  state.callActive = false;
  state.callId = null;
  state.callStartTs = 0;

  $('remote-video').srcObject = null;
  $('remote-video').classList.remove('has-video');
  $('local-video').srcObject = null;
  $('local-pip').classList.add('hidden');
  $('audio-avatar-stage').classList.remove('hidden');
  $('call-stage').classList.add('hidden');
  $('mini-call-bar').classList.add('hidden');
  $('call-stats-badge').classList.add('hidden');
  $('btn-ctrl-screen').classList.remove('active');
}

function startCallTimer() {
  clearInterval(state.callTimerHandle);
  state.callTimerHandle = setInterval(() => {
    if (!state.callStartTs) return;
    const sec = Math.floor((Date.now() - state.callStartTs) / 1000);
    const formatted = formatDuration(sec);
    $('call-timer').textContent = formatted;
    $('mini-call-timer').textContent = formatted;
  }, 500);
}

function resetMuteUi() {
  $('btn-ctrl-mute').classList.remove('off');
  $('btn-ctrl-mute').innerHTML = `${SVG_ICONS.micOn}<span>Микро</span>`;
  $('btn-mini-mute').textContent = 'Микро';
}

function toggleMuteUi() {
  if (!state.rtc) return;
  const muted = state.rtc.toggleMute();
  $('btn-ctrl-mute').classList.toggle('off', muted);
  $('btn-ctrl-mute').innerHTML = muted
    ? `${SVG_ICONS.micOff}<span>Выкл</span>`
    : `${SVG_ICONS.micOn}<span>Микро</span>`;
  $('btn-mini-mute').textContent = muted ? 'Микро выкл' : 'Микро';
}

async function toggleCamUi() {
  if (!state.rtc) return;
  try {
    const on = await state.rtc.toggleCamera();
    $('local-video').srcObject = state.rtc.localStream;
    $('local-pip').classList.toggle('hidden', !on);
    updateCallButtonsUi();
  } catch (err) {
    showToast('Ошибка камеры: ' + err.message, 'error');
  }
}

async function toggleScreenShareUi() {
  if (!state.rtc) return;
  try {
    if (state.rtc.screenStream) {
      state.rtc.stopScreenShare();
      $('btn-ctrl-screen').classList.remove('active');
    } else {
      await state.rtc.startScreenShare();
      $('btn-ctrl-screen').classList.add('active');
    }
  } catch (err) {
    if (err.name !== 'AbortError' && err.name !== 'NotAllowedError') {
      showToast('Демонстрация экрана недоступна: ' + err.message, 'error');
    }
  }
}

function updateCallButtonsUi() {
  const camOn = Boolean(state.rtc?.camEnabled);
  $('btn-ctrl-cam').classList.toggle('active', camOn);
}

// ==================== INVITE & SECURITY MODALS ====================

function openInviteModal() {
  updateInviteLink();
  $('invite-modal').classList.remove('hidden');
}

function updateInviteLink() {
  const includeKey = $('chk-include-key').checked;
  const params = new URLSearchParams();
  params.set('room', state.roomId);
  params.set('mode', state.mode);
  if (state.mode === 'p2p') params.set('role', 'guest');
  if (includeKey) params.set('key', state.passphrase);
  const url = `${location.origin}${location.pathname}#${params.toString()}`;
  $('invite-url-input').value = url;
  try {
    $('qr-container').innerHTML = generateQrSvg(url);
  } catch {
    $('qr-container').textContent = 'Ссылка слишком длинная для QR-кода';
  }
}

function openSecurityModal() {
  const peer = getActivePeer();
  $('modal-safety-code').textContent = peer?.session?.safetyCode || 'Ожидание собеседника';
  $('modal-network-mode').textContent =
    state.mode === 'p2p'
      ? `Безсерверный P2P (Nostr реле ${state.nostrRelaysOpen}/${state.nostrRelaysTotal}, DataChannel: ${state.p2pConnected ? 'открыт' : 'ожидание'})`
      : 'Сервер ПК (WebSocket + E2EE)';

  const sup = detectFrameE2EESupport();
  let frameText = 'Только DTLS-SRTP (браузер не поддерживает Encoded Transform)';
  if (sup.supported) {
    if (!peer) frameText = 'Поддерживается браузером (ожидание собеседника)';
    else if (peer.info.supportsFrameE2EE && state.preferFrameE2EE) frameText = 'Активно (AES-256-GCM поверх DTLS-SRTP)';
    else if (!state.preferFrameE2EE) frameText = 'Отключено вручную (используется DTLS-SRTP)';
    else frameText = 'Собеседник на старом браузере (DTLS-SRTP)';
  }
  $('modal-frame-e2ee').textContent = frameText;
  $('chk-frame-e2ee').checked = state.preferFrameE2EE;
  $('security-modal').classList.remove('hidden');
}

function leaveRoom() {
  state.intentionalClose = true;
  clearTimeout(state.reconnectTimer);
  clearInterval(state.nostrAnnounceTimer);
  hangupCall(true);
  if (state.rtc) {
    state.rtc.close();
    state.rtc = null;
  }
  if (state.ws) {
    state.ws.close(1000, 'User left');
    state.ws = null;
  }
  if (state.nostrPool) {
    state.nostrPool.close();
    state.nostrPool = null;
  }
  state.p2pConnected = false;
  state.secrets = null;
  state.identity = null;
  state.peers.clear();
  for (const url of state.blobCache.values()) URL.revokeObjectURL(url);
  state.blobCache.clear();
  $('main-view').classList.add('hidden');
  $('auth-view').classList.remove('hidden');
}

initApp();
