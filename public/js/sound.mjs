let ctx = null;
let ringInterval = null;

function ensureCtx() {
  if (!ctx) {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (AudioCtx) ctx = new AudioCtx();
  }
  if (ctx && ctx.state === 'suspended') {
    ctx.resume().catch(() => {});
  }
  return ctx;
}

function playTone(freq, startOffset, duration, volume = 0.08, type = 'sine') {
  const c = ensureCtx();
  if (!c) return;
  const now = c.currentTime + startOffset;
  const osc = c.createOscillator();
  const gain = c.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(freq, now);
  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.exponentialRampToValueAtTime(volume, now + 0.015);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + duration);
  osc.connect(gain);
  gain.connect(c.destination);
  osc.start(now);
  osc.stop(now + duration + 0.02);
}

export function playMessageSound() {
  try {
    playTone(660, 0, 0.12, 0.06, 'sine');
    playTone(880, 0.08, 0.16, 0.05, 'sine');
  } catch {
    // ignore
  }
}

export function playConnectedSound() {
  try {
    playTone(523.25, 0, 0.1, 0.07, 'triangle');
    playTone(659.25, 0.09, 0.1, 0.07, 'triangle');
    playTone(783.99, 0.18, 0.18, 0.07, 'triangle');
  } catch {
    // ignore
  }
}

export function playHangupSound() {
  try {
    playTone(440, 0, 0.12, 0.06, 'sine');
    playTone(330, 0.11, 0.18, 0.06, 'sine');
  } catch {
    // ignore
  }
}

export function startRingtone(outgoing = false) {
  stopRingtone();
  const playBurst = () => {
    try {
      if (outgoing) {
        playTone(425, 0, 0.45, 0.045, 'sine');
      } else {
        playTone(587.33, 0, 0.16, 0.08, 'sine');
        playTone(783.99, 0.18, 0.22, 0.08, 'sine');
        playTone(987.77, 0.42, 0.28, 0.07, 'sine');
      }
    } catch {
      // ignore
    }
  };
  playBurst();
  ringInterval = setInterval(playBurst, outgoing ? 2600 : 2200);
}

export function stopRingtone() {
  if (ringInterval) {
    clearInterval(ringInterval);
    ringInterval = null;
  }
}
