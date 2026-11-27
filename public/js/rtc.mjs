export function detectFrameE2EESupport() {
  const hasW3C = typeof window.RTCRtpScriptTransform === 'function';
  const hasLegacy =
    typeof RTCRtpSender !== 'undefined' &&
    typeof RTCRtpSender.prototype.createEncodedStreams === 'function';
  return {
    supported: hasW3C || hasLegacy,
    mode: hasW3C ? 'w3c' : hasLegacy ? 'legacy' : 'none',
  };
}

const CHUNK_SIZE = 16384; // 16 KB safe WebRTC DataChannel chunk size
const HIGH_WATER_MARK = 512 * 1024;

export class RtcCallManager {
  constructor({
    iceServers,
    onSignal,
    onRemoteStream,
    onStateChange,
    onStats,
    onAudioLevel,
    onEnded,
    onDataOpen,
    onDataClose,
    onDataJson,
    onBlobReceived,
  }) {
    this.iceServers = iceServers || [];
    this.onSignal = onSignal;
    this.onRemoteStream = onRemoteStream;
    this.onStateChange = onStateChange;
    this.onStats = onStats;
    this.onAudioLevel = onAudioLevel;
    this.onEnded = onEnded;
    this.onDataOpen = onDataOpen;
    this.onDataClose = onDataClose;
    this.onDataJson = onDataJson;
    this.onBlobReceived = onBlobReceived;

    this.pc = null;
    this.dc = null;
    this.localStream = null;
    this.screenStream = null;
    this.remoteStream = new MediaStream();

    this.makingOffer = false;
    this.ignoreOffer = false;
    this.isSettingRemoteAnswerPending = false;
    this.polite = true;

    this.mediaKeyBytes = null;
    this.useFrameE2EE = false;
    this.e2eeSupport = detectFrameE2EESupport();
    this.worker = null;

    this.micMuted = false;
    this.camEnabled = false;
    this.facingMode = 'user';
    this.statsTimer = null;
    this.audioMeterTimer = null;
    this.audioAnalyser = null;
    this.audioCtx = null;

    this.transformedSenders = new WeakSet();
    this.transformedReceivers = new WeakSet();
    this.incomingBlobs = new Map();
    this.activeIncomingBlobId = null;
  }

  setPolite(isPolite) {
    this.polite = isPolite;
  }

  isDataOpen() {
    return Boolean(this.dc && this.dc.readyState === 'open');
  }

  setEncryption(mediaKeyBytes, peerSupportsFrameE2EE, preferFrameE2EE = true) {
    this.mediaKeyBytes = mediaKeyBytes ? new Uint8Array(mediaKeyBytes) : null;
    this.useFrameE2EE = Boolean(
      preferFrameE2EE &&
      this.mediaKeyBytes &&
      this.e2eeSupport.supported &&
      peerSupportsFrameE2EE
    );
    if (this.worker && this.mediaKeyBytes) {
      this.worker.postMessage({ type: 'set-key', keyBytes: this.mediaKeyBytes });
    }
  }

  _ensureWorker() {
    if (!this.worker) {
      this.worker = new Worker(new URL('./e2ee-worker.js', import.meta.url));
    }
    return this.worker;
  }

  _applySenderTransform(sender) {
    if (!this.useFrameE2EE || !this.mediaKeyBytes || !sender) return;
    if (this.transformedSenders.has(sender)) return;
    this.transformedSenders.add(sender);

    const worker = this._ensureWorker();
    if (this.e2eeSupport.mode === 'w3c') {
      sender.transform = new RTCRtpScriptTransform(worker, {
        operation: 'encrypt',
        keyBytes: this.mediaKeyBytes,
      });
    } else if (this.e2eeSupport.mode === 'legacy' && sender.createEncodedStreams) {
      const { readable, writable } = sender.createEncodedStreams();
      worker.postMessage(
        { operation: 'encrypt', readable, writable, keyBytes: this.mediaKeyBytes },
        [readable, writable]
      );
    }
  }

  _applyReceiverTransform(receiver) {
    if (!this.useFrameE2EE || !this.mediaKeyBytes || !receiver) return;
    if (this.transformedReceivers.has(receiver)) return;
    this.transformedReceivers.add(receiver);

    const worker = this._ensureWorker();
    if (this.e2eeSupport.mode === 'w3c') {
      receiver.transform = new RTCRtpScriptTransform(worker, {
        operation: 'decrypt',
        keyBytes: this.mediaKeyBytes,
      });
    } else if (this.e2eeSupport.mode === 'legacy' && receiver.createEncodedStreams) {
      const { readable, writable } = receiver.createEncodedStreams();
      worker.postMessage(
        { operation: 'decrypt', readable, writable, keyBytes: this.mediaKeyBytes },
        [readable, writable]
      );
    }
  }

  _attachDataChannel(channel) {
    this.dc = channel;
    channel.binaryType = 'arraybuffer';
    channel.bufferedAmountLowThreshold = 65536;

    channel.onopen = () => {
      this.onDataOpen?.();
    };

    channel.onclose = () => {
      this.onDataClose?.();
    };

    channel.onmessage = (event) => {
      if (typeof event.data === 'string') {
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        if (msg.type === '__blob-start') {
          this.activeIncomingBlobId = msg.blobId;
          this.incomingBlobs.set(msg.blobId, {
            chunks: [],
            received: 0,
            totalBytes: msg.totalBytes,
          });
          return;
        }
        if (msg.type === '__blob-end') {
          const entry = this.incomingBlobs.get(msg.blobId);
          this.incomingBlobs.delete(msg.blobId);
          if (this.activeIncomingBlobId === msg.blobId) {
            this.activeIncomingBlobId = null;
          }
          if (entry) {
            const full = new Uint8Array(entry.received);
            let offset = 0;
            for (const c of entry.chunks) {
              full.set(c, offset);
              offset += c.length;
            }
            this.onBlobReceived?.(msg.blobId, full);
          }
          return;
        }
        this.onDataJson?.(msg);
      } else if (event.data instanceof ArrayBuffer) {
        const blobId = this.activeIncomingBlobId;
        if (!blobId) return;
        const entry = this.incomingBlobs.get(blobId);
        if (!entry) return;
        const bytes = new Uint8Array(event.data);
        entry.chunks.push(bytes);
        entry.received += bytes.length;
      }
    };
  }

  sendDataJson(obj) {
    if (!this.isDataOpen()) return false;
    this.dc.send(JSON.stringify(obj));
    return true;
  }

  async sendBlobBytes(blobId, uint8Array) {
    if (!this.isDataOpen()) return false;
    const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
    this.dc.send(JSON.stringify({ type: '__blob-start', blobId, totalBytes: bytes.length }));

    for (let offset = 0; offset < bytes.length; offset += CHUNK_SIZE) {
      if (!this.isDataOpen()) return false;
      if (this.dc.bufferedAmount > HIGH_WATER_MARK) {
        await new Promise((resolve) => {
          const onLow = () => {
            this.dc?.removeEventListener('bufferedamountlow', onLow);
            resolve();
          };
          this.dc.addEventListener('bufferedamountlow', onLow, { once: true });
          setTimeout(onLow, 1500);
        });
      }
      const slice = bytes.subarray(offset, Math.min(offset + CHUNK_SIZE, bytes.length));
      this.dc.send(slice);
    }

    if (!this.isDataOpen()) return false;
    this.dc.send(JSON.stringify({ type: '__blob-end', blobId }));
    return true;
  }

  _ensurePeerConnection() {
    if (this.pc) return this.pc;

    const config = {
      iceServers: this.iceServers,
      iceCandidatePoolSize: 4,
    };
    if (this.useFrameE2EE && this.e2eeSupport.mode === 'legacy') {
      config.encodedInsertableStreams = true;
    }

    const pc = new RTCPeerConnection(config);
    this.pc = pc;

    pc.ondatachannel = (event) => {
      this._attachDataChannel(event.channel);
    };

    pc.onicecandidate = ({ candidate }) => {
      if (candidate) {
        this.onSignal?.({ kind: 'ice', candidate });
      }
    };

    pc.onnegotiationneeded = async () => {
      try {
        this.makingOffer = true;
        await pc.setLocalDescription();
        this.onSignal?.({ kind: 'sdp', description: pc.localDescription });
      } catch (err) {
        console.warn('Negotiation error:', err);
      } finally {
        this.makingOffer = false;
      }
    };

    pc.oniceconnectionstatechange = () => {
      const state = pc.iceConnectionState;
      this.onStateChange?.(state);
      if (state === 'failed') {
        pc.restartIce();
      }
    };

    pc.onconnectionstatechange = () => {
      const state = pc.connectionState;
      if (state === 'connected') {
        this.onStateChange?.('connected');
      } else if (state === 'failed' || state === 'closed') {
        this.onStateChange?.(state);
      }
    };

    pc.ontrack = (event) => {
      this._applyReceiverTransform(event.receiver);
      const track = event.track;
      if (!this.remoteStream.getTracks().some((t) => t.id === track.id)) {
        this.remoteStream.addTrack(track);
      }
      track.onended = () => {
        this.remoteStream.removeTrack(track);
        this.onRemoteStream?.(this.remoteStream);
      };
      this.onRemoteStream?.(this.remoteStream);
    };

    this._startStatsLoop();
    return pc;
  }

  initDataConnection() {
    const pc = this._ensurePeerConnection();
    if (!this.dc) {
      const ch = pc.createDataChannel('whisperlink-p2p', { ordered: true });
      this._attachDataChannel(ch);
    }
    return pc;
  }

  async _waitForIceGather(pc, maxWaitMs = 2500) {
    if (pc.iceGatheringState === 'complete') return;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        pc.removeEventListener('icegatheringstatechange', onChange);
        resolve();
      }, maxWaitMs);
      const onChange = () => {
        if (pc.iceGatheringState === 'complete') {
          clearTimeout(timer);
          pc.removeEventListener('icegatheringstatechange', onChange);
          resolve();
        }
      };
      pc.addEventListener('icegatheringstatechange', onChange);
    });
  }

  async createManualOffer() {
    const pc = this._ensurePeerConnection();
    if (!this.dc) {
      const ch = pc.createDataChannel('whisperlink-p2p', { ordered: true });
      this._attachDataChannel(ch);
    }
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await this._waitForIceGather(pc);
    return pc.localDescription;
  }

  async acceptManualOffer(offerDesc) {
    const pc = this._ensurePeerConnection();
    await pc.setRemoteDescription(offerDesc);
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await this._waitForIceGather(pc);
    return pc.localDescription;
  }

  async completeManualAnswer(answerDesc) {
    const pc = this._ensurePeerConnection();
    await pc.setRemoteDescription(answerDesc);
  }

  async startLocalMedia({ video = false } = {}) {
    const constraints = {
      audio: {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      },
      video: video
        ? {
            facingMode: this.facingMode,
            width: { ideal: 1280 },
            height: { ideal: 720 },
            frameRate: { ideal: 30 },
          }
        : false,
    };

    this.localStream = await navigator.mediaDevices.getUserMedia(constraints);
    this.camEnabled = Boolean(video);
    this.micMuted = false;

    const pc = this._ensurePeerConnection();
    for (const track of this.localStream.getTracks()) {
      const sender = pc.addTrack(track, this.localStream);
      this._applySenderTransform(sender);
    }

    this._startLocalAudioMeter(this.localStream);
    return this.localStream;
  }

  async handleSignal(msg) {
    const pc = this._ensurePeerConnection();

    if (msg.kind === 'sdp' && msg.description) {
      const description = msg.description;
      const readyForOffer =
        !this.makingOffer &&
        (pc.signalingState === 'stable' || this.isSettingRemoteAnswerPending);
      const offerCollision = description.type === 'offer' && !readyForOffer;

      this.ignoreOffer = !this.polite && offerCollision;
      if (this.ignoreOffer) return;

      this.isSettingRemoteAnswerPending = description.type === 'answer';
      await pc.setRemoteDescription(description);
      this.isSettingRemoteAnswerPending = false;

      if (description.type === 'offer') {
        await pc.setLocalDescription();
        this.onSignal?.({ kind: 'sdp', description: pc.localDescription });
      }
      return;
    }

    if (msg.kind === 'ice' && msg.candidate) {
      try {
        await pc.addIceCandidate(msg.candidate);
      } catch (err) {
        if (!this.ignoreOffer) console.warn('ICE error:', err);
      }
    }
  }

  toggleMute() {
    if (!this.localStream) return this.micMuted;
    this.micMuted = !this.micMuted;
    for (const track of this.localStream.getAudioTracks()) {
      track.enabled = !this.micMuted;
    }
    return this.micMuted;
  }

  async toggleCamera() {
    if (!this.pc || !this.localStream) return this.camEnabled;
    const existingVideo = this.localStream.getVideoTracks()[0];

    if (existingVideo) {
      existingVideo.enabled = !existingVideo.enabled;
      this.camEnabled = existingVideo.enabled;
      return this.camEnabled;
    }

    const camStream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: this.facingMode,
        width: { ideal: 1280 },
        height: { ideal: 720 },
      },
    });
    const videoTrack = camStream.getVideoTracks()[0];
    this.localStream.addTrack(videoTrack);
    const sender = this.pc.addTrack(videoTrack, this.localStream);
    this._applySenderTransform(sender);
    this.camEnabled = true;
    return true;
  }

  async flipCamera() {
    if (!this.pc || !this.localStream) return;
    this.facingMode = this.facingMode === 'user' ? 'environment' : 'user';
    const oldTrack = this.localStream.getVideoTracks()[0];
    if (!oldTrack) return;

    const newStream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: this.facingMode,
        width: { ideal: 1280 },
        height: { ideal: 720 },
      },
    });
    const newTrack = newStream.getVideoTracks()[0];
    const sender = this.pc.getSenders().find((s) => s.track === oldTrack);
    if (sender) {
      await sender.replaceTrack(newTrack);
    }
    oldTrack.stop();
    this.localStream.removeTrack(oldTrack);
    this.localStream.addTrack(newTrack);
    this.camEnabled = true;
    return this.localStream;
  }

  async startScreenShare() {
    if (!this.pc) return null;
    if (this.screenStream) return this.screenStream;

    const stream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: 30 } },
      audio: true,
    });

    this.screenStream = stream;
    for (const track of stream.getTracks()) {
      const sender = this.pc.addTrack(track, stream);
      this._applySenderTransform(sender);
      track.onended = () => {
        this.stopScreenShare();
      };
    }
    return stream;
  }

  stopScreenShare() {
    if (!this.screenStream) return;
    const tracks = this.screenStream.getTracks();
    for (const track of tracks) {
      if (this.pc) {
        const sender = this.pc.getSenders().find((s) => s.track === track);
        if (sender) {
          try {
            this.pc.removeTrack(sender);
          } catch {
            // ignore
          }
        }
      }
      track.stop();
    }
    this.screenStream = null;
    this.onEnded?.('screen-stopped');
  }

  _startLocalAudioMeter(stream) {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      this.audioCtx = new AudioCtx();
      const src = this.audioCtx.createMediaStreamSource(stream);
      const analyser = this.audioCtx.createAnalyser();
      analyser.fftSize = 256;
      src.connect(analyser);
      this.audioAnalyser = analyser;
      const buf = new Uint8Array(analyser.frequencyBinCount);

      this.audioMeterTimer = setInterval(() => {
        if (!this.audioAnalyser || this.micMuted) {
          this.onAudioLevel?.(0);
          return;
        }
        analyser.getByteFrequencyData(buf);
        let sum = 0;
        for (let i = 0; i < buf.length; i++) sum += buf[i];
        const avg = sum / buf.length;
        this.onAudioLevel?.(Math.min(1, avg / 55));
      }, 120);
    } catch {
      // ignore
    }
  }

  _startStatsLoop() {
    if (this.statsTimer) clearInterval(this.statsTimer);
    let lastBytes = 0;
    let lastTs = 0;

    this.statsTimer = setInterval(async () => {
      if (!this.pc || !this.onStats) return;
      try {
        const stats = await this.pc.getStats();
        let rttMs = null;
        let bytesReceived = 0;
        let ts = 0;
        stats.forEach((report) => {
          if (report.type === 'candidate-pair' && report.state === 'succeeded') {
            if (typeof report.currentRoundTripTime === 'number') {
              rttMs = Math.round(report.currentRoundTripTime * 1000);
            }
          }
          if (report.type === 'inbound-rtp' && (report.kind === 'audio' || report.kind === 'video')) {
            bytesReceived += report.bytesReceived || 0;
            ts = Math.max(ts, report.timestamp || 0);
          }
        });
        let kbps = null;
        if (lastTs > 0 && ts > lastTs) {
          kbps = Math.round(((bytesReceived - lastBytes) * 8) / (ts - lastTs));
        }
        lastBytes = bytesReceived;
        lastTs = ts;
        this.onStats({ rttMs, kbps, frameE2EE: this.useFrameE2EE });
      } catch {
        // ignore
      }
    }, 2000);
  }

  stopCallMediaOnly() {
    if (this.audioMeterTimer) {
      clearInterval(this.audioMeterTimer);
      this.audioMeterTimer = null;
    }
    if (this.audioCtx) {
      this.audioCtx.close().catch(() => {});
      this.audioCtx = null;
    }
    this.stopScreenShare();
    if (this.localStream) {
      for (const t of this.localStream.getTracks()) {
        if (this.pc) {
          const sender = this.pc.getSenders().find((s) => s.track === t);
          if (sender) {
            try {
              this.pc.removeTrack(sender);
            } catch {
              // ignore
            }
          }
        }
        t.stop();
      }
      this.localStream = null;
    }
    this.camEnabled = false;
    this.micMuted = false;
  }

  close() {
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    this.stopCallMediaOnly();
    if (this.dc) {
      try {
        this.dc.close();
      } catch {
        // ignore
      }
      this.dc = null;
    }
    if (this.pc) {
      this.pc.close();
      this.pc = null;
    }
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.remoteStream = new MediaStream();
    this.transformedSenders = new WeakSet();
    this.transformedReceivers = new WeakSet();
    this.incomingBlobs.clear();
  }
}
