// ============================================================================
// Media Capture — modular capture + on-device save.
//   1. Explicit user gesture required to start (camera/mic or screen).
//   2. Live preview always visible while recording.
//   3. Frames (JPEG) + audio (WebM/Opus) + JSON manifest written to a folder the
//      user picks via File System Access API; falls back to per-file downloads.
//   4. Full track-lifecycle handling (ended / mute / devicechange / unload).
// ============================================================================

// ---------------------------------------------------------------- state
const state = {
  stream: null,
  recorder: null,
  recorderMimeType: null,
  audioChunks: [],
  frames: [],
  canvas: document.createElement('canvas'),
  frameIntervalId: null,
  sessionStartTime: null,
  isRecording: false,
};

// ---------------------------------------------------------------- UI refs
const $ = (id) => document.getElementById(id);
const previewEl      = $('preview');
const startCameraBtn = $('startCameraBtn');
const startScreenBtn = $('startScreenBtn');
const stopSaveBtn    = $('stopSaveBtn');
const discardBtn     = $('discardBtn');
const recIndicator   = $('recIndicator');
const permStateEl    = $('permState');
const frameCountEl   = $('frameCount');
const audioCountEl   = $('audioCount');
const stateLabelEl   = $('stateLabel');
const logEl          = $('log');

// ---------------------------------------------------------------- helpers
function log(msg) {
  const line = document.createElement('div');
  line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

function setStateLabel(label) {
  stateLabelEl.textContent = label;
}

function updateCounters() {
  frameCountEl.textContent = state.frames.length;
  audioCountEl.textContent = state.audioChunks.length;
  updateUI();
}

function updateUI() {
  const hasData = state.frames.length > 0 || state.audioChunks.length > 0;

  if (state.isRecording) {
    startCameraBtn.disabled = true;
    startScreenBtn.disabled = true;
    stopSaveBtn.disabled = false;
    stopSaveBtn.textContent = '⏹️ Stop & save';
    discardBtn.disabled = false;
    recIndicator.hidden = false;
  } else if (hasData) {
    // Must save or discard before starting a new session.
    startCameraBtn.disabled = true;
    startScreenBtn.disabled = true;
    stopSaveBtn.disabled = false;
    stopSaveBtn.textContent = '💾 Save captured data';
    discardBtn.disabled = false;
    recIndicator.hidden = true;
  } else {
    startCameraBtn.disabled = false;
    startScreenBtn.disabled = false;
    stopSaveBtn.disabled = true;
    stopSaveBtn.textContent = '⏹️ Stop & save';
    discardBtn.disabled = true;
    recIndicator.hidden = true;
  }
}

// ---------------------------------------------------------------- permissions
async function checkPermissions() {
  try {
    if (!navigator.permissions) {
      permStateEl.textContent = 'Permission API not available in this browser.';
      return;
    }
    const cam = await navigator.permissions.query({ name: 'camera' });
    const mic = await navigator.permissions.query({ name: 'microphone' });
    permStateEl.textContent = `Camera: ${cam.state} · Microphone: ${mic.state}`;
    cam.onchange = () => checkPermissions();
    mic.onchange = () => checkPermissions();
  } catch (err) {
    permStateEl.textContent = `Permission state unavailable (${err.name || err.message}).`;
  }
}

// ---------------------------------------------------------------- track lifecycle
function handleTrackEnded(track) {
  log(`Track ended: ${track.kind} (${track.label || 'no label'})`);
  if (!state.stream) return;

  // If the video track ended and no live video remains, the recording source is gone
  // (user stopped sharing via the browser bar, camera unplugged, permission revoked
  // mid-session, etc.). End the session but keep the captured data for saving.
  if (track.kind === 'video') {
    const liveVideo = state.stream.getVideoTracks().filter(t => t.readyState === 'live').length;
    if (liveVideo === 0 && state.isRecording) {
      log('Primary video track ended — stopping capture; data is held in memory for save/discard.');
      stopCapture();
    }
  }
}

function attachStream(stream) {
  state.stream = stream;
  previewEl.srcObject = stream;

  stream.getTracks().forEach(track => {
    track.addEventListener('ended',  () => handleTrackEnded(track));
    track.addEventListener('mute',   () => log(`Track muted:   ${track.kind}`));
    track.addEventListener('unmute', () => log(`Track unmuted: ${track.kind}`));
  });

  log(`Stream attached: ${stream.getVideoTracks().length} video, ${stream.getAudioTracks().length} audio track(s).`);
}

// ---------------------------------------------------------------- frame capture
function captureFrame() {
  const video = previewEl;
  if (!video.videoWidth || !video.videoHeight) return;

  state.canvas.width  = video.videoWidth;
  state.canvas.height = video.videoHeight;
  const ctx = state.canvas.getContext('2d');
  ctx.drawImage(video, 0, 0, state.canvas.width, state.canvas.height);

  state.canvas.toBlob((blob) => {
    if (blob) {
      state.frames.push({ blob, timestamp: Date.now() });
      updateCounters();
    }
  }, 'image/jpeg', 0.85);
}

// ---------------------------------------------------------------- audio recording
function startAudioRecording(stream) {
  const audioTracks = stream.getAudioTracks();
  if (audioTracks.length === 0) {
    log('No audio track present — audio will not be recorded.');
    return;
  }

  try {
    const audioStream = new MediaStream(audioTracks);
    const mimeTypes = ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/mp4'];
    const mimeType = mimeTypes.find(t => MediaRecorder.isTypeSupported(t));
    if (!mimeType) {
      log('No supported audio mime type found — audio will not be recorded.');
      return;
    }

    const recorder = new MediaRecorder(audioStream, { mimeType });
    state.recorderMimeType = mimeType;

    recorder.ondataavailable = (e) => {
      if (e.data && e.data.size > 0) {
        state.audioChunks.push(e.data);
        updateCounters();
      }
    };
    recorder.onerror = (e) => log(`MediaRecorder error: ${e.error?.name || 'unknown'}`);
    recorder.start(1000); // chunk every ~1s
    state.recorder = recorder;
    log(`Audio recording started (${mimeType}).`);
  } catch (err) {
    log(`Failed to start audio recording: ${err.message}`);
  }
}

// ---------------------------------------------------------------- start
async function startCapture(source) {
  if (state.isRecording) return;

  setStateLabel('requesting');
  updateUI();
  startCameraBtn.disabled = true;
  startScreenBtn.disabled = true;

  try {
    let stream;
    if (source === 'camera') {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: true
      });
    } else {
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: { ideal: 30 } },
        audio: true
      });
    }

    attachStream(stream);
    startAudioRecording(stream);

    // Capture frames at 1 fps.
    captureFrame();
    state.frameIntervalId = setInterval(captureFrame, 1000);

    state.sessionStartTime = Date.now();
    state.isRecording = true;
    setStateLabel('recording');
    updateUI();
    log('Recording started.');
    checkPermissions();
  } catch (err) {
    state.isRecording = false;
    setStateLabel('idle');
    updateUI();
    handleStartError(err);
    checkPermissions();
  }
}

function handleStartError(err) {
  const name = err?.name || '';
  const map = {
    NotAllowedError:       'Permission denied. Please allow access in your browser settings.',
    NotFoundError:         'No camera or microphone was found on this device.',
    DevicesNotFoundError:  'No camera or microphone was found on this device.',
    NotReadableError:      'The device is already in use by another application.',
    OverconstrainedError:  'The requested device constraints could not be satisfied.',
    AbortError:            'The request was aborted (you may have cancelled the prompt).',
    SecurityError:         'Media access blocked by browser policy.',
    TypeError:             'Camera/mic API unavailable in this context.'
  };
  log(map[name] || `Could not start capture: ${err?.message || name || err}`);
}

// ---------------------------------------------------------------- stop
function stopCapture() {
  return new Promise((resolve) => {
    if (!state.isRecording) { resolve(); return; }

    state.isRecording = false;
    clearInterval(state.frameIntervalId);
    state.frameIntervalId = null;

    const cleanup = () => {
      if (state.stream) {
        state.stream.getTracks().forEach(track => track.stop());
        state.stream = null;
      }
      previewEl.srcObject = null;
      state.recorder = null;
      setStateLabel(state.frames.length > 0 || state.audioChunks.length > 0 ? 'stopped' : 'idle');
      updateUI();
      resolve();
    };

    if (state.recorder && state.recorder.state !== 'inactive') {
      state.recorder.onstop = () => {
        log('Audio recorder stopped.');
        cleanup();
      };
      try {
        state.recorder.stop();
      } catch {
        cleanup();
      }
    } else {
      cleanup();
    }
  });
}

// ---------------------------------------------------------------- save
async function saveToDirectory() {
  if (state.frames.length === 0 && state.audioChunks.length === 0) {
    log('Nothing to save.');
    return;
  }

  if (!window.showDirectoryPicker) {
    log('Directory picker not available — falling back to individual downloads.');
    await saveViaDownloads();
    return;
  }

  let dirHandle;
  try {
    dirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
  } catch (err) {
    if (err.name === 'AbortError') {
      log('Save cancelled — nothing was written. Data remains in memory.');
      return;
    }
    log(`Directory picker failed (${err.name}: ${err.message}) — falling back to downloads.`);
    await saveViaDownloads();
    return;
  }

  const sessionLabel = new Date().toISOString().replace(/[:.]/g, '-');

  try {
    // 1. Manifest first (describes the session).
    const manifest = {
      session: sessionLabel,
      capturedAt: new Date(state.sessionStartTime).toISOString(),
      durationMs: Date.now() - state.sessionStartTime,
      frameCount: state.frames.length,
      audioChunkCount: state.audioChunks.length,
      audioMimeType: state.recorderMimeType,
      frameTimestamps: state.frames.map(f => f.timestamp),
    };
    const manifestHandle = await dirHandle.getFileHandle(`manifest-${sessionLabel}.json`, { create: true });
    const manifestWriter = await manifestHandle.createWritable();
    await manifestWriter.write(JSON.stringify(manifest, null, 2));
    await manifestWriter.close();

    // 2. Frames.
    for (let i = 0; i < state.frames.length; i++) {
      const frameHandle = await dirHandle.getFileHandle(
        `frame-${String(i + 1).padStart(4, '0')}.jpg`, { create: true }
      );
      const writer = await frameHandle.createWritable();
      await writer.write(state.frames[i].blob);
      await writer.close();
    }

    // 3. Audio.
    if (state.audioChunks.length > 0) {
      const mime = state.recorderMimeType || 'audio/webm';
      const ext  = mime.includes('mp4') ? 'm4a' : 'webm';
      const audioHandle = await dirHandle.getFileHandle(`audio-${sessionLabel}.${ext}`, { create: true });
      const writer = await audioHandle.createWritable();
      await writer.write(new Blob(state.audioChunks, { type: mime }));
      await writer.close();
    }

    log(`Saved ${state.frames.length} frame(s) and ${state.audioChunks.length} audio chunk(s) to the selected folder.`);
    resetSession();
  } catch (err) {
    log(`Save failed: ${err.message}. Data remains in memory.`);
  }
}

async function saveViaDownloads() {
  const sessionLabel = new Date().toISOString().replace(/[:.]/g, '-');

  for (let i = 0; i < state.frames.length; i++) {
    const url = URL.createObjectURL(state.frames[i].blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `frame-${String(i + 1).padStart(4, '0')}.jpg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  if (state.audioChunks.length > 0) {
    const mime = state.recorderMimeType || 'audio/webm';
    const ext  = mime.includes('mp4') ? 'm4a' : 'webm';
    const url = URL.createObjectURL(new Blob(state.audioChunks, { type: mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `audio-${sessionLabel}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  log(`Downloaded ${state.frames.length} frame(s) and ${state.audioChunks.length} audio chunk(s) to your Downloads folder.`);
  resetSession();
}

function resetSession() {
  state.frames = [];
  state.audioChunks = [];
  state.sessionStartTime = null;
  state.recorderMimeType = null;
  updateCounters();
  setStateLabel('idle');
  log('Session reset.');
}

// ---------------------------------------------------------------- events
startCameraBtn.addEventListener('click', () => startCapture('camera'));
startScreenBtn.addEventListener('click', () => startCapture('screen'));

stopSaveBtn.addEventListener('click', async () => {
  if (state.isRecording) {
    await stopCapture();
  }
  await saveToDirectory();
});

discardBtn.addEventListener('click', async () => {
  const count = state.frames.length + state.audioChunks.length;
  if (!confirm(`Discard ${count} captured item(s)? This cannot be undone.`)) return;
  if (state.isRecording) await stopCapture();
  resetSession();
  log('Captured data discarded.');
});

navigator.mediaDevices?.addEventListener('devicechange', () => {
  log('Device change detected (camera/mic added or removed).');
  if (state.isRecording && state.stream) {
    const liveVideo = state.stream.getVideoTracks().filter(t => t.readyState === 'live').length;
    if (liveVideo === 0) {
      log('No live video tracks remain — stopping.');
      stopCapture();
    }
  }
});

window.addEventListener('beforeunload', (e) => {
  if (state.isRecording || state.frames.length > 0 || state.audioChunks.length > 0) {
    e.preventDefault();
    e.returnValue = '';
  }
});

// ---------------------------------------------------------------- init
checkPermissions();
updateCounters();