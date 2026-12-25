(function () {
  'use strict';
  const C = globalThis.QTCrypto;
  const $ = (id) => document.getElementById(id);
  const el = {
    file: $('file'), drop: $('drop'), fileinfo: $('fileinfo'), expiry: $('expiry'), pwrow: $('pwrow'), password: $('password'),
    upload: $('upload'), cancel: $('cancel'), progress: $('progress'), status: $('status'), result: $('result'), link: $('link'), copy: $('copy'),
  };
  const STATE_KEY = 'quicktransfer.uploads';
  const MAX_ATTEMPTS = 10;
  let config = null;
  let file = null;
  let job = null;

  function setStatus(msg, isError) {
    el.status.textContent = msg;
    el.status.className = isError ? 'error' : '';
  }

  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
  const auth = (state) => ({ Authorization: `Bearer ${state.token}` });

  // --- Resumable upload state: kept in localStorage until the upload completes. ---
  const fingerprint = (f) => [f.name, f.size, f.lastModified].join('\n');
  function loadStates() {
    try {
      const list = JSON.parse(localStorage.getItem(STATE_KEY) || '[]');
      return Array.isArray(list) ? list.filter((s) => Date.now() - s.touched < config.incompleteTtl * 1000) : [];
    } catch { return []; }
  }
  function saveStates(list) {
    try { localStorage.setItem(STATE_KEY, JSON.stringify(list)); } catch { /* storage unavailable: no resume */ }
  }
  const findState = (f) => loadStates().find((s) => s.fp === fingerprint(f));
  function putState(state) {
    state.touched = Date.now();
    saveStates([...loadStates().filter((s) => s.id !== state.id), state]);
  }
  const dropState = (id) => saveStates(loadStates().filter((s) => s.id !== id));

  // --- UI ---
  function selectFile(f) {
    if (job || !f) return;
    file = f;
    el.result.hidden = true;
    el.progress.hidden = true;
    el.fileinfo.textContent = `${f.name} - ${QT.formatBytes(f.size)}`;
    if (f.size > config.maxFileSize) {
      el.upload.disabled = true;
      setStatus(`File is larger than the ${QT.formatBytes(config.maxFileSize)} limit.`, true);
      return;
    }
    el.upload.disabled = false;
    setStatus(findState(f) ? 'An interrupted upload of this file was found. Press Upload to resume it.' : '');
  }

  function setBusy(busy) {
    el.upload.disabled = busy || !file;
    el.file.disabled = busy;
    el.expiry.disabled = busy;
    el.password.disabled = busy;
    el.cancel.hidden = !busy;
  }

  function showLink(state, expiresAt) {
    el.link.value = `${location.origin}/d/${state.id}#${state.key}`;
    el.result.hidden = false;
    el.progress.value = 1;
    setStatus(`Upload complete. Link expires ${new Date(expiresAt).toLocaleString()}.`);
  }

  // --- Upload ---
  function xhrPut(url, state, data, hash, onProgress) {
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      job.xhrs.add(xhr);
      const finish = (r) => { job.xhrs.delete(xhr); resolve(r); };
      xhr.open('PUT', url);
      xhr.setRequestHeader('Authorization', `Bearer ${state.token}`);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.setRequestHeader('X-Chunk-SHA256', hash);
      xhr.timeout = 5 * 60 * 1000;
      xhr.upload.onprogress = (e) => onProgress(e.loaded);
      xhr.onload = () => {
        let error = null;
        try { error = JSON.parse(xhr.responseText).error; } catch { /* no body */ }
        finish({ status: xhr.status, error, retryAfter: Number(xhr.getResponseHeader('Retry-After')) || 0 });
      };
      xhr.onerror = xhr.ontimeout = () => finish({ status: 0 });
      xhr.onabort = () => finish({ status: -1 });
      xhr.send(data);
    });
  }

  async function sendChunk(state, i, data, hash, onProgress) {
    for (let attempt = 0; ; attempt++) {
      if (job.stop) throw new Error('Cancelled');
      const r = await xhrPut(`/api/transfers/${state.id}/chunks/${i}`, state, data, hash, onProgress);
      if (r.status >= 200 && r.status < 300) return;
      onProgress(0);
      if (r.status === -1) throw new Error('Cancelled');
      // 0 = network error; 422 = checksum mismatch (corrupted in transit); 423 = chunk busy.
      const retryable = [0, 408, 422, 423, 429].includes(r.status) || r.status >= 500;
      if (!retryable || attempt + 1 >= MAX_ATTEMPTS) {
        throw new Error(r.error || (r.status ? `chunk ${i} failed (HTTP ${r.status})` : 'network error'));
      }
      await QT.sleep(r.retryAfter ? r.retryAfter * 1000 : QT.backoff(attempt));
    }
  }

  async function createTransfer(f) {
    const key = C.randomBytes(C.KEY_LEN);
    const fileId = C.randomBytes(C.FILE_ID_LEN);
    const ctx = await C.createContext({ key, fileId, size: f.size, chunkSize: config.chunkSize });
    const meta = await C.encryptMeta(ctx, { name: f.name, type: f.type, lastModified: f.lastModified });
    const headers = { 'Content-Type': 'application/json' };
    if (config.passwordRequired) headers['X-Upload-Password'] = el.password.value;
    const r = await QT.apiJson('/api/transfers', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        size: f.size, chunkSize: config.chunkSize, fileId: C.b64uEncode(fileId), meta: C.b64uEncode(meta), expiry: Number(el.expiry.value),
      }),
    });
    const state = { id: r.id, token: r.uploadToken, key: C.b64uEncode(key), fileId: C.b64uEncode(fileId), chunkSize: config.chunkSize, fp: fingerprint(f) };
    putState(state);
    return state;
  }

  async function uploadChunks(f, ctx, state, received) {
    const encTotal = C.encTotalSize(f.size, ctx.chunkSize);
    const todo = [];
    let doneBytes = 0;
    for (let i = 0; i < ctx.chunkCount; i++) {
      if (received.has(i)) doneBytes += C.encChunkLength(f.size, ctx.chunkSize, i);
      else todo.push(i);
    }
    const inflight = new Map(); // chunk index -> bytes sent in the current attempt
    const meter = new QT.SpeedMeter();
    const render = () => {
      let enc = doneBytes;
      for (const n of inflight.values()) enc += n;
      const plain = Math.round((enc / encTotal) * f.size);
      meter.update(plain);
      el.progress.value = enc / encTotal;
      setStatus(`Uploading: ${QT.progressText(plain, f.size, meter)}`);
    };
    el.progress.hidden = false;
    render();
    const timer = setInterval(render, 500);

    let pos = 0;
    async function worker() {
      while (!job.stop && pos < todo.length) {
        const i = todo[pos++];
        const start = i * ctx.chunkSize;
        let plain;
        try {
          plain = new Uint8Array(await f.slice(start, start + C.plainChunkLength(f.size, ctx.chunkSize, i)).arrayBuffer());
        } catch {
          throw new Error('Could not read the file. Was it moved or modified?');
        }
        const data = await C.encryptChunk(ctx, i, plain);
        plain = null;
        const hash = hex(await crypto.subtle.digest('SHA-256', data));
        await sendChunk(state, i, data, hash, (loaded) => inflight.set(i, loaded));
        inflight.delete(i);
        doneBytes += data.length;
        putState(state);
      }
    }
    try {
      await Promise.all(Array.from({ length: Math.min(config.uploadConcurrency, todo.length) }, () => worker().catch((err) => {
        job.stop = true;
        job.xhrs.forEach((x) => x.abort());
        throw err;
      })));
    } finally {
      clearInterval(timer);
    }
    render();
  }

  async function completeTransfer(state) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await QT.apiJson(`/api/transfers/${state.id}/complete`, { method: 'POST', headers: auth(state) });
      } catch (err) {
        if ((err.status && err.status < 500) || attempt + 1 >= 5) throw err;
        await QT.sleep(QT.backoff(attempt));
      }
    }
  }

  async function startUpload() {
    const f = file;
    if (!f || job) return;
    job = { stop: false, cancelled: false, xhrs: new Set(), state: null };
    setBusy(true);
    el.result.hidden = true;
    try {
      let state = findState(f);
      let status = null;
      if (state) {
        setStatus('Checking interrupted upload...');
        try {
          status = await QT.apiJson(`/api/transfers/${state.id}/upload`, { headers: auth(state) });
          if (status.size !== f.size || status.fileId !== state.fileId) throw Object.assign(new Error('mismatch'), { status: 404 });
        } catch (err) {
          if (err.status === 409) { // completed earlier, but the response was lost
            dropState(state.id);
            const info = await QT.apiJson(`/api/transfers/${state.id}`);
            showLink(state, info.expiresAt);
            return;
          }
          if (err.status !== 403 && err.status !== 404) throw err;
          dropState(state.id);
          state = null;
        }
      }
      if (!state) {
        setStatus('Encrypting metadata...');
        state = await createTransfer(f);
        status = { received: [] };
      }
      job.state = state;
      const ctx = await C.createContext({ key: C.b64uDecode(state.key), fileId: C.b64uDecode(state.fileId), size: f.size, chunkSize: state.chunkSize });
      await uploadChunks(f, ctx, state, new Set(status.received));
      setStatus('Finalizing...');
      const done = await completeTransfer(state);
      dropState(state.id);
      showLink(state, done.expiresAt);
    } catch (err) {
      if (job.cancelled) {
        setStatus('Upload cancelled.');
      } else {
        setStatus(`Upload failed: ${err.message}.${job.state ? ' Select the same file and press Upload to resume.' : ''}`, true);
      }
    } finally {
      job = null;
      setBusy(false);
    }
  }

  async function cancelUpload() {
    if (!job) return;
    job.stop = true;
    job.cancelled = true;
    job.xhrs.forEach((x) => x.abort());
    const state = job.state;
    if (state) {
      dropState(state.id);
      await fetch(`/api/transfers/${state.id}`, { method: 'DELETE', headers: auth(state) }).catch(() => {});
    }
  }

  async function init() {
    if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
      setStatus('This page must be served over HTTPS (or from localhost): browsers only allow encryption in secure contexts.', true);
      return;
    }
    try {
      config = await QT.apiJson('/api/config');
    } catch (err) {
      setStatus(`Could not reach the server: ${err.message}`, true);
      return;
    }
    for (const s of config.expiryOptions) el.expiry.add(new Option(QT.formatPeriod(s), String(s), false, s === config.defaultExpiry));
    el.pwrow.hidden = !config.passwordRequired;

    el.file.addEventListener('change', () => selectFile(el.file.files[0]));
    el.upload.addEventListener('click', startUpload);
    el.cancel.addEventListener('click', cancelUpload);
    el.copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(el.link.value);
      } catch {
        el.link.select();
        document.execCommand('copy');
      }
      el.copy.textContent = 'Copied';
      setTimeout(() => { el.copy.textContent = 'Copy'; }, 2000);
    });
    // Drag and drop anywhere on the page; prevent the browser from opening dropped files.
    document.addEventListener('dragover', (e) => { e.preventDefault(); el.drop.classList.add('over'); });
    document.addEventListener('dragleave', (e) => { if (!e.relatedTarget) el.drop.classList.remove('over'); });
    document.addEventListener('drop', (e) => {
      e.preventDefault();
      el.drop.classList.remove('over');
      if (e.dataTransfer.files.length) selectFile(e.dataTransfer.files[0]);
    });
    window.addEventListener('beforeunload', (e) => { if (job) { e.preventDefault(); e.returnValue = ''; } });
    if (el.file.files[0]) selectFile(el.file.files[0]);
  }

  init();
})();
