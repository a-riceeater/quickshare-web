(function () {
  'use strict';
  const C = globalThis.QTCrypto;
  const $ = (id) => document.getElementById(id);
  const el = {
    info: $('info'), name: $('name'), size: $('size'), expires: $('expires'), method: $('method'), methodnote: $('methodnote'),
    download: $('download'), progress: $('progress'), status: $('status'),
  };
  const METHODS = {
    fsa: { label: 'Save directly to disk', note: 'You pick where to save. Data is decrypted and written to disk chunk by chunk.' },
    sw: { label: 'Streaming download', note: 'Decrypted in a service worker and streamed to your downloads. Keep this page open until it finishes.' },
    memory: { label: 'In-memory download', note: 'The whole file is held in memory before saving. Only for small files.' },
  };
  let id, key, info, ctx, name, config;
  let busy = false;

  function setStatus(msg, isError) {
    el.status.textContent = msg;
    el.status.className = isError ? 'error' : '';
  }

  function startProgress() {
    const meter = new QT.SpeedMeter();
    let bytes = 0;
    const render = () => {
      meter.update(bytes);
      el.progress.value = info.size ? bytes / info.size : 1;
      setStatus(`Downloading and decrypting: ${QT.progressText(bytes, info.size, meter)}`);
    };
    el.progress.hidden = false;
    render();
    const timer = setInterval(render, 500);
    return { set(n) { bytes = n; }, stop() { clearInterval(timer); render(); } };
  }

  const source = () => QT.createChunkSource({ ctx, id, concurrency: config.downloadConcurrency });

  async function downloadFsa() {
    const handle = await window.showSaveFilePicker({ suggestedName: name });
    const writable = await handle.createWritable();
    const src = source();
    const prog = startProgress();
    let written = 0;
    try {
      for (let chunk; (chunk = await src.next()) !== null;) {
        await writable.write(chunk);
        prog.set((written += chunk.length));
      }
      await writable.close();
    } catch (err) {
      src.cancel();
      await writable.abort().catch(() => {}); // discards the partially written file
      throw err;
    } finally {
      prog.stop();
    }
  }

  async function downloadMemory() {
    const src = source();
    const prog = startProgress();
    const parts = [];
    let written = 0;
    try {
      for (let chunk; (chunk = await src.next()) !== null;) {
        parts.push(chunk);
        prog.set((written += chunk.length));
      }
    } catch (err) {
      src.cancel();
      throw err;
    } finally {
      prog.stop();
    }
    const url = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  function activeWorker(reg) {
    if (reg.active) return Promise.resolve(reg.active);
    const w = reg.installing || reg.waiting;
    return new Promise((resolve, reject) => {
      w.addEventListener('statechange', () => {
        if (w.state === 'activated') resolve(w);
        else if (w.state === 'redundant') reject(new Error('Service worker failed to install'));
      });
    });
  }

  async function downloadSw() {
    const reg = await navigator.serviceWorker.register('/sw.js', { scope: '/_dl/' });
    const sw = await activeWorker(reg);
    const token = C.b64uEncode(C.randomBytes(16));
    const channel = new MessageChannel();
    let prog = null;
    let onReady;
    let onStarted;
    const ready = new Promise((r) => { onReady = r; });
    const started = new Promise((r) => { onStarted = r; });
    const result = new Promise((resolve, reject) => {
      channel.port1.onmessage = (e) => {
        const d = e.data;
        if (d.type === 'ready') onReady();
        else if (d.type === 'started') onStarted();
        else if (d.type === 'progress') prog && prog.set(d.bytes);
        else if (d.type === 'done') { prog && prog.set(d.bytes); resolve(); } else if (d.type === 'error') reject(new Error(d.message));
      };
    });
    const timeout = (p, ms, msg) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(msg)), ms))]);

    sw.postMessage({
      type: 'start', token, id, key, fileId: ctx.fileId, size: info.size, chunkSize: info.chunkSize, concurrency: config.downloadConcurrency, name,
    }, [channel.port2]);
    await timeout(ready, 10_000, 'The service worker did not respond');

    const iframe = document.createElement('iframe');
    iframe.hidden = true;
    iframe.src = `/_dl/${token}/${encodeURIComponent(name)}`;
    document.body.appendChild(iframe);
    await timeout(started, 15_000, 'The browser did not start the streaming download. Try another save method');

    prog = startProgress();
    // Messages keep the service worker alive; browsers stop idle workers after ~30 s.
    const ping = setInterval(() => sw.postMessage({ type: 'ping' }), 5000);
    try {
      await result;
    } finally {
      clearInterval(ping);
      prog.stop();
    }
  }

  async function onDownload() {
    if (busy) return;
    busy = true;
    el.download.disabled = true;
    el.method.disabled = true;
    const method = el.method.value;
    try {
      if (method === 'fsa') await downloadFsa();
      else if (method === 'sw') await downloadSw();
      else await downloadMemory();
      setStatus('Download complete. Every chunk was authenticated and decrypted successfully.');
    } catch (err) {
      if (err.name === 'AbortError' && method === 'fsa') setStatus('Cancelled.');
      else setStatus(`Download failed: ${err.message}`, true);
    } finally {
      busy = false;
      el.download.disabled = false;
      el.method.disabled = false;
    }
  }

  function setupMethods() {
    const available = [];
    if (typeof window.showSaveFilePicker === 'function') available.push('fsa');
    if (navigator.serviceWorker) available.push('sw');
    if (info.size <= config.memoryDownloadLimit) available.push('memory');
    for (const m of available) el.method.add(new Option(METHODS[m].label, m));
    const note = () => { el.methodnote.textContent = METHODS[el.method.value] ? METHODS[el.method.value].note : ''; };
    el.method.addEventListener('change', note);
    note();
    if (!available.length) {
      el.download.disabled = true;
      setStatus(`This browser cannot stream large downloads to disk (service workers are unavailable, e.g. in a private window). Files up to ${QT.formatBytes(config.memoryDownloadLimit)} can be downloaded in memory.`, true);
      return false;
    }
    return true;
  }

  async function init() {
    if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
      setStatus('This page must be served over HTTPS (or from localhost): browsers only allow decryption in secure contexts.', true);
      return;
    }
    const m = /^\/d\/([A-Za-z0-9_-]{22})\/?$/.exec(location.pathname);
    if (!m) return setStatus('Invalid link.', true);
    id = m[1];
    try { key = C.b64uDecode(location.hash.slice(1)); } catch { key = null; }
    if (!key || key.length !== C.KEY_LEN) {
      return setStatus('This link is missing its decryption key (the part after "#"). Make sure you copied the whole link.', true);
    }
    try {
      [config, info] = await Promise.all([QT.apiJson('/api/config'), QT.apiJson(`/api/transfers/${id}`)]);
    } catch (err) {
      return setStatus(err.status === 404 ? 'This transfer does not exist or has expired.' : `Could not load transfer: ${err.message}`, true);
    }
    try {
      ctx = await C.createContext({ key, fileId: C.b64uDecode(info.fileId), size: info.size, chunkSize: info.chunkSize });
      if (ctx.chunkCount !== info.chunkCount) throw new C.IntegrityError('Transfer header is inconsistent');
      const meta = await C.decryptMeta(ctx, C.b64uDecode(info.meta));
      name = QT.sanitizeFilename(meta.name);
    } catch (err) {
      return setStatus(`Cannot decrypt this transfer: ${err.message}.`, true);
    }
    el.name.textContent = name;
    el.size.textContent = `${QT.formatBytes(info.size)} (${info.size.toLocaleString()} bytes)`;
    el.expires.textContent = `${new Date(info.expiresAt).toLocaleString()} (in ${QT.formatDuration((info.expiresAt - Date.now()) / 1000)})`;
    el.info.hidden = false;
    setStatus('');
    if (setupMethods()) el.download.addEventListener('click', onDownload);
    window.addEventListener('beforeunload', (e) => { if (busy) { e.preventDefault(); e.returnValue = ''; } });
  }

  init();
})();
