/* Shared helpers for pages and the service worker (no DOM access). Exposes globalThis.QT. */
(function (g) {
  'use strict';

  function formatBytes(n) {
    if (!Number.isFinite(n)) return '?';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? String(n) : n.toFixed(n < 10 ? 2 : 1)) + ' ' + units[i];
  }

  function formatDuration(sec) {
    if (!Number.isFinite(sec) || sec < 0) return '--';
    sec = Math.round(sec);
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
  }

  function formatPeriod(seconds) {
    const units = [['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
    for (const [name, len] of units) {
      if (seconds % len === 0) {
        const n = seconds / len;
        return `${n} ${name}${n === 1 ? '' : 's'}`;
      }
    }
    return `${seconds} seconds`;
  }

  /** Sliding-window transfer rate. */
  class SpeedMeter {
    constructor(windowMs = 5000) { this.windowMs = windowMs; this.samples = []; }
    update(totalBytes) {
      const now = Date.now();
      this.samples.push([now, totalBytes]);
      while (this.samples.length > 2 && now - this.samples[0][0] > this.windowMs) this.samples.shift();
    }
    rate() {
      if (this.samples.length < 2) return 0;
      const [t0, b0] = this.samples[0];
      const [t1, b1] = this.samples[this.samples.length - 1];
      return t1 > t0 ? ((b1 - b0) * 1000) / (t1 - t0) : 0;
    }
  }

  function progressText(done, total, meter) {
    const rate = meter.rate();
    const pct = total ? Math.floor((done / total) * 1000) / 10 : 100;
    return `${pct}% - ${formatBytes(done)} of ${formatBytes(total)} - ${formatBytes(rate)}/s - ETA ${rate > 0 ? formatDuration((total - done) / rate) : '--'}`;
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const backoff = (attempt) => Math.min(30000, 500 * 2 ** attempt) * (0.5 + Math.random() / 2);

  async function apiJson(url, opts = {}) {
    const res = await fetch(url, { cache: 'no-store', credentials: 'same-origin', ...opts });
    let body = null;
    try { body = await res.json(); } catch { /* empty or non-JSON body */ }
    if (!res.ok) {
      const err = new Error((body && body.error) || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return body;
  }

  /**
   * Fetches, verifies and decrypts chunks of a completed transfer, `concurrency`
   * requests ahead, yielding plaintext strictly in order. At most `concurrency`
   * chunks are held in memory. next() resolves to a Uint8Array, or null at the end.
   */
  function createChunkSource({ ctx, id, concurrency = 4, maxAttempts = 8, base = '' }) {
    const ctl = new AbortController();
    const pending = new Map();
    let nextFetch = 0;
    let nextYield = 0;

    async function fetchChunk(i) {
      let integrityFailures = 0;
      for (let attempt = 0; ; attempt++) {
        const retry = async (msg, delay) => {
          if (ctl.signal.aborted) throw new Error('Cancelled');
          if (attempt + 1 >= maxAttempts) throw new Error(msg);
          await sleep(delay || backoff(attempt));
        };
        let res;
        try {
          res = await fetch(`${base}/api/transfers/${id}/chunks/${i}`, { signal: ctl.signal, cache: 'no-store', credentials: 'omit' });
        } catch {
          await retry(`Network error while downloading chunk ${i}`);
          continue;
        }
        if (res.status === 404) throw new Error('Transfer not found or expired');
        if (!res.ok) {
          if (res.status === 429 || res.status >= 500) {
            await retry(`Server error ${res.status} for chunk ${i}`, Number(res.headers.get('Retry-After')) * 1000);
            continue;
          }
          throw new Error(`Server error ${res.status} for chunk ${i}`);
        }
        let data;
        try {
          data = new Uint8Array(await res.arrayBuffer());
        } catch {
          await retry(`Network error while downloading chunk ${i}`);
          continue;
        }
        try {
          return await g.QTCrypto.decryptChunk(ctx, i, data);
        } catch (err) {
          // Retry a couple of times in case of corruption in transit; stored corruption fails for good.
          if (!(err instanceof g.QTCrypto.IntegrityError) || ++integrityFailures > 2 || attempt + 1 >= maxAttempts || ctl.signal.aborted) throw err;
          await sleep(backoff(attempt));
        }
      }
    }

    function fill() {
      while (nextFetch < ctx.chunkCount && pending.size < concurrency) {
        const p = fetchChunk(nextFetch);
        p.catch(() => {}); // handled when awaited in order
        pending.set(nextFetch++, p);
      }
    }

    return {
      async next() {
        if (nextYield >= ctx.chunkCount) return null;
        fill();
        const p = pending.get(nextYield);
        try {
          return await p;
        } finally {
          pending.delete(nextYield++);
          if (!ctl.signal.aborted) fill();
        }
      },
      cancel() { ctl.abort(); pending.clear(); },
    };
  }

  /** Strips characters that are unsafe in file names on common platforms. */
  function sanitizeFilename(name) {
    const clean = String(name).replace(/[\u0000-\u001f\u007f"*/:<>?\\|]/g, '_').replace(/^[\s.]+|[\s.]+$/g, '').slice(0, 200);
    return clean || 'download';
  }

  g.QT = { formatBytes, formatDuration, formatPeriod, SpeedMeter, progressText, sleep, backoff, apiJson, createChunkSource, sanitizeFilename };
})(globalThis);
