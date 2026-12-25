/*
 * Streaming download service worker (scope /_dl/).
 *
 * The download page hands over the transfer parameters and key with postMessage
 * (the key never leaves the browser), then navigates a hidden iframe to
 * /_dl/<token>/<name>. This worker answers that navigation with a streamed
 * response that fetches, verifies and decrypts chunks on demand, so the browser
 * writes the plaintext straight to its downloads folder without buffering the file.
 */
importScripts('/js/qtcrypto.js', '/js/common.js');

const jobs = new Map();

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type === 'start' && e.ports[0] && typeof d.token === 'string') {
    jobs.set(d.token, { ...d, port: e.ports[0] });
    setTimeout(() => jobs.delete(d.token), 60_000); // unused tokens expire
    e.ports[0].postMessage({ type: 'ready' });
  }
  // { type: 'ping' } messages need no handling: receiving them keeps the worker alive.
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  const m = /^\/_dl\/([A-Za-z0-9_-]+)\//.exec(url.pathname);
  if (url.origin !== self.location.origin || !m) return;
  const job = jobs.get(m[1]);
  jobs.delete(m[1]); // one-shot
  if (!job) {
    e.respondWith(new Response('This download has expired. Go back to the download page and try again.', {
      status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    }));
    return;
  }
  let finish;
  e.waitUntil(new Promise((r) => { finish = r; }));
  e.respondWith(streamResponse(job, finish));
});

async function streamResponse(job, finish) {
  const { port } = job;
  let ctx;
  try {
    ctx = await QTCrypto.createContext({ key: job.key, fileId: job.fileId, size: job.size, chunkSize: job.chunkSize });
  } catch (err) {
    port.postMessage({ type: 'error', message: err.message });
    finish();
    return new Response('Download failed', { status: 500 });
  }
  const src = QT.createChunkSource({ ctx, id: job.id, concurrency: job.concurrency });
  let bytes = 0;
  port.postMessage({ type: 'started' });

  const body = new ReadableStream({
    async pull(controller) {
      try {
        const chunk = await src.next();
        if (chunk === null) {
          controller.close();
          port.postMessage({ type: 'done', bytes });
          finish();
          return;
        }
        bytes += chunk.length;
        controller.enqueue(chunk);
        port.postMessage({ type: 'progress', bytes });
      } catch (err) {
        src.cancel();
        port.postMessage({ type: 'error', message: err.message });
        controller.error(err); // the browser marks the download as failed
        finish();
      }
    },
    cancel() {
      src.cancel();
      port.postMessage({ type: 'error', message: 'Download was cancelled' });
      finish();
    },
  });

  const ascii = job.name.replace(/[^\x20-\x7e]|["\\]/g, '_');
  const encoded = encodeURIComponent(job.name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return new Response(body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`,
      'Content-Length': String(job.size),
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
