import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { openDb } from './db.js';
import { rateLimit } from './ratelimit.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const OVERHEAD = 28; // AES-GCM nonce (12) + tag (16) per chunk, see public/js/qtcrypto.js
const ID_RE = /^[A-Za-z0-9_-]{22}$/; // 16 random bytes, base64url
const TOKEN_RE = /^Bearer ([A-Za-z0-9_-]{43})$/; // 32 random bytes, base64url
const INDEX_RE = /^(0|[1-9][0-9]{0,9})$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const MAX_META = 4096;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const sha256hex = (s) => createHash('sha256').update(s).digest('hex');
const chunkCountFor = (size, chunkSize) => Math.max(1, Math.ceil(size / chunkSize));

function encChunkLength(t, idx) {
  const plain = idx < t.chunk_count - 1 ? t.chunk_size : t.size - (t.chunk_count - 1) * t.chunk_size;
  return plain + OVERHEAD;
}

function decodeB64u(value, min, max) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const buf = Buffer.from(value, 'base64url');
  return buf.length >= min && buf.length <= max ? buf : null;
}

/**
 * Responds with an error to a chunk upload. If the pending body is small (at most
 * one chunk) it is drained first so the client sees a clean HTTP status instead of
 * a connection reset; otherwise the connection is closed.
 */
function rejectUpload(req, res, status, error, maxDrain) {
  const send = () => { if (!res.headersSent) res.status(status).json(status < 400 ? { duplicate: true } : { error }); };
  const len = Number(req.headers['content-length']);
  if (req.complete) return send();
  if (Number.isFinite(len) && len <= maxDrain) {
    req.on('error', () => {});
    req.on('end', send);
    req.resume();
    return;
  }
  res.set('Connection', 'close');
  send();
}

export function createApp(config, { log = console } = {}) {
  fs.mkdirSync(config.storageDir, { recursive: true });
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
  const { q, close: closeDb } = openDb(config.dbPath);

  const filePath = (id) => path.join(config.storageDir, `${id}.bin`); // id is validated by ID_RE
  const active = new Map(); // transfer id -> Set of chunk indices currently being written
  const maxChunkBody = config.chunkSize + OVERHEAD;
  const passwordHash = config.uploadPassword ? Buffer.from(sha256hex(config.uploadPassword), 'hex') : null;

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        + "connect-src 'self'; worker-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; "
        + "form-action 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
    });
    next();
  });

  const limiters = [
    rateLimit({ windowMs: 60_000, max: config.rateLimitRequests, name: 'requests' }),
    rateLimit({ windowMs: 3_600_000, max: config.rateLimitCreate, name: 'new transfers' }),
  ];
  const [requestLimit, createLimit] = limiters;

  const api = express.Router();
  api.use(requestLimit);
  api.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  api.param('id', (req, res, next, id) => (ID_RE.test(id) ? next() : res.status(404).json({ error: 'Transfer not found' })));
  api.param('index', (req, res, next, index) => (INDEX_RE.test(index) ? next() : res.status(400).json({ error: 'Invalid chunk index' })));

  function publicTransfer(id) {
    const t = q.get.get(id);
    if (!t || t.completed_at === null || t.expires_at <= Date.now()) return null;
    return t;
  }

  /** Loads an incomplete transfer and checks the upload token. Returns [status, message] on failure. */
  function uploadTransfer(req) {
    const t = q.get.get(req.params.id);
    if (!t) return [null, 404, 'Transfer not found'];
    if (t.completed_at !== null) return [null, 409, 'Transfer is already complete and can no longer be modified'];
    const m = TOKEN_RE.exec(req.get('authorization') || '');
    const ok = m && t.token_hash && timingSafeEqual(Buffer.from(sha256hex(m[1]), 'hex'), Buffer.from(t.token_hash, 'hex'));
    if (!ok) return [null, 403, 'Invalid upload token'];
    return [t];
  }

  api.get('/config', (req, res) => {
    res.json({
      chunkSize: config.chunkSize,
      maxFileSize: config.maxFileSize,
      uploadConcurrency: config.uploadConcurrency,
      downloadConcurrency: config.downloadConcurrency,
      memoryDownloadLimit: config.memoryDownloadLimit,
      expiryOptions: config.expiryOptions,
      defaultExpiry: config.defaultExpiry,
      incompleteTtl: config.incompleteTtl,
      passwordRequired: Boolean(passwordHash),
    });
  });

  // Create a transfer. Body: { size, chunkSize, fileId, meta, expiry }.
  api.post('/transfers', createLimit, express.json({ limit: '16kb' }), async (req, res) => {
    if (passwordHash) {
      const given = Buffer.from(sha256hex(String(req.get('x-upload-password') || '')), 'hex');
      if (!timingSafeEqual(given, passwordHash)) throw new HttpError(401, 'Wrong upload password');
    }
    const { size, chunkSize, fileId, meta, expiry } = req.body || {};
    if (!Number.isSafeInteger(size) || size < 0) throw new HttpError(400, 'Invalid size');
    if (size > config.maxFileSize) throw new HttpError(413, `File exceeds the maximum size of ${config.maxFileSize} bytes`);
    if (chunkSize !== config.chunkSize) throw new HttpError(400, 'Chunk size must match server configuration');
    if (!config.expiryOptions.includes(expiry)) throw new HttpError(400, 'Invalid expiry');
    const fileIdBuf = decodeB64u(fileId, 16, 16);
    if (!fileIdBuf) throw new HttpError(400, 'Invalid fileId');
    const metaBuf = decodeB64u(meta, OVERHEAD + 1, MAX_META);
    if (!metaBuf) throw new HttpError(400, 'Invalid metadata');

    const chunkCount = chunkCountFor(size, chunkSize);
    const encSize = size + chunkCount * OVERHEAD;
    if (q.usedBytes.get().used + encSize > config.storageQuota) throw new HttpError(507, 'Server storage quota exceeded');
    try {
      const st = await fsp.statfs(config.storageDir);
      if (st.bavail * st.bsize < encSize + config.minFreeDisk) throw new HttpError(507, 'Not enough free disk space on server');
    } catch (err) {
      if (err instanceof HttpError) throw err;
    }

    const id = randomBytes(16).toString('base64url');
    const token = randomBytes(32).toString('base64url');
    const now = Date.now();
    // Row first, then file, so the orphan sweep never deletes a file that is about to be used.
    q.insert.run(id, sha256hex(token), fileIdBuf.toString('base64url'), size, chunkSize, chunkCount, encSize, metaBuf,
      expiry, now, now);
    try {
      await fsp.writeFile(filePath(id), '', { flag: 'wx' });
    } catch (err) {
      q.remove.run(id);
      throw err;
    }
    res.status(201).json({ id, uploadToken: token, chunkSize, chunkCount });
  });

  // Upload status, for resuming.
  api.get('/transfers/:id/upload', (req, res) => {
    const [t, status, error] = uploadTransfer(req);
    if (!t) return res.status(status).json({ error });
    res.json({
      size: t.size, chunkSize: t.chunk_size, chunkCount: t.chunk_count, fileId: t.file_id, expiry: t.expiry_seconds,
      received: q.received.all(t.id).map((r) => r.idx),
    });
  });

  // Upload one encrypted chunk. Body: raw bytes; header X-Chunk-SHA256 = hex sha256 of the body.
  api.put('/transfers/:id/chunks/:index', async (req, res) => {
    const [t, status, error] = uploadTransfer(req);
    if (!t) return rejectUpload(req, res, status, error, maxChunkBody);
    const idx = Number(req.params.index);
    if (idx >= t.chunk_count) return rejectUpload(req, res, 400, 'Chunk index out of range', maxChunkBody);
    const expected = encChunkLength(t, idx);
    const declared = req.headers['content-length'];
    if (declared !== undefined && Number(declared) !== expected) {
      return rejectUpload(req, res, 400, `Chunk ${idx} must be exactly ${expected} bytes`, maxChunkBody);
    }
    const checksum = String(req.get('x-chunk-sha256') || '').toLowerCase();
    if (!SHA256_RE.test(checksum)) return rejectUpload(req, res, 400, 'Missing or invalid X-Chunk-SHA256', maxChunkBody);
    if (q.hasChunk.get(t.id, idx)) return rejectUpload(req, res, 200, null, maxChunkBody); // duplicate retry: already stored

    let set = active.get(t.id);
    if (set?.has(idx)) return rejectUpload(req, res, 423, 'Chunk upload already in progress', maxChunkBody);
    if (!set) active.set(t.id, (set = new Set()));
    set.add(idx);

    const base = idx * (t.chunk_size + OVERHEAD);
    let fh;
    try {
      fh = await fsp.open(filePath(t.id), 'r+');
      const hash = createHash('sha256');
      let received = 0;
      for await (const buf of req) {
        if (received + buf.length > expected) throw new HttpError(400, `Chunk ${idx} is larger than ${expected} bytes`);
        hash.update(buf);
        let off = 0;
        while (off < buf.length) {
          const { bytesWritten } = await fh.write(buf, off, buf.length - off, base + received + off);
          off += bytesWritten;
        }
        received += buf.length;
      }
      if (received !== expected) throw new HttpError(400, `Chunk ${idx} is incomplete`);
      if (hash.digest('hex') !== checksum) throw new HttpError(422, `Chunk ${idx} checksum mismatch`);
      await fh.sync();
      await fh.close();
      fh = null;
      if (!q.exists.get(t.id)) throw new HttpError(404, 'Transfer not found');
      q.addChunk.run(t.id, idx);
      q.touch.run(Date.now(), t.id);
      res.status(204).end();
    } catch (err) {
      if (res.headersSent || !res.socket || res.socket.destroyed) return; // client went away; chunk stays unmarked
      if (err instanceof HttpError) {
        res.set('Connection', 'close');
        return res.status(err.status).json({ error: err.message });
      }
      throw err;
    } finally {
      if (fh) await fh.close().catch(() => {});
      set.delete(idx);
      if (!set.size) active.delete(t.id);
    }
  });

  api.post('/transfers/:id/complete', (req, res) => {
    const [t, status, error] = uploadTransfer(req);
    if (!t) return res.status(status).json({ error });
    if (active.has(t.id)) throw new HttpError(409, 'Chunk uploads are still in progress');
    const n = q.receivedCount.get(t.id).n;
    if (n !== t.chunk_count) throw new HttpError(409, `Only ${n} of ${t.chunk_count} chunks have been received`);
    const now = Date.now();
    const expiresAt = now + t.expiry_seconds * 1000;
    q.complete.run(now, expiresAt, now, t.id);
    q.clearChunks.run(t.id);
    res.json({ id: t.id, expiresAt });
  });

  // Cancel an unfinished upload.
  api.delete('/transfers/:id', async (req, res) => {
    const [t, status, error] = uploadTransfer(req);
    if (!t) return res.status(status).json({ error });
    q.remove.run(t.id);
    await fsp.rm(filePath(t.id), { force: true }).catch(() => {}); // retried by the orphan sweep if busy
    res.status(204).end();
  });

  // Public metadata for the download page.
  api.get('/transfers/:id', (req, res) => {
    const t = publicTransfer(req.params.id);
    if (!t) throw new HttpError(404, 'Transfer not found or expired');
    res.json({
      id: t.id, size: t.size, chunkSize: t.chunk_size, chunkCount: t.chunk_count, fileId: t.file_id,
      meta: Buffer.from(t.meta).toString('base64url'), createdAt: t.completed_at, expiresAt: t.expires_at,
    });
  });

  // Download one encrypted chunk.
  api.get('/transfers/:id/chunks/:index', (req, res) => {
    const t = publicTransfer(req.params.id);
    if (!t) throw new HttpError(404, 'Transfer not found or expired');
    const idx = Number(req.params.index);
    if (idx >= t.chunk_count) throw new HttpError(400, 'Chunk index out of range');
    const start = idx * (t.chunk_size + OVERHEAD);
    const length = encChunkLength(t, idx);
    const stream = fs.createReadStream(filePath(t.id), { start, end: start + length - 1 });
    stream.once('open', () => {
      res.set({ 'Content-Type': 'application/octet-stream', 'Content-Length': String(length) });
      stream.pipe(res);
    });
    stream.once('error', (err) => {
      if (!res.headersSent) res.status(err.code === 'ENOENT' ? 404 : 500).json({ error: 'Chunk unavailable' });
      else res.destroy(err);
    });
    res.once('close', () => stream.destroy());
  });

  api.use((req, res) => res.status(404).json({ error: 'Not found' }));
  app.use('/api', api);

  const sendPage = (name) => (req, res) => res.set('Cache-Control', 'no-cache').sendFile(path.join(PUBLIC_DIR, name));
  app.get('/', sendPage('index.html'));
  app.get('/d/:id', sendPage('download.html'));
  app.use(express.static(PUBLIC_DIR, { index: false, setHeaders: (res) => res.set('Cache-Control', 'no-cache') }));
  app.use((req, res) => res.status(404).type('text').send('Not found'));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    let status = err instanceof HttpError ? err.status : err.status || err.statusCode || 500;
    if (status < 400 || status > 599) status = 500;
    if (status >= 500 && !(err instanceof HttpError)) log.error(`${req.method} ${req.path}: ${err.message}`);
    if (res.headersSent) return res.destroy();
    res.status(status).json({ error: status >= 500 && !(err instanceof HttpError) ? 'Internal server error' : err.message });
  });

  let cleaning = false;
  async function cleanup() {
    if (cleaning) return { removed: 0, orphans: 0 };
    cleaning = true;
    let removed = 0;
    let orphans = 0;
    try {
      const now = Date.now();
      for (const { id } of q.expired.all(now, now - config.incompleteTtl * 1000)) {
        if (active.has(id)) continue;
        q.remove.run(id);
        await fsp.rm(filePath(id), { force: true }).catch(() => {});
        removed++;
      }
      // Remove files with no database row (crash leftovers, or deletes that failed because a file was busy).
      for (const name of await fsp.readdir(config.storageDir)) {
        const m = /^([A-Za-z0-9_-]{22})\.bin$/.exec(name);
        if (m && !q.exists.get(m[1])) {
          await fsp.rm(path.join(config.storageDir, name), { force: true }).then(() => orphans++, () => {});
        }
      }
    } finally {
      cleaning = false;
    }
    return { removed, orphans };
  }

  function close() {
    limiters.forEach((l) => l.stop());
    closeDb();
  }

  return { app, cleanup, close };
}
