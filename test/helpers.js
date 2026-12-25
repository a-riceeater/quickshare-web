import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { createApp } from '../src/app.js';
import '../public/js/qtcrypto.js';
import '../public/js/common.js';

export const C = globalThis.QTCrypto;
export const QT = globalThis.QT;
export const sha256 = (data) => createHash('sha256').update(data).digest('hex');

export async function startServer(env = {}) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'qt-test-'));
  const config = loadConfig({ DATA_DIR: dir, CHUNK_SIZE: '64K', MIN_FREE_DISK: '0', ...env });
  const { app, cleanup, close } = createApp(config, { log: { error() {} } });
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base, config, cleanup, dir, server,
    async stop() {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
      close();
      await fsp.rm(dir, { recursive: true, force: true });
    },
  };
}

/** Creates a transfer like the browser does. Returns { id, token, key, ctx, chunkCount }. */
export async function createTransfer(base, { size, chunkSize, expiry = 86400, name = 'test.bin', password, key, fileId } = {}) {
  key = key || C.randomBytes(32);
  fileId = fileId || C.randomBytes(16);
  const ctx = await C.createContext({ key, fileId, size, chunkSize });
  const meta = await C.encryptMeta(ctx, { name, type: 'application/octet-stream', lastModified: 0 });
  const headers = { 'Content-Type': 'application/json' };
  if (password !== undefined) headers['X-Upload-Password'] = password;
  const res = await fetch(`${base}/api/transfers`, {
    method: 'POST', headers, body: JSON.stringify({ size, chunkSize, fileId: C.b64uEncode(fileId), meta: C.b64uEncode(meta), expiry }),
  });
  const body = await res.json();
  if (res.status !== 201) throw Object.assign(new Error(body.error), { status: res.status });
  return { id: body.id, token: body.uploadToken, key, ctx, chunkCount: body.chunkCount };
}

export function putChunk(base, t, i, data, { hash = sha256(data), token = t.token } = {}) {
  return fetch(`${base}/api/transfers/${t.id}/chunks/${i}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream', 'X-Chunk-SHA256': hash },
    body: data,
  });
}

/** Sends `part` bytes of a chunk upload, then kills the connection. */
export function interruptedPut(base, t, i, data, part) {
  return new Promise((resolve) => {
    const url = new URL(`${base}/api/transfers/${t.id}/chunks/${i}`);
    const req = http.request(url, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${t.token}`, 'Content-Length': data.length, 'X-Chunk-SHA256': sha256(data) },
    });
    req.on('error', () => resolve());
    req.write(data.subarray(0, part), () => setTimeout(() => { req.destroy(); setTimeout(resolve, 100); }, 50));
  });
}

export const plainOf = (buf, ctx, i) => buf.subarray(i * ctx.chunkSize, i * ctx.chunkSize + C.plainChunkLength(ctx.size, ctx.chunkSize, i));

export async function uploadBuffer(base, t, buf) {
  for (let i = 0; i < t.ctx.chunkCount; i++) {
    const res = await putChunk(base, t, i, await C.encryptChunk(t.ctx, i, plainOf(buf, t.ctx, i)));
    if (!res.ok) throw new Error(`chunk ${i}: HTTP ${res.status}`);
  }
}

export const complete = (base, t, token = t.token) => fetch(`${base}/api/transfers/${t.id}/complete`, {
  method: 'POST', headers: { Authorization: `Bearer ${token}` },
});

/** Downloads and decrypts a transfer exactly like the download page. */
export async function downloadBuffer(base, id, key) {
  const res = await fetch(`${base}/api/transfers/${id}`);
  if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
  const info = await res.json();
  const ctx = await C.createContext({ key, fileId: C.b64uDecode(info.fileId), size: info.size, chunkSize: info.chunkSize });
  const meta = await C.decryptMeta(ctx, C.b64uDecode(info.meta));
  const src = QT.createChunkSource({ ctx, id, base, concurrency: 3, maxAttempts: 2 });
  const parts = [];
  for (let c; (c = await src.next()) !== null;) parts.push(c);
  return { meta, info, data: Buffer.concat(parts) };
}
