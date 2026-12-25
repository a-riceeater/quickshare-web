/*
 * Multi-gigabyte end-to-end test (Node client using the same crypto code as the browser).
 *
 *   node test/large.js [size]        size defaults to 3.2G
 *
 * Plaintext is generated deterministically per chunk (AES-CTR keystream), so no
 * source file is needed. During the upload it injects interrupted requests,
 * corrupted chunks (checksum mismatch) and a simulated client restart, then
 * downloads, verifies and decrypts everything and compares SHA-256 hashes.
 * Reports peak RSS of the process (server and client together).
 */
import { createCipheriv, createHash } from 'node:crypto';
import { parseSize } from '../src/config.js';
import { C, QT, sha256, startServer, putChunk, interruptedPut } from './helpers.js';

const SIZE = parseSize(process.argv[2] || '3.2G');
const CONCURRENCY = 4;
const seed = Buffer.alloc(32, 7);
let zeros = null;

function plainChunk(ctx, i) {
  const len = C.plainChunkLength(ctx.size, ctx.chunkSize, i);
  if (!zeros || zeros.length < len) zeros = Buffer.alloc(ctx.chunkSize);
  const iv = Buffer.alloc(16);
  iv.writeUInt32BE(i, 0);
  return createCipheriv('aes-256-ctr', seed, iv).update(zeros.subarray(0, len));
}

let peakRss = 0;
const sampler = setInterval(() => { peakRss = Math.max(peakRss, process.memoryUsage().rss); }, 200);
const mib = (n) => `${(n / 2 ** 20).toFixed(0)} MiB`;
const rate = (bytes, ms) => `${((bytes / 2 ** 20) / (ms / 1000)).toFixed(0)} MiB/s`;

const srv = await startServer({ CHUNK_SIZE: '8M', MAX_FILE_SIZE: '20G', STORAGE_QUOTA: '40G' });
try {
  console.log(`size ${SIZE} bytes (${(SIZE / 2 ** 30).toFixed(2)} GiB), storage ${srv.config.storageDir}`);
  const key = C.randomBytes(32);
  const fileId = C.randomBytes(16);
  let ctx = await C.createContext({ key, fileId, size: SIZE, chunkSize: srv.config.chunkSize });
  const meta = await C.encryptMeta(ctx, { name: 'large.bin' });
  const res = await fetch(`${srv.base}/api/transfers`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ size: SIZE, chunkSize: ctx.chunkSize, fileId: C.b64uEncode(fileId), meta: C.b64uEncode(meta), expiry: 86400 }),
  });
  const created = await res.json();
  const t = { id: created.id, token: created.uploadToken };
  console.log(`chunks: ${ctx.chunkCount}`);

  const faults = { interrupted: 0, corrupted: 0, retries: 0 };
  async function uploadChunk(i) {
    const data = await C.encryptChunk(ctx, i, plainChunk(ctx, i));
    if (i % 20 === 7) { faults.interrupted++; await interruptedPut(srv.base, t, i, data, data.length >> 1); }
    if (i % 33 === 5) {
      faults.corrupted++;
      const bad = Buffer.from(data);
      bad[1000] ^= 1;
      const r = await putChunk(srv.base, t, i, bad, { hash: sha256(data) });
      if (r.status !== 422) throw new Error(`corrupted chunk ${i} was not rejected: ${r.status}`);
    }
    for (let attempt = 0; ; attempt++) {
      const r = await putChunk(srv.base, t, i, data);
      if (r.ok) return;
      if (r.status !== 423 || attempt > 20) throw new Error(`chunk ${i}: HTTP ${r.status}`);
      faults.retries++;
      await QT.sleep(100);
    }
  }

  async function uploadPass(indices, stopAfter) {
    let pos = 0;
    let sent = 0;
    await Promise.all(Array.from({ length: CONCURRENCY }, async () => {
      while (pos < indices.length && sent < stopAfter) {
        const i = indices[pos++];
        await uploadChunk(i);
        sent++;
      }
    }));
  }

  const t0 = Date.now();
  const all = Array.from({ length: ctx.chunkCount }, (_, i) => i);
  await uploadPass(all, Math.floor(ctx.chunkCount / 2));

  // Simulated client restart: forget everything except key/fileId/token, ask the server what is missing.
  const st = await (await fetch(`${srv.base}/api/transfers/${t.id}/upload`, { headers: { Authorization: `Bearer ${t.token}` } })).json();
  const missing = all.filter((i) => !st.received.includes(i));
  console.log(`restart after ${st.received.length} chunks; ${missing.length} missing`);
  ctx = await C.createContext({ key, fileId, size: SIZE, chunkSize: st.chunkSize });
  await uploadPass(missing, Infinity);

  const done = await fetch(`${srv.base}/api/transfers/${t.id}/complete`, { method: 'POST', headers: { Authorization: `Bearer ${t.token}` } });
  if (done.status !== 200) throw new Error(`complete failed: ${done.status} ${await done.text()}`);
  const upMs = Date.now() - t0;
  console.log(`upload: ${(upMs / 1000).toFixed(1)} s (${rate(SIZE, upMs)}), faults injected:`, faults);

  // Expected hash, computed independently of the upload.
  const expected = createHash('sha256');
  for (let i = 0; i < ctx.chunkCount; i++) expected.update(plainChunk(ctx, i));
  const expectedHex = expected.digest('hex');

  const t1 = Date.now();
  const info = await (await fetch(`${srv.base}/api/transfers/${t.id}`)).json();
  const dctx = await C.createContext({ key, fileId: C.b64uDecode(info.fileId), size: info.size, chunkSize: info.chunkSize });
  const dmeta = await C.decryptMeta(dctx, C.b64uDecode(info.meta));
  const src = QT.createChunkSource({ ctx: dctx, id: t.id, base: srv.base, concurrency: CONCURRENCY });
  const actual = createHash('sha256');
  let total = 0;
  for (let c; (c = await src.next()) !== null;) { actual.update(c); total += c.length; }
  const actualHex = actual.digest('hex');
  const downMs = Date.now() - t1;
  console.log(`download+decrypt: ${(downMs / 1000).toFixed(1)} s (${rate(SIZE, downMs)}), name ${dmeta.name}`);
  console.log(`expected ${expectedHex}\nactual   ${actualHex}`);
  console.log(`peak RSS (server + client in one process): ${mib(peakRss)}`);
  if (total !== SIZE || actualHex !== expectedHex) throw new Error('INTEGRITY MISMATCH');
  console.log('PASS');
} finally {
  clearInterval(sampler);
  await srv.stop();
}
