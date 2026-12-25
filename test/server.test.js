import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import {
  C, sha256, startServer, createTransfer, putChunk, interruptedPut, plainOf, uploadBuffer, complete, downloadBuffer,
} from './helpers.js';

const CHUNK = 64 * 1024;
let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.stop(); });

const status = async (t) => (await fetch(`${srv.base}/api/transfers/${t.id}/upload`, { headers: { Authorization: `Bearer ${t.token}` } })).json();

test('full round trip: upload, complete, download, decrypt', async () => {
  const buf = Buffer.from(C.randomBytes(CHUNK * 3 + 1234));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK, name: 'report €.pdf' });
  assert.equal(t.chunkCount, 4);
  await uploadBuffer(srv.base, t, buf);
  const res = await complete(srv.base, t);
  assert.equal(res.status, 200);
  const { expiresAt } = await res.json();
  assert.ok(expiresAt > Date.now() + 86_000_000);

  const { meta, data, info } = await downloadBuffer(srv.base, t.id, t.key);
  assert.equal(meta.name, 'report €.pdf');
  assert.equal(info.expiresAt, expiresAt);
  assert.equal(sha256(data), sha256(buf));

  // Stored strictly as ciphertext: file size matches, and plaintext does not appear in it.
  const stored = await fsp.readFile(path.join(srv.config.storageDir, `${t.id}.bin`));
  assert.equal(stored.length, C.encTotalSize(buf.length, CHUNK));
  assert.equal(stored.indexOf(buf.subarray(0, 64)), -1);
});

test('empty file round trip', async () => {
  const t = await createTransfer(srv.base, { size: 0, chunkSize: CHUNK });
  assert.equal(t.chunkCount, 1);
  await uploadBuffer(srv.base, t, Buffer.alloc(0));
  assert.equal((await complete(srv.base, t)).status, 200);
  assert.equal((await downloadBuffer(srv.base, t.id, t.key)).data.length, 0);
});

test('create validation', async () => {
  const ok = { size: 10, chunkSize: CHUNK };
  const bad = async (overrides, expected) => {
    const ctx = await C.createContext({ key: C.randomBytes(32), fileId: C.randomBytes(16), size: 10, chunkSize: CHUNK });
    const body = { ...ok, fileId: C.b64uEncode(ctx.fileId), meta: C.b64uEncode(await C.encryptMeta(ctx, { name: 'x' })), expiry: 86400, ...overrides };
    const res = await fetch(`${srv.base}/api/transfers`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal(res.status, expected, JSON.stringify(overrides));
  };
  await bad({}, 201);
  await bad({ size: -1 }, 400);
  await bad({ size: 1.5 }, 400);
  await bad({ size: '10' }, 400);
  await bad({ size: srv.config.maxFileSize + 1 }, 413);
  await bad({ chunkSize: CHUNK * 2 }, 400);
  await bad({ expiry: 12345 }, 400);
  await bad({ fileId: 'short' }, 400);
  await bad({ fileId: '../../../../etc/passwd' }, 400);
  await bad({ meta: '' }, 400);
  await bad({ meta: 'A'.repeat(6000) }, 400);
  const res = await fetch(`${srv.base}/api/transfers`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"size":' });
  assert.equal(res.status, 400);
});

test('chunk validation: index, length, checksum', async () => {
  const buf = Buffer.from(C.randomBytes(CHUNK + 10));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK });
  const c0 = await C.encryptChunk(t.ctx, 0, plainOf(buf, t.ctx, 0));
  for (const idx of ['2', '-1', '01', 'abc', '1e3', '99999999999']) {
    const res = await fetch(`${srv.base}/api/transfers/${t.id}/chunks/${idx}`, {
      method: 'PUT', headers: { Authorization: `Bearer ${t.token}`, 'X-Chunk-SHA256': sha256(c0) }, body: c0,
    });
    assert.equal(res.status, 400, `index ${idx}`);
  }
  assert.equal((await putChunk(srv.base, t, 1, c0)).status, 400, 'wrong length for last chunk');
  assert.equal((await putChunk(srv.base, t, 0, c0.subarray(1))).status, 400, 'short chunk');
  assert.equal((await putChunk(srv.base, t, 0, c0, { hash: 'nothex' })).status, 400, 'bad checksum header');

  // Corrupted in transit: body does not match the checksum, so it is rejected and not recorded.
  const corrupted = Buffer.from(c0);
  corrupted[100] ^= 0xff;
  assert.equal((await putChunk(srv.base, t, 0, corrupted, { hash: sha256(c0) })).status, 422);
  assert.deepEqual((await status(t)).received, []);

  assert.equal((await putChunk(srv.base, t, 0, c0)).status, 204);
  const dup = await putChunk(srv.base, t, 0, c0);
  assert.equal(dup.status, 200, 'duplicate retry is accepted without rewriting');
  assert.deepEqual(await dup.json(), { duplicate: true });
  assert.deepEqual((await status(t)).received, [0]);
});

test('upload authorization and immutability after completion', async () => {
  const buf = Buffer.from(C.randomBytes(100));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK });
  const c0 = await C.encryptChunk(t.ctx, 0, buf);
  const other = 'A'.repeat(43);
  assert.equal((await putChunk(srv.base, t, 0, c0, { token: other })).status, 403);
  assert.equal((await putChunk(srv.base, t, 0, c0, { token: '' })).status, 403);
  assert.equal((await fetch(`${srv.base}/api/transfers/${t.id}/upload`)).status, 403);
  assert.equal((await complete(srv.base, t, other)).status, 403);
  assert.equal((await fetch(`${srv.base}/api/transfers/${t.id}`, { method: 'DELETE' })).status, 403);

  assert.equal((await complete(srv.base, t)).status, 409, 'cannot complete with missing chunks');
  assert.equal((await fetch(`${srv.base}/api/transfers/${t.id}`)).status, 404, 'not public before completion');
  assert.equal((await fetch(`${srv.base}/api/transfers/${t.id}/chunks/0`)).status, 404);

  assert.equal((await putChunk(srv.base, t, 0, c0)).status, 204);
  assert.equal((await complete(srv.base, t)).status, 200);
  assert.equal((await complete(srv.base, t)).status, 409);
  assert.equal((await putChunk(srv.base, t, 0, c0)).status, 409, 'completed transfers cannot be modified');
  assert.equal((await fetch(`${srv.base}/api/transfers/${t.id}`, { method: 'DELETE', headers: { Authorization: `Bearer ${t.token}` } })).status, 409);
});

test('interrupted chunk upload is not recorded and can be resumed', async () => {
  const buf = Buffer.from(C.randomBytes(CHUNK * 3));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK });
  const chunks = await Promise.all([0, 1, 2].map((i) => C.encryptChunk(t.ctx, i, plainOf(buf, t.ctx, i))));
  assert.equal((await putChunk(srv.base, t, 0, chunks[0])).status, 204);
  await interruptedPut(srv.base, t, 1, chunks[1], CHUNK / 2);
  assert.deepEqual((await status(t)).received, [0]);

  // "Client restart": a new session re-encrypts the missing chunks (fresh nonces) with the same key.
  for (const i of [1, 2]) {
    const again = await C.encryptChunk(t.ctx, i, plainOf(buf, t.ctx, i));
    assert.notDeepEqual(Buffer.from(again.subarray(0, 12)), Buffer.from(chunks[i].subarray(0, 12)));
    assert.equal((await putChunk(srv.base, t, i, again)).status, 204);
  }
  assert.deepEqual((await status(t)).received, [0, 1, 2]);
  assert.equal((await complete(srv.base, t)).status, 200);
  assert.equal(sha256((await downloadBuffer(srv.base, t.id, t.key)).data), sha256(buf));
});

test('concurrent uploads of the same chunk are refused while one is in progress', async () => {
  const buf = Buffer.from(C.randomBytes(CHUNK));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK });
  const c0 = await C.encryptChunk(t.ctx, 0, buf);
  const slow = http.request(new URL(`${srv.base}/api/transfers/${t.id}/chunks/0`), {
    method: 'PUT', headers: { Authorization: `Bearer ${t.token}`, 'Content-Length': c0.length, 'X-Chunk-SHA256': sha256(c0) },
  });
  const slowDone = new Promise((r) => slow.on('response', (res) => { res.resume(); r(res.statusCode); }));
  await new Promise((r) => slow.write(c0.subarray(0, 1000), r));
  await new Promise((r) => setTimeout(r, 100));
  assert.equal((await putChunk(srv.base, t, 0, c0)).status, 423);
  assert.equal((await complete(srv.base, t)).status, 409, 'cannot complete while writing');
  slow.end(c0.subarray(1000));
  assert.equal(await slowDone, 204);
  assert.equal((await complete(srv.base, t)).status, 200);
});

test('tampered stored data is detected on download', async () => {
  const buf = Buffer.from(C.randomBytes(CHUNK * 2));
  const t = await createTransfer(srv.base, { size: buf.length, chunkSize: CHUNK });
  await uploadBuffer(srv.base, t, buf);
  await complete(srv.base, t);
  const file = path.join(srv.config.storageDir, `${t.id}.bin`);
  const original = await fsp.readFile(file);

  const flipped = Buffer.from(original);
  flipped[CHUNK + 28 + 500] ^= 1; // a byte inside chunk 1
  await fsp.writeFile(file, flipped);
  await assert.rejects(downloadBuffer(srv.base, t.id, t.key), C.IntegrityError);

  const swapped = Buffer.concat([original.subarray(CHUNK + 28), original.subarray(0, CHUNK + 28)]); // swap the two equal-size chunks
  await fsp.writeFile(file, swapped);
  await assert.rejects(downloadBuffer(srv.base, t.id, t.key), C.IntegrityError);

  await fsp.writeFile(file, original);
  assert.equal(sha256((await downloadBuffer(srv.base, t.id, t.key)).data), sha256(buf));
  await assert.rejects(downloadBuffer(srv.base, t.id, C.randomBytes(32)), C.IntegrityError, 'wrong key');
});

test('cancel deletes an unfinished upload', async () => {
  const t = await createTransfer(srv.base, { size: 10, chunkSize: CHUNK });
  const res = await fetch(`${srv.base}/api/transfers/${t.id}`, { method: 'DELETE', headers: { Authorization: `Bearer ${t.token}` } });
  assert.equal(res.status, 204);
  assert.equal((await status(t).catch(() => null))?.error, 'Transfer not found');
  await assert.rejects(fsp.stat(path.join(srv.config.storageDir, `${t.id}.bin`)));
});

test('path traversal and malformed ids are rejected', async () => {
  const paths = [
    '/api/transfers/..%2F..%2Fpackage.json', '/api/transfers/%2e%2e', '/api/transfers/../../package.json',
    '/api/transfers/AAAAAAAAAAAAAAAAAAAAAA/chunks/0', '/api/transfers/AAAAAAAAAAAAAAAAAAAAAA%2F..%2F..',
    '/..%2Fsrc%2Fapp.js', '/js/..%2F..%2Fpackage.json', '/%2e%2e/package.json',
  ];
  for (const p of paths) {
    const res = await new Promise((resolve) => http.get(`${srv.base}${p}`, (r) => {
      let body = '';
      r.on('data', (d) => { body += d; });
      r.on('end', () => resolve({ status: r.statusCode, body }));
    }));
    assert.ok([400, 403, 404].includes(res.status), `${p} -> ${res.status}`);
    assert.ok(!res.body.includes('"dependencies"') && !res.body.includes('createApp'), `${p} leaked a file`);
  }
});

test('security headers are set', async () => {
  const res = await fetch(`${srv.base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await fetch(`${srv.base}/d/AAAAAAAAAAAAAAAAAAAAAA`)).status, 200);
});

test('storage quota', async () => {
  const s = await startServer({ STORAGE_QUOTA: '200K' });
  try {
    await createTransfer(s.base, { size: 150 * 1024, chunkSize: CHUNK });
    await assert.rejects(createTransfer(s.base, { size: 60 * 1024, chunkSize: CHUNK }), (e) => e.status === 507);
  } finally { await s.stop(); }
});

test('upload password', async () => {
  const s = await startServer({ UPLOAD_PASSWORD: 'hunter2' });
  try {
    assert.equal((await (await fetch(`${s.base}/api/config`)).json()).passwordRequired, true);
    await assert.rejects(createTransfer(s.base, { size: 1, chunkSize: CHUNK }), (e) => e.status === 401);
    await assert.rejects(createTransfer(s.base, { size: 1, chunkSize: CHUNK, password: 'wrong' }), (e) => e.status === 401);
    await createTransfer(s.base, { size: 1, chunkSize: CHUNK, password: 'hunter2' });
  } finally { await s.stop(); }
});

test('rate limiting', async () => {
  const s = await startServer({ RATE_LIMIT_CREATE: '2' });
  try {
    await createTransfer(s.base, { size: 1, chunkSize: CHUNK });
    await createTransfer(s.base, { size: 1, chunkSize: CHUNK });
    await assert.rejects(createTransfer(s.base, { size: 1, chunkSize: CHUNK }), (e) => e.status === 429);
  } finally { await s.stop(); }
});

test('expired and abandoned transfers are cleaned up', async () => {
  const s = await startServer({ EXPIRY_OPTIONS: '1s,1h', DEFAULT_EXPIRY: '1h', INCOMPLETE_TTL: '1s' });
  try {
    const buf = Buffer.from(C.randomBytes(1000));
    const done = await createTransfer(s.base, { size: buf.length, chunkSize: CHUNK, expiry: 1 });
    await uploadBuffer(s.base, done, buf);
    await complete(s.base, done);
    const kept = await createTransfer(s.base, { size: buf.length, chunkSize: CHUNK, expiry: 3600 });
    await uploadBuffer(s.base, kept, buf);
    await complete(s.base, kept);
    const abandoned = await createTransfer(s.base, { size: buf.length, chunkSize: CHUNK, expiry: 3600 });
    const orphan = path.join(s.config.storageDir, 'BBBBBBBBBBBBBBBBBBBBBB.bin');
    const unrelated = path.join(s.config.storageDir, 'keep-me.txt');
    await fsp.writeFile(orphan, 'x');
    await fsp.writeFile(unrelated, 'x');

    assert.equal((await fetch(`${s.base}/api/transfers/${done.id}`)).status, 200);
    await new Promise((r) => setTimeout(r, 1200));
    assert.equal((await fetch(`${s.base}/api/transfers/${done.id}`)).status, 404, 'expired transfers are hidden immediately');
    assert.equal((await fetch(`${s.base}/api/transfers/${done.id}/chunks/0`)).status, 404);

    const result = await s.cleanup();
    assert.deepEqual(result, { removed: 2, orphans: 1 });
    const files = (await fsp.readdir(s.config.storageDir)).sort();
    assert.deepEqual(files, [`${kept.id}.bin`, 'keep-me.txt'].sort());
    assert.equal((await fetch(`${s.base}/api/transfers/${abandoned.id}/upload`, { headers: { Authorization: `Bearer ${abandoned.token}` } })).status, 404);
    assert.equal(sha256((await downloadBuffer(s.base, kept.id, kept.key)).data), sha256(buf));
  } finally { await s.stop(); }
});
