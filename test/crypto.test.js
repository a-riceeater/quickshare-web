import test from 'node:test';
import assert from 'node:assert/strict';
import { C } from './helpers.js';

const CHUNK = 16;

async function encryptAll(ctx, plain) {
  const out = [];
  for (let i = 0; i < ctx.chunkCount; i++) {
    out.push(await C.encryptChunk(ctx, i, plain.subarray(i * CHUNK, i * CHUNK + C.plainChunkLength(ctx.size, CHUNK, i))));
  }
  return out;
}

async function decryptAll(ctx, chunks) {
  const parts = [];
  for (let i = 0; i < ctx.chunkCount; i++) parts.push(await C.decryptChunk(ctx, i, chunks[i]));
  return Buffer.concat(parts);
}

const newCtx = (size, overrides = {}) => C.createContext({ key: C.randomBytes(32), fileId: C.randomBytes(16), size, chunkSize: CHUNK, ...overrides });

test('round trip for edge-case sizes', async () => {
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 5]) {
    const ctx = await newCtx(size);
    const plain = C.randomBytes(size);
    const chunks = await encryptAll(ctx, plain);
    assert.equal(chunks.length, Math.max(1, Math.ceil(size / CHUNK)));
    chunks.forEach((c, i) => assert.equal(c.length, C.encChunkLength(size, CHUNK, i)));
    assert.deepEqual(await decryptAll(ctx, chunks), Buffer.from(plain));
  }
});

test('nonces are unique and bound to the chunk index, even when re-encrypting', async () => {
  const ctx = await newCtx(CHUNK * 50);
  const plain = C.randomBytes(CHUNK * 50);
  const seen = new Set();
  for (let round = 0; round < 2; round++) {
    const chunks = await encryptAll(ctx, plain);
    chunks.forEach((c, i) => {
      const nonce = Buffer.from(c.subarray(0, 12));
      assert.equal(nonce.readUInt32BE(0), i);
      assert.ok(!seen.has(nonce.toString('hex')), 'nonce reused');
      seen.add(nonce.toString('hex'));
    });
  }
});

test('any modified byte (nonce, ciphertext or tag) is rejected', async () => {
  const ctx = await newCtx(CHUNK * 2);
  const [chunk] = await encryptAll(ctx, C.randomBytes(CHUNK * 2));
  for (const pos of [4, 11, 12, 20, chunk.length - 1]) {
    const bad = chunk.slice();
    bad[pos] ^= 1;
    await assert.rejects(C.decryptChunk(ctx, 0, bad), C.IntegrityError);
  }
});

test('reordered or relabelled chunks are rejected', async () => {
  const ctx = await newCtx(CHUNK * 3);
  const chunks = await encryptAll(ctx, C.randomBytes(CHUNK * 3));
  await assert.rejects(C.decryptChunk(ctx, 0, chunks[1]), C.IntegrityError);
  // Rewrite the index prefix of chunk 1's nonce to claim position 0: the AAD no longer matches.
  const relabelled = chunks[1].slice();
  relabelled.set([0, 0, 0, 0], 0);
  await assert.rejects(C.decryptChunk(ctx, 0, relabelled), C.IntegrityError);
});

test('truncation is detected: the final-chunk flag and chunk count are authenticated', async () => {
  const key = C.randomBytes(32);
  const fileId = C.randomBytes(16);
  const full = await C.createContext({ key, fileId, size: CHUNK * 3, chunkSize: CHUNK });
  const chunks = await encryptAll(full, C.randomBytes(CHUNK * 3));
  // A server claiming the file only has 2 chunks: chunk 1 was not encrypted as final, and the header differs.
  const truncated = await C.createContext({ key, fileId, size: CHUNK * 2, chunkSize: CHUNK });
  await assert.rejects(C.decryptChunk(truncated, 0, chunks[0]), C.IntegrityError);
  await assert.rejects(C.decryptChunk(truncated, 1, chunks[1]), C.IntegrityError);
});

test('chunks from another transfer or with the wrong key are rejected', async () => {
  const key = C.randomBytes(32);
  const a = await C.createContext({ key, fileId: C.randomBytes(16), size: CHUNK, chunkSize: CHUNK });
  const b = await C.createContext({ key, fileId: C.randomBytes(16), size: CHUNK, chunkSize: CHUNK });
  const [chunk] = await encryptAll(a, C.randomBytes(CHUNK));
  await assert.rejects(C.decryptChunk(b, 0, chunk), C.IntegrityError);
  const wrongKey = await C.createContext({ key: C.randomBytes(32), fileId: a.fileId, size: CHUNK, chunkSize: CHUNK });
  await assert.rejects(C.decryptChunk(wrongKey, 0, chunk), C.IntegrityError);
});

test('wrong chunk length is rejected before decryption', async () => {
  const ctx = await newCtx(CHUNK * 2);
  const [chunk] = await encryptAll(ctx, C.randomBytes(CHUNK * 2));
  await assert.rejects(C.decryptChunk(ctx, 0, chunk.subarray(0, chunk.length - 1)), C.IntegrityError);
  await assert.rejects(C.encryptChunk(ctx, 0, new Uint8Array(CHUNK - 1)), RangeError);
  await assert.rejects(C.encryptChunk(ctx, 2, new Uint8Array(CHUNK)), RangeError);
});

test('metadata round trip, padding, and header binding', async () => {
  const key = C.randomBytes(32);
  const fileId = C.randomBytes(16);
  const ctx = await C.createContext({ key, fileId, size: 1000, chunkSize: CHUNK });
  const meta = { name: 'résumé 文件 "x".pdf', type: 'application/pdf', lastModified: 1700000000000 };
  const enc = await C.encryptMeta(ctx, meta);
  assert.equal((enc.length - C.OVERHEAD) % 256, 0, 'metadata is padded to 256 bytes');
  assert.deepEqual(await C.decryptMeta(ctx, enc), meta);
  // Same length for short and medium names
  assert.equal((await C.encryptMeta(ctx, { name: 'a' })).length, (await C.encryptMeta(ctx, { name: 'a'.repeat(100) })).length);
  // A server that changes the size (or any header field) breaks metadata authentication.
  const altered = await C.createContext({ key, fileId, size: 999, chunkSize: CHUNK });
  await assert.rejects(C.decryptMeta(altered, enc), C.IntegrityError);
  const wrongKey = await C.createContext({ key: C.randomBytes(32), fileId, size: 1000, chunkSize: CHUNK });
  await assert.rejects(C.decryptMeta(wrongKey, enc), C.IntegrityError);
  await assert.rejects(C.encryptMeta(ctx, { name: 'x'.repeat(4000) }), /too long/);
});

test('base64url encoding', () => {
  for (const n of [0, 1, 2, 3, 16, 32, 100000]) {
    const b = C.randomBytes(n);
    const s = C.b64uEncode(b);
    assert.match(s, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(C.b64uDecode(s), b);
  }
  assert.throws(() => C.b64uDecode('ab+c'));
  assert.throws(() => C.b64uDecode('a'));
  assert.equal(C.b64uEncode(C.randomBytes(32)).length, 43);
});

test('context validation', async () => {
  await assert.rejects(C.createContext({ key: C.randomBytes(16), fileId: C.randomBytes(16), size: 1, chunkSize: CHUNK }));
  await assert.rejects(C.createContext({ key: C.randomBytes(32), fileId: C.randomBytes(8), size: 1, chunkSize: CHUNK }));
  await assert.rejects(C.createContext({ key: C.randomBytes(32), fileId: C.randomBytes(16), size: -1, chunkSize: CHUNK }));
  const big = await C.createContext({ key: C.randomBytes(32), fileId: C.randomBytes(16), size: 5 * 2 ** 32 + 7, chunkSize: 8 * 2 ** 20 });
  assert.equal(new DataView(big.header.buffer).getUint32(20), 5);
  assert.equal(new DataView(big.header.buffer).getUint32(24), 7);
});
