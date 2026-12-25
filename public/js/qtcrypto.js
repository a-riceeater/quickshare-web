/*
 * QuickTransfer encryption format, version 1.
 *
 * Classic script (no import/export) so the same file runs in pages, the
 * service worker (importScripts) and Node tests. Exposes globalThis.QTCrypto.
 *
 *   master key K   32 random bytes, generated in the uploader's browser and
 *                  carried only in the URL fragment.
 *   fileId         16 random bytes, generated client-side, stored on the server.
 *   header         "QTF1" | fileId(16) | size u64 | chunkSize u32 | chunkCount u32   (36 bytes)
 *   keys           HKDF-SHA256(K, salt=fileId, info="quicktransfer/v1/content" | ".../metadata")
 *                  -> two independent non-extractable AES-256-GCM keys
 *   chunk i        nonce(12) | AES-GCM(contentKey, nonce, plaintext, AAD) incl. 16-byte tag
 *                  nonce = u32 i | 8 random bytes   (distinct per chunk by construction)
 *                  AAD   = header | u32 i | u8 final   (final = 1 only for the last chunk)
 *   metadata       nonce(12, random) | AES-GCM(metaKey, nonce, JSON padded to 256 B, AAD = header)
 *
 * Because the header (size, chunk size, chunk count, fileId) is authenticated by
 * the metadata and by every chunk, a server cannot reorder, drop, duplicate,
 * truncate, or swap chunks, or change the size, without decryption failing.
 */
(function (g) {
  'use strict';

  const subtle = g.crypto.subtle;
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder('utf-8', { fatal: true });

  const MAGIC = [0x51, 0x54, 0x46, 0x31]; // "QTF1"
  const HEADER_LEN = 36;
  const NONCE_LEN = 12;
  const TAG_LEN = 16;
  const OVERHEAD = NONCE_LEN + TAG_LEN; // 28 bytes per encrypted chunk
  const KEY_LEN = 32;
  const FILE_ID_LEN = 16;
  const META_PAD = 256;
  const MAX_META_PLAIN = 3072;

  class IntegrityError extends Error {
    constructor(message) { super(message); this.name = 'IntegrityError'; }
  }

  function randomBytes(n) {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i += 65536) g.crypto.getRandomValues(b.subarray(i, i + 65536)); // 64 KiB limit per call
    return b;
  }

  function b64uEncode(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return g.btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64uDecode(str) {
    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
      throw new Error('Invalid base64url');
    }
    const bin = g.atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function chunkCountFor(size, chunkSize) {
    return Math.max(1, Math.ceil(size / chunkSize));
  }

  function plainChunkLength(size, chunkSize, index) {
    const count = chunkCountFor(size, chunkSize);
    if (!Number.isInteger(index) || index < 0 || index >= count) throw new RangeError('Chunk index out of range');
    return index < count - 1 ? chunkSize : size - (count - 1) * chunkSize;
  }

  function encChunkLength(size, chunkSize, index) {
    return plainChunkLength(size, chunkSize, index) + OVERHEAD;
  }

  function encTotalSize(size, chunkSize) {
    return size + chunkCountFor(size, chunkSize) * OVERHEAD;
  }

  function buildHeader(fileId, size, chunkSize) {
    const chunkCount = chunkCountFor(size, chunkSize);
    const h = new Uint8Array(HEADER_LEN);
    const v = new DataView(h.buffer);
    h.set(MAGIC, 0);
    h.set(fileId, 4);
    v.setUint32(20, Math.floor(size / 2 ** 32));
    v.setUint32(24, size >>> 0);
    v.setUint32(28, chunkSize);
    v.setUint32(32, chunkCount);
    return h;
  }

  /**
   * Creates the per-transfer crypto context.
   * @param {{key: Uint8Array, fileId: Uint8Array, size: number, chunkSize: number}} p
   */
  async function createContext(p) {
    const { key, fileId, size, chunkSize } = p;
    if (!(key instanceof Uint8Array) || key.length !== KEY_LEN) throw new Error('Key must be 32 bytes');
    if (!(fileId instanceof Uint8Array) || fileId.length !== FILE_ID_LEN) throw new Error('fileId must be 16 bytes');
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('Invalid size');
    if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > 0xffffffff - OVERHEAD) throw new Error('Invalid chunk size');
    const chunkCount = chunkCountFor(size, chunkSize);
    if (chunkCount > 0xffffffff) throw new Error('Too many chunks');

    const ikm = await subtle.importKey('raw', key, 'HKDF', false, ['deriveKey']);
    const derive = (info) => subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: fileId, info: textEncoder.encode(info) },
      ikm,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    return {
      size,
      chunkSize,
      chunkCount,
      fileId,
      header: buildHeader(fileId, size, chunkSize),
      contentKey: await derive('quicktransfer/v1/content'),
      metaKey: await derive('quicktransfer/v1/metadata'),
    };
  }

  function chunkAad(ctx, index) {
    const aad = new Uint8Array(HEADER_LEN + 5);
    aad.set(ctx.header, 0);
    new DataView(aad.buffer).setUint32(HEADER_LEN, index);
    aad[HEADER_LEN + 4] = index === ctx.chunkCount - 1 ? 1 : 0;
    return aad;
  }

  function checkIndex(ctx, index) {
    if (!Number.isInteger(index) || index < 0 || index >= ctx.chunkCount) throw new RangeError('Chunk index out of range');
  }

  /** Encrypts plaintext chunk `index`. Returns nonce | ciphertext | tag. */
  async function encryptChunk(ctx, index, plain) {
    checkIndex(ctx, index);
    if (plain.byteLength !== plainChunkLength(ctx.size, ctx.chunkSize, index)) throw new RangeError('Wrong plaintext chunk length');
    const nonce = new Uint8Array(NONCE_LEN);
    new DataView(nonce.buffer).setUint32(0, index);
    g.crypto.getRandomValues(nonce.subarray(4));
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: chunkAad(ctx, index), tagLength: 128 },
      ctx.contentKey,
      plain,
    );
    const out = new Uint8Array(NONCE_LEN + ct.byteLength);
    out.set(nonce, 0);
    out.set(new Uint8Array(ct), NONCE_LEN);
    return out;
  }

  /** Verifies and decrypts encrypted chunk `index`. Throws IntegrityError on any mismatch. */
  async function decryptChunk(ctx, index, data) {
    checkIndex(ctx, index);
    if (!(data instanceof Uint8Array)) data = new Uint8Array(data);
    if (data.byteLength !== encChunkLength(ctx.size, ctx.chunkSize, index)) {
      throw new IntegrityError(`Chunk ${index} has the wrong length`);
    }
    const nonce = data.subarray(0, NONCE_LEN);
    if (new DataView(nonce.buffer, nonce.byteOffset, 4).getUint32(0) !== index) {
      throw new IntegrityError(`Chunk ${index} is out of order`);
    }
    try {
      const pt = await subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: chunkAad(ctx, index), tagLength: 128 },
        ctx.contentKey,
        data.subarray(NONCE_LEN),
      );
      return new Uint8Array(pt);
    } catch {
      throw new IntegrityError(`Chunk ${index} failed authentication (corrupted or tampered)`);
    }
  }

  /** Encrypts file metadata ({name, type, lastModified}). Padded to hide exact name length. */
  async function encryptMeta(ctx, meta) {
    const json = JSON.stringify({ name: String(meta.name || ''), type: String(meta.type || ''), lastModified: Number(meta.lastModified) || 0 });
    let bytes = textEncoder.encode(json);
    if (bytes.length > MAX_META_PLAIN) throw new Error('File name is too long');
    const padded = new Uint8Array(Math.ceil((bytes.length + 1) / META_PAD) * META_PAD).fill(0x20); // JSON + trailing spaces
    padded.set(bytes, 0);
    const nonce = randomBytes(NONCE_LEN);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: ctx.header, tagLength: 128 }, ctx.metaKey, padded);
    const out = new Uint8Array(NONCE_LEN + ct.byteLength);
    out.set(nonce, 0);
    out.set(new Uint8Array(ct), NONCE_LEN);
    return out;
  }

  async function decryptMeta(ctx, data) {
    if (!(data instanceof Uint8Array) || data.length < OVERHEAD) throw new IntegrityError('Metadata is malformed');
    let pt;
    try {
      pt = await subtle.decrypt(
        { name: 'AES-GCM', iv: data.subarray(0, NONCE_LEN), additionalData: ctx.header, tagLength: 128 },
        ctx.metaKey,
        data.subarray(NONCE_LEN),
      );
    } catch {
      throw new IntegrityError('Wrong key, or the transfer was corrupted or tampered with');
    }
    const meta = JSON.parse(textDecoder.decode(pt));
    return { name: String(meta.name || ''), type: String(meta.type || ''), lastModified: Number(meta.lastModified) || 0 };
  }

  g.QTCrypto = {
    HEADER_LEN, NONCE_LEN, TAG_LEN, OVERHEAD, KEY_LEN, FILE_ID_LEN,
    IntegrityError,
    randomBytes, b64uEncode, b64uDecode,
    chunkCountFor, plainChunkLength, encChunkLength, encTotalSize,
    createContext, encryptChunk, decryptChunk, encryptMeta, decryptMeta,
  };
})(globalThis);
