import { DatabaseSync } from 'node:sqlite';

export function openDb(file) {
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS transfers (
      id             TEXT PRIMARY KEY,
      token_hash     TEXT,              -- sha256(upload token); NULL once completed
      file_id        TEXT NOT NULL,     -- client-generated, base64url (HKDF salt / AAD)
      size           INTEGER NOT NULL,  -- plaintext size in bytes
      chunk_size     INTEGER NOT NULL,
      chunk_count    INTEGER NOT NULL,
      enc_size       INTEGER NOT NULL,  -- bytes stored on disk
      meta           BLOB NOT NULL,     -- encrypted metadata (name, type)
      expiry_seconds INTEGER NOT NULL,
      created_at     INTEGER NOT NULL,
      updated_at     INTEGER NOT NULL,
      completed_at   INTEGER,
      expires_at     INTEGER            -- set at completion
    );
    CREATE INDEX IF NOT EXISTS transfers_expires ON transfers (expires_at);
    CREATE INDEX IF NOT EXISTS transfers_updated ON transfers (updated_at) WHERE completed_at IS NULL;

    CREATE TABLE IF NOT EXISTS chunks (
      transfer_id TEXT NOT NULL REFERENCES transfers (id) ON DELETE CASCADE,
      idx         INTEGER NOT NULL,
      PRIMARY KEY (transfer_id, idx)
    ) WITHOUT ROWID;
  `);

  const q = {
    insert: db.prepare(`INSERT INTO transfers
      (id, token_hash, file_id, size, chunk_size, chunk_count, enc_size, meta, expiry_seconds, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
    get: db.prepare('SELECT * FROM transfers WHERE id = ?'),
    exists: db.prepare('SELECT 1 AS x FROM transfers WHERE id = ?'),
    usedBytes: db.prepare('SELECT COALESCE(SUM(enc_size), 0) AS used FROM transfers'),
    received: db.prepare('SELECT idx FROM chunks WHERE transfer_id = ? ORDER BY idx'),
    receivedCount: db.prepare('SELECT COUNT(*) AS n FROM chunks WHERE transfer_id = ?'),
    hasChunk: db.prepare('SELECT 1 AS x FROM chunks WHERE transfer_id = ? AND idx = ?'),
    addChunk: db.prepare('INSERT OR IGNORE INTO chunks (transfer_id, idx) VALUES (?, ?)'),
    touch: db.prepare('UPDATE transfers SET updated_at = ? WHERE id = ?'),
    complete: db.prepare(`UPDATE transfers SET token_hash = NULL, completed_at = ?, expires_at = ?, updated_at = ?
      WHERE id = ? AND completed_at IS NULL`),
    clearChunks: db.prepare('DELETE FROM chunks WHERE transfer_id = ?'),
    remove: db.prepare('DELETE FROM transfers WHERE id = ?'),
    expired: db.prepare(`SELECT id FROM transfers
      WHERE (completed_at IS NOT NULL AND expires_at <= ?) OR (completed_at IS NULL AND updated_at <= ?)`),
  };

  return { db, q, close: () => db.close() };
}
