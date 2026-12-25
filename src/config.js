import path from 'node:path';

const SIZE_UNITS = { '': 1, b: 1, k: 1024, m: 1024 ** 2, g: 1024 ** 3, t: 1024 ** 4 };
const DURATION_UNITS = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };

/** Parses "8M", "8MiB", "10G", "1048576" into bytes (binary units). */
export function parseSize(value, name = 'size') {
  const m = /^\s*(\d+(?:\.\d+)?)\s*([bkmgt]?)(?:i?b)?\s*$/i.exec(String(value));
  if (!m) throw new Error(`Invalid ${name}: "${value}"`);
  const bytes = Math.floor(Number(m[1]) * SIZE_UNITS[m[2].toLowerCase()]);
  if (!Number.isSafeInteger(bytes)) throw new Error(`Invalid ${name}: "${value}"`);
  return bytes;
}

/** Parses "30s", "10m", "1h", "7d", "2w" into seconds. */
export function parseDuration(value, name = 'duration') {
  const m = /^\s*(\d+)\s*([smhdw])\s*$/i.exec(String(value));
  if (!m) throw new Error(`Invalid ${name}: "${value}" (use e.g. 30m, 1h, 7d)`);
  return Number(m[1]) * DURATION_UNITS[m[2].toLowerCase()];
}

function int(value, name, min, max) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error(`Invalid ${name}: "${value}" (expected ${min}-${max})`);
  return n;
}

function parseTrustProxy(value) {
  if (value === undefined || value === '' || value === 'false') return false;
  if (value === 'true') return true;
  if (/^\d+$/.test(value)) return Number(value);
  return value; // e.g. "loopback", "10.0.0.0/8"
}

export const MIN_CHUNK_SIZE = 64 * 1024;
export const MAX_CHUNK_SIZE = 64 * 1024 * 1024;

export function loadConfig(env = process.env) {
  const e = (k, d) => (env[k] === undefined || env[k] === '' ? d : env[k]);
  const dataDir = path.resolve(e('DATA_DIR', './data'));

  const chunkSize = parseSize(e('CHUNK_SIZE', '8M'), 'CHUNK_SIZE');
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new Error(`CHUNK_SIZE must be between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE} bytes`);
  }

  const expiryOptions = [...new Set(
    e('EXPIRY_OPTIONS', '1h,1d,3d,7d').split(',').map((s) => parseDuration(s.trim(), 'EXPIRY_OPTIONS')),
  )].sort((a, b) => a - b);
  if (!expiryOptions.length) throw new Error('EXPIRY_OPTIONS must not be empty');
  const defaultExpiry = parseDuration(e('DEFAULT_EXPIRY', '1d'), 'DEFAULT_EXPIRY');
  if (!expiryOptions.includes(defaultExpiry)) throw new Error('DEFAULT_EXPIRY must be one of EXPIRY_OPTIONS');

  return {
    port: int(e('PORT', '3000'), 'PORT', 0, 65535),
    host: e('HOST', '0.0.0.0'),
    dataDir,
    storageDir: path.resolve(e('STORAGE_DIR', path.join(dataDir, 'files'))),
    dbPath: path.resolve(e('DB_PATH', path.join(dataDir, 'quicktransfer.db'))),
    chunkSize,
    maxFileSize: parseSize(e('MAX_FILE_SIZE', '10G'), 'MAX_FILE_SIZE'),
    storageQuota: parseSize(e('STORAGE_QUOTA', '50G'), 'STORAGE_QUOTA'),
    minFreeDisk: parseSize(e('MIN_FREE_DISK', '1G'), 'MIN_FREE_DISK'),
    expiryOptions,
    defaultExpiry,
    incompleteTtl: parseDuration(e('INCOMPLETE_TTL', '24h'), 'INCOMPLETE_TTL'),
    cleanupInterval: parseDuration(e('CLEANUP_INTERVAL', '10m'), 'CLEANUP_INTERVAL'),
    uploadPassword: e('UPLOAD_PASSWORD', ''),
    uploadConcurrency: int(e('UPLOAD_CONCURRENCY', '4'), 'UPLOAD_CONCURRENCY', 1, 16),
    downloadConcurrency: int(e('DOWNLOAD_CONCURRENCY', '4'), 'DOWNLOAD_CONCURRENCY', 1, 16),
    memoryDownloadLimit: parseSize(e('MEMORY_DOWNLOAD_LIMIT', '256M'), 'MEMORY_DOWNLOAD_LIMIT'),
    trustProxy: parseTrustProxy(e('TRUST_PROXY', 'false')),
    rateLimitCreate: int(e('RATE_LIMIT_CREATE', '30'), 'RATE_LIMIT_CREATE', 1, 1e9),
    rateLimitRequests: int(e('RATE_LIMIT_REQUESTS', '3000'), 'RATE_LIMIT_REQUESTS', 1, 1e9),
    requestTimeout: parseDuration(e('REQUEST_TIMEOUT', '10m'), 'REQUEST_TIMEOUT'),
  };
}
