# QuickTransfer

A minimal, self-hosted file transfer site with end-to-end encryption. Files are encrypted in the
browser before upload and decrypted in the recipient's browser. The server stores only ciphertext
and never sees the key.

- Node.js + Express. The only runtime dependency is Express; SQLite comes from the built-in `node:sqlite`.
- Vanilla HTML/CSS/JS, using the Web Crypto API (AES-256-GCM, HKDF-SHA256).
- Files are uploaded in 8 MiB chunks, with concurrent requests, automatic retries and resume after a page reload or crash.
- Downloads are decrypted and written to disk as they stream, so files are never held in memory. Tested at 3+ GiB in Chromium, Firefox and WebKit.
- Expired and abandoned transfers are deleted automatically.

## Quick start (Docker Compose)

```sh
cp .env.example .env        # set UPLOAD_PASSWORD at least
docker compose up -d --build
```

The app listens on `127.0.0.1:3000`. Set `PORT` in `.env` to change the port, and `BIND_ADDRESS=0.0.0.0` to accept connections from other machines. Put it behind HTTPS (see below). Browsers only allow Web
Crypto and service workers in secure contexts: HTTPS, or `http://localhost`. Over plain HTTP on
a LAN IP the pages refuse to run.

Data lives in the `quicktransfer-data` volume: the SQLite metadata database plus one `.bin` file
of ciphertext per transfer. To store files on a specific disk, bind-mount a directory owned by
uid 1000 to `/data` (or point `STORAGE_DIR` at it).

Without Docker you need Node 22.13 or later (24 recommended):

```sh
npm ci --omit=dev
cp .env.example .env        # read from the working directory; real environment variables win
npm start
```

## Configuration

All settings are environment variables. See [`.env.example`](.env.example) for the full list
with comments. The important ones:

| Variable | Default | Meaning |
|---|---|---|
| `UPLOAD_PASSWORD` | *(empty)* | Required to create uploads. Leave empty only on private networks. |
| `MAX_FILE_SIZE` | `10G` | Largest single file. |
| `STORAGE_QUOTA` | `50G` | Total encrypted bytes across all transfers, reserved at upload start. |
| `EXPIRY_OPTIONS` / `DEFAULT_EXPIRY` | `1h,1d,3d,7d` / `1d` | Lifetimes the uploader can choose. Counted from upload completion. |
| `INCOMPLETE_TTL` | `24h` | Unfinished uploads are deleted after this long without activity. |
| `CHUNK_SIZE` | `8M` | Bytes per request. Must fit your proxy's request body limit. |
| `UPLOAD_CONCURRENCY` / `DOWNLOAD_CONCURRENCY` | `4` / `4` | Parallel chunk requests per client. |
| `TRUST_PROXY` | `false` | Set to `1` behind one reverse proxy so rate limits use the real client IP. |
| `STORAGE_DIR` / `DB_PATH` | under `DATA_DIR` | Storage locations. |

## Reverse proxy

Every request carries at most one chunk (8 MiB plus 28 bytes), so no special timeouts or huge
body limits are needed. Terminate TLS at the proxy, add HSTS there, and set `TRUST_PROXY=1`.

**Caddy**

```
files.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

**nginx**

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name files.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;
    add_header Strict-Transport-Security "max-age=31536000" always;

    client_max_body_size 16m;       # >= CHUNK_SIZE + 1 KiB
    proxy_request_buffering off;    # stream chunks straight to the app
    proxy_buffering off;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

**Cloudflare Tunnel**

Point the tunnel's public hostname at `http://quicktransfer:3000` (cloudflared in the same compose
network) or `http://localhost:3000`, and set `TRUST_PROXY=1`. The free plan's 100 MB request
limit is far above the chunk size. Cloudflare does not cache `/api/*` responses, and all of them
are sent with `Cache-Control: no-store`.

## How it works

1. **Upload.** The browser generates a random 256-bit key and a 128-bit file ID. It encrypts the
   metadata (name, MIME type, mtime), then asks the server for a transfer. The server returns a
   random 128-bit transfer ID and a 256-bit upload token; only a SHA-256 hash of the token is stored.
2. **Chunks.** Each chunk is read from disk with `File.slice`, encrypted, and `PUT` with its SHA-256
   checksum. The server streams the body to its offset in the transfer file. It validates the
   index, the exact length and the checksum, and a chunk counts as received only after an `fsync`.
   Corrupted or interrupted chunks are rejected and retried.
3. **Resume.** The transfer ID, token and key are kept in `localStorage` until the upload completes.
   Selecting the same file again (same name, size and mtime) fetches the list of received chunks
   and uploads only the missing ones.
4. **Complete.** The server checks that every chunk arrived, starts the expiry clock and discards
   the upload token, so the transfer can no longer be modified.
5. **Link.** `https://host/d/<id>#<key>`. The fragment (`#...`) is never sent to the server.
6. **Download.** The page fetches the metadata, verifies it and shows the name, size and expiry.
   Chunks are fetched a few at a time, verified, decrypted, and written to disk in order.

### Encryption format (v1)

See [`public/js/qtcrypto.js`](public/js/qtcrypto.js). The same file is used by the pages, the
service worker and the tests.

```
header   = "QTF1" | fileId(16) | size u64 | chunkSize u32 | chunkCount u32
keys     = HKDF-SHA256(key, salt=fileId, info="quicktransfer/v1/content" | ".../metadata")
chunk i  = nonce | AES-256-GCM(contentKey, nonce, plaintext, AAD = header | u32 i | u8 isLast)
nonce    = u32 i | 64 random bits
metadata = nonce(96 random bits) | AES-256-GCM(metaKey, nonce, JSON padded to 256 B, AAD = header)
```

- **No nonce reuse.** Nonces are distinct across chunks by construction (the index prefix). If a
  chunk is re-encrypted on resume, the 64 random bits keep its nonce unique; reusing a GCM nonce
  with different plaintext would break the encryption.
- **Tamper detection.** The AAD binds every chunk to its position, to the last-chunk flag and to
  the header, and the header is also authenticated by the metadata. Reordering, swapping,
  dropping, truncating or resizing chunks, or mixing in chunks from another transfer, therefore
  fails authentication.
- **Separate keys.** Content and metadata use independent derived keys.

## Browser compatibility

The download page offers the save methods available in the browser and preselects the first:

| Method | Browsers | How |
|---|---|---|
| Save directly to disk | Chromium desktop (Chrome, Edge, Opera, Brave) | File System Access API. You pick a file and chunks are written as they are decrypted. On failure the partial file is discarded. |
| Streaming download | Firefox, Safari, Chromium (incl. Android) | A service worker (scope `/_dl/`) builds a streamed response that the browser saves through its normal download manager. If decryption fails mid-way, the browser marks the download as failed. |
| In-memory download | All | Assembles a Blob. Only offered for files up to `MEMORY_DOWNLOAD_LIMIT` (256 MiB). |

Verified with `test/browser/e2e.js` (Playwright 1.66, headless, Windows 11, server on localhost).
Each browser uploaded a 3.1 GiB file through the UI and downloaded it with every method it offers.
Every result matched the source by SHA-256:

| Engine | Upload 3.1 GiB | Streaming download 3.1 GiB | Save to disk 3.1 GiB | Resume after reload | In-memory (20 MiB) |
|---|---|---|---|---|---|
| Chromium 161 | pass (159 s) | pass (30 s) | pass (30 s)\* | pass | pass |
| Firefox 162 | pass (31 s) | pass (35 s) | not available | pass | pass |
| WebKit 27.2 | pass (44 s) | pass (35 s) | not available | pass | pass |

\* The native save dialog can't be automated, so the test points `showSaveFilePicker` at the
origin-private file system. This exercises the same `createWritable()` streaming path.

Chromium's uploads were about 5x slower than Firefox's on localhost (around 20 MiB/s). Uploads still
complete, but the limit appears to be Chromium's XHR upload path rather than the server.

Known limitations:

- **WebKit is not Safari.** WebKit was tested using Playwright's Windows build, not Apple Safari.
  Safari 16+ on macOS should behave the same, but this is unverified. iOS/iPadOS Safari is untested,
  and its handling of service worker downloads may differ.
- **No streaming in some modes.** Firefox private windows, and some hardened browser configurations,
  disable service workers. Such browsers only get the in-memory method, and files over 256 MiB
  cannot be downloaded there.
- **Keep the page open.** For streaming downloads the page must stay open; it keeps the service
  worker alive. Closing it stops the download.
- **Upload memory.** Uploads hold up to `UPLOAD_CONCURRENCY` × 2 chunks in memory (about 64 MiB
  with defaults).
- **Resume needs the same browser.** Resume works only in the browser profile that started the
  upload, within `INCOMPLETE_TTL`.

## Security assumptions

- **What the server cannot read or change:** file contents, the file name, the MIME type and the
  modification time. Any modification is detected on download.
- **What the server can see:** the exact file size, upload and download times, client IPs, and how
  often a transfer is downloaded. The application does not log requests; your reverse proxy may.
- **You must trust the served JavaScript.** As with every browser-based E2E system, whoever controls
  the server or the TLS endpoint can serve modified scripts that leak keys. The encryption protects
  against storage compromise, backups, a curious hosting provider and network observers, not
  against an actively malicious operator. The pages load no third-party resources, and a strict
  Content-Security-Policy blocks inline and external scripts.
- **The link is the secret.** Anyone who has the full link can download and decrypt the file. Share
  it over a channel you trust. It ends up in browser history, and messaging apps may store it.
- **The key is stored briefly in the uploader's browser.** During an unfinished upload the key
  sits in `localStorage` so the upload can be resumed. It is removed on completion or cancel, and
  stale entries are pruned after `INCOMPLETE_TTL`.
- **Partial output may be written first.** Streaming decryption writes each chunk only after it has
  been verified, so a corrupted transfer can leave a partial file. The download is then reported
  as failed: the save-to-disk method discards the partial file and browsers mark failed downloads.
- **Abuse controls:** the optional upload password, per-IP rate limits (in memory, per process),
  the storage quota, the free-disk check and strict request validation. Transfer IDs (128 bits)
  and upload tokens (256 bits) are random and cannot be guessed. Only the token holder can add
  chunks, and only until completion.
- **Always use HTTPS in production.**

## Development and tests

```sh
npm install
npm test                       # crypto + server tests (format, tampering, validation, resume, quota, expiry...)
npm run test:large -- 3.2G     # multi-GB end-to-end: upload with injected faults + client restart, download, SHA-256 compare
npm i --no-save playwright && npx playwright install chromium firefox webkit
npm run test:browser -- 3.1G   # real UI in Chromium, Firefox and WebKit (needs ~3x size of free disk)
```

`npm run test:large -- 3.2G` produced these results (Windows 11, NVMe): 410 chunks, with 21 interrupted
requests, 13 corrupted chunks and a client restart injected. Upload ran at about 98 MiB/s and
download plus decrypt at about 186 MiB/s. Peak RSS was 325 MiB for server and client together in
one process. The SHA-256 matched.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/config` | | Client settings |
| POST | `/api/transfers` | password, if set | Create: `{size, chunkSize, fileId, meta, expiry}` → `{id, uploadToken}` |
| GET | `/api/transfers/:id/upload` | token | Received chunk list, for resume |
| PUT | `/api/transfers/:id/chunks/:i` | token | Upload chunk; header `X-Chunk-SHA256` |
| POST | `/api/transfers/:id/complete` | token | Finalize |
| DELETE | `/api/transfers/:id` | token | Cancel an unfinished upload |
| GET | `/api/transfers/:id` | | Public metadata (completed, unexpired only) |
| GET | `/api/transfers/:id/chunks/:i` | | Encrypted chunk |

The token is sent as `Authorization: Bearer <token>`.
