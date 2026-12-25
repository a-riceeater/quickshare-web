/*
 * Browser end-to-end test: drives the real UI in Chromium, Firefox and WebKit with Playwright.
 *
 *   npm i --no-save playwright && npx playwright install chromium firefox webkit
 *   node test/browser/e2e.js [size] [browsers]      e.g.  node test/browser/e2e.js 3.1G chromium,firefox,webkit
 *
 * For each browser:
 *   1. Interrupted upload: start uploading a 300 MiB file, reload the page mid-way, re-select the
 *      file and check the upload resumes (not restarts) and the result decrypts correctly.
 *   2. Large upload of `size` bytes through the UI.
 *   3. Large download through every save method the browser offers for that size:
 *      service worker stream (all), File System Access (Chromium; the picker is pointed at the
 *      origin-private file system because a native dialog cannot be automated), and the in-memory
 *      fallback for a small file. Every result is compared by SHA-256 with the source.
 * Set PLAYWRIGHT_DIR to a directory containing node_modules/playwright if it is not installed here.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createCipheriv, createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { parseSize } from '../../src/config.js';
import { startServer } from '../helpers.js';

const require = createRequire(import.meta.url);
let pw;
try {
  const mod = await import(pathToFileURL(require.resolve('playwright', { paths: [process.env.PLAYWRIGHT_DIR || process.cwd()] })).href);
  pw = mod.default || mod;
} catch {
  console.error('Playwright not found. Run: npm i --no-save playwright && npx playwright install');
  process.exit(2);
}

const SIZE = parseSize(process.argv[2] || '3.1G');
const BROWSERS = (process.argv[3] || 'chromium,firefox,webkit').split(',');
const CHUNK = 8 * 1024 * 1024;
const LONG = 30 * 60 * 1000;
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qt-e2e-'));

/** Writes a deterministic test file and returns its SHA-256 and per-8MiB SHA-256 list. */
async function makeFile(name, size) {
  const file = path.join(workDir, name);
  const out = fs.createWriteStream(file);
  const whole = createHash('sha256');
  const pieces = [];
  const zeros = Buffer.alloc(CHUNK);
  const cipher = createCipheriv('aes-256-ctr', Buffer.alloc(32, size % 251), Buffer.alloc(16));
  for (let off = 0; off < size; off += CHUNK) {
    const buf = cipher.update(zeros.subarray(0, Math.min(CHUNK, size - off)));
    whole.update(buf);
    pieces.push(createHash('sha256').update(buf).digest('hex'));
    if (!out.write(buf)) await new Promise((r) => out.once('drain', r));
  }
  await new Promise((r) => out.end(r));
  return { file, size, sha: whole.digest('hex'), pieces };
}

async function hashFile(file) {
  const h = createHash('sha256');
  for await (const buf of fs.createReadStream(file, { highWaterMark: 1 << 20 })) h.update(buf);
  return h.digest('hex');
}

const secs = (t) => `${((Date.now() - t) / 1000).toFixed(1)}s`;

async function upload(page, base, src, { interruptAt } = {}) {
  await page.goto(base);
  await page.setInputFiles('#file', src.file);
  await page.click('#upload');
  if (interruptAt) {
    await page.waitForFunction((f) => document.getElementById('progress').value > f, interruptAt, { timeout: LONG });
    await page.reload();
    await page.setInputFiles('#file', src.file);
    const msg = await page.textContent('#status');
    if (!/interrupted upload/.test(msg)) throw new Error(`resume not offered: "${msg}"`);
    await page.click('#upload');
    await page.waitForFunction(() => /Uploading/.test(document.getElementById('status').textContent));
    const resumedAt = await page.evaluate(() => document.getElementById('progress').value);
    if (!(resumedAt >= interruptAt)) throw new Error(`upload restarted instead of resuming (progress ${resumedAt})`);
  }
  await page.waitForFunction(() => {
    const s = document.getElementById('status');
    return !document.getElementById('result').hidden || s.className === 'error';
  }, null, { timeout: LONG, polling: 500 });
  if (await page.isHidden('#result')) throw new Error(`upload failed: ${await page.textContent('#status')}`);
  return page.inputValue('#link');
}

async function openDownload(page, link, method) {
  await page.goto('about:blank'); // same URL + fragment would not reload the page
  await page.goto(link);
  await page.waitForSelector('#info:not([hidden])');
  const methods = await page.$$eval('#method option', (os) => os.map((o) => o.value));
  if (!methods.includes(method)) return null;
  await page.selectOption('#method', method);
  return methods;
}

async function waitDone(page) {
  await page.waitForFunction(() => /Download (complete|failed)/.test(document.getElementById('status').textContent), null, { timeout: LONG, polling: 500 });
  const status = await page.textContent('#status');
  if (!/complete/.test(status)) throw new Error(status);
}

async function downloadVia(page, link, method, src) {
  if (!(await openDownload(page, link, method))) return 'not offered';
  const name = await page.textContent('#name');
  if (name !== path.basename(src.file)) throw new Error(`wrong file name "${name}"`);
  if (method === 'fsa') {
    await page.evaluate(() => {
      window.showSaveFilePicker = async () => (await navigator.storage.getDirectory()).getFileHandle('qt-e2e.bin', { create: true });
    });
    await page.click('#download');
    await waitDone(page);
    const r = await page.evaluate(async (chunk) => {
      const root = await navigator.storage.getDirectory();
      const file = await (await root.getFileHandle('qt-e2e.bin')).getFile();
      const hashes = [];
      for (let off = 0; off < file.size; off += chunk) {
        const d = await crypto.subtle.digest('SHA-256', await file.slice(off, off + chunk).arrayBuffer());
        hashes.push(Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join(''));
      }
      await root.removeEntry('qt-e2e.bin');
      return { size: file.size, hashes };
    }, CHUNK);
    if (r.size !== src.size || r.hashes.join() !== src.pieces.join()) throw new Error('File System Access output does not match');
    return 'ok';
  }
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 60_000 }), page.click('#download')]);
  if (dl.suggestedFilename() !== path.basename(src.file)) throw new Error(`suggested name "${dl.suggestedFilename()}"`);
  await waitDone(page);
  const failure = await dl.failure();
  if (failure) throw new Error(`browser download failed: ${failure}`);
  const file = path.join(workDir, `dl-${method}-${Date.now()}.bin`);
  await dl.saveAs(file);
  const size = fs.statSync(file).size;
  const sha = await hashFile(file);
  fs.rmSync(file);
  await dl.delete();
  if (size !== src.size || sha !== src.sha) throw new Error(`downloaded file does not match (size ${size})`);
  return 'ok';
}

const srv = await startServer({ CHUNK_SIZE: '8M', MAX_FILE_SIZE: '20G', STORAGE_QUOTA: '60G', RATE_LIMIT_REQUESTS: '100000', RATE_LIMIT_CREATE: '1000' });
const results = [];
let failed = false;
try {
  console.log(`server ${srv.base}, work dir ${workDir}`);
  const small = await makeFile('small €.bin', 20 * 1024 * 1024 + 123);
  const medium = await makeFile('medium.bin', 300 * 1024 * 1024 + 7);
  const large = await makeFile('large file.bin', SIZE);
  console.log(`test files ready (large: ${SIZE} bytes)`);

  for (const name of BROWSERS) {
    // A persistent profile: incognito-style contexts get a tiny origin-private storage quota,
    // which the File System Access test (picker redirected to OPFS) would exceed.
    const context = await pw[name].launchPersistentContext(path.join(workDir, `profile-${name}`), { acceptDownloads: true });
    const browser = { version: () => context.browser()?.version() || name, close: () => context.close() };
    const page = context.pages()[0] || await context.newPage();
    page.on('dialog', (d) => d.accept());
    page.on('pageerror', (e) => console.log(`  [${name} pageerror] ${e.message}`));
    const step = async (label, fn) => {
      const t = Date.now();
      try {
        const r = await fn();
        results.push([name, label, r || 'ok', secs(t)]);
      } catch (err) {
        failed = true;
        results.push([name, label, `FAIL: ${err.message.split('\n')[0]}`, secs(t)]);
      }
      console.log(`  ${results.at(-1).join(' | ')}`);
    };
    console.log(`${name} ${browser.version()}`);

    await step('resume after reload (300 MiB)', async () => {
      const link = await upload(page, srv.base, medium, { interruptAt: 0.3 });
      return downloadVia(page, link, 'sw', medium).then((r) => (r === 'ok' ? 'ok (resumed, sha256 match)' : r));
    });
    await step('in-memory download (20 MiB)', async () => downloadVia(page, await upload(page, srv.base, small), 'memory', small));
    let link;
    await step(`upload ${(SIZE / 2 ** 30).toFixed(2)} GiB`, async () => { link = await upload(page, srv.base, large); });
    if (link) {
      await step('large download: service worker stream', () => downloadVia(page, link, 'sw', large));
      await step('large download: File System Access', () => downloadVia(page, link, 'fsa', large));
    }
    await browser.close();
  }
} finally {
  await srv.stop();
  fs.rmSync(workDir, { recursive: true, force: true });
}
console.log('\nbrowser | step | result | time');
for (const r of results) console.log(r.join(' | '));
process.exit(failed ? 1 : 0);
