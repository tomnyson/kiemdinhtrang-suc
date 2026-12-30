import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Vercel serves static files from public/ only. A file kept anywhere else works
// locally but returns 404 in production, so check the folder, not the server.
const ROOT = new URL('../', import.meta.url);
const PAGES = ['views/index.ejs', 'views/certificate.ejs', 'views/partials/footer.ejs', 'admin.html'];
const LOCAL_FILE = /["'(]\/?((?:[\w-]+\/)*[\w-]+\.(?:css|js|png|jpe?g|webp|svg|ico))["')]/g;

const filesUsedBy = (page) => [...fs.readFileSync(new URL(page, ROOT), 'utf8').matchAll(LOCAL_FILE)].map((match) => match[1]);

test('every static file the pages use is in public/', () => {
  const used = [...new Set([...PAGES.flatMap(filesUsedBy), 'favicon.ico'])];
  assert.ok(used.includes('assets/certificate.css') && used.includes('bangle.png'), 'the page scan found no files');
  const missing = used.filter((file) => !fs.existsSync(new URL(`public/${file}`, ROOT)));
  assert.deepEqual(missing, []);
});
