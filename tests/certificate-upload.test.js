import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startFakeSupabase } from './helpers/fake-supabase.js';

const PORT = 3457;
const BASE = `http://127.0.0.1:${PORT}`;
const ROOT = fileURLToPath(new URL('..', import.meta.url));
let fake;
let server;

before(async () => {
  fake = await startFakeSupabase();
  server = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT, SUPABASE_URL: fake.url, SUPABASE_ANON_KEY: 'anon', SUPABASE_SERVICE_ROLE_KEY: 'service', PUBLIC_BASE_URL: 'https://shop.example' }
  });
  await new Promise((resolve, reject) => {
    server.stdout.on('data', (data) => String(data).includes('listening') && resolve());
    server.on('exit', () => reject(new Error('Server stopped before it was ready.')));
  });
});

after(() => {
  server.kill();
  fake.close();
});

const issuer = { issuer: 'Example <Lab>', issuerUrl: 'https://lab.example/check' };

async function save({ method = 'POST', path = '/products', name = 'C-1', fields = {}, file, type = 'image/png', ...extra }) {
  const form = new FormData();
  form.append('name', name);
  form.append('price', '0');
  form.append('description', JSON.stringify(fields));
  Object.entries(extra).forEach(([key, value]) => form.append(key, value));
  if (file) form.append('certificate', new Blob([file], { type }), 'scan.png');
  const res = await fetch(BASE + path, { method, headers: { authorization: 'Bearer token' }, body: form });
  return { status: res.status, body: await res.json() };
}

test('uploads, shows, replaces and removes a certificate file', async () => {
  const created = await save({ fields: { ...issuer, mass: '58 <g>' }, file: 'first scan' });
  assert.equal(created.status, 201);
  const path = `/products/${created.body.id}`;
  const firstFile = [...fake.state.files.keys()][0];

  const page = await fetch(`${BASE}/report/C-1`);
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.ok(html.includes(firstFile), 'the uploaded image is on the page');
  assert.ok(html.includes('https://lab.example/check'));
  assert.ok(html.includes('Total mass') && html.includes('58 &lt;g&gt;'), 'the details are on the page');
  assert.ok(html.includes('Example &lt;Lab&gt;') && !html.includes('Example <Lab>'));

  const kept = await save({ method: 'PUT', path, fields: { ...issuer, mass: '5g', certificatePath: 'products/other.png' } });
  assert.equal(kept.status, 200);
  assert.equal(JSON.parse(kept.body.description).certificatePath, firstFile);

  await save({ method: 'PUT', path, fields: issuer, file: 'second scan' });
  assert.equal(fake.state.files.size, 1);
  assert.ok(!fake.state.files.has(firstFile));

  await save({ method: 'PUT', path, fields: {}, removeCertificate: 'true' });
  assert.equal(fake.state.files.size, 0);
  const without = await fetch(`${BASE}/report/C-1`, { redirect: 'manual' });
  assert.equal(without.status, 302);
  assert.equal(without.headers.get('location'), '/?id=C-1');
});

test('deleting a product also deletes its certificate file', async () => {
  const created = await save({ name: 'C-2', fields: issuer, file: 'scan' });
  assert.equal(fake.state.files.size, 1);
  await fetch(`${BASE}/products/${created.body.id}`, { method: 'DELETE', headers: { authorization: 'Bearer token' } });
  assert.equal(fake.state.files.size, 0);
});

test('explains rejected uploads and stores nothing', async () => {
  const count = fake.state.products.length;
  const noIssuer = await save({ name: 'C-3', file: 'scan' });
  const wrongType = await save({ name: 'C-3', fields: issuer, file: 'scan', type: 'application/pdf' });
  const tooLarge = await save({ name: 'C-3', fields: issuer, file: Buffer.alloc(10 * 1024 * 1024 + 1) });
  [noIssuer, wrongType, tooLarge].forEach((res) => {
    assert.equal(res.status, 400);
    assert.ok(res.body.error);
  });
  assert.equal(fake.state.products.length, count);
  assert.equal(fake.state.files.size, 0);
});

test('returns 404 for an unknown certificate and requires sign-in to upload', async () => {
  assert.equal((await fetch(`${BASE}/report/none`)).status, 404);
  assert.equal((await fetch(`${BASE}/products`, { method: 'POST' })).status, 401);
});

test('an account cannot make itself admin through its own metadata', async () => {
  const headers = { authorization: 'Bearer self-made-admin' };
  assert.equal((await fetch(`${BASE}/products`, { headers })).status, 403);
  assert.equal((await fetch(`${BASE}/products/x`, { method: 'DELETE', headers })).status, 403);
});

test('serves the files the pages need and nothing else from the project', async () => {
  const status = async (path) => (await fetch(BASE + path)).status;
  for (const path of ['/bangle.png', '/bg_pattern.png', '/favicon.ico', '/assets/certificate.css']) {
    assert.equal(await status(path), 200, path);
  }
  const css = await fetch(`${BASE}/assets/certificate.css`);
  assert.match(css.headers.get('content-type'), /^text\/css/);
  for (const path of ['/.git/config', '/.env', '/server.js', '/supabase.sql', '/package.json', '/data/site-settings.json', '/node_modules/express/package.json']) {
    assert.equal(await status(path), 404, path);
  }
});
