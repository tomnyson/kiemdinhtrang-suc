import http from 'node:http';

const readBody = async (req) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
};

/** In-memory stand-in for the parts of Supabase the server uses. */
export async function startFakeSupabase() {
  const state = { products: [], files: new Map() };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://fake');
    const body = await readBody(req);
    const send = (status, data) => {
      res.writeHead(status, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      res.end(JSON.stringify(data));
    };
    const [, api, , ...rest] = url.pathname.split('/').map(decodeURIComponent);

    if (api === 'auth') {
      // "self-made-admin" is a normal account that edited its own user_metadata.
      return req.headers.authorization === 'Bearer self-made-admin'
        ? send(200, { id: 'user-1', email: 'user@example.com', app_metadata: {}, user_metadata: { role: 'admin', roles: ['admin'] } })
        : send(200, { id: 'admin-1', email: 'admin@example.com', app_metadata: { role: 'admin' } });
    }

    if (api === 'storage') {
      if (req.method === 'DELETE') {
        JSON.parse(body).prefixes.forEach((name) => state.files.delete(name));
        return send(200, []);
      }
      if (rest[1] === 'sign') {
        const name = rest.slice(3).join('/');
        if (req.method === 'POST') {
          return send(200, { signedURL: `/object/sign/${rest[2]}/${name}?token=t` });
        }
        const file = state.files.get(name);
        if (!file) return send(404, { message: 'not found' });
        res.writeHead(200, { 'content-type': 'image/png' });
        return res.end(file);
      }
      const start = body.indexOf('\r\n\r\n', body.lastIndexOf('filename')) + 4;
      const isForm = String(req.headers['content-type']).startsWith('multipart/');
      const file = isForm ? body.subarray(start, body.lastIndexOf('\r\n--')) : body;
      state.files.set(rest.slice(2).join('/'), file);
      return send(200, { Key: 'ok' });
    }

    if (rest[0] !== 'products') return send(200, []);
    const filters = ['id', 'name'].filter((key) => url.searchParams.has(key));
    const matches = (row) => filters.every((key) => `eq.${row[key]}` === url.searchParams.get(key));
    const found = state.products.filter(matches);
    const reply = (rows) => {
      const single = String(req.headers.accept).includes('pgrst.object');
      if (!single) return send(200, rows);
      return rows.length === 1 ? send(200, rows[0]) : send(406, { message: 'no rows', code: 'PGRST116' });
    };

    if (req.method === 'POST') {
      const row = { id: `id-${state.products.length + 1}`, ...JSON.parse(body) };
      state.products = [row, ...state.products];
      return reply([row]);
    }
    if (req.method === 'PATCH') {
      const changes = JSON.parse(body);
      state.products = state.products.map((row) => (matches(row) ? { ...row, ...changes } : row));
      return reply(state.products.filter(matches));
    }
    if (req.method === 'DELETE') {
      state.products = state.products.filter((row) => !matches(row));
      return send(200, []);
    }
    return reply(found);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { state, url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}
