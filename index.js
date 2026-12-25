// Relay entry: VLESS-over-WebSocket in, TLS + HTTP CONNECT to an upstream
// HTTPS proxy out. Written for this deployment; config comes from CONFIG_URL
// (remote JSON, refreshed every 5 minutes) or CONFIG_JSON (inline, for tests).
// Logs carry line id and target host:port only, never uuids or upstream hosts.
const http = require('http');
const https = require('https');
const tls = require('tls');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
let lines = {}; // path -> { id, uuid, ur_host, ur_port }

function loadConfigObject(cfg) {
  const next = {};
  for (const [id, line] of Object.entries(cfg.lines || {})) {
    if (line && line.uuid && line.path && line.ur_host) {
      next[line.path] = { id, uuid: String(line.uuid).toLowerCase(), ur_host: line.ur_host, ur_port: line.ur_port || 443 };
    }
  }
  lines = next;
  console.log(`config loaded: ${Object.keys(lines).length} line(s)`);
}

async function refreshConfig() {
  if (process.env.CONFIG_JSON) {
    try { loadConfigObject(JSON.parse(process.env.CONFIG_JSON)); } catch (e) { console.log('CONFIG_JSON parse failed'); }
    return;
  }
  const url = process.env.CONFIG_URL;
  if (!url) { console.log('CONFIG_URL not set'); return; }
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) { console.log(`config fetch HTTP ${res.status}`); return; }
    loadConfigObject(await res.json());
  } catch (e) {
    console.log('config fetch failed');
  }
}

function uuidToBytes(uuid) {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex');
}

// Parse a VLESS request header. Returns { version, uuid, command, host, port, rest } or null if incomplete/invalid.
function parseVless(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const uuid = buf.subarray(1, 17);
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 4) return null;
  const command = buf[off]; off += 1;
  const port = buf.readUInt16BE(off); off += 2;
  const addrType = buf[off]; off += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.subarray(off, off + 4)].join('.'); off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off]; off += 1;
    if (buf.length < off + len) return null;
    host = buf.subarray(off, off + len).toString('utf8'); off += len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else {
    return { invalid: true };
  }
  return { version, uuid, command, host, port, rest: buf.subarray(off) };
}

function dialUpstream(line, host, port) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: line.ur_host, port: line.ur_port, servername: line.ur_host, timeout: 20000 });
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) {
        if (buf.length > 16384) { cleanup(); sock.destroy(); reject(new Error('connect response too large')); }
        return;
      }
      cleanup();
      const head = buf.subarray(0, idx).toString('latin1');
      const status = parseInt((head.split(' ')[1] || '0'), 10);
      if (status !== 200) { sock.destroy(); reject(new Error(`upstream CONNECT HTTP ${status}`)); return; }
      resolve({ sock, leftover: buf.subarray(idx + 4) });
    };
    const onError = (e) => { cleanup(); reject(e); };
    const onTimeout = () => { cleanup(); sock.destroy(); reject(new Error('upstream timeout')); };
    function cleanup() {
      sock.removeListener('data', onData);
      sock.removeListener('error', onError);
      sock.removeListener('timeout', onTimeout);
      sock.setTimeout(0);
    }
    sock.on('data', onData);
    sock.on('error', onError);
    sock.on('timeout', onTimeout);
    sock.on('secureConnect', () => {
      const authority = host.includes(':') && !host.startsWith('[') ? `[${host}]:${port}` : `${host}:${port}`;
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    });
  });
}

const crypto = require('crypto');

function subToken(line) {
  return crypto.createHash('sha256').update(line.uuid).digest('hex').slice(0, 32);
}

function serveSubscription(req, res, url) {
  const token = url.pathname.split('/')[2] || '';
  const entry = Object.entries(lines).find(([, line]) => subToken(line) === token);
  if (!entry) { res.writeHead(404); res.end('not found'); return; }
  const [path, line] = entry;
  const host = req.headers.host || 'localhost';
  const name = 'US家宽';
  if (url.searchParams.get('format') === 'clash') {
    const yaml = [
      'proxies:',
      `  - name: "${name}"`,
      '    type: vless',
      `    server: ${host}`,
      '    port: 443',
      `    uuid: ${line.uuid}`,
      '    network: ws',
      '    tls: true',
      `    servername: ${host}`,
      '    ws-opts:',
      `      path: ${path}`,
      '      headers:',
      `        Host: ${host}`,
      'proxy-groups:',
      '  - name: "家宽"',
      '    type: select',
      '    proxies:',
      `      - "${name}"`,
      'rules:',
      '  - MATCH,家宽',
      '',
    ].join('\n');
    res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' });
    res.end(yaml);
    return;
  }
  const link = `vless://${line.uuid}@${host}:443?encryption=none&security=tls&type=ws&host=${host}&path=${encodeURIComponent(path)}#${encodeURIComponent(name)}`;
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(Buffer.from(link + '\n').toString('base64') + '\n');
}

let healthCache = { at: 0, upstream_ok: null };
async function probeUpstream() {
  const entry = Object.values(lines)[0];
  if (!entry) return false;
  try {
    const { sock, leftover } = await dialUpstream(entry, 'ip-api.com', 80);
    const ok = await new Promise((resolve) => {
      let buf = leftover;
      const timer = setTimeout(() => resolve(false), 15000);
      const check = () => {
        if (buf.toString('latin1').includes('200')) { clearTimeout(timer); resolve(true); }
      };
      sock.on('data', (d) => { buf = Buffer.concat([buf, d]); check(); });
      sock.on('error', () => { clearTimeout(timer); resolve(false); });
      sock.write('GET /json/?fields=status HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n');
      check();
    });
    sock.destroy();
    return ok;
  } catch { return false; }
}

async function serveHealth(res) {
  const now = Date.now();
  if (now - healthCache.at > 10 * 60 * 1000) {
    healthCache = { at: now, upstream_ok: await probeUpstream() };
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, lines: Object.keys(lines).length, upstream_ok: healthCache.upstream_ok, checked_at: new Date(healthCache.at).toISOString() }));
}

function adminToken(line) {
  return crypto.createHash('sha256').update('admin:' + line.uuid).digest('hex').slice(0, 32);
}

function serveAdmin(req, res, url) {
  const token = url.pathname.split('/')[2] || '';
  const entry = Object.values(lines).find((line) => adminToken(line) === token);
  if (!entry || req.method !== 'POST') { res.writeHead(404); res.end('not found'); return; }
  let body = '';
  req.on('data', (d) => { body += d; if (body.length > 4096) req.destroy(); });
  req.on('end', () => {
    try {
      const cfg = JSON.parse(body);
      if (!cfg.ur_host) throw new Error('ur_host required');
      entry.ur_host = String(cfg.ur_host);
      entry.ur_port = parseInt(cfg.ur_port, 10) || 443;
      healthCache = { at: 0, upstream_ok: null };
      console.log(`line ${entry.id} upstream updated`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } catch {
      res.writeHead(400); res.end('bad request');
    }
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname.startsWith('/sub/')) { serveSubscription(req, res, url); return; }
  if (url.pathname === '/healthz') { serveHealth(res); return; }
  if (url.pathname.startsWith('/admin/')) { serveAdmin(req, res, url); return; }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><title>notes</title><p>ok</p>');
});

const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const path = (req.url || '').split('?')[0];
  const line = lines[path];
  if (!line) { socket.destroy(); return; }
  wss.handleUpgrade(req, socket, head, (ws) => handleConnection(ws, line));
});

function handleConnection(ws, line) {
  let headerBuf = Buffer.alloc(0);
  let upstream = null;
  let closed = false;
  const pending = [];

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch {}
    if (upstream) upstream.destroy();
  };

  ws.on('message', async (data, isBinary) => {
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (upstream) { upstream.write(chunk); return; }
    if (pending.length || headerBuf.length === -1) { pending.push(chunk); return; }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    const parsed = parseVless(headerBuf);
    if (!parsed) {
      if (headerBuf.length > 4096) closeAll();
      return;
    }
    if (parsed.invalid || parsed.command !== 1 || !parsed.uuid.equals(uuidToBytes(line.uuid))) {
      closeAll();
      return;
    }
    headerBuf = Buffer.alloc(0);
    pending.push(parsed.rest);
    console.log(`line ${line.id} -> ${parsed.host}:${parsed.port}`);
    try {
      const { sock, leftover } = await dialUpstream(line, parsed.host, parsed.port);
      if (closed) { sock.destroy(); return; }
      upstream = sock;
      ws.send(Buffer.from([parsed.version, 0]));
      if (leftover.length) ws.send(leftover);
      for (const p of pending) if (p.length) upstream.write(p);
      pending.length = 0;
      upstream.on('data', (d) => { if (ws.readyState === ws.OPEN) ws.send(d); });
      upstream.on('close', closeAll);
      upstream.on('error', closeAll);
    } catch (e) {
      console.log(`line ${line.id} upstream failed: ${e.message}`);
      closeAll();
    }
  });

  ws.on('close', closeAll);
  ws.on('error', closeAll);
}

refreshConfig().then(() => {
  server.listen(PORT, () => console.log(`listening on ${PORT}`));
});
if (!process.env.CONFIG_JSON) setInterval(refreshConfig, 5 * 60 * 1000);
