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
let urApiKey = null;
let proxyClientId = null;
const heal = { country: 'US', failRounds: 0, lastRedrawAt: null, exitCity: null, exitIsp: null, running: false };
const COUNTRY_ORDER = ['US', 'CA', 'GB', 'AU', 'DE', 'NL', 'JP', 'SG'];
const COUNTRY_NAMES = { US: 'United States', CA: 'Canada', GB: 'United Kingdom', AU: 'Australia', DE: 'Germany', NL: 'Netherlands', JP: 'Japan', SG: 'Singapore' };

function loadConfigObject(cfg) {
  const next = {};
  for (const [id, line] of Object.entries(cfg.lines || {})) {
    if (line && line.uuid && line.path && line.ur_host) {
      next[line.path] = { id, uuid: String(line.uuid).toLowerCase(), ur_host: line.ur_host, ur_port: line.ur_port || 443 };
    }
  }
  lines = next;
  urApiKey = cfg.ur_api_key || null;
  proxyClientId = cfg.proxy_client_id || proxyClientId;
  if (cfg.country && COUNTRY_NAMES[cfg.country]) heal.country = cfg.country;
  console.log(`config loaded: ${Object.keys(lines).length} line(s), self-heal ${urApiKey ? 'on' : 'off'}`);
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
  res.end(JSON.stringify({ ok: true, lines: Object.keys(lines).length, upstream_ok: healthCache.upstream_ok, checked_at: new Date(healthCache.at).toISOString(), self_heal: { enabled: !!urApiKey, country: heal.country, fail_rounds: heal.failRounds, last_redraw_at: heal.lastRedrawAt, exit_city: heal.exitCity, exit_isp: heal.exitIsp } }));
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

// ---- self-healing: probe exit, redraw pinned residential provider on death ----
const HOSTING_WORDS = ['amazon', 'aws', 'azure', 'microsoft', 'digitalocean', 'linode', 'vultr', 'ovh', 'hetzner', 'oracle', 'alibaba', 'tencent', 'cloudflare', 'akamai', 'fastly', 'hosting', 'datacenter', 'data center', 'colo', 'vps', 'google cloud', 'gcp', 'leaseweb', 'm247', 'datacamp', 'cdn77', 'psychz', 'quadranet', 'sharktech', 'frantech', 'buyvm', 'hostwinds', 'colocrossing', 'constant company', 'choopa', 'tzulo', 'cogent'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchViaUpstream(line, host, port, useTls, path) {
  const { sock, leftover } = await dialUpstream(line, host, port);
  return new Promise((resolve) => {
    let buf = leftover;
    let done = false;
    const finish = (v) => { if (!done) { done = true; try { sock.destroy(); } catch {} resolve(v); } };
    const timer = setTimeout(() => finish(null), 30000);
    const stream = useTls ? tls.connect({ socket: sock, servername: host }) : sock;
    stream.on('data', (d) => { buf = Buffer.concat([buf, d]); });
    stream.on('end', () => {
      clearTimeout(timer);
      const text = buf.toString('utf8');
      const status = parseInt((text.split(' ')[1] || '0'), 10);
      const body = text.split('\r\n\r\n').slice(1).join('\r\n\r\n');
      finish({ status, body });
    });
    stream.on('error', () => { clearTimeout(timer); finish(null); });
    const send = () => stream.write(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n`);
    if (useTls) stream.on('secureConnect', send); else send();
  });
}

async function exitInfo(line) {
  try {
    const r = await fetchViaUpstream(line, 'ip-api.com', 80, false,
      '/json/?fields=status,country,countryCode,regionName,city,isp,org,as,proxy,hosting,query');
    if (!r || r.status !== 200) return null;
    const d = JSON.parse(r.body);
    return d.status === 'success' ? d : null;
  } catch { return null; }
}

function judgeExit(d, country) {
  if (!d) return ['no exit'];
  const reasons = [];
  if (d.countryCode !== country) reasons.push(`country=${d.countryCode}`);
  if (d.proxy !== false) reasons.push('proxy');
  if (d.hosting !== false) reasons.push('hosting');
  const isp = (d.isp || '').toLowerCase();
  if (!isp.includes('google fiber')) {
    const hay = `${isp} ${(d.org || '').toLowerCase()} ${(d.as || '').toLowerCase()}`;
    for (const w of HOSTING_WORDS) if (hay.includes(w)) { reasons.push(`hosting-ish:${w}`); break; }
  }
  if (!d.city || !d.isp) reasons.push('missing city/isp');
  return reasons;
}

async function urApi(path, body) {
  const res = await fetch('https://api.bringyour.com' + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${urApiKey}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  let data = {};
  try { data = await res.json(); } catch {}
  return { status: res.status, data };
}

async function urApiGet(path) {
  const res = await fetch('https://api.bringyour.com' + path, {
    headers: { Authorization: `Bearer ${urApiKey}` },
    signal: AbortSignal.timeout(30000),
  });
  let data = {};
  try { data = await res.json(); } catch {}
  return { status: res.status, data };
}

function findKey(obj, names) {
  if (!obj || typeof obj !== 'object') return null;
  for (const n of names) if (obj[n]) return obj[n];
  for (const v of Object.values(obj)) { const r = findKey(v, names); if (r) return r; }
  return null;
}

async function redrawRound(line) {
  const country = heal.country;
  // Free plan allows 1 active proxy: delete the dead old one BEFORE creating
  // a new one, otherwise auth-client returns client_limit_exceeded forever.
  // The runtime-drawn proxy id is not in CONFIG_JSON, so after a restart the
  // config id alone cannot free the slot. List account proxies and delete all.
  const listed = await urApiGet('/network/proxies').catch(() => null);
  const rows = (listed && listed.data && (listed.data.clients || listed.data.proxies)) || [];
  const ids = new Set();
  if (proxyClientId) ids.add(proxyClientId);
  for (const row of rows) {
    const cid = row.client_id || (row.proxy_client || {}).client_id;
    if (cid) ids.add(cid);
  }
  proxyClientId = null;
  for (const oldId of ids) {
    await urApi('/network/remove-client', { client_id: oldId }).catch(() => {});
  }
  if (ids.size) console.log(`heal: removed ${ids.size} old prox${ids.size > 1 ? 'ies' : 'y'} before redraw`);
  const loc = await urApi('/network/find-provider-locations', { query: COUNTRY_NAMES[country] });
  if (loc.status !== 200) { console.log(`heal: locations HTTP ${loc.status}`); return false; }
  const target = (loc.data.locations || []).find((l) => l.location_type === 'country' &&
    (l.country_code === country || (l.name || '').toLowerCase().includes(COUNTRY_NAMES[country].toLowerCase())));
  if (!target) { console.log('heal: no country location'); return false; }
  const prov = await urApi('/network/find-providers2', { specs: [{ location_id: target.location_id }], count: 30 });
  if (prov.status !== 200) { console.log(`heal: providers HTTP ${prov.status}`); return false; }
  let providers = (prov.data.providers || []).sort((a, b) =>
    (b.estimated_bytes_per_second || 0) - (a.estimated_bytes_per_second || 0));
  const seenCities = new Set();
  providers = providers.filter((p) => {
    const city = ((p.location || {}).city || '').toLowerCase();
    if (city && seenCities.has(city)) return false;
    if (city) seenCities.add(city);
    return true;
  });
  let lastCreate = 0;
  // Fastest providers are mostly datacenter exits; rotate deeper each round.
  const offset = (heal.failRounds * 5) % Math.max(providers.length, 1);
  const candidates = providers.slice(offset, offset + 8);
  for (const p of candidates) {
    const wait = 13000 - (Date.now() - lastCreate);
    if (lastCreate && wait > 0) await sleep(wait);
    lastCreate = Date.now();
    const auth = await urApi('/network/auth-client', { proxy_config: { initial_device_state: { location: { connect_location_id: { client_id: p.client_id } } } } });
    if (auth.status !== 200) {
      console.log(`heal: auth-client HTTP ${auth.status}`);
      if ([401, 403, 429].includes(auth.status)) return false;
      continue;
    }
    if (auth.data && auth.data.error) {
      console.log(`heal: auth-client error ${auth.data.error.message || auth.data.error.code || 'unknown'}`);
      return false;
    }
    const httpsUrl = findKey(auth.data, ['https_proxy_url']);
    let newClientId = null;
    for (const cand of [auth.data.client_id, (auth.data.proxy_config_result || {}).client_id, findKey(auth.data, ['client_id'])]) {
      if (cand && cand !== p.client_id) { newClientId = cand; break; }
    }
    const removeNew = async () => { if (newClientId) await urApi('/network/remove-client', { client_id: newClientId }).catch(() => {}); };
    if (!httpsUrl) { await removeNew(); continue; }
    let u;
    try { u = new URL(httpsUrl); } catch { await removeNew(); continue; }
    const candidate = { ur_host: u.hostname, ur_port: parseInt(u.port, 10) || 443 };
    let info = null;
    for (const preWait of [5000, 20000, 20000]) {
      await sleep(preWait);
      info = await exitInfo(candidate);
      if (info) break;
    }
    if (!info || judgeExit(info, country).length) {
      console.log(`heal: candidate rejected ${info ? judgeExit(info, country).join(',') : 'no exit'}`);
      await removeNew(); continue;
    }
    await sleep(4000);
    const info2 = await exitInfo(candidate);
    if (!info2 || info2.query !== info.query) { await removeNew(); continue; }
    const g = await fetchViaUpstream(candidate, 'www.google.com', 443, true, '/generate_204').catch(() => null);
    const x = await fetchViaUpstream(candidate, 'x.com', 443, true, '/').catch(() => null);
    if (!g || g.status !== 204 || !x || x.status !== 200) { await removeNew(); continue; }
    const oldClientId = proxyClientId;
    line.ur_host = candidate.ur_host;
    line.ur_port = candidate.ur_port;
    proxyClientId = newClientId;
    heal.exitCity = info.city; heal.exitIsp = info.isp;
    heal.lastRedrawAt = new Date().toISOString();
    healthCache = { at: Date.now(), upstream_ok: true };
    if (oldClientId && oldClientId !== newClientId) {
      await urApi('/network/remove-client', { client_id: oldClientId }).catch(() => {});
    }
    console.log(`heal: rebound exit ${info.city} ${info.isp}`);
    return true;
  }
  return false;
}

async function healPatrol() {
  if (!urApiKey || heal.running) return;
  const line = Object.values(lines)[0];
  if (!line) return;
  heal.running = true;
  try {
    const info = await exitInfo(line);
    if (info && !judgeExit(info, heal.country).length) {
      heal.exitCity = info.city; heal.exitIsp = info.isp;
      heal.failRounds = 0;
      healthCache = { at: Date.now(), upstream_ok: true };
      return;
    }
    console.log('heal: exit unhealthy, confirming');
    await sleep(60000);
    const info2 = await exitInfo(line);
    if (info2 && !judgeExit(info2, heal.country).length) {
      heal.exitCity = info2.city; heal.exitIsp = info2.isp;
      heal.failRounds = 0;
      healthCache = { at: Date.now(), upstream_ok: true };
      return;
    }
    healthCache = { at: Date.now(), upstream_ok: false };
    const ok = await redrawRound(line);
    if (ok) { heal.failRounds = 0; return; }
    heal.failRounds += 1;
    console.log(`heal: redraw round failed (${heal.failRounds})`);
    if (heal.failRounds >= 3) {
      const idx = COUNTRY_ORDER.indexOf(heal.country);
      heal.country = COUNTRY_ORDER[(idx + 1) % COUNTRY_ORDER.length];
      heal.failRounds = 0;
      console.log(`heal: rotating country to ${heal.country}`);
    }
  } catch (e) {
    console.log(`heal: patrol error ${e.message}`);
  } finally {
    heal.running = false;
  }
}

refreshConfig().then(() => {
  server.listen(PORT, () => console.log(`listening on ${PORT}`));
  setTimeout(healPatrol, 30000);
  setInterval(healPatrol, 10 * 60 * 1000);
});
if (!process.env.CONFIG_JSON) setInterval(refreshConfig, 5 * 60 * 1000);
