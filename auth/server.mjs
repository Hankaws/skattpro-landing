import http from 'http';
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const DATA_DIR = join(ROOT, '.auth');
const DATA_FILE = join(DATA_DIR, 'users.json');
const SESSIONS_FILE = join(DATA_DIR, 'sessions.json');

if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

const load = (p, fallback) => existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : fallback;
const saveJSON = (p, v) => writeFileSync(p, JSON.stringify(v, null, 2), 'utf8');

const users = load(DATA_FILE, []);
let sessions = load(SESSIONS_FILE, {});

const MIME = {
  '.html': 'text/html',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;

  if (pathname === '/api/auth/signup' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        const { email, password } = JSON.parse(body || '{}');
        if (!email || !password) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Email and password required' }));
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Invalid email' }));
        }
        if (password.length < 6) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Password must be at least 6 characters' }));
        }
        if (users.find((u) => u.email === email)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'User already exists' }));
        }
        users.push({ email, password: Buffer.from(password).toString('base64'), created: Date.now() });
        saveJSON(DATA_FILE, users);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid request' }));
      }
    });
    return;
  }

  if (pathname === '/api/auth/signin' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        const { email, password } = JSON.parse(body || '{}');
        const user = users.find((u) => u.email === email && Buffer.from(u.password, 'base64').toString() === password);
        if (!user) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Invalid email or password' }));
        }
        const sessionUser = { email: user.email };
        sessions[user.email] = { email: user.email, created: Date.now() };
        saveJSON(SESSIONS_FILE, sessions);
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Set-Cookie': 'skattpro_session=' + encodeURIComponent(user.email) + '; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax',
        });
        res.end(JSON.stringify({ ok: true, user: sessionUser }));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid request' }));
      }
    });
    return;
  }

  if (pathname === '/api/auth/session') {
    const cookie = req.headers.cookie || '';
    const match = cookie.match(/skattpro_session=([^;]+)/);
    const email = match ? decodeURIComponent(match[1]) : null;
    const session = (email && sessions[email]) ? { user: { email } } : { user: null };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(session));
    return;
  }

  if (pathname === '/api/auth/signout' && req.method === 'POST') {
    const cookie = req.headers.cookie || '';
    const match = cookie.match(/skattpro_session=([^;]+)/);
    const email = match ? decodeURIComponent(match[1]) : null;
    if (email && sessions[email]) delete sessions[email];
    saveJSON(SESSIONS_FILE, sessions);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Set-Cookie': 'skattpro_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax',
    });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  if (pathname === '/api/auth/csrf') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ csrfToken: 'demo-csrf' }));
    return;
  }

  if (pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  const filePath = pathname === '/' ? join(ROOT, 'index.html') : join(ROOT, pathname);
  if (!existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found');
  }
  const ext = (pathname.match(/\.[^.]+$/)?.[0] || '').toLowerCase();
  const type = MIME[ext] || 'application/octet-stream';
  res.writeHead(200, { 'Content-Type': type });
  res.end(readFileSync(filePath));
});

process.stdin?.resume();
const PORT = process.env.PORT || 5180;
server.listen(PORT, '127.0.0.1', () => {
  console.log('Landing auth server running at http://127.0.0.1:' + PORT);
});
