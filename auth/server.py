import http.server, json, os, re, socketserver, uuid, urllib.parse

AUTH_DIR = os.path.join(os.path.dirname(__file__), '..', '.auth')
USERS_FILE = os.path.join(AUTH_DIR, 'users.json')
SESS_DIR = AUTH_DIR
os.makedirs(AUTH_DIR, exist_ok=True)

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == '/api/auth/signup':
            self._handle_json(lambda data: self._signup(data))
        elif parsed.path == '/api/auth/signin':
            self._handle_json(lambda data: self._signin(data))
        elif parsed.path == '/api/auth/signout':
            self._handle_json(lambda data: self._signout(data))
        else:
            self.send_error(404)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == '/api/health':
            self._json(200, {'ok': True})
        elif parsed.path == '/api/auth/session':
            self._session()
        elif parsed.path == '/api/auth/csrf':
            self._json(200, {'csrfToken': 'demo-csrf'})
        else:
            super().do_GET()

    def _json(self, code, obj):
        payload = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length) if length else b'{}'
        try:
            return json.loads(body.decode('utf-8'))
        except Exception:
            return {}

    def _handle_json(self, handler):
        data = self._read_json()
        handler(data)

    def _load_users(self):
        if not os.path.exists(USERS_FILE):
            return []
        with open(USERS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _save_users(self, users):
        with open(USERS_FILE, 'w', encoding='utf-8') as f:
            json.dump(users, f, indent=2)
    def _signin(self, data):
        def _signup(self, data):
            email = (data.get('email') or '').strip()
            password = data.get('password') or ''
            if not email or not password:
                return self._json(400, {'error': 'Email and password required'})
            if not re.match(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$', email):
                return self._json(400, {'error': 'Invalid email'})
        if len(password) < 6:
            return self._json(400, {'error': 'Password must be at least 6 characters'})
        users = self._load_users()
        if any(u.get('email') == email for u in users):
            return self._json(400, {'error': 'User already exists'})
        import base64
        users.append({'email': email, 'password': base64.b64encode(password.encode()).decode(), 'created': int(__import__('time').time())})
        self._save_users(users)
        self._json(200, {'ok': True})

    def _signin(self, data):
        import base64
        email = (data.get('email') or '').strip()
        password = data.get('password') or ''
        users = self._load_users()
        user = next((u for u in users if u.get('email') == email and base64.b64decode(u.get('password','')).decode() == password), None)
        if not user:
            return self._json(401, {'error': 'Invalid email or password'})
        token = str(uuid.uuid4())
        with open(os.path.join(SESS_DIR, token), 'w', encoding='utf-8') as f:
            json.dump({'email': user['email']}, f)
        cookie = f'skattpro_session={token}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', '17')
        self.end_headers()
        self.wfile.write(b'{"ok":true,"user":{}}')

    def _session(self):
        cookie = self.headers.get('Cookie', '')
        token = None
        for part in cookie.split(';'):
            part = part.strip()
            if part.startswith('skattpro_session='):
                token = part.split('=', 1)[1]
                break
        if token:
            path = os.path.join(SESS_DIR, token)
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                return self._json(200, {'user': {'email': data.get('email')}})
        self._json(200, {'user': None})

    def _signout(self, data):
        cookie = self.headers.get('Cookie', '')
        token = None
        for part in cookie.split(';'):
            part = part.strip()
            if part.startswith('skattpro_session='):
                token = part.split('=', 1)[1]
                break
        if token:
            path = os.path.join(SESS_DIR, token)
            if os.path.exists(path):
                os.remove(path)
        cookie = 'skattpro_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', '12')
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, format, *args):
        pass

if __name__ == '__main__':
    os.chdir(os.path.join(os.path.dirname(__file__), '..'))
    socketserver.TCPServer.allow_reuse_address = True
    server = socketserver.TCPServer(('127.0.0.1', 5180), Handler)
    print('landing auth server on http://127.0.0.1:5180')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
