"""Bounded HTTPS-only fixture client with in-memory personal authentication.

No redirects, credential discovery, response/body logging or implicit POST retry.
Each client belongs to one worker; numeric request observations may be shared.
"""
import http.client
import json
import ssl
import time
from urllib.parse import urlsplit
from .contract import ContractError, canonical, require


class Client:
    def __init__(self, origin, ca_file, timeout, samples):
        parsed = urlsplit(origin)
        require(parsed.scheme == 'https' and parsed.hostname in ('localhost', '127.0.0.1') and
                not parsed.username and not parsed.password and parsed.path == '' and
                not parsed.query and not parsed.fragment, 'fixture_origin_invalid')
        self.origin = origin
        self.context = ssl.create_default_context(cafile=str(ca_file))
        self.connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=timeout,
                                                       context=self.context)
        self.samples = samples
        self.attempts = 0
        self.token = None
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, expected=(200,), observe=True):
        require(path.startswith('/api/') or path == '/healthz', 'request_path_invalid')
        headers = {'Content-Type': 'application/json'}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        elif self.cookie:
            headers['Cookie'] = self.cookie
            if method != 'GET':
                headers['Origin'] = self.origin
                headers['X-Fleet-CSRF'] = self.csrf
        if path in ('/api/auth/login', '/api/auth/setup'):
            headers['Origin'] = self.origin
        if observe:
            self.attempts += 1
        start = time.monotonic()
        ok = False
        status = None
        code = 'request_failed'
        try:
            self.connection.request(method, path, body=canonical(body) if body is not None else None,
                                    headers=headers)
            response = self.connection.getresponse()
            status = response.status
            raw = response.read(2097153)
            require(len(raw) <= 2097152, 'response_budget_exceeded')
            require(response.status in expected, 'unexpected_http_status')
            cookie = response.getheader('Set-Cookie')
            if path == '/api/auth/login' and cookie:
                self.cookie = cookie.split(';', 1)[0]
            result = json.loads(raw) if raw else None
            ok = True
            code = 'ok'
            return result
        except (OSError, http.client.HTTPException, json.JSONDecodeError):
            self.connection.close()
            raise ContractError('https_request_failed') from None
        finally:
            if observe:
                self.samples.append(dict(kind='http', duration_seconds=time.monotonic() - start,
                                         ok=ok, expected_error=False, code=code,
                                         operation=operation(method, path), http_status=status))

    def login(self, username, password):
        value = self.request('POST', '/api/auth/login', dict(username=username, password=password), observe=False)
        require(self.cookie is not None and isinstance(value.get('csrf_token'), str), 'personal_login_invalid')
        self.csrf = value['csrf_token']
        token = self.request('POST', '/api/auth/tokens', dict(current_password=password, label='fleet-load'),
                             expected=(201,), observe=False)['token']
        self.token = token['secret']
        self.token_id = token['id']
        # Do not send cookie and bearer simultaneously.
        self.cookie = None
        self.csrf = None

    def close(self):
        self.connection.close()
        self.token = self.cookie = self.csrf = None


def operation(method, path):
    if path.startswith('/api/jobs/') and path.endswith('/output-page') or '/output-page?' in path:
        return 'output_page'
    if path == '/api/jobs/command':
        return 'job_create'
    if path.startswith('/api/approvals/'):
        return 'job_approve'
    if path.startswith('/api/jobs/'):
        return 'job_detail' if method == 'GET' else 'job_cancel'
    return 'agents_read' if path == '/api/agents' else 'jobs_read'
