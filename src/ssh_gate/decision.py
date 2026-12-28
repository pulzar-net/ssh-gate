"""The gate's calls to the decision service. docs/decision-api.md is the API.

The gate authenticates as itself: an OAuth 2.0 client-credentials token from
any OpenID Connect provider (DECISION_AUTH=oidc), or a static bearer token
(DECISION_AUTH=token). The decision service checks that the token is the
gate's before it believes anything the gate says, X-Real-IP included.

Blocking requests on a pool: every call is one small JSON request, and the
pool is what bounds how many a flood of connections can have waiting.
"""

import asyncio
import logging
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests
from websockets.asyncio.client import connect as ws_connect

from . import __version__
from . import frames

log = logging.getLogger('ssh_gate.decision')

USER_AGENT = f'ssh-gate/{__version__}'


class TokenSource:
    """The bearer token the gate sends: client credentials, cached until
    shortly before they expire, or a static token."""

    def __init__(self, settings):
        self.s = settings
        self._lock = threading.Lock()
        self._value = None
        self._expires = 0.0
        self._token_url = settings.oidc_token_url or None

    def _verify(self):
        return self.s.decision_ca_file or True

    def _discover(self):
        """The token endpoint, from the issuer's OpenID configuration."""
        response = requests.get(f'{self.s.oidc_issuer}/.well-known/openid-configuration',
                                headers={'User-Agent': USER_AGENT},
                                timeout=self.s.decision_timeout)
        response.raise_for_status()
        url = response.json().get('token_endpoint')
        if not isinstance(url, str) or not url.startswith(('https://', 'http://')):
            raise RuntimeError('The OIDC issuer names no token endpoint.')
        return url

    def token(self):
        if self.s.decision_auth == 'none':
            return None
        if self.s.decision_auth == 'token':
            return self.s.decision_token
        with self._lock:
            if self._value and time.monotonic() < self._expires:
                return self._value
            if self._token_url is None:
                self._token_url = self._discover()
            form = {'grant_type': 'client_credentials'}
            if self.s.oidc_scope:
                form['scope'] = self.s.oidc_scope
            if self.s.oidc_audience:
                form['audience'] = self.s.oidc_audience
            # client_secret_basic: what RFC 6749 says every server supports.
            response = requests.post(
                self._token_url, data=form,
                auth=(self.s.oidc_client_id, self.s.oidc_client_secret),
                headers={'User-Agent': USER_AGENT}, timeout=self.s.decision_timeout)
            response.raise_for_status()
            body = response.json()
            if not isinstance(body.get('access_token'), str):
                raise RuntimeError('The token endpoint returned no access_token.')
            self._value = body['access_token']
            lifetime = int(body.get('expires_in') or 60)
            self._expires = time.monotonic() + max(0, lifetime - min(30, lifetime // 2))
            return self._value


class DecisionClient:
    def __init__(self, settings):
        self.s = settings
        self.tokens = TokenSource(settings)
        self._pool = ThreadPoolExecutor(32, thread_name_prefix='decision')
        self._preauth = asyncio.Semaphore(settings.preauth_checks)
        self._ssl = None
        if settings.decision_url.startswith('https://'):
            self._ssl = ssl.create_default_context(cafile=settings.decision_ca_file or None)

    def headers(self, client_ip=None):
        # X-Real-IP is the SSH client's address, for the decision service's
        # records. It should trust it only from the gate's own identity.
        token = self.tokens.token()
        return {'User-Agent': USER_AGENT,
                **({'Authorization': f'Bearer {token}'} if token else {}),
                **({'X-Real-IP': client_ip} if client_ip else {})}

    def _call(self, method, path, body=None, client_ip=None):
        response = requests.request(
            method, f'{self.s.decision_url}{path}', json=body,
            headers=self.headers(client_ip), timeout=self.s.decision_timeout,
            verify=self.s.decision_ca_file or True)
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        return response.status_code, payload

    async def call(self, method, path, body=None, client_ip=None):
        return await asyncio.get_running_loop().run_in_executor(
            self._pool, self._call, method, path, body, client_ip)

    async def known_key(self, public_key, client_ip):
        """Before a client has signed in. Anything but a yes is a no, and
        past PREAUTH_CHECKS waiting it is a no without asking."""
        if self._preauth.locked():
            return False
        async with self._preauth:
            try:
                status, body = await self.call('POST', '/keys/check',
                                               {'publicKey': public_key}, client_ip)
            except Exception as e:              # noqa: BLE001 -- see the docstring
                log.warning('key check failed: %s', e)
                return False
        return status == 200 and body.get('known') is True

    def socket_url(self, connection_id, what):
        scheme = 'wss' if self.s.decision_url.startswith('https') else 'ws'
        rest = self.s.decision_url.split('://', 1)[1]
        return f'{scheme}://{rest}/connections/{connection_id}/{what}'

    async def open_channel(self, connection_id, client_ip, what='channel'):
        headers = await asyncio.get_running_loop().run_in_executor(
            self._pool, self.headers, client_ip)
        return await ws_connect(self.socket_url(connection_id, what), additional_headers=headers,
                                open_timeout=self.s.decision_timeout, ssl=self._ssl,
                                max_size=2 * frames.MAX_CONTROL)
