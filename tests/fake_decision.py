"""A decision service for the tests, written from docs/decision-api.md alone:
the smallest thing that answers every call, on aiohttp.

It knows one key and two gateways. It checks the gate's bearer token (issued
by its own /token, so the gate's client-credentials flow runs for real),
checks the login proof with proof.verify_userauth, and stands in for a
gateway on the channel socket: `exec` prints what it would run, a shell
echoes a line, and a tunnel to plc-1:22 echoes in capitals.
"""

import base64
import secrets

from aiohttp import WSMsgType, web

from ssh_gate import frames
from ssh_gate.proof import ProofRefused, verify_userauth

CLIENT_ID, CLIENT_SECRET = 'ssh-gate', 'test-secret'
GATEWAYS = {'north': {'id': 'gw-north', 'name': 'North barn'},
            'lake': {'id': 'gw-lake', 'name': 'Lake house'},
            # Named by somebody who wants to write to other people's terminals.
            'evil': {'id': 'gw-evil', 'name': 'Evil\x1b[2J\x07 barn'}}
ESCAPED_ERROR = 'Gone\x1b[2J\x07 away\x1b]0;pwned\x07'


class Decision:
    def __init__(self, known_key):
        self.known_key = known_key
        self.tokens = set()
        self.connections = {}
        self.calls = []
        self.closed = []
        self.channels = []
        self.base = ''

    def app(self):
        app = web.Application()
        app.router.add_post('/token', self.token)
        app.router.add_post('/gate/keys/check', self.keys_check)
        app.router.add_post('/gate/connections', self.start)
        app.router.add_get('/gate/connections/{id}', self.status)
        app.router.add_post('/gate/connections/{id}/close', self.close)
        app.router.add_get('/gate/connections/{id}/gateways', self.gateways)
        app.router.add_get('/gate/connections/{id}/channel', self.channel)
        app.router.add_get('/gate/connections/{id}/tunnel', self.tunnel)
        return app

    # The gate's own identity.

    async def token(self, request):
        auth = request.headers.get('Authorization', '')
        expected = base64.b64encode(f'{CLIENT_ID}:{CLIENT_SECRET}'.encode()).decode()
        form = await request.post()
        if auth != f'Basic {expected}' or form.get('grant_type') != 'client_credentials':
            return web.json_response({'error': 'invalid_client'}, status=401)
        token = secrets.token_urlsafe(24)
        self.tokens.add(token)
        return web.json_response({'access_token': token, 'token_type': 'Bearer',
                                  'expires_in': 300})

    def _gate(self, request):
        auth = request.headers.get('Authorization', '')
        if not auth.startswith('Bearer ') or auth[7:] not in self.tokens:
            raise web.HTTPUnauthorized()
        self.calls.append((request.method, request.path, request.headers.get('X-Real-IP')))

    # The calls.

    async def keys_check(self, request):
        self._gate(request)
        body = await request.json()
        return web.json_response({'known': body.get('publicKey') == self.known_key})

    async def start(self, request):
        self._gate(request)
        body = await request.json()
        try:
            verify_userauth(body['publicKey'], body['username'],
                            base64.b64decode(body['sessionId']),
                            base64.b64decode(body['request']),
                            base64.b64decode(body['signature']))
        except (ProofRefused, KeyError, ValueError) as e:
            return web.json_response({'error': f'The login does not verify: {e}',
                                      'reason': 'proof'}, status=403)
        if body['publicKey'] != self.known_key:
            return web.json_response({'error': 'Unknown key.', 'reason': 'key'}, status=403)
        name = body['username']
        pending = name.startswith('pending-')
        gateway = GATEWAYS.get(name.removeprefix('pending-'))
        cid = secrets.token_hex(8)
        self.connections[cid] = {'state': 'pending' if pending else 'approved', 'polls': 0,
                                 'gateway': gateway}
        out = {'connection': cid, 'state': self.connections[cid]['state'],
               'user': 'tech@example.com', 'gateway': gateway or {}, 'interval': 1}
        if pending:
            out['approval'] = {'url': 'https://console.example/approve#one-time',
                               'expiresIn': 120}
        if gateway is None:
            out['notice'] = {'message': f'No gateway is named {name}.', 'reason': 'unmatched'}
        return web.json_response(out, status=201)

    async def status(self, request):
        self._gate(request)
        c = self.connections.get(request.match_info['id'])
        if c is None:
            return web.json_response({'error': 'No such connection.'}, status=404)
        # A pending login is approved on its second poll, as if somebody
        # clicked the link.
        c['polls'] += 1
        if c['state'] == 'pending' and c['polls'] >= 2:
            c['state'] = 'approved'
        return web.json_response({'state': c['state']})

    async def close(self, request):
        self._gate(request)
        self.closed.append(request.match_info['id'])
        return web.json_response({'closed': request.match_info['id']})

    async def gateways(self, request):
        self._gate(request)
        return web.json_response({'result': [{**g, 'org': 'Example', 'seen': 'just now'}
                                             for g in GATEWAYS.values()],
                                  'withoutCertificates': 0})

    # The sockets.

    async def _socket(self, request):
        self._gate(request)
        if self.connections.get(request.match_info['id'], {}).get('state') != 'approved':
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(max_msg_size=2 * frames.MAX_CONTROL)
        await ws.prepare(request)
        return ws

    async def channel(self, request):
        ws = await self._socket(request)
        first = await ws.receive()
        _, body = frames.parse(first.data)
        spec = frames.open_spec(body.get('open'))
        self.channels.append({**spec, 'gateway': body.get('gateway')})
        if body.get('gateway') == 'gw-evil':
            await ws.send_bytes(frames.control({'error': ESCAPED_ERROR}))
        elif spec['kind'] == 'exec':
            await ws.send_bytes(frames.data(
                f'{body.get("gateway")} ran {spec["command"]}\n'.encode()))
            await ws.send_bytes(frames.stderr(b'a line on stderr\n'))
            await ws.send_bytes(frames.control({'exit': 3}))
        else:
            async for message in ws:
                if message.type != WSMsgType.BINARY:
                    break
                kind, payload = frames.parse(message.data)
                if kind == frames.DATA:
                    await ws.send_bytes(frames.data(b'echo: ' + payload))
                    if b'exit' in payload:
                        await ws.send_bytes(frames.control({'exit': 0}))
                elif payload.get('close') or payload.get('eof'):
                    await ws.send_bytes(frames.control({'exit': 0}))
                    break
        await ws.close()
        return ws

    async def tunnel(self, request):
        ws = await self._socket(request)
        first = await ws.receive()
        _, body = frames.parse(first.data)
        spec = frames.tunnel_spec(body.get('tunnel'))
        if spec != {'host': 'plc-1', 'port': 22}:
            await ws.send_bytes(frames.control({'error': 'Nothing named that you can reach.'}))
            await ws.close()
            return ws
        await ws.send_bytes(frames.control({'ready': True}))
        async for message in ws:
            if message.type != WSMsgType.BINARY:
                break
            kind, payload = frames.parse(message.data)
            if kind == frames.DATA:
                await ws.send_bytes(frames.data(payload.upper()))
            elif payload.get('close'):
                break
        await ws.send_bytes(frames.control({'close': True}))
        await ws.close()
        return ws
