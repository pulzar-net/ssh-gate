"""The gate, with asyncssh's client in front and the decision service stood in
for by an object.

Pinned:

  - only public-key authentication is offered: no password, no
    keyboard-interactive, no host-based, no GSSAPI;
  - only the algorithms in server.ALGORITHMS are negotiated: a client offering
    only chacha20-poly1305, CBC, SHA-1 key exchange or ssh-rsa signatures is
    refused;
  - a key the decision service does not know is refused, and only after it
    was asked;
  - the login's proof is kept, and proof.verify_userauth verifies it, for
    every accepted key type: so the wrapper around asyncssh keeps exactly
    what the signature covers, and a new asyncssh that moved it fails here;
  - a client offering more than MAX_KEYS_OFFERED keys is disconnected;
  - remote forwarding is refused;
  - a TCP channel (`ssh -J`) is relayed only once the decision service says
    ready, carries bytes both ways untouched, and is refused with its reason,
    or, while the connection waits for its approval, with the approval link;
  - the pre-authentication limits: per address, in total, per minute, and
    the penalty for an address that keeps failing.

The whole path with OpenSSH's own client is tests/test_openssh.py.
"""

import asyncio
import base64
import socket
import sys

import asyncssh
import pytest

from ssh_gate import frames, server
from ssh_gate.config import Settings
from ssh_gate.proof import ProofRefused, verify_userauth


class FakeRelay:
    """A tunnel socket: ready for plc-1 on 22, then an upper-casing echo; an
    error for anything else."""

    def __init__(self):
        self.incoming = asyncio.Queue()
        self.sent = []

    async def send(self, message):
        self.sent.append(message)
        kind, payload = frames.parse(message)
        if kind == frames.CONTROL and 'tunnel' in payload:
            ok = payload['tunnel'] == {'host': 'plc-1', 'port': 22}
            error = ('Nothing\x1b[2J named\x07 that' if payload['tunnel']['host'] == 'evil'
                     else 'Nothing named that you can reach.')
            await self.incoming.put(frames.control({'ready': True} if ok else {'error': error}))
        elif kind == frames.DATA:
            await self.incoming.put(frames.data(payload.upper()))
        elif payload.get('close'):
            await self.incoming.put(None)

    async def recv(self):
        message = await self.incoming.get()
        if message is None:
            raise ConnectionError('closed')
        return message

    def __aiter__(self):
        return self

    async def __anext__(self):
        try:
            return await self.recv()
        except ConnectionError:
            raise StopAsyncIteration

    async def close(self):
        pass


APPROVE_URL = 'https://console.example/ssh-approve#code'


class FakeApi:
    def __init__(self, known):
        self.known = known
        self.asked = []
        self.started = []
        self.state = 'approved'
        self.relays = []

    async def open_channel(self, connection_id, client_ip, what='channel'):
        assert what == 'tunnel', what
        self.relays.append(FakeRelay())
        return self.relays[-1]

    async def known_key(self, public_key, client_ip):
        self.asked.append(public_key)
        return public_key in self.known

    async def call(self, method, path, body=None, client_ip=None):
        if (method, path) == ('POST', '/connections'):
            self.started.append(body)
            return 201, {'connection': 'c-1', 'state': self.state, 'user': 'tech@example.com',
                         'gateway': {'id': 'gw-north', 'name': 'North barn'},
                         **({'approval': {'url': APPROVE_URL, 'expiresIn': 300}}
                            if self.state == 'pending' else {})}
        if method == 'GET':
            return 200, {'state': self.state}
        return 200, {}


def line(key):
    return ' '.join(key.export_public_key('openssh').decode().split()[:2])


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


async def refused(port, **options):
    try:
        async with asyncssh.connect('127.0.0.1', port, known_hosts=None, username='north',
                                    **options):
            return False
    except (asyncssh.Error, OSError):
        return True


def check_proof(proof, username='north'):
    return verify_userauth(proof['publicKey'], username,
                           base64.b64decode(proof['sessionId']),
                           base64.b64decode(proof['request']),
                           base64.b64decode(proof['signature']))


def settings(**overrides):
    s = Settings(decision_url='http://decide.invalid', decision_auth='none',
                 public_host='ssh.example.com', recheck_seconds=3600,
                 connects_per_minute=1000, max_unauth_per_ip=100, max_unauth=100,
                 failures_before_penalty=1000)
    for k, v in overrides.items():
        setattr(s, k, v)
    return s


@pytest.fixture(scope='module')
def keys():
    return {'host': asyncssh.generate_private_key('ssh-ed25519'),
            'user': asyncssh.generate_private_key('ssh-ed25519'),
            'stranger': asyncssh.generate_private_key('ssh-ed25519'),
            'rsa': asyncssh.generate_private_key('ssh-rsa', key_size=3072)}


def with_gate(keys, body):
    async def go():
        api = FakeApi({line(keys['user'])})
        gate = server.Gate(settings(), api)
        port = free_port()
        srv = await server.serve(gate, [keys['host']], '127.0.0.1', port)
        try:
            await body(api, port)
        finally:
            srv.close()
            await srv.wait_closed()
    asyncio.run(go())


def test_known_key_signs_in_with_aes_gcm_and_no_remote_forwarding(keys):
    async def body(api, port):
        async with asyncssh.connect('127.0.0.1', port, known_hosts=None, username='north',
                                    client_keys=[keys['user']], agent_path=None) as conn:
            assert conn.get_extra_info('send_cipher') in ('aes256-gcm@openssh.com',
                                                          'aes128-gcm@openssh.com')
            with pytest.raises(asyncssh.ChannelListenError):
                await conn.forward_remote_port('127.0.0.1', 0, '127.0.0.1', 22)
        proof = next(p for p in api.started if p['username'] == 'north')
        assert proof['publicKey'] == line(keys['user'])
        assert proof['clientIp'] == '127.0.0.1'
        check_proof(proof)
        with pytest.raises(ProofRefused):
            check_proof(proof, 'another-gateway')
        with pytest.raises(ProofRefused):
            verify_userauth(proof['publicKey'], 'north', b'\x00' * 32,
                            base64.b64decode(proof['request']),
                            base64.b64decode(proof['signature']))
        with pytest.raises(ProofRefused):
            verify_userauth(line(keys['stranger']), 'north',
                            base64.b64decode(proof['sessionId']),
                            base64.b64decode(proof['request']),
                            base64.b64decode(proof['signature']))
    with_gate(keys, body)


def test_tunnels(keys):
    async def body(api, port):
        async with asyncssh.connect('127.0.0.1', port, known_hosts=None, username='tech',
                                    client_keys=[keys['user']], agent_path=None) as conn:
            reader, writer = await conn.open_connection('plc-1', 22)
            writer.write(b'ssh-2.0-client\r\n')
            assert await asyncio.wait_for(reader.readexactly(16), 5) == b'SSH-2.0-CLIENT\r\n'
            writer.close()
            assert frames.parse(api.relays[-1].sent[0])[1] == {
                'tunnel': {'host': 'plc-1', 'port': 22}}
            with pytest.raises(asyncssh.ChannelOpenError, match='Nothing named that'):
                await conn.open_connection('plc-1', 2222)
            with pytest.raises(asyncssh.ChannelOpenError) as e:
                await conn.open_connection('evil', 22)
            assert e.value.reason == 'Nothing[2J named that', repr(e.value.reason)
        api.state = 'pending'
        async with asyncssh.connect('127.0.0.1', port, known_hosts=None, username='tech',
                                    client_keys=[keys['user']], agent_path=None) as conn:
            opened = len(api.relays)
            with pytest.raises(asyncssh.ChannelOpenError) as e:
                await conn.open_connection('plc-1', 22)
            assert APPROVE_URL in e.value.reason
            assert len(api.relays) == opened, 'a pending connection reached a tunnel'
    with_gate(keys, body)


def test_unknown_keys_and_passwords_are_refused(keys):
    async def body(api, port):
        asked = len(api.asked)
        assert await refused(port, client_keys=[keys['stranger']], agent_path=None)
        assert len(api.asked) > asked
        assert await refused(port, client_keys=None, agent_path=None, password='hunter2',
                             preferred_auth='password,keyboard-interactive')
    with_gate(keys, body)


@pytest.mark.parametrize('options', [
    {'encryption_algs': ['chacha20-poly1305@openssh.com']},
    {'encryption_algs': ['aes128-cbc']},
    {'kex_algs': ['diffie-hellman-group14-sha1']},
    {'compression_algs': ['zlib@openssh.com']},
], ids=['chacha20', 'cbc', 'sha1-kex', 'compression-only'])
def test_weak_algorithms_are_not_negotiated(keys, options):
    async def body(api, port):
        assert await refused(port, client_keys=[keys['user']], agent_path=None, **options)
    with_gate(keys, body)


def test_rsa_signed_with_sha1_is_refused(keys):
    async def body(api, port):
        api.known.add(line(keys['rsa']))
        assert await refused(port, client_keys=[keys['rsa']], agent_path=None,
                             signature_algs=['ssh-rsa'])
    with_gate(keys, body)


@pytest.mark.parametrize('kind', ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
                                  'ecdsa-sha2-nistp521', 'ssh-rsa'])
def test_every_accepted_key_type_verifies(keys, kind):
    """Signed by asyncssh's client, checked by proof.py: the encodings agree,
    not just Ed25519's."""
    key = keys['rsa'] if kind == 'ssh-rsa' else asyncssh.generate_private_key(kind)

    async def body(api, port):
        api.known.add(line(key))
        async with asyncssh.connect('127.0.0.1', port, known_hosts=None, username='north',
                                    client_keys=[key], agent_path=None):
            pass
        check_proof(api.started[-1])
    with_gate(keys, body)


def test_too_many_keys_end_the_connection(keys):
    many = [asyncssh.generate_private_key('ssh-ed25519')
            for _ in range(settings().max_keys_offered + 1)]

    async def body(api, port):
        asked = len(api.asked)
        assert await refused(port, client_keys=many + [keys['user']], agent_path=None)
        assert len(api.asked) - asked <= settings().max_keys_offered
    with_gate(keys, body)


def test_preauth_limits():
    door = server.Doorman(settings(connects_per_minute=5, max_unauth_per_ip=2, max_unauth=3,
                                   failures_before_penalty=3, penalty_seconds=600))
    assert door.admit('192.0.2.1', 0) is None and door.admit('192.0.2.1', 0) is None
    assert door.admit('192.0.2.1', 0) == 'per-address'
    assert door.admit('192.0.2.2', 0) is None
    assert door.admit('192.0.2.3', 0) == 'busy'
    door.signed_in('192.0.2.1')
    assert door.admit('192.0.2.1', 1) is None

    door = server.Doorman(settings(failures_before_penalty=3, penalty_seconds=600))
    for _ in range(3):
        assert door.admit('198.51.100.7', 0) is None
        door.ended_unauthenticated('198.51.100.7', 0)
    assert door.admit('198.51.100.7', 1) == 'penalty'
    assert door.admit('198.51.100.7', 601) is None

    door = server.Doorman(settings(connects_per_minute=5))
    for _ in range(5):
        door.admit('203.0.113.9', 10)
        door.signed_in('203.0.113.9')
    assert door.admit('203.0.113.9', 20) == 'rate'
    assert door.admit('203.0.113.9', 71) is None


def test_the_proof_wrapper_still_fits_asyncssh():
    conn = asyncssh.connection.SSHServerConnection
    assert conn.validate_public_key is server._validate_and_keep
    source = open(sys.modules['asyncssh.connection'].__file__).read()
    assert 'self._session_id = ' in source and 'self._owner' in source
    assert 'key.verify(String(self._session_id) + msg, signature)' in source


class _Chan:
    def __init__(self):
        self.stderr = b''

    def write_stderr(self, data):
        self.stderr += data


def test_say_drops_what_a_terminal_would_act_on():
    """Gateway names and the decision service's messages reach say(): an
    escape, a bell or an OSC title in one is dropped, newlines kept."""
    for pty, newline in ((None, b'\n'), ({'term': 'xterm', 'cols': 80, 'rows': 24}, b'\r\n')):
        channel = server.Channel(door=None)
        channel.chan, channel.pty = _Chan(), pty
        channel.say('Approve for Evil\x1b[2J\x07 barn\x1b]0;pwned\x07\u202e.\n\tdone\n')
        assert channel.chan.stderr == (b'Approve for Evil[2J barn]0;pwned.' + newline
                                       + b'\tdone' + newline), channel.chan.stderr
