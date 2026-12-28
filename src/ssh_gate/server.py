"""The SSH front door: `ssh <gateway>@<public host>`, and `ssh -J <public host>`.

A person's own OpenSSH client, their own key, and nothing else installed.
The gate terminates the SSH connection, has the decision service decide
everything, and passes each session channel (a shell, a console, one
command, sftp) to the decision service over a WebSocket. What is on the far
side of that socket, and how it reaches a gateway, is the decision service's.
A `-J` hop to a device behind a gateway is a TCP channel relayed the same
way, with the person's own SSH inside it end to end.

This is the part that faces the internet, so it holds as little as it can:

  - its host key, and its own credential for the decision service. No
    gateway credential, no route to a gateway, no database.
  - no decisions. Whether a key may sign in, which gateway a user name means,
    whether the browser approved, whether a channel may open: the decision
    service's answers, asked every time. The decision service checks the
    login's signature itself (proof.py), so the gate cannot claim a key it
    was not shown.

What happens on a connection:

  1. Key exchange and host key, from a short list (ALGORITHMS).
  2. Public-key authentication only. Each key the client offers is asked
     about (`POST /keys/check`); the signed attempt is kept as the proof.
  3. The login is registered (`POST /connections`). A login that needs an
     approval gets a link, printed on the first channel's stderr, and the
     channel waits for the answer (`GET /connections/{id}`).
  4. Each session channel is relayed (`/connections/{id}/channel`), where it
     is checked again. A user name that names no gateway gets the gateway
     list (picker.py) on a terminal. A TCP channel names a device and a port
     (`/connections/{id}/tunnel`); remote forwarding, agent and X11 are
     refused.
  5. Every RECHECK_SECONDS the connection is asked about again; an answer
     that it is over closes it.

Pre-authentication is bounded the way sshd's MaxStartups bounds it, per
address and in total, with a penalty for an address that keeps failing,
because anybody can open a connection and each costs a key exchange.
"""

import asyncio
import base64
import ipaddress
import json
import logging
import struct
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

import asyncssh
from asyncssh.connection import SSHServerConnection

from . import frames
from .hostkeys import fingerprint
from .picker import ENTER, LEAVE, Picker, gateway_id, printable
from .proof import SIGNATURE_ALGS, signed_with

log = logging.getLogger('ssh_gate')

# Modern algorithms only. Every OpenSSH from 8.0 on speaks these, and so do
# PuTTY and the SSH libraries people script with.
#
# No chacha20-poly1305 and no CBC: those are the ciphers Terrapin truncates
# (CVE-2023-48795) on a client too old to negotiate strict key exchange, and
# AES-GCM is not affected and is in every client that has chacha20. No SHA-1
# anywhere, no DSA, no compression: compression before authentication has
# been a bug class of its own, and this traffic does not need it.
ALGORITHMS = {
    'kex_algs': ['mlkem768x25519-sha256', 'curve25519-sha256', 'curve25519-sha256@libssh.org'],
    'encryption_algs': ['aes256-gcm@openssh.com', 'aes128-gcm@openssh.com'],
    'mac_algs': ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com'],
    'compression_algs': ['none'],
    'signature_algs': list(SIGNATURE_ALGS),
}


def _algorithms():
    """ALGORITHMS, less a post-quantum key exchange this asyncssh and
    cryptography cannot do."""
    try:
        from asyncssh.kex import get_kex_algs
        have = {a.decode() for a in get_kex_algs()}
    except ImportError:
        return ALGORITHMS
    return {**ALGORITHMS, 'kex_algs': [a for a in ALGORITHMS['kex_algs'] if a in have]}


class Gate:
    """What every connection shares: settings, the decision client, the
    pre-authentication limits."""

    def __init__(self, settings, api):
        self.s = settings
        self.api = api
        self.doorman = Doorman(settings)


# ── who is knocking ──────────────────────────────────────────────────────────

class Doorman:
    """The pre-authentication limits, per address and in total."""

    def __init__(self, settings):
        self.s = settings
        self.unauth = defaultdict(int)
        self.total = 0
        self.connects = defaultdict(deque)
        self.failures = defaultdict(deque)
        self.penalty = {}
        self._swept = 0.0

    def _sweep(self, now):
        """Forget addresses with nothing recent, so a scan of many addresses
        does not grow these for ever."""
        self._swept = now
        for ip in [ip for ip, d in self.connects.items() if not d or d[-1] < now - 60]:
            del self.connects[ip]
        for ip in [ip for ip, d in self.failures.items()
                   if not d or d[-1] < now - self.s.penalty_seconds]:
            del self.failures[ip]
        for ip in [ip for ip, until in self.penalty.items() if until <= now]:
            del self.penalty[ip]

    def admit(self, ip, now=None):
        """None to let a new connection in, or why not."""
        now = time.monotonic() if now is None else now
        if now - self._swept > 60:
            self._sweep(now)
        if self.penalty.get(ip, 0) > now:
            return 'penalty'
        self.penalty.pop(ip, None)
        recent = self.connects[ip]
        while recent and recent[0] < now - 60:
            recent.popleft()
        if len(recent) >= self.s.connects_per_minute:
            return 'rate'
        if self.unauth[ip] >= self.s.max_unauth_per_ip:
            return 'per-address'
        if self.total >= self.s.max_unauth:
            return 'busy'
        recent.append(now)
        self.unauth[ip] += 1
        self.total += 1
        return None

    def signed_in(self, ip):
        self._release(ip)

    def ended_unauthenticated(self, ip, now=None):
        self._release(ip)
        now = time.monotonic() if now is None else now
        failures = self.failures[ip]
        failures.append(now)
        while failures and failures[0] < now - self.s.penalty_seconds:
            failures.popleft()
        if len(failures) >= self.s.failures_before_penalty:
            self.penalty[ip] = now + self.s.penalty_seconds
            del self.failures[ip]
            log.warning('%s refused for %ds: %d connections without signing in',
                        ip, self.s.penalty_seconds, self.s.failures_before_penalty)

    def _release(self, ip):
        if self.unauth.get(ip):
            self.unauth[ip] -= 1
            self.total -= 1
            if not self.unauth[ip]:
                del self.unauth[ip]


# ── the proof of a login ─────────────────────────────────────────────────────
#
# asyncssh checks a public-key signature inside SSHServerConnection and tells
# the server only that it passed. The decision service wants the signature
# itself, with the request it covers and the session identifier, to check
# again. So this wraps that one method: after asyncssh has verified a signed
# attempt, the attempt is kept on the Door the connection belongs to.
# asyncssh is pinned in pyproject.toml, and tests/test_gate.py fails if these
# attributes move.

_validate = SSHServerConnection.validate_public_key


async def _validate_and_keep(self, username, key_data, msg, signature):
    # asyncssh's signature_algs governs the host key, not what a client may
    # sign its login with, and it accepts `ssh-rsa` (SHA-1) there. Refused
    # here before anything else looks at it; proof.py refuses it again.
    if msg and signed_with(msg) not in SIGNATURE_ALGS:
        return False
    ok = await _validate(self, username, key_data, msg, signature)
    owner = getattr(self, '_owner', None)
    if ok and msg and isinstance(owner, Door):
        kind = struct.unpack('>I', key_data[:4])[0]
        owner.proof = {
            'publicKey': f'{key_data[4:4 + kind].decode()} {base64.b64encode(key_data).decode()}',
            'username': username,
            'sessionId': base64.b64encode(self._session_id).decode(),
            'request': base64.b64encode(msg).decode(),
            'signature': base64.b64encode(signature).decode(),
        }
    return ok


SSHServerConnection.validate_public_key = _validate_and_keep


def _refused(code, reason):
    """A channel refusal whose reason, shown by the client, may carry the
    decision service's text: printable only."""
    return asyncssh.ChannelOpenError(code, printable(reason, keep=''))


# ── a connection ─────────────────────────────────────────────────────────────

class Door(asyncssh.SSHServer):
    def __init__(self, gate):
        self.gate = gate
        self.s = gate.s
        self.api = gate.api
        self.conn = None
        self.ip = None
        self.admitted = False
        self.authenticated = False
        self.offered = 0
        self.proof = None
        self.username = None
        self.connection = None          # the decision service's connection id
        self.registered = None          # a Future: its answer to the login
        self.gateway = {}
        self.user = None
        self.approval = None
        self.notice = None
        self.interval = 2
        self.channels = set()
        self.idle_since = time.monotonic()
        self.tasks = []

    # asyncssh calls these.

    def connection_made(self, conn):
        self.conn = conn
        peer = conn.get_extra_info('peername') or ('0.0.0.0', 0)
        self.ip = str(ipaddress.ip_address(peer[0].split('%')[0]))
        refused = self.gate.doorman.admit(self.ip)
        if refused:
            log.info('dropped %s before key exchange: %s', self.ip, refused)
            conn.abort()
            return
        self.admitted = True

    def connection_lost(self, exc):
        if self.admitted and not self.authenticated:
            self.gate.doorman.ended_unauthenticated(self.ip)
        for task in self.tasks:
            task.cancel()
        if self.connection:
            asyncio.ensure_future(self._close('client-closed'))
        log.info('closed %s%s', self.ip,
                 f' ({self.username}, {self.connection})' if self.connection else '')

    def begin_auth(self, username):
        self.username = username
        return True

    def password_auth_supported(self):
        return False

    def kbdint_auth_supported(self):
        return False

    def public_key_auth_supported(self):
        return True

    def validate_certificate(self, username, key):
        # A user certificate means somebody else's CA: keys only.
        return False

    async def validate_public_key(self, username, key):
        self.offered += 1
        if self.offered > self.s.max_keys_offered:
            log.info('%s offered more than %d keys', self.ip, self.s.max_keys_offered)
            self.conn.disconnect(asyncssh.DISC_NO_MORE_AUTH_METHODS_AVAILABLE,
                                 'Too many keys offered.')
            return False
        line = key.export_public_key('openssh').decode().split()
        return await self.api.known_key(f'{line[0]} {line[1]}', self.ip)

    def auth_completed(self):
        if self.proof is None:
            # asyncssh said yes without a signature this wrapper saw: not a
            # state the decision service could be asked about.
            log.error('%s signed in without a kept proof; closing', self.ip)
            self.conn.abort()
            return
        self.authenticated = True
        self.gate.doorman.signed_in(self.ip)
        log.info('signed in %s as %s with %s', self.ip, self.username,
                 fingerprint(self.proof['publicKey']))
        self.registered = asyncio.ensure_future(self._register())
        self.tasks.append(asyncio.ensure_future(self._watch()))

    def session_requested(self):
        if len(self.channels) >= self.s.max_channels:
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_RESOURCE_SHORTAGE,
                                            f'At most {self.s.max_channels} channels.')
        return Channel(self)

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        """A `-J` or `-W` hop: a TCP channel to a device by name, relayed once
        the decision service says the far end is ready."""
        if len(self.channels) >= self.s.max_channels:
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_RESOURCE_SHORTAGE,
                                            f'At most {self.s.max_channels} channels.')
        return self._tunnel(str(dest_host), int(dest_port))

    async def _tunnel(self, host, port):
        state, message = await asyncio.shield(self.registered)
        if state == 'refused':
            raise _refused(asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, message)
        if state == 'pending':
            # `ssh -J` shows nothing but this refusal, and exits on it: the
            # link goes in it, and approving it lets the next connection in.
            url = (self.approval or {}).get('url')
            raise _refused(
                asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED,
                f'Approve this key in your browser, then connect again: {url}' if url
                else 'This connection is waiting for an approval.')
        try:
            spec = frames.tunnel_spec({'host': host, 'port': port})
        except frames.FrameError as e:
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, str(e))
        relay = await self.api.open_channel(self.connection, self.ip, 'tunnel')
        try:
            await relay.send(frames.control({'tunnel': spec}))
            kind, payload = frames.parse(await asyncio.wait_for(relay.recv(),
                                                                self.s.tunnel_timeout))
        except asyncio.TimeoutError:
            await relay.close()
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED,
                                            'The device did not answer through its gateway.')
        except Exception:
            await relay.close()
            raise
        if kind != frames.CONTROL or not payload.get('ready'):
            await relay.close()
            raise _refused(
                asyncssh.OPEN_CONNECT_FAILED,
                (payload.get('error') if kind == frames.CONTROL else None)
                or 'The tunnel did not open.')
        log.info('tunnel %s to %s:%d', self.connection, host, port)
        return Tunnel(self, relay)

    # Everything else a client may ask for is refused: asyncssh's defaults,
    # said here so a reader does not have to know them.

    def server_requested(self, listen_host, listen_port):
        return False

    def unix_connection_requested(self, dest_path):
        return False

    def unix_server_requested(self, listen_path):
        return False

    def tun_requested(self, unit):
        return False

    def tap_requested(self, unit):
        return False

    # The decision service.

    async def _register(self):
        """(state, message): the decision service's answer to this login, once."""
        try:
            status, body = await self.api.call('POST', '/connections', {
                **self.proof, 'clientIp': self.ip,
                'clientVersion': self.conn.get_extra_info('client_version'),
            }, self.ip)
        except Exception as e:                  # noqa: BLE001
            log.warning('could not register %s: %s', self.ip, e)
            return 'refused', 'The front door could not reach its decision service. Try again shortly.'
        if status != 201 or not isinstance(body.get('connection'), str):
            return 'refused', body.get('error') or f'Refused ({status}).'
        state = body.get('state')
        if state not in ('approved', 'pending'):
            return 'refused', body.get('error') or 'Refused.'
        self.connection = body['connection']
        self.gateway = body.get('gateway') or {}
        self.user = body.get('user')
        self.approval = body.get('approval')
        self.interval = max(1, int(body.get('interval') or 2))
        self.notice = body.get('notice')
        log.info('connection %s %s: %s to %s from %s', self.connection, state,
                 self.user, gateway_id(self.gateway) or 'the gateway list', self.ip)
        return state, None

    async def approved(self, channel):
        """Wait for this connection to be allowed, telling `channel` how.
        Returns None when it may proceed, else what to say."""
        state, message = await asyncio.shield(self.registered)
        if state == 'refused':
            return message
        if state == 'approved':
            return None
        approval = self.approval if isinstance(self.approval, dict) else {}
        expires_in = int(approval.get('expiresIn') or 300)
        if approval.get('url'):
            console = urlsplit(approval['url']).hostname
            channel.say(
                f'Approve this connection in your browser, signed in to {console}:\n\n'
                f'    {approval["url"]}\n\n'
                f'Key {fingerprint(self.proof["publicKey"])} from {self.ip}, '
                f'for {self.gateway.get("name") or gateway_id(self.gateway) or "the gateway list"}. '
                f'The link works once, for {max(1, expires_in // 60)} minutes.\n')
        deadline = time.monotonic() + expires_in + 10
        while time.monotonic() < deadline:
            await asyncio.sleep(self.interval)
            try:
                status, body = await self.api.call('GET', f'/connections/{self.connection}',
                                                   client_ip=self.ip)
            except Exception as e:              # noqa: BLE001 -- keep waiting
                log.info('status of %s failed: %s', self.connection, e)
                continue
            current = body.get('state')
            if status == 200 and current == 'approved':
                channel.say('Approved.\n')
                return None
            if current in ('refused', 'expired', 'closed') or status in (404, 410):
                return {'refused': 'Refused in the browser.',
                        'expired': 'The approval link expired. Connect again for a new one.',
                        }.get(current, 'This connection was closed.')
        return 'The approval link expired. Connect again for a new one.'

    async def _watch(self):
        """The recheck, and the idle timer."""
        try:
            state, _ = await asyncio.shield(self.registered)
            if state == 'refused':
                return
            while True:
                await asyncio.sleep(self.s.recheck_seconds)
                if not self.channels and time.monotonic() - self.idle_since > self.s.idle_seconds:
                    self._end('Idle; closing.')
                    return
                try:
                    status, body = await self.api.call('GET', f'/connections/{self.connection}',
                                                       client_ip=self.ip)
                except Exception as e:          # noqa: BLE001 -- a blip is not a revocation
                    log.info('recheck of %s failed: %s', self.connection, e)
                    continue
                if status in (404, 410) or body.get('state') in ('refused', 'expired',
                                                                      'closed'):
                    self._end(f'Access ended ({body.get("reason") or body.get("state")}).')
                    return
        except asyncio.CancelledError:
            pass

    def _end(self, message):
        log.info('ending %s: %s', self.connection, message)
        for channel in list(self.channels):
            channel.say(message + '\n')
        self.conn.disconnect(asyncssh.DISC_BY_APPLICATION, printable(message, keep=''))

    async def _close(self, reason):
        try:
            await self.api.call('POST', f'/connections/{self.connection}/close',
                                {'reason': reason}, self.ip)
        except Exception as e:                  # noqa: BLE001
            log.info('could not report %s closed: %s', self.connection, e)


class Channel(asyncssh.SSHServerSession):
    """One session channel: buffered until the relay is up, then piped."""

    BUFFER = 256 * 1024

    def __init__(self, door):
        self.door = door
        self.chan = None
        self.pty = None
        self.kind = None
        self.command = None
        self.outbox = asyncio.Queue()
        self.buffered = 0
        self.paused = False
        self.writable = asyncio.Event()
        self.writable.set()
        self.task = None
        # The gateway list, while it is on screen: keystrokes go to it rather
        # than towards a gateway.
        self.picker = None
        self.keys = asyncio.Queue()

    def connection_made(self, chan):
        self.chan = chan
        self.door.channels.add(self)

    def connection_lost(self, exc):
        self.door.channels.discard(self)
        self.door.idle_since = time.monotonic()
        self.outbox.put_nowait(frames.control({'close': True}))
        self.keys.put_nowait(None)
        if self.task:
            self.task.cancel()

    def pty_requested(self, term_type, term_size, term_modes):
        cols, rows = term_size[0] or 80, term_size[1] or 24
        self.pty = {'term': term_type or 'xterm', 'cols': cols, 'rows': rows}
        return True

    def shell_requested(self):
        self.kind = 'shell'
        return True

    def exec_requested(self, command):
        self.kind, self.command = 'exec', command
        return True

    def subsystem_requested(self, subsystem):
        if subsystem != 'sftp':
            return False
        self.kind = 'sftp'
        return True

    def session_started(self):
        self.task = asyncio.ensure_future(self._run())

    def data_received(self, data, datatype):
        if self.picker is not None:
            self.keys.put_nowait(data)
            return
        self.outbox.put_nowait(frames.data(data))
        self.buffered += len(data)
        if self.buffered > self.BUFFER and not self.paused:
            self.chan.pause_reading()
            self.paused = True

    def eof_received(self):
        self.outbox.put_nowait(frames.control({'eof': True}))
        return True

    def terminal_size_changed(self, width, height, pixwidth, pixheight):
        if not self.pty:
            return
        self.pty.update(cols=width or self.pty['cols'], rows=height or self.pty['rows'])
        if self.picker is not None:
            self.picker.resize(width, height)
            self._write(self.picker.render())
            return
        self.outbox.put_nowait(frames.control({'resize': {'cols': width, 'rows': height}}))

    def break_received(self, msec):
        return False

    def pause_writing(self):
        self.writable.clear()

    def resume_writing(self):
        self.writable.set()

    def _write(self, data):
        try:
            self.chan.write(data)
        except Exception:                       # noqa: BLE001 -- the channel is closing
            pass

    def say(self, text):
        """A line from the front door, on stderr: never mixed into a
        command's output, and shown however the client was run. Names and
        messages in it come from the decision service, so anything a
        terminal would act on is dropped first."""
        text = printable(text)
        try:
            self.chan.write_stderr((text.replace('\n', '\r\n') if self.pty else text).encode())
        except Exception:                       # noqa: BLE001 -- the channel is closing
            pass

    async def _run(self):
        status = 255
        host = self.door.s.public_host
        try:
            refusal = await self.door.approved(self)
            if refusal:
                self.say(refusal + '\n')
                self.chan.exit(1)
                self.door.conn.disconnect(asyncssh.DISC_BY_APPLICATION,
                                          printable(refusal, keep=''))
                return
            gateway = gateway_id(self.door.gateway)
            if gateway:
                status = await self._relay(gateway)
            elif self.kind == 'shell' and self.pty:
                status = await self._list()
            else:
                unmatched = (self.door.notice or {}).get('message')
                self.say((unmatched + '\n' if unmatched else '')
                         + f'Name the gateway: ssh <gateway>@{host}. '
                         f'The gateway list needs a terminal: ssh {host}\n')
                status = 2
        except frames.FrameError as e:
            self.say(f'{e}\n')
            status = 1
        except asyncio.CancelledError:
            return
        except Exception as e:                  # noqa: BLE001 -- say something, not nothing
            log.warning('channel for %s failed: %s', self.door.connection, e)
            self.say('The front door lost its decision service. Try again.\n')
        try:
            self.chan.exit(255 if status is None else int(status))
        except Exception:                       # noqa: BLE001 -- already closed
            pass

    async def _list(self):
        """The gateway list until the person leaves it; each gateway chosen is
        a channel of its own, and leaving it comes back to the list."""
        # Two gateways sharing the name typed is worth saying above the list;
        # a name nothing matches is usually the local login, and is not.
        found = self.door.notice or {}
        notice = found.get('message') if found.get('reason') == 'ambiguous' else None
        status = 0
        while True:
            chosen = await self._choose(notice)
            if chosen is None:
                return status
            label = chosen.get('name') or gateway_id(chosen)
            self.say(f'{label} ({gateway_id(chosen)})\n')
            status = await self._relay(gateway_id(chosen))
            notice = f'Left {label}' + ('' if status in (0, None) else f', exit {status}') + '.'

    async def _choose(self, notice):
        status, body = await self.door.api.call(
            'GET', f'/connections/{self.door.connection}/gateways', client_ip=self.door.ip)
        if status != 200:
            self.say(f'{body.get("error") or "Could not list the gateways."}\n')
            return None
        missing = body.get('withoutCertificates') or 0
        if not notice and missing:
            notice = (f'{missing} more {"gateway does" if missing == 1 else "gateways do"} '
                      'not take certificates yet, so '
                      f'{"it is" if missing == 1 else "they are"} not listed.')
        listed = [g for g in (body.get('result') or []) if isinstance(g, dict) and gateway_id(g)]
        self.picker = Picker(listed, self.pty['cols'], self.pty['rows'], notice)
        # Whatever was typed before the list was up belongs to the list.
        while not self.outbox.empty():
            message = self.outbox.get_nowait()
            if message[:1] == bytes([frames.DATA]):
                self.keys.put_nowait(message[1:])
        self.buffered = 0
        if self.paused:
            self.chan.resume_reading()
            self.paused = False
        self._write(ENTER + self.picker.render())
        try:
            while True:
                data = await self.keys.get()
                if data is None:
                    return None
                choice = self.picker.feed(data)
                if choice is None:
                    self._write(self.picker.render())
                    continue
                return choice[1] if choice[0] == 'open' else None
        finally:
            self.picker = None
            self._write(LEAVE)

    async def _relay(self, gateway):
        """One gateway session through the decision service; its exit status."""
        spec = frames.open_spec({'kind': self.kind, 'command': self.command,
                                 'pty': None if self.kind == 'sftp' else self.pty})
        relay = await self.door.api.open_channel(self.door.connection, self.door.ip)
        async with relay:
            await relay.send(frames.control({'open': spec, 'gateway': gateway}))
            upstream = asyncio.ensure_future(self._to_client(relay))
            downstream = asyncio.ensure_future(self._to_relay(relay))
            done, pending = await asyncio.wait({upstream, downstream},
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            return upstream.result() if upstream in done else 255

    async def _to_client(self, relay):
        """The gateway's output, and its exit status as the return value."""
        async for message in relay:
            kind, payload = frames.parse(message)
            if kind != frames.CONTROL:
                await self.writable.wait()
                (self.chan.write if kind == frames.DATA else self.chan.write_stderr)(payload)
                continue
            if 'error' in payload:
                self.say(f'{payload["error"]}\n')
                return 255
            if 'exit' in payload:
                status = payload['exit']
                ok = isinstance(status, int) and not isinstance(status, bool)
                return status & 0xff if ok else 255
        return None

    async def _to_relay(self, relay):
        while True:
            message = await self.outbox.get()
            if message[0] == frames.DATA:
                self.buffered -= len(message) - 1
                if self.paused and self.buffered < self.BUFFER // 2:
                    self.chan.resume_reading()
                    self.paused = False
            await relay.send(message)
            if message == frames.control({'close': True}):
                return


class Tunnel(asyncssh.SSHTCPSession):
    """One TCP channel: a `-J` hop, relayed to the tunnel socket. The bytes
    are the person's own SSH to the device; the gate neither reads nor
    changes them."""

    BUFFER = 256 * 1024

    def __init__(self, door, relay):
        self.door = door
        self.relay = relay
        self.chan = None
        self.outbox = asyncio.Queue()
        self.buffered = 0
        self.paused = False
        self.writable = asyncio.Event()
        self.writable.set()
        self.tasks = []

    def connection_made(self, chan):
        self.chan = chan
        self.door.channels.add(self)
        self.tasks = [asyncio.ensure_future(self._to_client()),
                      asyncio.ensure_future(self._to_relay())]

    # After the client's side is gone, how long the far end has to close.
    LINGER = 5

    def connection_lost(self, exc):
        self.door.channels.discard(self)
        self.door.idle_since = time.monotonic()
        self.outbox.put_nowait(frames.control({'close': True}))
        asyncio.ensure_future(self._finish())

    async def _finish(self):
        try:
            await asyncio.wait_for(asyncio.shield(self.tasks[1]), self.LINGER)
        except Exception:                       # noqa: BLE001 -- closing regardless
            pass
        await self.relay.close()
        for task in self.tasks:
            task.cancel()

    def data_received(self, data, datatype):
        self.outbox.put_nowait(frames.data(data))
        self.buffered += len(data)
        if self.buffered > self.BUFFER and not self.paused:
            self.chan.pause_reading()
            self.paused = True

    def eof_received(self):
        # A half close: the client sends no more, and what the far end still
        # sends back is read until it closes.
        self.outbox.put_nowait(frames.control({'close': True}))
        return True

    def pause_writing(self):
        self.writable.clear()

    def resume_writing(self):
        self.writable.set()

    def say(self, text):
        """A TCP channel has no stderr to say anything on."""

    async def _to_client(self):
        try:
            async for message in self.relay:
                kind, payload = frames.parse(message)
                if kind == frames.DATA:
                    await self.writable.wait()
                    self.chan.write(payload)
                elif kind == frames.CONTROL and (payload.get('close') or 'error' in payload):
                    break
        except Exception as e:                  # noqa: BLE001 -- the relay ended
            log.info('tunnel %s ended: %s', self.door.connection, e)
        finally:
            try:
                self.chan.close()
            except Exception:                   # noqa: BLE001 -- already closed
                pass
            await self.relay.close()

    async def _to_relay(self):
        """Towards the far end, until the client is done; the relay stays
        open for the answer, and _to_client closes it."""
        try:
            while True:
                message = await self.outbox.get()
                if message[0] == frames.DATA:
                    self.buffered -= len(message) - 1
                    if self.paused and self.buffered < self.BUFFER // 2:
                        self.chan.resume_reading()
                        self.paused = False
                await self.relay.send(message)
                if message == frames.control({'close': True}):
                    return
        except Exception:                       # noqa: BLE001 -- the relay ended
            pass


# ── serving ──────────────────────────────────────────────────────────────────

async def _health(reader, writer):
    try:
        await asyncio.wait_for(reader.readline(), 5)
        writer.write(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n'
                     + json.dumps({'status': 'ok'}).encode())
        await writer.drain()
    except Exception:                           # noqa: BLE001
        pass
    finally:
        writer.close()


async def serve(gate, keys, host=None, port=None):
    s = gate.s
    return await asyncssh.create_server(
        lambda: Door(gate), s.listen_host if host is None else host,
        s.listen_port if port is None else port,
        server_host_keys=keys,
        server_version=s.server_version,
        login_timeout=s.login_timeout,
        keepalive_interval=30, keepalive_count_max=4,
        password_auth=False, kbdint_auth=False, public_key_auth=True,
        host_based_auth=False, gss_host=None, x509_trusted_certs=None,
        agent_forwarding=False, x11_forwarding=False, allow_scp=False,
        allow_pty=True, line_editor=False, encoding=None, rdns_lookup=False,
        **_algorithms(),
    )


async def serve_health(settings, host=None):
    return await asyncio.start_server(_health, settings.listen_host if host is None else host,
                                      settings.health_port)
