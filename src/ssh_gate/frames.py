"""One SSH channel, carried over a WebSocket: the wire format between the gate
and the decision service.

Each SSH session channel, and each TCP channel (`ssh -J`, `ssh -W`), is one
WebSocket. Every message is binary, and its first byte says what it is:

    0x00  control, JSON: open, tunnel, ready, resize, eof, exit, close, error
    0x01  data: stdin towards the gateway, stdout back
    0x02  stderr, from the gateway only

Binary throughout, because sftp is binary and a byte stream has no byte to
spare for framing.

The open request names what the channel runs, and nothing else gets through:
a shell, one command, or the sftp subsystem; a terminal or none. Validated
here, and again by the decision service, so a hop that mangles it cannot
widen it.

A tunnel's first control frame is `{"tunnel": {"host", "port"}}`, what ssh
was told to reach. Only the decision service turns the name into an address.
docs/decision-api.md is the whole protocol.
"""

import json
import re

CONTROL, DATA, STDERR = 0, 1, 2

KINDS = ('shell', 'exec', 'sftp')
# A command line longer than this is a script, and belongs in a file.
MAX_COMMAND = 8192
# What a control frame may be; data frames are bounded by the sender's reads.
MAX_CONTROL = 64 * 1024
_TERM = re.compile(r'^[A-Za-z0-9._+-]{1,64}$')
_HOST = re.compile(r'^[A-Za-z0-9.-]{1,129}$')


class FrameError(ValueError):
    pass


def control(body):
    return bytes([CONTROL]) + json.dumps(body, separators=(',', ':')).encode()


def data(chunk):
    return bytes([DATA]) + bytes(chunk)


def stderr(chunk):
    return bytes([STDERR]) + bytes(chunk)


def parse(message):
    """(kind, payload): a dict for control, bytes otherwise. FrameError for
    anything that is not one of the three."""
    if not isinstance(message, (bytes, bytearray)) or not message:
        raise FrameError('Not a channel frame.')
    kind, payload = message[0], bytes(message[1:])
    if kind == CONTROL:
        if len(payload) > MAX_CONTROL:
            raise FrameError('Control frame too large.')
        try:
            body = json.loads(payload)
        except ValueError:
            raise FrameError('Control frame is not JSON.') from None
        if not isinstance(body, dict):
            raise FrameError('Control frame is not an object.')
        return CONTROL, body
    if kind in (DATA, STDERR):
        return kind, payload
    raise FrameError(f'Unknown frame type {kind}.')


def size(body):
    """{'cols', 'rows'} clamped to something a PTY can be, or None."""
    if not isinstance(body, dict):
        return None
    try:
        cols = min(max(int(body.get('cols')), 1), 1000)
        rows = min(max(int(body.get('rows')), 1), 1000)
    except (TypeError, ValueError):
        return None
    return {'cols': cols, 'rows': rows}


def open_spec(body):
    """The channel an open request asks for, normalized, or FrameError.

    {'kind': 'shell' | 'exec' | 'sftp', 'command': str or None,
     'pty': {'term', 'cols', 'rows'} or None}
    """
    if not isinstance(body, dict):
        raise FrameError('The open request is not an object.')
    kind = body.get('kind')
    if kind not in KINDS:
        raise FrameError(f'A channel runs one of {", ".join(KINDS)}.')
    command = body.get('command')
    if kind == 'exec':
        if not isinstance(command, str) or not command.strip():
            raise FrameError('exec needs a command.')
        if len(command.encode()) > MAX_COMMAND or '\x00' in command:
            raise FrameError(f'A command is at most {MAX_COMMAND} bytes, without NUL.')
    else:
        command = None
    pty = body.get('pty')
    if pty is not None:
        dims = size(pty)
        term = pty.get('term') if isinstance(pty, dict) else None
        if dims is None or not isinstance(term, str) or not _TERM.match(term):
            raise FrameError('A terminal needs a type and a size.')
        pty = {'term': term, **dims}
    # sftp is a byte protocol; a terminal under it would translate line ends
    # and corrupt every file it carried.
    if kind == 'sftp' and pty is not None:
        raise FrameError('sftp runs without a terminal.')
    return {'kind': kind, 'command': command, 'pty': pty}


def tunnel_spec(body):
    """{'host', 'port'}: where a tunnel asks to go, as ssh sent it, or
    FrameError. A name, never an address: what it reaches is the decision
    service's."""
    if not isinstance(body, dict):
        raise FrameError('The tunnel request is not an object.')
    host, port = body.get('host'), body.get('port')
    if not isinstance(host, str) or not _HOST.match(host):
        raise FrameError('A tunnel names a device.')
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise FrameError('A tunnel names a port from 1 to 65535.')
    return {'host': host, 'port': port}
