"""The whole path with OpenSSH's own `ssh`: the client, the gate, the real
DecisionClient (client-credentials token included) and a decision service
written from docs/decision-api.md (fake_decision.py).

Skipped without an `ssh` binary; CI runs it with -rs so a skip shows.
"""

import asyncio
import os
import shutil
import socket

import asyncssh
import pytest
from aiohttp import web

from fake_decision import CLIENT_ID, CLIENT_SECRET, Decision
from ssh_gate import server
from ssh_gate.config import Settings
from ssh_gate.decision import DecisionClient

SSH = shutil.which('ssh')
pytestmark = pytest.mark.skipif(SSH is None, reason='no OpenSSH client')


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


async def ssh(port, keyfile, *args, stdin=b''):
    proc = await asyncio.create_subprocess_exec(
        SSH, '-F', '/dev/null', '-p', str(port), '-i', keyfile,
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
        '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'BatchMode=yes', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10',
        *args, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(proc.communicate(stdin), 60)
    return proc.returncode, out, err


def write_key(path, key):
    with open(path, 'wb') as f:
        f.write(key.export_private_key('openssh'))
    os.chmod(path, 0o600)


def test_openssh_through_the_gate(tmp_path):
    user = asyncssh.generate_private_key('ssh-ed25519')
    stranger = asyncssh.generate_private_key('ssh-ed25519')
    host = asyncssh.generate_private_key('ssh-ed25519')
    key, other = str(tmp_path / 'id_user'), str(tmp_path / 'id_stranger')
    write_key(key, user)
    write_key(other, stranger)
    known = ' '.join(user.export_public_key('openssh').decode().split()[:2])
    decision = Decision(known)

    async def go():
        runner = web.AppRunner(decision.app())
        await runner.setup()
        api_port = free_port()
        await web.TCPSite(runner, '127.0.0.1', api_port).start()
        base = f'http://127.0.0.1:{api_port}'
        s = Settings(decision_url=f'{base}/gate', decision_auth='oidc',
                     oidc_token_url=f'{base}/token', oidc_client_id=CLIENT_ID,
                     oidc_client_secret=CLIENT_SECRET, public_host='ssh.example.com')
        s.validate()
        gate = server.Gate(s, DecisionClient(s))
        port = free_port()
        srv = await server.serve(gate, [host], '127.0.0.1', port)
        try:
            # One command on a named gateway: stdout, stderr and exit status
            # come through apart.
            rc, out, err = await ssh(port, key, 'north@127.0.0.1', 'uptime')
            assert (rc, out) == (3, b'gw-north ran uptime\n'), (rc, out, err)
            assert b'a line on stderr' in err

            # A shell without a terminal, to a gateway named in the user name.
            rc, out, err = await ssh(port, key, '-T', 'lake@127.0.0.1', stdin=b'hi\nexit\n')
            assert rc == 0 and out.startswith(b'echo: hi'), (rc, out, err)

            # A login that needs an approval: the link on stderr, then the
            # command once the decision service says approved.
            rc, out, err = await ssh(port, key, 'pending-north@127.0.0.1', 'hostname')
            assert b'https://console.example/approve#one-time' in err, err
            assert b'Approved.' in err and out == b'gw-north ran hostname\n', (rc, out, err)

            # A gateway name and an error with escapes in them: printed, but
            # with nothing a terminal would act on.
            rc, out, err = await ssh(port, key, 'pending-evil@127.0.0.1', 'id')
            assert rc == 255 and b'Evil[2J barn' in err and b'Gone[2J away' in err, (rc, err)
            assert b'\x1b' not in err and b'\x07' not in err, err

            # A user name that names no gateway, and no terminal for the list.
            rc, out, err = await ssh(port, key, 'nobody@127.0.0.1', 'ls')
            assert rc == 2 and b'No gateway is named nobody.' in err, (rc, err)
            assert b'ssh <gateway>@ssh.example.com' in err, err

            # `ssh -W`, which is what `ssh -J` runs: bytes both ways.
            rc, out, err = await ssh(port, key, '-W', 'plc-1:22', 'north@127.0.0.1',
                                     stdin=b'hello\n')
            assert out == b'HELLO\n', (rc, out, err)
            rc, out, err = await ssh(port, key, '-W', 'plc-2:22', 'north@127.0.0.1')
            assert rc != 0 and out == b'', (rc, out, err)

            # A key the decision service does not know never signs in.
            rc, out, err = await ssh(port, other, 'north@127.0.0.1', 'uptime')
            assert rc == 255 and b'Permission denied' in err, (rc, err)

            # Every call came with the gate's token and the client's address,
            # and every connection was reported closed.
            await asyncio.sleep(0.5)
            assert decision.calls and all(ip == '127.0.0.1' for _, _, ip in decision.calls)
            approved = [c for c, v in decision.connections.items() if v['state'] == 'approved']
            assert set(approved) <= set(decision.closed), (approved, decision.closed)
            assert {c['gateway'] for c in decision.channels} == {'gw-north', 'gw-lake', 'gw-evil'}
        finally:
            srv.close()
            await srv.wait_closed()
            await runner.cleanup()

    asyncio.run(go())
