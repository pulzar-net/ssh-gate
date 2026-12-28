"""The pure parts: frames, the gateway list, settings, the request parser."""

import pytest

from ssh_gate import frames
from ssh_gate.config import ConfigError, Settings
from ssh_gate.picker import Picker
from ssh_gate.proof import ProofRefused, parse_request


def test_frames():
    assert frames.parse(frames.control({'a': 1})) == (frames.CONTROL, {'a': 1})
    assert frames.parse(frames.data(b'\x00\xff')) == (frames.DATA, b'\x00\xff')
    for bad in (b'', 'text', b'\x07x', b'\x00[1]', b'\x00{'):
        with pytest.raises(frames.FrameError):
            frames.parse(bad)


def test_open_spec():
    assert frames.open_spec({'kind': 'exec', 'command': 'uptime'}) == {
        'kind': 'exec', 'command': 'uptime', 'pty': None}
    assert frames.open_spec({'kind': 'shell', 'command': 'ignored',
                             'pty': {'term': 'xterm', 'cols': 5000, 'rows': 0}})['pty'] == {
        'term': 'xterm', 'cols': 1000, 'rows': 1}
    for bad in ({'kind': 'subsystem'}, {'kind': 'exec'}, {'kind': 'exec', 'command': 'a\x00b'},
                {'kind': 'exec', 'command': 'x' * (frames.MAX_COMMAND + 1)},
                {'kind': 'shell', 'pty': {'term': 'x; rm', 'cols': 80, 'rows': 24}},
                {'kind': 'sftp', 'pty': {'term': 'xterm', 'cols': 80, 'rows': 24}}):
        with pytest.raises(frames.FrameError):
            frames.open_spec(bad)


def test_tunnel_spec():
    assert frames.tunnel_spec({'host': 'plc-1.site', 'port': 22}) == {
        'host': 'plc-1.site', 'port': 22}
    for bad in ({'host': '10.0.0.1:22', 'port': 22}, {'host': 'a b', 'port': 22},
                {'host': 'plc', 'port': 0}, {'host': 'plc', 'port': True}, 'plc'):
        with pytest.raises(frames.FrameError):
            frames.tunnel_spec(bad)


GATEWAYS = [{'name': 'North barn', 'id': 'gw-north', 'org': 'Acme', 'seen': '2 min ago'},
            {'name': 'Lake house', 'eui': '0016c001ff10a2b3', 'org': 'Example',
             'seen': '1 h ago', 'opens': 'tui'},
            {'name': 'Evil\x1b]0;pwned\x07', 'id': 'gw-evil', 'org': 'X'}]


def test_picker_moves_and_opens():
    p = Picker(GATEWAYS, 80, 10)
    assert p.feed(b'\x1b[B') is None and p.index == 1
    assert p.feed(b'\r') == ('open', GATEWAYS[1])


def test_picker_filters():
    p = Picker(GATEWAYS, 80, 10)
    assert p.feed(b'lake') is None and p.shown() == [GATEWAYS[1]]
    assert p.feed(b'\x7f' * 4 + b'north') is None and p.shown() == [GATEWAYS[0]]
    assert p.feed(b'\r')[1] is GATEWAYS[0]
    # By id too, whichever field the decision service used.
    p = Picker(GATEWAYS)
    assert p.feed(b'0016c0') is None and p.shown() == [GATEWAYS[1]]


def test_picker_keys_split_across_reads():
    p = Picker(GATEWAYS, 80, 10)
    assert p.feed(b'\x1b[') is None and p.feed(b'B') is None and p.index == 1
    assert p.feed(b'q') == ('quit', None)
    assert Picker(GATEWAYS).feed(b'\x03') == ('quit', None)
    assert Picker(GATEWAYS).feed(b'\x1b') == ('quit', None)


def test_picker_never_writes_a_name_raw():
    screen = Picker(GATEWAYS, 80, 10).render()
    assert b'pwned' in screen and b'\x1b]0;' not in screen
    assert screen.count(b'\r\n') == 9
    assert b'Console' in screen and b'Shell' in screen


def test_settings_need_a_decision_service(monkeypatch):
    for name in ('DECISION_URL', 'DECISION_AUTH', 'OIDC_ISSUER', 'OIDC_TOKEN_URL',
                 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'DECISION_TOKEN'):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError):
        Settings.from_env()
    monkeypatch.setenv('DECISION_URL', 'https://decide.example/ssh-gate/')
    with pytest.raises(ConfigError, match='OIDC'):
        Settings.from_env()
    monkeypatch.setenv('OIDC_ISSUER', 'https://id.example/realms/x')
    monkeypatch.setenv('OIDC_CLIENT_ID', 'ssh-gate')
    with pytest.raises(ConfigError, match='SECRET'):
        Settings.from_env()
    monkeypatch.setenv('OIDC_CLIENT_SECRET', 's3cret')
    s = Settings.from_env()
    assert s.decision_url == 'https://decide.example/ssh-gate'
    assert s.oidc_issuer == 'https://id.example/realms/x'
    monkeypatch.setenv('DECISION_AUTH', 'magic')
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_settings_read_secrets_from_files(monkeypatch, tmp_path):
    secret = tmp_path / 'token'
    secret.write_text('from-a-file\n')
    monkeypatch.setenv('DECISION_URL', 'http://decide:8080')
    monkeypatch.setenv('DECISION_AUTH', 'token')
    monkeypatch.setenv('DECISION_TOKEN_FILE', str(secret))
    assert Settings.from_env().decision_token == 'from-a-file'


def test_request_parser_refuses_junk():
    for bad in (b'', b'\x32', b'\x33' + b'\x00' * 20, b'\x32\x00\x00\x00\xff'):
        with pytest.raises(ProofRefused):
            parse_request(bad)


def test_printable():
    from ssh_gate.picker import printable
    assert printable('a\x1b[2Jb\x07c\x9bd\u200be\n\tf') == 'a[2Jbcde\n\tf'
    assert printable('line\nnext', keep='') == 'linenext'
    assert printable(None) == '' and printable(42) == '42'
