"""Settings, from the environment. README.md lists them.

Any setting ending in _SECRET or _TOKEN can instead be read from a file:
set NAME_FILE to its path (a mounted Kubernetes Secret, a Docker secret).
"""

import os
from dataclasses import dataclass, field


class ConfigError(ValueError):
    pass


def _env(name, default=''):
    return os.getenv(name, default).strip()


def _secret(name):
    path = _env(f'{name}_FILE')
    if path:
        with open(path, encoding='utf-8') as f:
            return f.read().strip()
    return _env(name)


def _int(name, default):
    try:
        return int(_env(name, str(default)))
    except ValueError:
        raise ConfigError(f'{name} is not a whole number.') from None


def _float(name, default):
    try:
        return float(_env(name, str(default)))
    except ValueError:
        raise ConfigError(f'{name} is not a number.') from None


def _bool(name, default=False):
    value = _env(name, 'true' if default else 'false').lower()
    if value in ('1', 'true', 'yes', 'on'):
        return True
    if value in ('0', 'false', 'no', 'off', ''):
        return False
    raise ConfigError(f'{name} is true or false.')


@dataclass
class Settings:
    # The decision service.
    decision_url: str = ''
    decision_auth: str = 'oidc'         # oidc | token | none
    decision_token: str = ''
    decision_ca_file: str = ''
    oidc_issuer: str = ''
    oidc_token_url: str = ''
    oidc_client_id: str = ''
    oidc_client_secret: str = ''
    oidc_scope: str = ''
    oidc_audience: str = ''
    decision_timeout: float = 10.0

    # What people type, for the lines the gate prints.
    public_host: str = 'localhost'
    server_version: str = 'ssh-gate'

    listen_host: str = '0.0.0.0'
    listen_port: int = 2222
    health_port: int = 2223
    host_key_files: list = field(default_factory=lambda: ['/etc/ssh-gate/ssh_host_ed25519_key'])
    # Write a new Ed25519 key to the first HOST_KEY_FILES path when there is
    # none. For trying it out: a key that changes with each container is a
    # warning on every client.
    host_key_generate: bool = False

    # Authentication must finish in this; an approval is waited for
    # afterwards, on a channel, so this stays short.
    login_timeout: int = 20
    # Keys one connection may offer. OpenSSH tries every key in the agent, so
    # this is generous for a person and small for a scanner.
    max_keys_offered: int = 8
    # Unauthenticated connections: per address and in total. Past either, a
    # new one is dropped before the key exchange.
    max_unauth_per_ip: int = 4
    max_unauth: int = 64
    # New connections an address may open per minute.
    connects_per_minute: int = 30
    # An address whose connections end without signing in this many times in
    # PENALTY_SECONDS is refused for PENALTY_SECONDS.
    failures_before_penalty: int = 10
    penalty_seconds: int = 600
    max_channels: int = 8
    # A connection with no channel open for this long is closed.
    idle_seconds: int = 900
    recheck_seconds: float = 60.0
    # Decision calls that may wait at once for connections not yet signed in.
    preauth_checks: int = 16
    # A tunnel waits for the decision service to say the far end answered.
    tunnel_timeout: float = 45.0

    log_level: str = 'INFO'
    log_format: str = ''                # json | text; default json unless a terminal

    @classmethod
    def from_env(cls):
        s = cls(
            decision_url=_env('DECISION_URL').rstrip('/'),
            decision_auth=_env('DECISION_AUTH', 'oidc').lower(),
            decision_token=_secret('DECISION_TOKEN'),
            decision_ca_file=_env('DECISION_CA_FILE'),
            oidc_issuer=_env('OIDC_ISSUER').rstrip('/'),
            oidc_token_url=_env('OIDC_TOKEN_URL'),
            oidc_client_id=_env('OIDC_CLIENT_ID'),
            oidc_client_secret=_secret('OIDC_CLIENT_SECRET'),
            oidc_scope=_env('OIDC_SCOPE'),
            oidc_audience=_env('OIDC_AUDIENCE'),
            decision_timeout=_float('DECISION_TIMEOUT', 10),
            public_host=_env('PUBLIC_HOST', 'localhost'),
            server_version=_env('SERVER_VERSION', 'ssh-gate'),
            listen_host=_env('LISTEN_HOST', '0.0.0.0'),
            listen_port=_int('LISTEN_PORT', 2222),
            health_port=_int('HEALTH_PORT', 2223),
            host_key_files=[p.strip() for p in
                            _env('HOST_KEY_FILES', '/etc/ssh-gate/ssh_host_ed25519_key').split(',')
                            if p.strip()],
            host_key_generate=_bool('HOST_KEY_GENERATE'),
            login_timeout=_int('LOGIN_TIMEOUT', 20),
            max_keys_offered=_int('MAX_KEYS_OFFERED', 8),
            max_unauth_per_ip=_int('MAX_UNAUTH_PER_IP', 4),
            max_unauth=_int('MAX_UNAUTH', 64),
            connects_per_minute=_int('CONNECTS_PER_MINUTE', 30),
            failures_before_penalty=_int('FAILURES_BEFORE_PENALTY', 10),
            penalty_seconds=_int('PENALTY_SECONDS', 600),
            max_channels=_int('MAX_CHANNELS', 8),
            idle_seconds=_int('IDLE_SECONDS', 900),
            recheck_seconds=_float('RECHECK_SECONDS', 60),
            preauth_checks=_int('PREAUTH_CHECKS', 16),
            tunnel_timeout=_float('TUNNEL_TIMEOUT', 45),
            log_level=_env('LOG_LEVEL', 'INFO').upper(),
            log_format=_env('LOG_FORMAT').lower(),
        )
        s.validate()
        return s

    def validate(self):
        """ConfigError for a setting the gate cannot run with. Fails closed:
        no decision service, or no way to authenticate to it, is a stop."""
        if not self.decision_url.startswith(('http://', 'https://')):
            raise ConfigError('DECISION_URL is the decision service base URL, http(s)://...')
        if self.decision_auth == 'oidc':
            if not (self.oidc_issuer or self.oidc_token_url):
                raise ConfigError('DECISION_AUTH=oidc needs OIDC_ISSUER or OIDC_TOKEN_URL.')
            if not (self.oidc_client_id and self.oidc_client_secret):
                raise ConfigError('DECISION_AUTH=oidc needs OIDC_CLIENT_ID and '
                                  'OIDC_CLIENT_SECRET (or OIDC_CLIENT_SECRET_FILE).')
        elif self.decision_auth == 'token':
            if not self.decision_token:
                raise ConfigError('DECISION_AUTH=token needs DECISION_TOKEN '
                                  '(or DECISION_TOKEN_FILE).')
        elif self.decision_auth != 'none':
            raise ConfigError('DECISION_AUTH is oidc, token or none.')
        if not self.host_key_files:
            raise ConfigError('HOST_KEY_FILES names at least one key.')
        if not self.public_host:
            raise ConfigError('PUBLIC_HOST is the name people type after ssh.')
        if self.log_format not in ('', 'json', 'text'):
            raise ConfigError('LOG_FORMAT is json or text.')
