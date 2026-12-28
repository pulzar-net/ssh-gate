"""The gate's host keys: read from files mounted at deploy, or, with
HOST_KEY_GENERATE, one new Ed25519 key written where the first file should be.
No key ships with the image."""

import base64
import hashlib
import logging
import os

import asyncssh

log = logging.getLogger('ssh_gate.hostkeys')


def fingerprint(public_key):
    """SHA256:... for an OpenSSH public key line."""
    digest = hashlib.sha256(base64.b64decode(public_key.split()[1])).digest()
    return 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def _generate(path):
    key = asyncssh.generate_private_key('ssh-ed25519')
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    # O_EXCL: two replicas starting together must not overwrite each other's.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(key.export_private_key('openssh'))
    log.warning('generated a new host key at %s: clients will see a new host key '
                'unless it is kept', path)


def load(files, generate=False):
    if generate and files and not os.path.exists(files[0]):
        try:
            _generate(files[0])
        except FileExistsError:
            pass
    keys = []
    for path in files:
        if not os.path.exists(path):
            raise FileNotFoundError(f'No host key at {path}. Mount one, or set '
                                    'HOST_KEY_GENERATE=true to make one.')
        keys.append(asyncssh.read_private_key(path))
    for key in keys:
        log.info('host key %s %s', key.get_algorithm(),
                 fingerprint(key.export_public_key('openssh').decode()))
    return keys
