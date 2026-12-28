"""The proof of a login, and a reference check of it.

The gate does not decide that a login is good: it hands the decision service
the signed `publickey` request the client sent, the session identifier it
covers, and the signature, and the decision service checks them itself. So a
gate that lies, or a bug here, cannot claim a key the client did not hold.

`verify_userauth` is that check, for a decision service written in Python,
and the definition of it for one that is not: RFC 4252 section 7.
"""

import base64
import struct

from asyncssh import import_public_key
from asyncssh.packet import String

MSG_USERAUTH_REQUEST = 50

# What a client may sign its login with: no `ssh-rsa` (SHA-1), no DSA.
SIGNATURE_ALGS = ('ssh-ed25519', 'sk-ssh-ed25519@openssh.com', 'ecdsa-sha2-nistp256',
                  'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
                  'sk-ecdsa-sha2-nistp256@openssh.com', 'rsa-sha2-512', 'rsa-sha2-256')


class ProofRefused(ValueError):
    pass


def _string(msg, at):
    if at + 4 > len(msg):
        raise ProofRefused('The request is cut short.')
    (length,) = struct.unpack('>I', msg[at:at + 4])
    end = at + 4 + length
    if end > len(msg):
        raise ProofRefused('The request is cut short.')
    return msg[at + 4:end], end


def parse_request(msg):
    """The fields of a signed `publickey` SSH_MSG_USERAUTH_REQUEST, from the
    message type byte up to and including the public key blob."""
    if not msg or msg[0] != MSG_USERAUTH_REQUEST:
        raise ProofRefused('Not a userauth request.')
    user, at = _string(msg, 1)
    service, at = _string(msg, at)
    method, at = _string(msg, at)
    if at >= len(msg):
        raise ProofRefused('The request is cut short.')
    signed, at = msg[at], at + 1
    algorithm, at = _string(msg, at)
    blob, at = _string(msg, at)
    if at != len(msg):
        raise ProofRefused('The request has bytes past the key.')
    return {'user': user.decode('utf-8', 'replace'), 'service': service.decode('ascii', 'replace'),
            'method': method.decode('ascii', 'replace'), 'signed': signed == 1,
            'algorithm': algorithm.decode('ascii', 'replace'), 'blob': blob}


def signed_with(msg):
    """The signature algorithm a signed userauth request names, or ''."""
    try:
        return parse_request(msg)['algorithm']
    except ProofRefused:
        return ''


def verify_userauth(public_key, username, session_id, request, signature,
                    algorithms=SIGNATURE_ALGS):
    """ProofRefused unless `signature` is `public_key`'s, over this session's
    `publickey` request for `username`. Returns the request's fields.

    public_key: an OpenSSH public key line, `type base64`.
    session_id, request, signature: bytes, as the proof carries them base64.
    """
    req = parse_request(request)
    if req['user'] != username:
        raise ProofRefused('The login is for another user name.')
    if (req['service'], req['method'], req['signed']) != ('ssh-connection', 'publickey', True):
        raise ProofRefused('Not a signed publickey login.')
    if req['algorithm'] not in algorithms:
        raise ProofRefused(f'{req["algorithm"]} is not accepted.')
    try:
        kind, encoded = public_key.split()[:2]
        blob = base64.b64decode(encoded, validate=True)
    except (ValueError, AttributeError):
        raise ProofRefused('Not an OpenSSH public key.') from None
    if req['blob'] != blob:
        raise ProofRefused('The login is for another key.')
    try:
        sig_alg, _ = _string(signature, 0)
    except ProofRefused:
        raise ProofRefused('The signature is malformed.') from None
    if sig_alg.decode('ascii', 'replace') != req['algorithm']:
        raise ProofRefused('The signature is not the algorithm the request names.')
    try:
        key = import_public_key(f'{kind} {encoded}')
    except Exception:                           # noqa: BLE001 -- asyncssh's KeyImportError and kin
        raise ProofRefused('Not an OpenSSH public key.') from None
    if not session_id or not key.verify(String(session_id) + request, signature):
        raise ProofRefused('The signature does not verify.')
    return req
