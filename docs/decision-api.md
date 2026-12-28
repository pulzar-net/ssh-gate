# The decision API

ssh-gate decides nothing. It asks a decision service about every key, login,
approval and channel, and relays each channel to it. This is the whole API a
decision service implements: five HTTP calls and two WebSockets, under one
base URL (`DECISION_URL`), for example `https://api.example.com/internal/ssh-gate`.

`tests/fake_decision.py` is a complete implementation in about 200 lines,
written from this page, and the gate's end-to-end test runs against it.

## Who is calling

Every request carries the gate's own credential:

```
Authorization: Bearer <token>
User-Agent: ssh-gate/<version>
X-Real-IP: <the SSH client's address>
```

The token is an OAuth 2.0 client-credentials access token from your OpenID
Connect provider (`DECISION_AUTH=oidc`), or a static token
(`DECISION_AUTH=token`). Check it on every request, WebSocket upgrades
included, and accept only the gate's identity: only then believe
`X-Real-IP` and `clientIp`.

## Failing closed

The gate treats anything but the answers below as a no: an error, a timeout,
a status it does not expect, or JSON it cannot read. Errors are
`{"error": "<said to the person>", "reason": "<a short code>"}` with a 4xx or
5xx status. `error` is printed on the person's terminal, so write it for
them.

## 1. `POST /keys/check`

Before the client signs anything: is this a key worth asking for a signature?

```json
{"publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..."}
```

Answer `200 {"known": true}` for a key you would let sign in, anything else
for no. Say only yes or no: the caller is not authenticated yet, and this is
how a scanner would learn which keys you know. The gate asks at most
`MAX_KEYS_OFFERED` times per connection and `PREAUTH_CHECKS` at once.

## 2. `POST /connections`

The client signed in with a key you said you know. This is the login, with
its proof:

```json
{
  "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
  "username": "north-barn",
  "sessionId": "<base64>",
  "request": "<base64>",
  "signature": "<base64>",
  "clientIp": "203.0.113.7",
  "clientVersion": "SSH-2.0-OpenSSH_9.6"
}
```

**Check the proof yourself.** `request` is the client's
`SSH_MSG_USERAUTH_REQUEST`, from its message type byte (50) through the
public key blob; `signature` is the SSH signature that followed it. Per
RFC 4252 section 7, refuse unless:

- the request's user is `username`, its service `ssh-connection`, its method
  `publickey`, and its "signed" flag is true;
- its algorithm is one you accept, and the signature names the same one (the
  gate offers no `ssh-rsa`, which is SHA-1, and no DSA);
- its key blob is `publicKey`'s;
- the signature verifies, with that key, over `string(sessionId) || request`.

`ssh_gate.proof.verify_userauth` does exactly this, and is the reference for
a service in another language. The session identifier is unique per
connection: record it and refuse one you have seen, so a recorded proof
cannot be replayed.

`username` is what the person typed before the `@`. What it means is yours:
usually a gateway's name or id, which becomes `gateway` below. A name that
matches nothing is not an error: answer without a gateway and the gate shows
the gateway list on a terminal.

Answer `201`:

```json
{
  "connection": "c0ffee00-...",
  "state": "approved",
  "user": "tech@example.com",
  "gateway": {"id": "gw-north", "name": "North barn"},
  "interval": 2,
  "approval": {"url": "https://console.example.com/ssh-approve#<code>", "expiresIn": 300},
  "notice": {"message": "No gateway is named north-bran.", "reason": "unmatched"}
}
```

- `connection`: your id for it, used in every path below.
- `state`: `approved`, or `pending` when a person has to approve this login
  in a browser first (a new key, a new network: your rules). Anything else
  is refused.
- `gateway`: `{}` when the user name named none. `eui` is read as `id` if
  `id` is absent.
- `approval`, for `pending` only: the link the gate prints on the first
  channel's stderr, and how long it works. Make the link single-use and
  bound to this connection, and have the person sign in to follow it.
- `interval`: seconds between the gate's status polls while it waits.
- `notice`, optional: `message` is printed when the name matched nothing;
  with `reason: "ambiguous"` it is shown above the gateway list.

## 3. `GET /connections/{id}`

Asked every `interval` while a login waits for its approval, and every
`RECHECK_SECONDS` for as long as the connection lasts.

```json
{"state": "approved"}
```

`state` is `pending`, `approved`, `refused`, `expired` or `closed`, with an
optional `reason`. `refused`, `expired`, `closed`, `404` or `410` end the
connection: this is how a removed key, a revoked approval or a person no
longer allowed in is cut off within `RECHECK_SECONDS`. A network error is
not taken as an answer; the gate asks again next time.

## 4. `POST /connections/{id}/close`

The client went away. `{"reason": "client-closed"}`; answer `200`. For your
records only.

## 5. `GET /connections/{id}/gateways`

The gateway list, for a terminal login whose user name named no gateway:

```json
{
  "result": [
    {"id": "gw-north", "name": "North barn", "org": "Acme", "seen": "2 min ago", "opens": "shell"}
  ],
  "withoutCertificates": 0
}
```

Only gateways this person may open. `org` and `seen` are display text.
`opens: "tui"` labels the row Console rather than Shell. A non-zero
`withoutCertificates` is said under the list (gateways the person could open
but that you cannot reach yet). Names are shown with control characters
removed, so a name cannot write escapes to somebody's terminal.

## 6. WebSocket `/connections/{id}/channel`

One per SSH session channel: a shell, one command, or sftp. `ws://` or
`wss://` on the same base URL, same headers. Every message is binary and its
first byte is its type:

| byte | type    | payload                                    |
|------|---------|--------------------------------------------|
| 0x00 | control | a JSON object                              |
| 0x01 | data    | stdin towards the gateway, stdout back     |
| 0x02 | stderr  | from the gateway only                      |

The gate's first message:

```json
{"open": {"kind": "exec", "command": "uptime", "pty": null}, "gateway": "gw-north"}
```

- `kind` is `shell`, `exec` or `sftp`; `command` only for `exec` (at most
  8192 bytes, no NUL); `pty` is `{"term", "cols", "rows"}` or null, never
  with `sftp`. Validate it again (`ssh_gate.frames.open_spec`).
- `gateway` is the id chosen: from the login, or from the list. **Check
  again** that this connection may open it: the gate only passes on what the
  person chose.

Then, from the gate: data frames, `{"resize": {"cols", "rows"}}`,
`{"eof": true}`, and `{"close": true}` when the client closes the channel.
From you: data and stderr frames, then `{"exit": <status>}`, or
`{"error": "<said to the person>"}` to end it with exit status 255. Close the
socket after either.

How you reach the gateway is yours. In Pulzr's deployment the decision
service hands the channel to gateway-link, which opens its own SSH
connection with a short-lived certificate for that gateway alone; the gate
never holds a gateway credential.

## 7. WebSocket `/connections/{id}/tunnel`

One per TCP channel: `ssh -J <gate> device` and `ssh -W`. The gate's first
message:

```json
{"tunnel": {"host": "plc-1", "port": 22}}
```

`host` is a name as the person typed it (letters, digits, dots, dashes; never
an address the gate resolved). What it reaches is yours to decide. Answer
`{"ready": true}` once the far end answers, or `{"error": "..."}`; the gate
waits `TUNNEL_TIMEOUT` seconds. Then data frames both ways, carrying the
person's own SSH to the device unread, and `{"close": true}` from either
side.

A connection still `pending` gets no tunnel: `ssh -J` shows only the
refusal, so the gate puts the approval link in it and the person connects
again after approving.

## Versioning

This is version 1. A later version adds fields; it does not change the
meaning of these. A decision service ignores fields it does not know, and so
does the gate.
