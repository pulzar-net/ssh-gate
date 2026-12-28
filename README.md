# ssh-gate

An SSH front door that decides nothing. People use their own OpenSSH client
and their own key:

```
ssh north-barn@ssh.example.com          # a shell on a gateway
ssh north-barn@ssh.example.com uptime   # one command
sftp north-barn@ssh.example.com         # files
ssh ssh.example.com                     # pick from the gateways you may open
ssh -J ssh.example.com plc-1            # your own SSH to a device behind one
```

Every key, login, approval and channel is the answer of a **decision
service** you run: your API, your users, your rules, your records. ssh-gate
terminates SSH, asks, and relays each channel to the decision service over a
WebSocket. It holds a host key and its own client credential, and nothing
else: no user list, no gateway credential, no route to a gateway, no
database.

- **Keys only.** Public-key authentication, nothing else. The signed login is
  handed to the decision service as proof, which checks the signature itself
  ([`proof.py`](src/ssh_gate/proof.py) is the reference), so the gate cannot
  claim a key the client did not hold.
- **Approval in the browser.** A login can be held until somebody approves
  it at a link the gate prints on the person's terminal.
- **Revocation that sticks.** Each connection is asked about again every
  `RECHECK_SECONDS`; an answer that it is over closes it.
- **Modern algorithms only.** AES-GCM, curve25519 or ML-KEM hybrid key
  exchange, Ed25519, ECDSA and RSA-SHA2 signatures; no SHA-1, no CBC, no
  chacha20-poly1305 (Terrapin), no compression.
- **Bounded before authentication**, the way sshd's MaxStartups is: per
  address, in total, per minute, with a penalty for an address that keeps
  failing.
- **Nothing else gets through.** No remote forwarding, agent or X11; a
  channel runs a shell, one command or sftp.

## How it fits

```
person ──ssh──▶ ssh-gate ──https──▶ decision service: keys, logins, approvals, rechecks
                   │                       │
                   └─────────ws───────────▶│ channel / tunnel ──▶ the gateway, however you reach it
```

The decision service implements [the decision API](docs/decision-api.md):
five HTTP calls and two WebSockets. How it reaches a gateway once it says
yes is its own business. One way: a short-lived SSH certificate for that
gateway alone, minted for each channel, so no long-lived credential exists
to steal.

## Run it

Against any decision service, with a client at any OpenID Connect provider:

```bash
docker run -p 22:2222 \
  -e DECISION_URL=https://api.example.com/internal/ssh-gate \
  -e OIDC_ISSUER=https://id.example.com/realms/ops \
  -e OIDC_CLIENT_ID=ssh-gate \
  -e OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc \
  -e PUBLIC_HOST=ssh.example.com \
  -v /srv/ssh-gate/ssh_host_ed25519_key:/etc/ssh-gate/ssh_host_ed25519_key:ro \
  -v /srv/ssh-gate/oidc-secret:/run/secrets/oidc:ro \
  ghcr.io/pulzar-net/ssh-gate:0.1.0
```

Make the host key once with `ssh-keygen -t ed25519 -N '' -f ssh_host_ed25519_key`
and keep it: a new one is a warning on every client. No key ships in the
image; `HOST_KEY_GENERATE=true` makes one in the container for trying it
out.

On Kubernetes:

```bash
helm install ssh-gate oci://ghcr.io/pulzar-net/charts/ssh-gate \
  --set publicHost=ssh.example.com \
  --set decision.url=http://decision.ops.svc:8080/internal/ssh-gate \
  --set oidc.issuer=https://id.example.com/realms/ops \
  --set oidc.existingSecret=ssh-gate-oidc
```

The chart makes an Ed25519 host key once and keeps it across upgrades and
uninstalls, or mounts yours (`hostKey.existingSecret`). Its Service is a
LoadBalancer on port 22 with `externalTrafficPolicy: Local`, so the gate sees
each client's real address. [`values.yaml`](charts/ssh-gate/values.yaml)
has the rest.

## Settings

| Variable | Default | |
|---|---|---|
| `DECISION_URL` | (required) | The decision API's base URL |
| `DECISION_AUTH` | `oidc` | `oidc`, `token`, or `none` (development only) |
| `OIDC_ISSUER` / `OIDC_TOKEN_URL` | | The issuer (token endpoint discovered), or the token endpoint |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | The gate's client; client-credentials grant, secret sent as HTTP Basic |
| `OIDC_SCOPE`, `OIDC_AUDIENCE` | | Sent with the token request when set |
| `DECISION_TOKEN` | | A static bearer token, for `DECISION_AUTH=token` |
| `DECISION_CA_FILE` | | A PEM bundle to trust for the decision service |
| `PUBLIC_HOST` | `localhost` | What people type after `ssh`, for the lines the gate prints |
| `HOST_KEY_FILES` | `/etc/ssh-gate/ssh_host_ed25519_key` | Comma-separated private keys |
| `HOST_KEY_GENERATE` | `false` | Write a new Ed25519 key to the first path if it is missing |
| `LISTEN_PORT`, `HEALTH_PORT` | `2222`, `2223` | SSH, and `GET /health` |
| `RECHECK_SECONDS` | `60` | How often a live connection is asked about again |
| `IDLE_SECONDS` | `900` | A connection with no channel open this long is closed |
| `LOGIN_TIMEOUT` | `20` | Seconds to finish authenticating |
| `MAX_KEYS_OFFERED` | `8` | Keys one connection may try |
| `MAX_UNAUTH_PER_IP`, `MAX_UNAUTH` | `4`, `64` | Unauthenticated connections per address, and in all |
| `CONNECTS_PER_MINUTE` | `30` | New connections per address per minute |
| `FAILURES_BEFORE_PENALTY`, `PENALTY_SECONDS` | `10`, `600` | An address that keeps failing is refused for a while |
| `MAX_CHANNELS` | `8` | Channels per connection |
| `PREAUTH_CHECKS` | `16` | Key checks waiting at once before sign-in |
| `TUNNEL_TIMEOUT` | `45` | Seconds a `-J` hop waits for the far end |
| `SERVER_VERSION` | `ssh-gate` | The SSH version string's software part |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, JSON | `LOG_FORMAT=text` for plain lines |

Any `*_SECRET` or `*_TOKEN` setting can be read from a file instead: set
`NAME_FILE` to its path.

## Tests

```bash
pip install -e '.[test]'
pytest -rs
```

`tests/test_gate.py` drives the gate with asyncssh's client: the algorithm
list, the refusals, the proof for every key type, tunnels, the
pre-authentication limits. `tests/test_openssh.py` runs OpenSSH's own `ssh`
through the gate and the real client-credentials flow to
[a decision service](tests/fake_decision.py) written from the API page
alone. CI also runs the image, and installs the chart on kind.

## License

Apache-2.0. See [LICENSE](LICENSE).
