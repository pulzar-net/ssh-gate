# Security

ssh-gate faces the internet and stands between people and the machines they
reach through it, so a vulnerability here can matter a lot. Please report
one privately.

## Reporting

Use GitHub's private vulnerability reporting: **Security**, then **Report a
vulnerability**, on this repository. Or email joseph@pulzr.net.

Include what you found, how to reproduce it, and which version or commit.
You will get an answer within a week. Please give us a reasonable time to
fix it before you publish.

## Supported versions

The latest release, and `main`.

## In scope

- Signing in without a key the decision service accepted, or with a proof
  that `proof.verify_userauth` accepts for a key the client did not hold.
- A channel or tunnel opening before the decision service said yes, or
  after it said the connection is over.
- Anything other than a shell, one command, sftp or a decided tunnel
  getting through: forwarding, agent, X11, another subsystem.
- A gateway name or a decision service message reaching a terminal with its
  escapes intact.
- Weak algorithms negotiated, or a downgrade.
- Crashes, unbounded memory or a way around the pre-authentication limits.
- Secrets (the client secret, tokens, the host key) in logs.

## Out of scope

- `DECISION_AUTH=none` and `HOST_KEY_GENERATE=true`, which are for trying it
  out.
- Your decision service's own decisions.
- Volumetric floods: put the gate behind a load balancer that limits them.
