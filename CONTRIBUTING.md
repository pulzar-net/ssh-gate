# Contributing

Issues and pull requests are welcome. For a security problem, see
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
pytest -rs
```

Python 3.11 or later. `tests/test_openssh.py` also needs OpenSSH's `ssh`.

CI runs the tests on every pull request, builds and runs the image, and
installs the chart on kind.

## Changes

- The gate decides nothing. A new kind of request is a new call in
  [docs/decision-api.md](docs/decision-api.md), with
  [tests/fake_decision.py](tests/fake_decision.py) answering it.
- Anything that lets somebody in fails closed: an error, a timeout or an
  unexpected answer is a no.
- asyncssh is pinned exactly. Raising it means checking that the proof
  wrapper in `server.py` still keeps what the signature covers;
  `tests/test_gate.py` fails if it does not.
- No keys in the repository or the image. Tests generate their own.
- Say in the pull request what a user would notice: it goes into the
  [release notes](https://github.com/pulzar-net/ssh-gate/releases).

By contributing you agree that your contribution is licensed under
Apache-2.0, the license of this project.
