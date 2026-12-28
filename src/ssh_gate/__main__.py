"""`ssh-gate` (or `python -m ssh_gate`): serve until SIGTERM."""

import asyncio
import logging
import signal
import sys

from . import __version__, hostkeys, logs
from .config import ConfigError, Settings
from .decision import DecisionClient
from .server import Gate, serve, serve_health

log = logging.getLogger('ssh_gate')


async def run(settings):
    keys = hostkeys.load(settings.host_key_files, settings.host_key_generate)
    gate = Gate(settings, DecisionClient(settings))
    server = await serve(gate, keys)
    health = await serve_health(settings)
    log.info('ssh-gate %s listening on %d, health on %d, deciding with %s',
             __version__, settings.listen_port, settings.health_port, settings.decision_url)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    server.close()
    health.close()


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ('--version', '-V'):
        print(f'ssh-gate {__version__}')
        return 0
    try:
        settings = Settings.from_env()
    except (ConfigError, OSError) as e:
        print(f'ssh-gate: {e}', file=sys.stderr)
        return 2
    logs.setup(settings.log_level, settings.log_format)
    try:
        asyncio.run(run(settings))
    except FileNotFoundError as e:
        log.error('%s', e)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
