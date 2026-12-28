"""Logging: one JSON object per line on stdout, or plain text on a terminal."""

import json
import logging
import sys
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    def format(self, record):
        out = {
            'time': datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            'level': record.levelname.lower(),
            'logger': record.name,
            'message': record.getMessage(),
            'service': 'ssh-gate',
        }
        if record.exc_info:
            out['exception'] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False)


def setup(level='INFO', fmt=''):
    handler = logging.StreamHandler(sys.stdout)
    if (fmt or ('text' if sys.stdout.isatty() else 'json')) == 'json':
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s'))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # asyncssh logs every channel request at INFO; the gate's lines say what matters.
    logging.getLogger('asyncssh').setLevel(max(logging.WARNING, root.level))
