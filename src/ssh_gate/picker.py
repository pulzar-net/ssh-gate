"""The gateway list: what `ssh <public host>` shows when the user name names
no gateway.

Type to filter, Up and Down to move, Enter to open the one selected, q or
Ctrl-C to leave. Leaving a gateway's shell comes back here.

Pure: bytes in, bytes out. The channel feeds it what the client typed and
writes what it renders; the decision service decides what is on the list and
whether the chosen gateway opens, so nothing here is a decision.
"""

import re
import unicodedata

ENTER = b'\x1b[?1049h\x1b[?25l'          # alternate screen, cursor hidden
LEAVE = b'\x1b[?25h\x1b[?1049l'          # cursor shown, back to the main screen

_KEYS = {
    b'\x1b[A': 'up', b'\x1bOA': 'up', b'\x1b[B': 'down', b'\x1bOB': 'down',
    b'\x1b[5~': 'pgup', b'\x1b[6~': 'pgdn', b'\x1b[H': 'home', b'\x1b[F': 'end',
    b'\x1b[1~': 'home', b'\x1b[4~': 'end', b'\x1bOH': 'home', b'\x1bOF': 'end',
}
_CSI = re.compile(rb'^\x1b(\[[0-9;?]*[ -/]*[@-~]|O[@-~])')


def gateway_id(gateway):
    """A gateway's id in a decision service's answer: `id`, or `eui`."""
    return (gateway or {}).get('id') or (gateway or {}).get('eui')


def printable(text, keep='\n\t'):
    """`text` with nothing a terminal would act on: every control, format and
    unassigned character (Unicode category C) dropped, except those in `keep`.

    Gateway names and the decision service's messages are written by other
    people; an escape in one must not reach somebody's terminal as one.
    """
    return ''.join(c for c in str(text if text is not None else '')
                   if c in keep or unicodedata.category(c)[0] != 'C')


def _clean(text, width):
    """`text` with nothing a terminal would act on, cut to `width` columns.

    Names are typed by the people who own the gateways; a name with an escape
    in it must not reach somebody else's terminal as one.
    """
    return printable(text or '', keep='')[:max(0, width)]


class Picker:
    def __init__(self, gateways, cols=80, rows=24, notice=None):
        self.gateways = list(gateways)
        self.cols, self.rows = cols, rows
        self.notice = notice
        self.query = ''
        self.index = 0
        self.top = 0
        self._pending = b''

    # ── state ──

    def shown(self):
        terms = self.query.lower().split()
        if not terms:
            return self.gateways

        def hay(g):
            return ' '.join(str(v or '') for v in
                            (g.get('name'), gateway_id(g), g.get('org'))).lower()
        return [g for g in self.gateways if all(t in hay(g) for t in terms)]

    def resize(self, cols, rows):
        self.cols, self.rows = max(20, cols or 80), max(6, rows or 24)

    def _page(self):
        return max(1, self.rows - 4)

    def _move(self, by):
        count = len(self.shown())
        self.index = min(max(self.index + by, 0), max(count - 1, 0))

    def feed(self, data):
        """Apply keystrokes. Returns ('open', gateway) or ('quit', None) once
        one is chosen, else None."""
        data = self._pending + bytes(data)
        self._pending = b''
        while data:
            if data.startswith(b'\x1b'):
                match = _CSI.match(data)
                if match:
                    self._key(_KEYS.get(match.group(0)))
                    data = data[match.end():]
                    continue
                if len(data) == 1:
                    return 'quit', None             # Esc on its own
                if data[1:2] in (b'[', b'O') and len(data) < 8:
                    self._pending = data            # the rest is coming
                    return None
                data = data[1:]
                continue
            byte, data = data[0], data[1:]
            if byte in (0x03, 0x04):                # Ctrl-C, Ctrl-D
                return 'quit', None
            if byte in (0x0d, 0x0a):
                shown = self.shown()
                if shown:
                    return 'open', shown[min(self.index, len(shown) - 1)]
            elif byte in (0x7f, 0x08):
                self.query = self.query[:-1]
                self.index = 0
            elif byte == 0x15:                      # Ctrl-U
                self.query, self.index = '', 0
            elif byte in (0x10, 0x0e):              # Ctrl-P, Ctrl-N
                self._move(-1 if byte == 0x10 else 1)
            elif byte == ord('q') and not self.query:
                return 'quit', None
            elif 0x20 <= byte < 0x7f and len(self.query) < 40:
                self.query += chr(byte)
                self.index = 0
        return None

    def _key(self, key):
        page = self._page()
        if key == 'up':
            self._move(-1)
        elif key == 'down':
            self._move(1)
        elif key == 'pgup':
            self._move(-page)
        elif key == 'pgdn':
            self._move(page)
        elif key == 'home':
            self.index = 0
        elif key == 'end':
            self._move(len(self.gateways))

    # ── drawing ──

    def render(self):
        shown = self.shown()
        page = self._page()
        if self.index < self.top:
            self.top = self.index
        elif self.index >= self.top + page:
            self.top = self.index - page + 1
        self.top = min(self.top, max(0, len(shown) - page))
        w = self.cols
        name_w = max(8, min(28, w - 55))
        lines = [
            '\x1b[1mGateways\x1b[0m'
            + _clean(f'  {len(shown)} of {len(self.gateways)}', w - 8),
            _clean(f'Filter: {self.query}', w) if self.query else
            '\x1b[2m' + _clean('Type to filter. Up/Down to move, Enter to open, q to leave.', w)
            + '\x1b[0m',
            '',
        ]
        for i, g in enumerate(shown[self.top:self.top + page]):
            row = (f"{_clean(g.get('name') or '(unnamed)', name_w):<{name_w}}  "
                   f"{_clean(gateway_id(g), 16):<16}  {_clean(g.get('org') or '', 14):<14}  "
                   # What Enter opens: the gateway's console (a TUI the
                   # gateway runs in place of a shell) or its shell.
                   f"{'Console' if g.get('opens') == 'tui' else 'Shell':<7}  "
                   f"{_clean(g.get('seen') or '', 12)}")
            row = _clean(row, w - 2)
            if self.top + i == self.index:
                lines.append(f'\x1b[7m> {row:<{w - 2}}\x1b[0m')
            else:
                lines.append(f'  {row}')
        if not shown:
            lines.append('  No gateway matches.' if self.query else '  No gateways.')
        while len(lines) < self.rows - 1:
            lines.append('')
        lines.append('\x1b[2m' + _clean(self.notice or '', w) + '\x1b[0m')
        body = '\r\n'.join(f'{line}\x1b[K' for line in lines[:self.rows])
        return b'\x1b[H' + body.encode() + b'\x1b[J'
