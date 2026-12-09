"""Liveness between the detonation host and the monitor box (SANDBOX.md, layers 6 and 7).

The host writes one line a second down a TX-only serial line. A line carries a counter and a
hash of the host's tripwire log so far. It is not signed: the key would live on the host, and a
host that has been taken over can sign anything, so a signature would prove nothing. The line is
a liveness signal and a record, nothing more.

The monitor side opens the power relay (K3) after MISSES missed seconds, on a PANIC line, or on
any line it cannot parse. The relay is normally open, so if the monitor itself dies, the host
loses power too.
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import BinaryIO, Callable

MISSES = 3
LINE = re.compile(rb"^HB (\d{1,12}) ([0-9a-f]{16})\n$")


def beat(counter: int, tripwire_log: bytes) -> bytes:
    return b"HB %d %s\n" % (counter, hashlib.sha256(tripwire_log).hexdigest()[:16].encode())


def panic(reason: str) -> bytes:
    return b"PANIC " + reason.encode("ascii", "replace")[:60] + b"\n"


class Monitor:
    def __init__(self, open_relay: Callable[[str], None], misses: int = MISSES, clock=time.monotonic):
        self.open_relay, self.misses, self.clock = open_relay, misses, clock
        self.last = clock()
        self.counter = -1
        self.tripped: str | None = None

    def trip(self, why: str) -> None:
        if self.tripped is None:
            self.tripped = why
            self.open_relay(why)

    def line(self, raw: bytes) -> None:
        if raw.startswith(b"PANIC "):
            self.trip("host panic: " + raw[6:66].decode("ascii", "replace").strip())
            return
        m = LINE.match(raw)
        if not m:
            self.trip("unparseable heartbeat line")
            return
        n = int(m.group(1))
        if n <= self.counter:
            self.trip(f"heartbeat counter went backwards ({n} after {self.counter})")
            return
        self.counter = n
        self.last = self.clock()

    def tick(self) -> None:
        if self.clock() - self.last > self.misses:
            self.trip(f"no heartbeat for over {self.misses} s")


def gpio_relay(value_path: str) -> Callable[[str], None]:
    """Open a normally-open relay by driving its GPIO line low (sysfs value file)."""
    def open_relay(_why: str) -> None:
        with open(value_path, "w") as f:
            f.write("0")
    return open_relay


def watch_stream(stream: BinaryIO, mon: Monitor, readline_timeout: Callable[[BinaryIO], bytes | None]) -> None:
    """Loop until the relay opens. readline_timeout returns a line, or None if a second passed."""
    while mon.tripped is None:
        raw = readline_timeout(stream)
        if raw:
            mon.line(raw)
        mon.tick()
