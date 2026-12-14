"""An SDK detector that sleeps `sleep` seconds in detect (for the abandoned-call test)."""

from __future__ import annotations

import time

from sfd_worker import Descriptor, Detector


class SlowDetector(Detector):
    def describe(self):
        return Descriptor(id="slow", version="1", required_kinds=("dns.query",), signals=("slow.x",))

    def detect(self, batch, state, ctx):
        time.sleep(float(self.config.get("sleep", 0)))
        return []
