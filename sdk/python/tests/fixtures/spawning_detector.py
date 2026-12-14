"""An SDK detector whose constructor starts a child that leaves the process group (setsid), for the host-death test in crates/worker/tests/lifecycle.rs."""

from __future__ import annotations

import subprocess

from sfd_worker import Descriptor, Detector


class SpawningDetector(Detector):
    def __init__(self, config):
        super().__init__(config)
        child = subprocess.Popen(["/bin/sleep", "1000"], stdin=subprocess.DEVNULL, start_new_session=True)
        with open(config["pid_file"], "w") as f:
            f.write(str(child.pid))

    def describe(self):
        return Descriptor(id="spawning", version="1", required_kinds=("dns.query",), signals=("spawn.x",))

    def detect(self, batch, state, ctx):
        return []
