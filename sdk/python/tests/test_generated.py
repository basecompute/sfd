"""The checked-in stubs and golden wire files match the .proto (regenerated and compared)."""

from __future__ import annotations

import pathlib
import subprocess
import sys

SDK = pathlib.Path(__file__).resolve().parent.parent


def test_generated_code_is_current():
    p = subprocess.run([sys.executable, str(SDK / "scripts" / "gen_proto.py"), "--check"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
