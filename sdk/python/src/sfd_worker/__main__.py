"""Launcher: ``python -m sfd_worker serve module:Class [--socket PATH] [--lint strict|warn|off]``."""

from __future__ import annotations

import os
import sys


def _close_inherited_fds() -> tuple[int, ...]:
    fd_dir = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return ()
    found = []
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd <= 2:
            continue
        try:
            os.fstat(fd)
        except OSError:
            continue
        found.append(fd)
    for fd in found:
        try:
            os.close(fd)
        except OSError:
            pass
    return tuple(sorted(found))


def main(argv: list[str] | None = None) -> int:
    inherited = _close_inherited_fds()

    import argparse
    import importlib
    import importlib.util

    from sfd_worker import guard

    guard.install()

    ap = argparse.ArgumentParser(prog="python -m sfd_worker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="serve a detector class on the host's Unix socket")
    s.add_argument("target", help="module:Class (a sfd_worker.Detector subclass or factory)")
    s.add_argument("--socket", default=None)
    s.add_argument("--lint", choices=("strict", "warn", "off"), default="warn")
    args = ap.parse_args(argv)

    module_name, _, attr = args.target.partition(":")
    if not attr:
        ap.error("target must be module:Class")
    if args.lint != "off":
        spec = importlib.util.find_spec(module_name)
        if spec is not None and spec.origin and spec.origin.endswith(".py"):
            with open(spec.origin, encoding="utf-8") as f:
                findings = guard.lint_source(f.read(), spec.origin)
            for line in findings:
                sys.stderr.write(f"sfd_worker lint: {line}\n")
            if findings and args.lint == "strict":
                return 3
    factory = getattr(importlib.import_module(module_name), attr)

    from sfd_worker.server import serve

    serve(factory, args.socket, inherited)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
