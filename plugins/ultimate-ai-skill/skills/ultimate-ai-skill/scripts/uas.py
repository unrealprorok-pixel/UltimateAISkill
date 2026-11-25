#!/usr/bin/env python3
"""UltimateAISkill command line entry point. Every command prints JSON (UTF-8)."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from uaslib import jsonout, paths  # noqa: E402


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        jsonout.fail("usage", message)


def cmd_doctor(args) -> None:
    info = {
        "python": sys.version.split()[0],
        "uas_home": str(paths.uas_home()),
    }
    if args.echo is not None:
        info["echo"] = args.echo
    jsonout.emit(info)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="uas", description="UltimateAISkill helper")
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)
    sub.required = True
    doctor = sub.add_parser("doctor", help="environment diagnostics")
    doctor.add_argument("--echo", default=None, help=argparse.SUPPRESS)
    doctor.set_defaults(func=cmd_doctor)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
