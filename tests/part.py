"""One part of the tests, for a machine where all of them take too long in one go.

``python -B -W error -m tests.part 1/2 -v`` runs every second test file, beginning with the first; ``2/2`` runs
the others. Whatever follows the part is passed to unittest. After half an hour, which is longer than a part takes on
the slowest machine, it prints where it stands: a job of GitHub is ended after 40 minutes without a word (2026-12-28)."""
import faulthandler
import sys
import unittest
from pathlib import Path


def modules(part, of):
    """The names of the test modules in part ``part`` (from 1) of ``of``."""
    return sorted("tests." + p.stem for p in Path(__file__).resolve().parent.glob("test*.py"))[part - 1::of]


def main(argv):
    part, _, of = (argv[0] if argv else "").partition("/")
    if not (part.isdecimal() and of.isdecimal() and 1 <= int(part) <= int(of)):
        print("Say which part of the tests to run, for example: python -m tests.part 1/2 -v", file=sys.stderr)
        return 2
    faulthandler.dump_traceback_later(1800, repeat=True)
    unittest.main(module=None, argv=["tests.part", *modules(int(part), int(of)), *argv[1:]])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
