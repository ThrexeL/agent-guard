"""Test runner that reports to stdout, so the output survives any shell."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_guard import TestBoundary  # noqa: E402


def main() -> int:
    suite = unittest.TestLoader().loadTestsFromTestCase(TestBoundary)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    print()
    print(f"ran={result.testsRun} failures={len(result.failures)} errors={len(result.errors)}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())