"""Unified runner for middleware unit and API integration tests."""

from pathlib import Path
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.discover(
        start_dir=str(ROOT_DIR / "middleware" / "tests"),
        top_level_dir=str(ROOT_DIR),
        pattern="test_*.py",
    )
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
