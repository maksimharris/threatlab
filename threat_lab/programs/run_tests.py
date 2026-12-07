"""Run unittest while retaining expected/actual assertions in a UTF-8 protocol."""
import io
import contextlib
import json
import unittest
from pathlib import Path
from .main import ROOT
from .loading import load_data


def main() -> int:
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py", top_level_dir=str(ROOT))
    with contextlib.redirect_stderr(stream):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    from tests.common import OBSERVATIONS
    text = stream.getvalue() + "\nПротокол: вход, ожидаемое и фактическое значение\n\n" + "\n".join(OBSERVATIONS)
    protocol = ROOT / "reports/tests.txt"
    protocol.parent.mkdir(parents=True, exist_ok=True)
    protocol.write_text(text, encoding="utf-8")
    _, hashes = load_data(ROOT / "data")
    (ROOT / "reports/test_summary.json").write_text(json.dumps(dict(
        tests=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), successful=result.wasSuccessful(), input_sha256=hashes),
        ensure_ascii=False, indent=2), encoding="utf-8")
    print(text)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
