"""Command line entry point; all paths are rooted in this project."""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from .loading import load_data, InputError
from .validation import validate_data
from .reporting import build_model, remediation, export_all

ROOT = Path(__file__).resolve().parents[1]


def run(mode: str = "all", data_dir: Path | None = None, output_dir: Path | None = None) -> int:
    root = output_dir or ROOT
    marker = root / "reports/run_status.json"
    def mark(status: str, **extra: object) -> None:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps(dict(status=status, run_at=datetime.now(timezone.utc).isoformat(), **extra), ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        # A failed run must never leave a success marker for an older export.
        mark("running")
        data, hashes = load_data(data_dir or ROOT / "data")
        errors = validate_data(data)
        if errors:
            mark("input_error", errors=errors)
            print(json.dumps(errors, ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
        if mode == "validate":
            mark("validated", input_sha256=hashes)
            print("Структура и ссылки корректны.")
            return 0
        model = build_model(data, hashes)
        plan = remediation(data, model)
        if mode == "actors":
            print(json.dumps(data["actors"], ensure_ascii=False, indent=2))
        elif mode == "scenarios":
            print(json.dumps({c["scenario"]["id"]: c["before"]["status"] for c in model["cards"]}, ensure_ascii=False))
        elif mode == "controls":
            print(json.dumps({c["scenario"]["id"]: [c["before"]["status"], c["after"]["status"]] for c in model["cards"]}, ensure_ascii=False))
        elif mode == "audit":
            from .audit import run_experiments
            run_experiments(root, data, hashes)
        if mode in ("all", "report"):
            export_all(root, data, model, plan)
        if mode == "all":
            from .audit import run_experiments
            run_experiments(root, data, hashes)
        mark("success", version=model["version"], input_sha256=hashes, mode=mode)
        print("Анализ завершён: " + json.dumps(model["summary"], ensure_ascii=False))
        return 0
    except InputError as error:
        print(str(error), file=sys.stderr)
        try:
            mark("input_error", message=str(error))
        except OSError:
            return 3
        return 2
    except OSError as error:
        print(f"Ошибка записи: {error}", file=sys.stderr)
        try:
            mark("write_error", message=str(error))
        except OSError:
            pass
        return 3


def main() -> int:
    parser = argparse.ArgumentParser(description="ThreatLab — учебная модель угроз и нарушителя")
    parser.add_argument("--mode", choices=("validate", "actors", "scenarios", "controls", "audit", "report", "all"), default="all")
    parser.add_argument("--data-dir", type=Path, help="Копия входного набора для эксперимента")
    parser.add_argument("--output-dir", type=Path, help="Отдельный каталог результатов эксперимента")
    args = parser.parse_args()
    return run(args.mode, args.data_dir, args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
