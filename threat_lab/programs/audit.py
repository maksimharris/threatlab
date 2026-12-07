"""Controlled defects, single-condition experiments and a restored-input comparison."""
import json
from copy import deepcopy
from pathlib import Path
from .validation import validate_data
from .reporting import build_model, remediation
from .control_checks import run_checks


def statuses(model: dict) -> dict:
    return {c["scenario"]["id"]: {p: c[p]["status"] for p in ("before", "after")} for c in model["cards"]}


def run_experiments(root: Path, data: dict, hashes: dict) -> dict:
    baseline = build_model(data, hashes)
    defects = []
    for kind in ("unknown_asset", "empty_protocol", "string_false"):
        damaged = deepcopy(data)
        if kind == "unknown_asset":
            damaged["scenarios"][0]["asset_id"] = "MISSING"
        elif kind == "empty_protocol":
            damaged["controls"][0]["evidence"] = ""
        else:
            damaged["evidence"][0]["value"] = "false"
        defects.append(dict(defect=kind, before=validate_data(damaged), after=validate_data(deepcopy(data)),
                            corrected_statuses=statuses(build_model(data, hashes))))
        folder = root / "reports/defect_inputs" / kind
        folder.mkdir(parents=True, exist_ok=True)
        for name, value in damaged.items():
            (folder / f"{name}.json").write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    experiments = []
    for ident, condition, value, explanation in [
        ("EXP01", "E02", True, "Пароль получен, но E03 неизвестно: вход остаётся unknown; пароль не равен сессии."),
        ("EXP02", "E05", False, "После отзыва записи S03 blocked уже до новых мер; прочие условия неизменны."),
        ("EXP03", "E15", None, "Основной API исправлен C01; мобильный путь теперь unknown и не наследует C01."),
        ("EXP04", "E13", True, "В исходном варианте копия есть, но время восстановления неизвестно. Меняется только E13: успешное измерение срока не предотвращает ошибку S04 и не отменяет возможное раскрытие S06. До измерения нужна проверка владельцем резервирования.")]:
        changed = deepcopy(data)
        fact = next(f for f in changed["evidence"] if f["id"] == condition)
        old = fact["value"]
        fact["value"] = value
        experiments.append(dict(id=ident, changed_field=f"evidence.{condition}.value", original=old, changed=value,
            baseline=statuses(baseline), result=statuses(build_model(changed, hashes)), explanation=explanation,
            checksums_note="Сравнение в памяти; SHA-256 исходных файлов относится только к baseline"))
    # The required defence demo explicitly changes two fields, separately from four one-factor experiments.
    changed = deepcopy(data)
    next(f for f in changed["evidence"] if f["id"] == "E04")["value"] = None
    next(c for c in changed["controls"] if c["id"] == "C01")["state"] = "planned"
    demo = build_model(changed, hashes)
    report = dict(defects=defects, experiments=experiments, defence_demo=dict(
        changes=["E04.value=null", "C01.state=planned"], statuses=statuses(demo),
        questions=remediation(changed, demo)["questions"], restored_identical=baseline == build_model(data, hashes)),
        four_controls_comparison=[], copy_recovery_case=dict(copy_exists=True, restoration_within_deadline=None,
        conclusion="Копия E11 есть, но срок E13 не проверен. Для S04 это не доказательство предотвращения; измерение назначено владельцу в remediation_plan.json."))
    for label, fn in [("без мер", None), ("журналирование", "detect"), ("проверка владельца", "prevent"), ("копия", "recover")]:
        variant = deepcopy(data)
        for c in variant["controls"]:
            if c["scenario_id"] == "S02":
                c["state"] = "planned" if fn is None else "verified"
                if fn:
                    c["function"] = fn
        result = statuses(build_model(variant, hashes))["S02"]["after"]
        report["four_controls_comparison"].append(dict(control=label, status=result,
            note="Для detect/recover факт раскрытия сохраняется; обнаружение и восстановление не предотвращают чтение."))
    output = root / "reports"
    output.mkdir(parents=True, exist_ok=True)
    (output / "experiments.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "control_checks.json").write_text(json.dumps(run_checks(), ensure_ascii=False, indent=2), encoding="utf-8")
    return report
