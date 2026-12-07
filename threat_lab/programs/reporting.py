"""One analytical snapshot drives every exported view."""
import json
import os
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from .engine import analyse
from .controls import apply_controls, scoped_analysis
from .priority import priority, ORDER


def build_model(data: dict[str, Any], hashes: dict[str, str]) -> dict[str, Any]:
    actors = {a["id"]: a for a in data["actors"]}
    cards = []
    for scenario in data["scenarios"]:
        actor = actors[scenario["actor_id"]] if scenario["actor_id"] else {
            "id": None, "role": "Технический источник", "position": "Вспомогательное питание",
            "capabilities": []}
        before = analyse(actor, scenario, data["evidence"])
        applied = apply_controls(data, scenario)
        after = scoped_analysis(actor, applied["scenario"], applied)
        label = priority(scenario["impact"], after["status"])
        residual = ("Путь остаётся подтверждённым; требуется предотвращающая мера." if after["status"] == "confirmed" else
                    "Требуются новые свидетельства; неизвестность не означает безопасность." if after["status"] == "unknown" else
                    "Барьер относится только к указанному пути и текущей версии; требуется повторный контроль.")
        card = dict(scenario=scenario, actor=actor, before=before, after=after,
                    effects=applied["effects"], residual_consequence=applied["scenario"]["consequence"],
                    residual_limitations=residual, priority=label,
                    action="Проверить неизвестные условия" if after["status"] == "unknown" else
                           "Реализовать и проверить предотвращение" if after["status"] == "confirmed" else "Повторно проверить барьер при изменении",
                    due_date=scenario.get("due_date", data["system"]["review_date"]))
        cards.append(card)
    cards.sort(key=lambda c: (ORDER[c["priority"]], c["scenario"]["id"]))
    return dict(version=data["system"]["version"], system_id=data["system"]["id"],
                input_sha256=hashes, status_semantics="Учебные статусы пути, не официальная актуальность и не вероятность",
                summary={phase: dict(Counter(c[phase]["status"] for c in cards)) for phase in ("before", "after")},
                cards=cards)


def remediation(data: dict, model: dict) -> dict:
    questions: dict[str, dict] = {}
    actions = []
    for card in model["cards"]:
        sid = card["scenario"]["id"]
        for step in card["after"]["trace"]:
            for fact in step["conditions"]:
                if fact["value"] is not None:
                    continue
                task = questions.setdefault(fact["id"], dict(condition_id=fact["id"], scenarios=[], owner=fact["owner"],
                    verification=fact.get("verification", "Изолированная проверка условия и протокол результата"),
                    due_date=fact.get("due_date", card["due_date"]), criterion=fact.get("criterion", "Однозначное свидетельство true/false"),
                    state="not_performed", scope=fact["scope"]))
                if sid not in task["scenarios"]:
                    task["scenarios"].append(sid)
        actions.append(dict(scenario_id=sid, status=card["after"]["status"], priority=card["priority"],
                            action=card["action"], owner=card["scenario"]["owner"], due_date=card["due_date"],
                            basis=card["after"]["trace"][-1]["reason"],
                            criterion="Повторный анализ, сохранённый протокол проверки барьера и законной функции",
                            review_trigger=card["scenario"]["review_trigger"]))
    # Non-path unknowns still need an owner and a verification task (e.g. recovery time).
    used = {c for s in data["scenarios"] for step in s["steps"] for c in step["conditions"]}
    for fact in data["evidence"]:
        if fact["value"] is None and fact["id"] not in used:
            questions[fact["id"]] = dict(condition_id=fact["id"], scenarios=[s["id"] for s in data["scenarios"] if s["property"] == "A"],
                owner=fact["owner"], verification=fact.get("verification", "Проверить условие"), due_date=fact.get("due_date", data["system"]["review_date"]),
                criterion=fact.get("criterion", "Протокол измерения"), state="not_performed", scope=fact["scope"])
    sources = [dict(source_id=s["id"], scenarios=s["scenario_ids"], action=s["verification_task"], owner="Ответственный за модель", due_date="2026-12-15")
               for s in data["sources"] if s["external_id"] is None]
    return dict(version=model["version"], input_sha256=model["input_sha256"],
                questions=sorted(questions.values(), key=lambda q: q["condition_id"]), actions=actions, source_checks=sources)


def scope_text(system: dict) -> str:
    lines = [f"Паспорт: {system['name']} ({system['id']})", f"Версия: {system['version']}; пересмотр: {system['review_date']}",
             f"Назначение: {system['purpose']}", f"Владелец: {system['owner']}", "Внутри: " + ", ".join(system["boundaries"]["included"]),
             "Снаружи: " + ", ".join(system["boundaries"]["excluded"]), "", "Зависимости:"]
    lines += [f"{d['id']}: {d['name']}; отвечает {d['owner']}" for d in system["dependencies"]]
    lines += ["", "Границы доверия:"] + [f"{b['id']}: {b['name']}. Проверки: {b['checks']}" for b in system["trust_boundaries"]]
    lines += ["", "Активы:"] + [f"{a['id']}: {a['name']}; {','.join(a['properties'])}; владелец {a['owner']}; последствие: {a['consequence']} ({a['impact']})" for a in system["assets"]]
    lines += ["", "Потоки:"] + [f"{f['id']}: {f['name']}: {f['source']} → {f['target']}; актив {f['asset_id']}; граница {f['boundary_id']}; отвечает {f['owner']}. Назначение: {f['purpose']}" for f in system["flows"]]
    lines += ["", "Преемственность с ЛР4–5:", json.dumps(system.get("provenance", {}), ensure_ascii=False, indent=2)]
    return "\n".join(lines) + "\n"


def export_scope(system: dict, directory: Path | None = None) -> None:
    directory = directory or Path(__file__).resolve().parents[1] / "documents"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "system_scope.txt").write_text(scope_text(system), encoding="utf-8")


def report_text(data: dict, model: dict, plan: dict) -> str:
    lines = ["ThreatLab. Итоговый отчёт", f"Версия модели: {model['version']}; объект: {model['system_id']}",
             model["status_semantics"], "SHA-256 входных файлов:"]
    lines += [f"{name}: {digest}" for name, digest in model["input_sha256"].items()]
    lines += ["", "Сводка: " + json.dumps(model["summary"], ensure_ascii=False), "", scope_text(data["system"]), "Профили участников:"]
    for actor in data["actors"]:
        lines += [f"{actor['id']}: {actor['role']}. Положение: {actor['position']}. Намерение: {actor['intent']}",
                  "Возможности: " + ", ".join(actor["capabilities"]), "Знания: " + "; ".join(actor["knowledge"]),
                  "Ресурсы: " + "; ".join(actor["resources"]), "Ограничения: " + "; ".join(actor["limitations"]),
                  "Основания: " + ", ".join(actor["evidence_ids"])]
    assets = {a["id"]: a for a in data["system"]["assets"]}
    for card in model["cards"]:
        s = card["scenario"]
        lines += ["", f"{s['id']}. {s['name']}", f"Актив: {s['asset_id']} {assets[s['asset_id']]['name']}; свойство {s['property']}; влияние {s['impact']}",
                  f"Источник: {s['source_type']}; профиль: {card['actor']['role']} ({s['actor_id']})",
                  f"Исходная позиция: {card['actor']['position']}; возможности: {card['actor']['capabilities']}",
                  f"Вывод до мер: {card['before']['status']}; после: {card['after']['status']}; приоритет: {card['priority']}",
                  f"Последствие для процесса: {s['consequence']}", f"Остаточное последствие: {card['residual_consequence']}",
                  f"Ограничения вывода: {card['residual_limitations']}", f"Владелец: {s['owner']}; действие: {card['action']}; срок: {card['due_date']}",
                  f"Пересмотр: {s['review_trigger']}", f"Трасса: reports/traces/{s['id']}.json"]
        for phase in ("before", "after"):
            lines.append("Трасса " + phase + ":")
            for step in card[phase]["trace"]:
                lines += [f"  {step['step_id']} {step['action']}: {step['status']}. {step['reason']}",
                          f"  Права гарантированные {step['guaranteed_before']} → {step['guaranteed_after']}; возможные {step['possible_before']} → {step['possible_after']}"]
                lines += [f"    {f['id']}={json.dumps(f['value'])}; {f['scope']}; основание: {f['basis']}; владелец {f['owner']}; дата {f['checked_at']}" for f in step["conditions"]]
        lines.append("Меры:")
        lines += [f"  {e['id']} {e['name']}: {e['function']}, {e['state']}; применена={e['applied']}, блокирует={e['blocks']}; проверка: {e['test']}; протокол: {e['evidence'] or 'не выполнен'}" for e in card["effects"]]
        if not card["effects"]:
            lines.append("  Дополнительных мер нет; исходный барьер описан свидетельством.")
    lines += ["", "Применимость источников:"]
    lines += [f"{s['id']}: {s['title']}; {s['scenario_ids']}; {s['applicability']}; происхождение {s['origin']}; external_id={s['external_id']}; просмотрено {s['checked_at']}. {s['verification_task']}" for s in data["sources"]]
    lines += ["", "План уточнений и мер:", json.dumps(plan, ensure_ascii=False, indent=2), "", "Проверка и ограничения:",
              "Все факты и verified-протоколы относятся к локальному учебному макету. Проверок реального портала не проводилось.",
              "Тесты: reports/tests.txt; проверки учебных барьеров: reports/control_checks.json; дефекты и опыты: reports/experiments.json.",
              "Для актуального результата выполнить python -m programs.main --mode all, затем python -m programs.run_tests.",
              "Отсутствие найденного пути не доказывает отсутствие других угроз. УЗ и нормативные типы угроз здесь не рассчитываются."]
    return "\n".join(lines) + "\n"


def export_all(root: Path, data: dict, model: dict, plan: dict) -> None:
    """Prepare every payload first; atomic replace each file, success marker written last."""
    actor_model = dict(version=model["version"], system_id=model["system_id"], input_sha256=model["input_sha256"], actors=data["actors"])
    outputs = {"documents/system_scope.txt": scope_text(data["system"]),
               "documents/threat_model.json": model, "documents/actor_model.json": actor_model,
               "reports/remediation_plan.json": plan, "reports/final_report.txt": report_text(data, model, plan)}
    test_summary = root / "reports/test_summary.json"
    if test_summary.exists():
        try:
            verified = json.loads(test_summary.read_text(encoding="utf-8"))
            if verified.get("input_sha256") == model["input_sha256"]:
                outputs["reports/final_report.txt"] += (f"\nРезультаты последнего запуска тестов для текущего набора: {verified['tests']} тестов; "
                    f"ошибок {verified['errors']}; провалов {verified['failures']}; пропущено {verified['skipped']}. "
                    "Полные входы и ожидаемые/фактические значения: reports/tests.txt.\n")
        except (json.JSONDecodeError, KeyError):
            pass
    for card in model["cards"]:
        outputs[f"reports/traces/{card['scenario']['id']}.json"] = dict(version=model["version"], input_sha256=model["input_sha256"],
            scenario_id=card["scenario"]["id"], before=card["before"], after=card["after"])
    with tempfile.TemporaryDirectory(prefix="threatlab-", dir=root) as staging:
        for name, payload in outputs.items():
            temporary = Path(staging) / name
            temporary.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for name in outputs:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(Path(staging) / name, target)
