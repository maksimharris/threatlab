"""Structural checks precede reference checks; diagnostics never assume valid nesting."""
from datetime import date
from typing import Any


def validate_data(data: Any) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []

    def error(file: str, obj: Any, field: str, code: str, message: str) -> None:
        errors.append(dict(file=f"{file}.json", object_id=str(obj), field=field, code=code, message=message))

    def fields(file: str, obj: dict, schema: dict, label: str = "") -> None:
        for key, kind in schema.items():
            value = obj.get(key)
            if key not in obj:
                error(file, obj.get("id", label), key, "required", "Обязательное поле отсутствует")
            elif kind == "text" and (not isinstance(value, str) or not value.strip()):
                error(file, obj.get("id", label), key, "type", "Ожидается непустая строка")
            elif kind == "texts" and (not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value)):
                error(file, obj.get("id", label), key, "type", "Ожидается список непустых строк")
            elif kind == "bool" and value is not None and type(value) is not bool:
                error(file, obj.get("id", label), key, "type", "Допустимы только true, false, null; 0/1 запрещены")
            elif kind == "date":
                try:
                    if not isinstance(value, str):
                        raise ValueError()
                    date.fromisoformat(value)
                except ValueError:
                    error(file, obj.get("id", label), key, "date", "Ожидается дата YYYY-MM-DD")

    def enum(file: str, obj: dict, key: str, allowed: set) -> None:
        value = obj.get(key)
        if not isinstance(value, (str, type(None))) or value not in allowed:
            error(file, obj.get("id", "?"), key, "enum", f"Допустимые значения: {sorted(str(v) for v in allowed)}")

    def records(file: str, value: Any, schema: dict, minimum: int = 0, field: str = "root") -> list[dict]:
        if not isinstance(value, list):
            error(file, "root", field, "type", "Ожидается список объектов")
            return []
        if len(value) < minimum:
            error(file, "root", field, "count", f"Требуется не менее {minimum} записей")
        seen, result = set(), []
        for index, item in enumerate(value):
            if not isinstance(item, dict):
                error(file, index, field, "type", "Ожидается объект")
                continue
            fields(file, item, schema, str(index))
            ident = item.get("id")
            if isinstance(ident, str):
                if ident in seen:
                    error(file, ident, "id", "duplicate", "Повтор идентификатора")
                seen.add(ident)
            result.append(item)
        return result

    if not isinstance(data, dict):
        error("input", "root", "root", "type", "Ожидается объект")
        return errors
    system = data.get("system")
    if not isinstance(system, dict):
        error("system", "root", "root", "type", "Ожидается объект")
        system = {}
    fields("system", system, {k: "text" for k in ("id", "name", "purpose", "owner", "version")} | {"review_date": "date"})
    boundaries = system.get("boundaries")
    if not isinstance(boundaries, dict):
        error("system", "root", "boundaries", "type", "Ожидается объект")
        boundaries = {}
    fields("system", boundaries, {"included": "texts", "excluded": "texts"})
    dependencies = records("system", system.get("dependencies"), dict(id="text", name="text", owner="text"), 1, "dependencies")
    trusts = records("system", system.get("trust_boundaries"), dict(id="text", name="text", checks="text"), 3, "trust_boundaries")
    assets = records("system", system.get("assets"), dict(id="text", name="text", owner="text", properties="texts", consequence="text", impact="text"), 6, "assets")
    flows = records("system", system.get("flows"), dict(id="text", name="text", source="text", target="text", asset_id="text", boundary_id="text", owner="text", purpose="text"), 6, "flows")
    actors = records("actors", data.get("actors"), dict(id="text", role="text", position="text", intent="text", capabilities="texts", knowledge="texts", resources="texts", limitations="texts", evidence_ids="texts"), 5)
    evidence = records("evidence", data.get("evidence"), dict(id="text", value="bool", basis="text", checked_at="date", scope="text", owner="text"), 12)
    scenarios = records("scenarios", data.get("scenarios"), dict(id="text", name="text", asset_id="text", source_type="text", property="text", consequence="text", impact="text", owner="text", review_trigger="text"), 8)
    controls = records("controls", data.get("controls"), dict(id="text", name="text", function="text", scenario_id="text", step_id="text", condition_id="text", new_value="bool", state="text", owner="text", test="text"), 8)
    sources = records("sources", data.get("sources"), dict(id="text", scenario_ids="texts", title="text", origin="text", applicability="text", checked_at="date"), 3)
    def ids(items: list) -> set[str]:
        return {x["id"] for x in items if isinstance(x.get("id"), str)}
    def ref(file: str, item: dict, field: str, target: set) -> None:
        value = item.get(field)
        if not isinstance(value, str) or value not in target:
            error(file, item.get("id", "?"), field, "reference", f"Ссылка не разрешается: {value!r}")
    asset_ids, actor_ids, evidence_ids = ids(assets), ids(actors), ids(evidence)
    scenario_ids, trust_ids = ids(scenarios), ids(trusts)
    components = set(boundaries.get("included", [])) if isinstance(boundaries.get("included"), list) and all(isinstance(v, str) for v in boundaries["included"]) else set()
    endpoints = components | ids(dependencies)
    for asset in assets:
        enum("system", asset, "impact", {"high", "moderate"})
        if isinstance(asset.get("properties"), list) and (not asset["properties"] or any(p not in ("C", "I", "A") for p in asset["properties"])):
            error("system", asset.get("id"), "properties", "enum", "Нужны свойства C, I, A")
    for flow in flows:
        ref("system", flow, "asset_id", asset_ids)
        ref("system", flow, "boundary_id", trust_ids)
        ref("system", flow, "source", endpoints)
        ref("system", flow, "target", endpoints)
    for actor in actors:
        if isinstance(actor.get("evidence_ids"), list):
            for value in actor["evidence_ids"]:
                ref("actors", actor | {"evidence_id": value}, "evidence_id", evidence_ids)
    steps_by_scenario = {}
    for scenario in scenarios:
        enum("scenarios", scenario, "source_type", {"human", "technical"})
        enum("scenarios", scenario, "property", {"C", "I", "A"})
        enum("scenarios", scenario, "impact", {"high", "moderate"})
        ref("scenarios", scenario, "asset_id", asset_ids)
        asset = next((x for x in assets if x.get("id") == scenario.get("asset_id")), {})
        if isinstance(asset.get("properties"), list) and scenario.get("property") not in asset["properties"]:
            error("scenarios", scenario.get("id"), "property", "contradiction", "Свойство не заявлено для актива")
        if scenario.get("source_type") == "human":
            ref("scenarios", scenario, "actor_id", actor_ids)
        elif scenario.get("actor_id", "missing") is not None:
            error("scenarios", scenario.get("id"), "actor_id", "contradiction", "У технического источника actor_id=null")
        steps = records("scenarios", scenario.get("steps"), dict(id="text", action="text", requires="texts", conditions="texts", grants="texts"), 1, f"{scenario.get('id')}.steps")
        if isinstance(scenario.get("id"), str):
            steps_by_scenario[scenario["id"]] = {s["id"]: s for s in steps if isinstance(s.get("id"), str)}
        for step in steps:
            if scenario.get("source_type") == "technical" and step.get("requires"):
                error("scenarios", scenario.get("id"), f"{step.get('id')}.requires", "contradiction", "Технический источник не требует навыков человека")
            if isinstance(step.get("conditions"), list):
                for value in step["conditions"]:
                    ref("scenarios", scenario | {"condition_id": value}, "condition_id", evidence_ids)
    effects = {}
    for control in controls:
        enum("controls", control, "function", {"prevent", "detect", "limit", "recover"})
        enum("controls", control, "state", {"planned", "implemented", "verified"})
        ref("controls", control, "scenario_id", scenario_ids)
        ref("controls", control, "condition_id", evidence_ids)
        sid, step_id = control.get("scenario_id"), control.get("step_id")
        step = steps_by_scenario.get(sid, {}).get(step_id, {}) if isinstance(sid, str) and isinstance(step_id, str) else {}
        if not step:
            error("controls", control.get("id"), "step_id", "reference", "Шаг не найден в выбранном сценарии")
        elif isinstance(step.get("conditions"), list) and control.get("condition_id") not in step["conditions"]:
            error("controls", control.get("id"), "condition_id", "reference", "Условие не относится к выбранному шагу")
        protocol = control.get("evidence")
        if "evidence" not in control or not isinstance(protocol, str):
            error("controls", control.get("id"), "evidence", "type", "Ожидается строка протокола")
        if control.get("state") == "verified" and (not isinstance(protocol, str) or not protocol.strip()):
            error("controls", control.get("id"), "evidence", "protocol", "У verified-меры отсутствует протокол")
        if control.get("state") == "verified" and control.get("function") == "prevent":
            if type(control.get("new_value")) is not bool:
                error("controls", control.get("id"), "new_value", "type", "Проверенное предотвращение требует bool")
            key = tuple(str(control.get(k)) for k in ("scenario_id", "step_id", "condition_id"))
            value = control.get("new_value")
            if key in effects and effects[key] is not value:
                error("controls", control.get("id"), "new_value", "conflict", "Противоречащие эффекты на условие одного шага")
            effects[key] = value
        if control.get("function") == "limit":
            fields("controls", control, dict(residual_consequence="text", justification="text"))
    for source in sources:
        enum("sources", source, "origin", {"lecture", "independently_checked", "unverified"})
        if isinstance(source.get("scenario_ids"), list):
            for value in source["scenario_ids"]:
                ref("sources", source | {"scenario_id": value}, "scenario_id", scenario_ids)
        if "external_id" not in source or source.get("external_id") is not None and not isinstance(source.get("external_id"), str):
            error("sources", source.get("id"), "external_id", "type", "Ожидается строка или null")
        if source.get("origin") != "independently_checked" and source.get("external_id") is not None:
            error("sources", source.get("id"), "external_id", "unverified", "Непроверенный внешний идентификатор должен быть null")
    covered = {v for source in sources if isinstance(source.get("scenario_ids"), list)
               for v in source["scenario_ids"] if isinstance(v, str) and v in scenario_ids}
    if len(covered) < 3:
        error("sources", "root", "scenario_ids", "count", "Нужны основания применимости минимум для 3 сценариев")
    return errors
