"""Sequential three-valued analysis with certain and possible capabilities."""
from copy import deepcopy
from typing import Any


def analyse(actor: dict[str, Any], scenario: dict[str, Any],
            evidence: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(actor, dict) or not isinstance(scenario, dict):
        raise ValueError("actor/scenario: expected object")
    if not isinstance(actor.get("capabilities"), list):
        raise ValueError("actor.capabilities: expected list")
    if not isinstance(scenario.get("steps"), list) or not scenario["steps"]:
        raise ValueError("scenario.steps: expected nonempty list")
    if not isinstance(evidence, list):
        raise ValueError("evidence: expected list")
    facts = {}
    for item in evidence:
        if not isinstance(item, dict) or "id" not in item or "value" not in item:
            raise ValueError("evidence: malformed record")
        if item["value"] is not None and type(item["value"]) is not bool:
            raise ValueError(f"evidence.{item['id']}.value: expected bool or null")
        if item["id"] in facts:
            raise ValueError(f"evidence.{item['id']}: duplicate")
        facts[item["id"]] = item
    certain = set(actor["capabilities"])
    possible = set(certain)
    path_status, trace = "confirmed", []
    for step in scenario["steps"]:
        if not isinstance(step, dict) or any(k not in step for k in ("id", "action", "requires", "conditions", "grants")):
            raise ValueError("scenario.steps: malformed step")
        if any(not isinstance(step[k], list) or any(not isinstance(v, str) for v in step[k])
               for k in ("requires", "conditions", "grants")):
            raise ValueError(f"step.{step['id']}: expected string lists")
        missing = sorted(set(step["requires"]) - possible)
        uncertain_rights = sorted((set(step["requires"]) & possible) - certain)
        checks = []
        for condition_id in step["conditions"]:
            if condition_id not in facts:
                raise ValueError(f"step.{step['id']}.conditions: unknown {condition_id}")
            checks.append(deepcopy(facts[condition_id]))
        false_ids = [v["id"] for v in checks if v["value"] is False]
        unknown_ids = [v["id"] for v in checks if v["value"] is None]
        before_certain, before_possible = sorted(certain), sorted(possible)
        if missing or false_ids:
            step_status = "blocked"
            reason = f"Нет обязательных возможностей: {missing}; ложные условия: {false_ids}."
        elif path_status == "blocked":
            step_status = "blocked"
            reason = "Предыдущий обязательный переход заблокирован."
        elif unknown_ids or uncertain_rights or path_status == "unknown":
            step_status = "unknown"
            reason = f"Неизвестные условия: {unknown_ids}; возможные права: {uncertain_rights}; предшествующий путь: {path_status}."
        else:
            step_status, reason = "confirmed", "Все обязательные условия и возможности подтверждены в учебном наборе."
        if step_status == "confirmed":
            certain.update(step["grants"])
            possible.update(step["grants"])
        elif step_status == "unknown":
            possible.update(step["grants"])
        path_status = step_status
        trace.append({"step_id": step["id"], "action": step["action"], "status": step_status,
                      "reason": reason, "conditions": checks, "requires": step["requires"],
                      "guaranteed_before": before_certain, "possible_before": before_possible,
                      "guaranteed_after": sorted(certain), "possible_after": sorted(possible)})
    return {"status": path_status, "trace": trace,
            "guaranteed_capabilities": sorted(certain), "possible_capabilities": sorted(possible)}
