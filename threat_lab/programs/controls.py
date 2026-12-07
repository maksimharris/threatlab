"""Control effects are scoped to a scenario AND step, never global facts."""
from copy import deepcopy
from typing import Any
from .validation import validate_data


def apply_controls(data: dict[str, Any], scenario: dict[str, Any]) -> dict[str, Any]:
    errors = validate_data(data)
    if errors:
        raise ValueError(str(errors))
    result = {"scenario": deepcopy(scenario), "step_evidence": {}, "effects": []}
    for step in scenario["steps"]:
        facts = deepcopy(data["evidence"])
        for control in data["controls"]:
            if control["scenario_id"] != scenario["id"] or control["step_id"] != step["id"]:
                continue
            active = control["state"] == "verified"
            effect = deepcopy(control) | {"applied": active, "blocks": active and control["function"] == "prevent"}
            result["effects"].append(effect)
            if not active:
                continue
            if control["function"] == "prevent":
                for fact in facts:
                    if fact["id"] == control["condition_id"]:
                        fact["original_value"] = fact["value"]
                        fact["value"] = control["new_value"]
                        fact["basis"] += f" Проверенная учебная мера {control['id']}: {control['evidence']}"
            elif control["function"] == "limit":
                result["scenario"]["consequence"] = control["residual_consequence"]
        result["step_evidence"][step["id"]] = facts
    return result


def scoped_analysis(actor: dict, scenario: dict, applied: dict) -> dict:
    """Rename facts internally to preserve independent step scopes in one chain."""
    from .engine import analyse
    model, facts = deepcopy(scenario), []
    for step in model["steps"]:
        mapping = {}
        for fact in applied["step_evidence"][step["id"]]:
            item = deepcopy(fact)
            item["id"] = f"{step['id']}::{fact['id']}"
            mapping[fact["id"]] = item["id"]
            facts.append(item)
        step["conditions"] = [mapping[c] for c in step["conditions"]]
    result = analyse(actor, model, facts)
    for step in result["trace"]:
        step["reason"] = step["reason"].replace(step["step_id"] + "::", "")
        for fact in step["conditions"]:
            fact["id"] = fact["id"].split("::", 1)[1]
    return result
