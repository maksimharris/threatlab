from copy import deepcopy
from programs.controls import apply_controls, scoped_analysis
from programs.reporting import build_model, remediation, export_all
from programs.control_checks import PolicySandbox, run_checks
from programs.audit import run_experiments
from tests.common import Case
from pathlib import Path
import json
import tempfile


class ControlTests(Case):
    def controlled_status(self):
        scenario = self.scenario()
        return scoped_analysis(self.actor(), scenario, apply_controls(self.data, scenario))["status"]

    def test_verified_prevent(self):
        self.check("C01 verified prevent", "blocked", self.controlled_status())

    def test_planned_no_effect(self):
        self.data["controls"][0]["state"] = "planned"
        self.check("C01 planned", "confirmed", self.controlled_status())

    def test_detection_no_block(self):
        self.data["controls"][0]["function"] = "detect"
        self.check("C01 журналирование", "confirmed", self.controlled_status())

    def test_recovery_no_block(self):
        self.data["controls"][0]["function"] = "recover"
        self.check("C01 восстановление", "confirmed", self.controlled_status())

    def test_other_scenario(self):
        self.data["controls"][0]["scenario_id"] = "S08"
        self.data["controls"][0]["condition_id"] = "E15"
        self.check("Мера другого сценария", "confirmed", self.controlled_status())

    def test_conflict(self):
        second = deepcopy(self.data["controls"][0])
        second.update(id="CX", new_value=True)
        self.data["controls"].append(second)
        with self.assertRaises(ValueError) as error:
            self.controlled_status()
        self.check("Противоречащие эффекты одного шага", True, "conflict" in str(error.exception))

    def test_preserve_legal_access(self):
        model = PolicySandbox()
        self.check("Собственная и чужая запись после исправления", [200, 403], [model.read_record("a", "a"), model.read_record("a", "b")])

    def test_verified_protocol_replays(self):
        self.check("8 проверок C01–C04", [True] * 8, [r["passed"] for r in run_checks()])

    def test_step_scope(self):
        scenario = next(s for s in self.data["scenarios"] if s["id"] == "S02")
        second = deepcopy(scenario["steps"][0])
        second["id"] = "T02"
        scenario["steps"].append(second)
        applied = apply_controls(self.data, scenario)
        values = [next(f for f in applied["step_evidence"][tid] if f["id"] == "E04")["value"] for tid in ("T01", "T02")]
        self.check("Один факт в двух шагах; эффект только T01", [False, True], values)

    def test_limit_no_block(self):
        control = self.data["controls"][0]
        control.update(function="limit", residual_consequence="Раскрытие одного поля", justification="Ограничена проекция")
        applied = apply_controls(self.data, self.scenario())
        self.check("Ограничение меняет последствие, не статус", ["confirmed", "Раскрытие одного поля"], [self.controlled_status(), applied["scenario"]["consequence"]])

    def test_unknown_task(self):
        self.fact("E04")["value"] = None
        self.data["controls"][0]["state"] = "planned"
        model = build_model(self.data, self.hashes)
        plan = remediation(self.data, model)
        self.check("S02 unknown и задача проверки E04", True, any(q["condition_id"] == "E04" and "S02" in q["scenarios"] for q in plan["questions"]))

    def test_shared_question_deduplicated(self):
        self.fact("E01")["value"] = None
        self.data["controls"][0]["state"] = "planned"
        model = build_model(self.data, self.hashes)
        questions = remediation(self.data, model)["questions"]
        self.check("E01 в нескольких сценариях — одна задача", 1, sum(q["condition_id"] == "E01" for q in questions))

    def test_complete_utf8_export(self):
        model = build_model(self.data, self.hashes)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            export_all(root, self.data, model, remediation(self.data, model))
            loaded = json.loads((root / "documents/threat_model.json").read_text(encoding="utf-8"))
            text = (root / "reports/final_report.txt").read_text(encoding="utf-8")
            self.check("8 карточек + 8 трасс + кириллица", [8, 8, True], [len(loaded["cards"]), len(list((root / "reports/traces").glob("*.json"))), "Орбита" in text])

    def test_fixture_summary(self):
        self.check("Учебная сводка до/после", {"before": {"confirmed": 4, "unknown": 2, "blocked": 2}, "after": {"confirmed": 1, "unknown": 2, "blocked": 5}}, build_model(self.data, self.hashes)["summary"])

    def test_audit_and_restoration(self):
        with tempfile.TemporaryDirectory() as folder:
            report = run_experiments(Path(folder), self.data, self.hashes)
            self.check("Три дефекта: ошибки до, нет после; восстановление", [True, True, True, True], [all(d["before"] for d in report["defects"]), all(not d["after"] for d in report["defects"]), report["defence_demo"]["restored_identical"], report["defence_demo"]["statuses"]["S02"]["after"] == "unknown"])
