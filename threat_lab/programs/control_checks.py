"""Executable checks of small local policy models, not deployed portal probes."""
from dataclasses import dataclass, field


@dataclass
class PolicySandbox:
    enforce_owner: bool = True
    audit_log: list[dict] = field(default_factory=list)

    def read_record(self, subject: str, owner: str) -> int:
        return 200 if not self.enforce_owner or subject == owner else 403

    def support_login(self, active: bool) -> int:
        return 200 if active else 403

    def maintenance(self, unsafe: bool, rollback: bool) -> int:
        return 409 if unsafe and not rollback else 200

    def change_grade(self, grade: int) -> int:
        self.audit_log.append(dict(action="change_grade", value=grade))
        return grade


def run_checks() -> list[dict]:
    model = PolicySandbox()
    checks = []
    def record(ident: str, case: str, expected: object, actual: object) -> None:
        checks.append(dict(control_id=ident, case=case, expected=expected, actual=actual, passed=expected == actual))
    record("C01", "Чужая запись отклонена", 403, model.read_record("student-a", "student-b"))
    record("C01", "Собственная запись доступна", 200, model.read_record("student-a", "student-a"))
    record("C02", "Отозванная поддержка отклонена", 403, model.support_login(False))
    record("C02", "Действующая поддержка доступна", 200, model.support_login(True))
    record("C03", "Опасное обслуживание без отката отклонено", 409, model.maintenance(True, False))
    record("C03", "Обслуживание с откатом доступно", 200, model.maintenance(True, True))
    record("C04", "Журнал не блокирует изменение", 5, model.change_grade(5))
    record("C04", "Событие изменения сохранено", [dict(action="change_grade", value=5)], model.audit_log)
    return checks
