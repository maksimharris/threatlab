from copy import deepcopy
from programs.engine import analyse
from programs.reporting import build_model
from programs.priority import priority
from tests.common import Case


class EngineTests(Case):
    def test_confirmed(self):
        self.check("S02: сессия + API + слабость", "confirmed", self.status())

    def test_false(self):
        self.fact("E04")["value"] = False
        self.check("S02 E04=false", "blocked", self.status())

    def test_unknown(self):
        self.fact("E04")["value"] = None
        self.check("S02 E04=null", "unknown", self.status())

    def test_missing_capability(self):
        actor = self.actor()
        actor["capabilities"] = []
        self.check("S02 без сессии", "blocked", analyse(actor, self.scenario(), self.data["evidence"])["status"])

    def test_grant_next_step(self):
        result = analyse(self.actor("S03"), self.scenario("S03"), self.data["evidence"])
        self.check("S03 выдаёт support_session следующему шагу", ["confirmed", True], [result["status"], "support_session" in result["trace"][1]["guaranteed_before"]])

    def test_unknown_before_false(self):
        self.fact("E05")["value"] = None
        self.fact("E06")["value"] = False
        self.check("S03: неизвестный вход, ложное право обслуживания", "blocked", self.status("S03"))

    def test_possible_right_not_guaranteed(self):
        self.fact("E05")["value"] = None
        result = analyse(self.actor("S03"), self.scenario("S03"), self.data["evidence"])
        self.check("Неизвестный вход выдаёт только возможную сессию", ["unknown", False, True], [result["status"], "support_session" in result["guaranteed_capabilities"], "support_session" in result["possible_capabilities"]])

    def test_technical(self):
        self.fact("E14")["value"] = True
        self.check("S07 технический источник, capabilities=[]", "confirmed", self.status("S07"))

    def test_alternative(self):
        self.fact("E15")["value"] = None
        cards = {c["scenario"]["id"]: c for c in build_model(self.data, self.hashes)["cards"]}
        self.check("C01 закрывает основной API, мобильный неизвестен", ["blocked", "unknown"], [cards["S02"]["after"]["status"], cards["S08"]["after"]["status"]])

    def test_immutable(self):
        snapshot = deepcopy(self.data)
        build_model(self.data, self.hashes)
        self.check("Полный анализ не изменяет вход", snapshot, self.data)

    def test_repeatable(self):
        self.check("Два анализа тех же данных", build_model(self.data, self.hashes), build_model(self.data, self.hashes))

    def test_priority_matrix(self):
        cases = [("high","confirmed"),("high","unknown"),("moderate","confirmed"),("moderate","unknown"),("high","blocked"),("moderate","blocked")]
        self.check("Полная матрица приоритетов", ["срочные меры","срочная проверка","соразмерные меры","плановая проверка","контроль барьера","контроль барьера"], [priority(*v) for v in cases])

    def test_bad_engine_input(self):
        with self.assertRaises(ValueError) as error:
            analyse({}, self.scenario(), self.data["evidence"])
        self.check("Профиль без capabilities", True, "capabilities" in str(error.exception))
