import unittest
import hashlib
import json
from copy import deepcopy
from programs.loading import load_data
from programs.main import ROOT
from programs.engine import analyse

OBSERVATIONS: list[str] = []


class Case(unittest.TestCase):
    def setUp(self):
        self.data, self.hashes = load_data(ROOT / "data")

    def check(self, input_description, expected, actual):
        def display(value):
            text = repr(value)
            if len(text) > 500:
                raw = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
                return f"структура; SHA-256={hashlib.sha256(raw).hexdigest()}"
            return text
        OBSERVATIONS.append(f"{self.id()}\n  Вход: {input_description}\n  Ожидается: {display(expected)}\n  Фактически: {display(actual)}\n")
        self.assertEqual(expected, actual)

    def scenario(self, sid="S02"):
        return deepcopy(next(s for s in self.data["scenarios"] if s["id"] == sid))

    def actor(self, sid="S02"):
        aid = self.scenario(sid)["actor_id"]
        return deepcopy(next(a for a in self.data["actors"] if a["id"] == aid)) if aid else {"capabilities": []}

    def fact(self, eid):
        return next(e for e in self.data["evidence"] if e["id"] == eid)

    def status(self, sid="S02"):
        return analyse(self.actor(sid), self.scenario(sid), self.data["evidence"])["status"]
