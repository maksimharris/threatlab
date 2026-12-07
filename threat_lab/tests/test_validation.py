import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from programs.loading import load_data, InputError
from programs.validation import validate_data
from programs.main import run, ROOT
from tests.common import Case


class ValidationTests(Case):
    def errors(self):
        return validate_data(self.data)

    def test_valid(self):
        self.check("Исходный набор", [], self.errors())

    def test_missing_field(self):
        del self.data["actors"][0]["role"]
        self.check("actors P01 без role", True, any(e["file"] == "actors.json" and e["object_id"] == "P01" and e["field"] == "role" for e in self.errors()))

    def test_duplicate(self):
        self.data["actors"][1]["id"] = "P01"
        self.check("Дубликат P01", True, any(e["code"] == "duplicate" for e in self.errors()))

    def test_missing_asset(self):
        self.data["scenarios"][0]["asset_id"] = "MISSING"
        self.check("Ссылка на MISSING", True, any(e["field"] == "asset_id" and e["code"] == "reference" for e in self.errors()))

    def test_unknown_condition(self):
        self.data["scenarios"][0]["steps"][0]["conditions"] = ["MISSING"]
        self.check("Ссылка на неизвестное условие", True, any(e["field"] == "condition_id" for e in self.errors()))

    def test_string_bool(self):
        self.fact("E01")["value"] = "false"
        self.check("Строка false", True, any(e["field"] == "value" for e in self.errors()))

    def test_integer_bool(self):
        for value in (0, 1):
            self.fact("E01")["value"] = value
            self.check(f"Число {value} вместо bool", True, any(e["field"] == "value" for e in self.errors()))

    def test_empty_basis(self):
        self.fact("E01")["basis"] = "  "
        self.check("Пустое основание E01", True, any(e["field"] == "basis" for e in self.errors()))

    def test_bad_structure(self):
        self.data["scenarios"][0]["steps"] = [None, "wrong"]
        self.data["system"]["boundaries"] = []
        self.check("Повреждённые вложенные структуры без traceback", True, len(self.errors()) >= 2)

    def test_verified_without_protocol(self):
        self.data["controls"][0]["evidence"] = ""
        self.check("verified без протокола", True, any(e["code"] == "protocol" for e in self.errors()))

    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "system.json").write_text("{broken", encoding="utf-8")
            with self.assertRaises(InputError) as error:
                load_data(path)
            self.check("Повреждённый JSON", True, "system.json" in str(error.exception))

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(InputError) as error:
                load_data(Path(folder))
            self.check("Нет system.json", True, "system.json" in str(error.exception))

    def test_input_exit_no_export(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.check("Отсутствующий вход — код 2", 2, run(data_dir=root / "missing", output_dir=root))
            self.check("Успешная модель не экспортирована", False, (root / "documents/threat_model.json").exists())

    def test_write_exit(self):
        with patch("programs.main.Path.mkdir", side_effect=PermissionError("test-denied")):
            self.check("Запись запрещена — код 3", 3, run(output_dir=Path("unused")))

    def test_technical_actor_contradiction(self):
        self.data["scenarios"][-2]["actor_id"] = "P01"
        self.check("У технического отказа назначен человек", True, any(e["code"] == "contradiction" for e in self.errors()))
