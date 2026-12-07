"""UTF-8 input and content hashes."""
import hashlib
import json
from pathlib import Path
from typing import Any

FILES = ("system", "actors", "evidence", "scenarios", "controls", "sources")


class InputError(ValueError):
    """An expected input error suitable for a CLI diagnostic."""


def load_data(directory: Path) -> tuple[dict[str, Any], dict[str, str]]:
    data, hashes = {}, {}
    for name in FILES:
        path = directory / f"{name}.json"
        try:
            raw = path.read_bytes()
            data[name] = json.loads(raw.decode("utf-8-sig"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise InputError(f"{path.name}: {error}") from error
        hashes[path.name] = hashlib.sha256(raw).hexdigest()
    return data, hashes
