"""Priorities prescribed by the laboratory, not probabilities."""

LABELS = {
    ("high", "confirmed"): "срочные меры",
    ("high", "unknown"): "срочная проверка",
    ("moderate", "confirmed"): "соразмерные меры",
    ("moderate", "unknown"): "плановая проверка",
    ("high", "blocked"): "контроль барьера",
    ("moderate", "blocked"): "контроль барьера",
}
ORDER = {name: index for index, name in enumerate(dict.fromkeys(LABELS.values()))}


def priority(impact: str, status: str) -> str:
    return LABELS[impact, status]
