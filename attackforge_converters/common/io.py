from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


def load_records(path: str) -> list[dict[str, Any]]:
    file = Path(path)
    if file.suffix.lower() == ".csv":
        with file.open(encoding="utf-8-sig", newline="") as handle:
            return list(csv.DictReader(handle))
    with file.open(encoding="utf-8-sig") as handle:
        data = json.load(handle)
    return records_from_json(data)


def records_from_json(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        if any(not isinstance(x, dict) for x in data):
            raise ValueError("record arrays must contain objects only")
        return data
    if not isinstance(data, dict):
        raise ValueError("input JSON must be an object or list")
    if isinstance(data.get("rows"), list) and isinstance(data.get("columns"), list):
        columns = data["columns"]
        return [dict(zip(columns, row)) if isinstance(row, list) else row for row in data["rows"] if isinstance(row, (list, dict))]
    for key in ("findings", "results", "items", "data", "checks", "vulnerabilities"):
        if isinstance(data.get(key), list):
            return records_from_json(data[key])
    return [data]


def get(record: dict[str, Any], *names: str, default: Any = None) -> Any:
    lowered = {str(k).lower(): v for k, v in record.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return default

