"""Run every Sigma rule against its saved samples.

Each rule is converted by the pySigma SQLite backend and the query is executed against a one-row
in-memory table built from the sample (docs/adr/0005-sigma-test-execution.md).
Every positive sample must match, every negative sample must not.

Usage: python -m pytest tests/run_tests.py
"""
import json
import re
import sqlite3
from pathlib import Path

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests" / "samples"
KINDS = {"positive": True, "negative": False}


def load_rules():
    rules = {}
    for path in sorted((ROOT / "rules" / "sigma").rglob("*.yml")):
        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        queries = sqliteBackend().convert(collection)
        assert len(queries) == 1, f"{path.name}: expected one query, got {len(queries)}"
        rules[str(collection.rules[0].id)] = (path.stem, queries[0])
    return rules


RULES = load_rules()
CASES = [
    pytest.param(query, sample, expected, id=f"{name}-{kind}-{sample.stem}")
    for rule_id, (name, query) in RULES.items()
    for kind, expected in KINDS.items()
    for sample in sorted((SAMPLES / rule_id / kind).glob("*.json"))
]


def matches(query, event):
    """Return True if the converted rule matches the event."""
    columns = dict(event)
    while True:
        db = sqlite3.connect(":memory:")
        db.create_function("regexp", 2, lambda pattern, value: value is not None and re.search(pattern, str(value)) is not None)
        # Sigma compares strings case-insensitively; the backend emits "=" for exact values.
        schema = ", ".join(f'"{name}" COLLATE NOCASE' for name in columns)
        db.execute(f"CREATE TABLE logs ({schema})")
        db.execute(f"INSERT INTO logs VALUES ({', '.join('?' * len(columns))})", list(columns.values()))
        try:
            return db.execute(query).fetchone() is not None
        except sqlite3.OperationalError as error:
            # A field the rule reads but the event does not have is an empty value.
            missing = re.match(r"no such column: (.+)", str(error))
            if not missing:
                raise
            columns[missing.group(1)] = None
        finally:
            db.close()


def test_rules_found():
    assert RULES


@pytest.mark.parametrize("rule_id", RULES, ids=[name for name, _ in RULES.values()])
@pytest.mark.parametrize("kind", KINDS)
def test_rule_has_samples(rule_id, kind):
    assert list((SAMPLES / rule_id / kind).glob("*.json"))


@pytest.mark.parametrize("query, sample, expected", CASES)
def test_sample(query, sample, expected):
    event = json.loads(sample.read_text(encoding="utf-8-sig"))
    assert matches(query, event) is expected


def test_exact_value_ignores_case():
    assert matches("SELECT * FROM logs WHERE User='Admin'", {"User": "ADMIN"})
