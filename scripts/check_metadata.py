#!/usr/bin/env python3
"""Validate Sigma rule metadata and the files that must accompany each rule.

Checks for every rule in rules/sigma/**/*.yml (files starting with "_" are skipped):
  - `id` is a lowercase canonical UUID and is unique across all rules
  - `level` is one of the Sigma levels
  - `falsepositives` is a non-empty list
  - at least one ATT&CK technique tag (attack.tXXXX or attack.tXXXX.XXX)
  - a write-up in docs/detections/ whose front matter `rule_id` equals the rule id
  - tests/samples/<id>/positive/ and negative/ each hold at least one .json sample

Exit code is 0 when there are no errors and 1 otherwise. Warnings do not fail the check.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import uuid
from pathlib import Path

import yaml

LEVELS = ("informational", "low", "medium", "high", "critical")
TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


class Report:
    """Collects problems and prints them, as GitHub annotations when run in Actions."""

    def __init__(self) -> None:
        self.errors = 0
        self.warnings = 0
        self.in_actions = os.environ.get("GITHUB_ACTIONS") == "true"

    def error(self, path: Path, message: str) -> None:
        self.errors += 1
        self._print("error", path, message)

    def warn(self, path: Path, message: str) -> None:
        self.warnings += 1
        self._print("warning", path, message)

    def _print(self, level: str, path: Path, message: str) -> None:
        if self.in_actions:
            print(f"::{level} file={path.as_posix()}::{message}")
        else:
            print(f"{level.upper()}: {path.as_posix()}: {message}")


def rule_files(root: Path):
    base = root / "rules" / "sigma"
    for pattern in ("*.yml", "*.yaml"):
        for path in sorted(base.rglob(pattern)):
            if not path.name.startswith("_"):
                yield path


def read_front_matter(path: Path):
    """Return the YAML block between the first two '---' lines, or None."""
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---", 4)
    if end == -1:
        return None
    data = yaml.safe_load(text[4:end])
    return data if isinstance(data, dict) else None


def collect_writeups(root: Path, report: Report) -> dict[str, Path]:
    """Map rule_id to the write-up path for every write-up in docs/detections/."""
    result: dict[str, Path] = {}
    folder = root / "docs" / "detections"
    for path in sorted(folder.glob("*.md")):
        if path.name.startswith("_"):
            continue
        rel = path.relative_to(root)
        try:
            meta = read_front_matter(path)
        except yaml.YAMLError as exc:
            report.error(rel, f"invalid front matter: {exc}")
            continue
        if not meta or "rule_id" not in meta:
            report.error(rel, "write-up has no front matter with a rule_id field")
            continue
        rule_id = str(meta["rule_id"]).lower()
        if rule_id in result:
            report.error(rel, f"rule_id {rule_id} is already used by {result[rule_id].as_posix()}")
        else:
            result[rule_id] = rel
    return result


def check_id(rule: dict, rel: Path, seen: dict[str, Path], report: Report):
    raw = rule.get("id")
    if raw is None:
        report.error(rel, "missing field: id")
        return None
    try:
        canonical = str(uuid.UUID(str(raw)))
    except ValueError:
        report.error(rel, f"id is not a valid UUID: {raw}")
        return None
    if str(raw) != canonical:
        report.error(rel, f"id must be a lowercase UUID with hyphens, expected {canonical}")
        return None
    if canonical in seen:
        report.error(rel, f"id {canonical} is already used by {seen[canonical].as_posix()}")
        return None
    seen[canonical] = rel
    return canonical


def check_fields(rule: dict, rel: Path, report: Report) -> None:
    level = rule.get("level")
    if level is None:
        report.error(rel, "missing field: level")
    elif level not in LEVELS:
        report.error(rel, f"level must be one of {', '.join(LEVELS)}, got: {level}")

    fp = rule.get("falsepositives")
    if not isinstance(fp, list) or not fp or not all(isinstance(i, str) and i.strip() for i in fp):
        report.error(rel, "falsepositives must be a non-empty list of non-empty strings")

    tags = rule.get("tags")
    if not isinstance(tags, list) or not any(TECHNIQUE_TAG.match(str(t)) for t in tags):
        report.error(rel, "tags must include at least one ATT&CK technique tag such as attack.t1033")


def check_samples(root: Path, rule_id: str, rel: Path, report: Report) -> None:
    for kind in ("positive", "negative"):
        folder = root / "tests" / "samples" / rule_id / kind
        if not folder.is_dir() or not any(folder.glob("*.json")):
            report.error(rel, f"no .json samples in tests/samples/{rule_id}/{kind}/")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate Sigma rule metadata.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="repository root (default: parent of scripts/)")
    root = parser.parse_args(argv).root.resolve()

    report = Report()
    writeups = collect_writeups(root, report)
    seen: dict[str, Path] = {}
    count = 0

    for path in rule_files(root):
        count += 1
        rel = path.relative_to(root)
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            report.error(rel, f"invalid YAML: {exc}")
            continue
        if not isinstance(rule, dict):
            report.error(rel, "a rule must be a YAML mapping")
            continue

        rule_id = check_id(rule, rel, seen, report)
        check_fields(rule, rel, report)
        if rule_id is None:
            continue
        if rule_id not in writeups:
            report.error(rel, f"no write-up in docs/detections/ with rule_id: {rule_id}")
        check_samples(root, rule_id, rel, report)

    for rule_id, path in writeups.items():
        if rule_id not in seen:
            report.warn(path, f"rule_id {rule_id} has no Sigma rule (fine for native Wazuh or Suricata detections)")
    samples = root / "tests" / "samples"
    if samples.is_dir():
        for folder in sorted(p for p in samples.iterdir() if p.is_dir()):
            if folder.name not in seen:
                report.warn(folder.relative_to(root), "sample folder does not match any Sigma rule id")
    if count == 0:
        report.warn(Path("rules/sigma"), "no Sigma rules found")

    print(f"Checked {count} rule(s): {report.errors} error(s), {report.warnings} warning(s)")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
