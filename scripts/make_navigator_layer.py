"""Build the ATT&CK Navigator layer and the README coverage table from the rules.

Techniques are read from Sigma tags, Wazuh <mitre> elements and Suricata metadata.

The layer goes to build/ (not committed; CI publishes it as an artifact). The table is committed in README.md.

Usage: python scripts/make_navigator_layer.py          write the layer and update the table
       python scripts/make_navigator_layer.py --check  write the layer and fail if the table is out of date
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LAYER = ROOT / "build" / "navigator-layer.json"
README = ROOT / "README.md"
START, END = "<!-- coverage:start -->", "<!-- coverage:end -->"
KINDS = ("Sigma", "Wazuh", "Suricata")


def detections():
    """Yield (technique, kind, rule label, title)."""
    for path in sorted((ROOT / "rules" / "sigma").rglob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        link = f"[rule]({path.relative_to(ROOT).as_posix()})"
        for tag in rule.get("tags", []):
            if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag):
                yield tag[7:].upper(), "Sigma", link, rule["title"]
    for path in sorted((ROOT / "rules" / "suricata").glob("*.rules")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.startswith("alert "):
                continue
            sid = re.search(r"\bsid:(\d+);", line).group(1)
            title = re.search(r'msg:"([^"]+)"', line).group(1)
            for technique in re.findall(r"mitre_technique_id (T\d{4}(?:\.\d{3})?)", line):
                yield technique, "Suricata", sid, title
    for path in sorted((ROOT / "rules" / "wazuh").glob("*.xml")):
        tree = ET.fromstring(f"<root>{path.read_text(encoding='utf-8')}</root>")
        for rule in tree.iter("rule"):
            for element in rule.findall("mitre/id"):
                yield element.text.strip(), "Wazuh", rule.get("id"), rule.findtext("description")


def collect():
    coverage = {}
    for technique, kind, label, title in detections():
        entry = coverage.setdefault(technique, {"title": title, "rules": {k: [] for k in KINDS}})
        if label not in entry["rules"][kind]:
            entry["rules"][kind].append(label)
    return dict(sorted(coverage.items()))


def layer(coverage):
    techniques = []
    for technique, entry in coverage.items():
        kinds = [kind for kind in KINDS if entry["rules"][kind]]
        techniques.append({"techniqueID": technique, "color": "#74c476", "comment": f"{entry['title']} ({', '.join(kinds)})",
                           "showSubtechniques": True})
        parent = technique.split(".")[0]
        if parent != technique and parent not in coverage and not any(t["techniqueID"] == parent for t in techniques):
            techniques.append({"techniqueID": parent, "showSubtechniques": True})
    return json.dumps({
        "versions": {"layer": "4.5", "navigator": "5.0.0", "attack": "20"},
        "name": "Detection-as-Code coverage",
        "domain": "enterprise-attack",
        "description": "Techniques with at least one project detection. Coverage does not measure detection quality.",
        "techniques": techniques,
        "legendItems": [{"label": "has a project detection", "color": "#74c476"}],
    }, indent=2) + "\n"


def table(coverage):
    lines = ["| Technique | Detection | Sigma | Wazuh | Suricata | Tests |", "|---|---|---|---|---|---|"]
    for technique, entry in coverage.items():
        url = f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"
        cells = [", ".join(entry["rules"][kind]) or "—" for kind in KINDS]
        rules = entry["rules"]
        tests = [name for kind, name in (("Sigma", "CI: samples"), ("Suricata", "CI: pcap replay")) if rules[kind]]
        if rules["Wazuh"]:
            tests.append("Wazuh: lab")
        lines.append(f"| [{technique}]({url}) | {entry['title']} | " + " | ".join(cells + [", ".join(tests)]) + " |")
    return "\n".join(lines)


def main():
    coverage = collect()
    text = README.read_text(encoding="utf-8")
    before, rest = text.split(START)
    after = rest.split(END)[1]
    updated = f"{before}{START}\n{table(coverage)}\n{END}{after}"
    LAYER.parent.mkdir(parents=True, exist_ok=True)
    LAYER.write_text(layer(coverage), encoding="utf-8", newline="\n")
    if "--check" not in sys.argv[1:]:
        README.write_text(updated, encoding="utf-8", newline="\n")
    elif updated != text:
        print("The README coverage table is out of date, run scripts/make_navigator_layer.py")
        return 1
    print(f"{len(coverage)} techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
