#!/usr/bin/env python3
"""Static checks for the custom Wazuh rules in detections/wazuh/.

Checks, per rule file:
  - the file parses as XML (Wazuh rule files have several top-level <group>s);
  - every rule ID is a number in the custom range 100000-120000 and is unique;
  - every level is between 0 and 16;
  - every rule has a non-empty <description>;
  - every MITRE ID looks like T1234 or T1234.001;
  - every pcre2 pattern compiles (checked with grep -P, which uses PCRE2);
  - every rule appears in the catalog table of detections/README.md.

Usage: python3 detections/validate_rules.py
Exit code 0 when everything passes, 1 otherwise.
"""
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent
RULES_DIR = ROOT / "wazuh"
CATALOG = ROOT / "README.md"
ID_MIN, ID_MAX = 100000, 120000
MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def pcre2_compiles(pattern):
    """Return an error message if grep -P rejects the pattern, else None."""
    result = subprocess.run(
        ["grep", "-P", "-e", pattern],
        input="", capture_output=True, text=True,
    )
    if result.returncode == 2:
        return result.stderr.strip() or "invalid pattern"
    return None


def check_file(path, seen_ids, errors):
    text = path.read_text(encoding="utf-8")
    try:
        root = ET.fromstring(f"<rules_file>{text}</rules_file>")
    except ET.ParseError as exc:
        errors.append(f"{path.name}: XML does not parse ({exc})")
        return []

    rules = root.findall("./group/rule")
    if not rules:
        errors.append(f"{path.name}: no <rule> found inside a <group>")

    ids = []
    for rule in rules:
        rid = rule.get("id", "")
        where = f"{path.name} rule {rid or '?'}"
        if not rid.isdigit():
            errors.append(f"{where}: id must be a number")
            continue
        if not ID_MIN <= int(rid) <= ID_MAX:
            errors.append(f"{where}: id outside {ID_MIN}-{ID_MAX}")
        if rid in seen_ids:
            errors.append(f"{where}: id also used in {seen_ids[rid]}")
        seen_ids[rid] = path.name
        ids.append(rid)

        level = rule.get("level", "")
        if not level.isdigit() or not 0 <= int(level) <= 16:
            errors.append(f"{where}: level must be 0-16, got '{level}'")

        desc = rule.findtext("description", default="").strip()
        if not desc:
            errors.append(f"{where}: missing <description>")

        for mid in rule.findall("./mitre/id"):
            value = (mid.text or "").strip()
            if not MITRE_ID.match(value):
                errors.append(f"{where}: MITRE id '{value}' is not T1234 or T1234.001")

        for field in rule.iter():
            if field.get("type") == "pcre2" and field.text:
                problem = pcre2_compiles(field.text)
                if problem:
                    errors.append(f"{where}: pcre2 in <{field.tag}> does not compile: {problem}")
    return ids


def main():
    errors = []
    seen_ids = {}
    files = sorted(RULES_DIR.glob("*.xml"))
    if not files:
        errors.append(f"no rule files in {RULES_DIR}")

    all_ids = []
    for path in files:
        all_ids += check_file(path, seen_ids, errors)

    catalog = CATALOG.read_text(encoding="utf-8")
    for rid in all_ids:
        if not re.search(rf"^\|\s*{rid}\s*\|", catalog, re.MULTILINE):
            errors.append(f"rule {rid}: not listed in the catalog in detections/README.md")

    for line in errors:
        print(f"FAIL  {line}")
    print(f"{len(all_ids)} rules checked in {len(files)} file(s), {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
