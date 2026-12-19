"""Java/Spring and C#/.NET scanner coverage."""
from __future__ import annotations

import json
from pathlib import Path

from src import scanner


def test_java_dotnet_patterns_match_extended_ground_truth(fixtures_dir: Path):
    ground_truth = json.loads((fixtures_dir / "ground_truth.json").read_text(encoding="utf-8"))
    cbom = scanner.scan_fixtures(fixtures_dir, include_extended_languages=True)
    expected = ground_truth["extended_languages"]["components"]
    got = []
    for component in cbom["components"]:
        props = {item["name"]: item["value"] for item in component["properties"]}
        if props["qmigrate:file"].endswith((".java", ".cs")):
            got.append(
                {
                    "file": props["qmigrate:file"],
                    "rule_id": props["qmigrate:ruleId"],
                    "algorithm": props["qmigrate:algorithm"],
                    "occurrences": len(component["evidence"]["occurrences"]),
                }
            )
    assert sorted(got, key=lambda item: (item["file"], item["rule_id"])) == sorted(
        expected, key=lambda item: (item["file"], item["rule_id"])
    )


def test_java_dotnet_secure_control_has_zero_findings(fixtures_dir: Path):
    cbom = scanner.scan_fixtures(fixtures_dir, include_extended_languages=True)
    files_with_findings = {
        props["value"]
        for component in cbom["components"]
        for props in component["properties"]
        if props["name"] == "qmigrate:file"
    }
    for filename in json.loads((fixtures_dir / "ground_truth.json").read_text(encoding="utf-8"))["extended_languages"][
        "no_finding_files"
    ]:
        assert filename not in files_with_findings
    assert "legacy_code/secure_jvm_dotnet_reference.java" in cbom["qmigrate_summary"]["files_scanned"]
