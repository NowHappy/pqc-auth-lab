#!/usr/bin/env python3
"""Exercise the Rust → Spring protected HTTP API integration, not mocked verdicts."""
import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

base = os.environ.get("PQC_LAB_URL", "http://127.0.0.1:8769")


def run(headers):
    try:
        response = urlopen(Request(base + "/api/interop", method="POST", headers=headers), timeout=60)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.loads(response.read())


assert run({})[0] == 403
assert run({"X-PQC-Lab": "local", "Origin": "https://example.invalid"})[0] == 403
status, report = run({"X-PQC-Lab": "local", "Origin": base})
assert status == 200, report
rows = report["results"]
assert len(rows) == 54 and report["summary"] == {"passed": 54, "total": 54}, report
observations = {(row["id"], row["profile"]): row for row in rows}
assert len(observations) == 54, "Duplicate results"
for algorithm in ["RS256", "ML-DSA-65"]:
    for profile in ["legacy", "pqc"]:
        row = observations[(algorithm + "_valid", profile)]
        expected = 401 if algorithm == "ML-DSA-65" and profile == "legacy" else 200
        assert row["status"] == expected, row
        if expected == 200:
            assert row["subject"] == "fictional-demo-user", row
for row in rows:
    assert row["passed"] is True and row["status"] == row["expected_status"], row
    assert row["reason"] == row["expected_reason"], row
    if row["scenario"] != "valid":
        assert row["status"] == 401, row
    assert "token" not in row, "Results must not expose bearer tokens"
assert all(report["versions"].get(key) for key in ["spring_boot", "spring_security", "nimbus", "java"])
assert "PRIVATE KEY" not in json.dumps(report)
Path("evidence").mkdir(parents=True, exist_ok=True)
Path("evidence/spring-interop-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
print("Rust → Spring HTTP: 54/54 expected outcomes; stock RSA accepts RS256/rejects ML-DSA; explicit PQC profile accepts both; all invalid/missing tokens rejected.")
print("Versions:", json.dumps(report["versions"], ensure_ascii=False))
