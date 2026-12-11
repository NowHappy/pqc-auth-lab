#!/usr/bin/env python3
"""Integration check against a running lab; uses only Python's standard library."""
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

base = os.environ.get("PQC_LAB_URL", "http://127.0.0.1:8769")


def request(path, method="GET", headers=None):
    req = Request(base + path, method=method, headers=headers or {})
    try:
        response = urlopen(req, timeout=60)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, response.read()


status, headers, body = request("/api/health")
assert status == 200 and json.loads(body)["status"] == "ready"
assert headers["Cache-Control"] == "no-store"
assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
assert request("/api/run", "POST")[0] == 403
assert request("/api/run", "POST", {"X-PQC-Lab": "local", "Origin": "https://example.invalid"})[0] == 403
assert request("/api/health", headers={"Host": "example.invalid"})[0] == 403
assert request("/does-not-exist")[0] == 404
status, _, body = request("/api/run", "POST", {"X-PQC-Lab": "local", "Origin": base})
assert status == 200
report = json.loads(body)
assert "error" not in report["tls"] and "error" not in report["tokens"], report
assert [case["negotiated_group"] for case in report["tls"]["cases"]] == ["X25519", "X25519MLKEM768"]
assert all(case["request_round_trip_verified"] for case in report["tls"]["cases"])
checks = report["tls"]["negative_tests"][:]
for algorithm in report["tokens"]["algorithms"]:
    assert algorithm["available"], algorithm
    assert len(algorithm["sample_token"].encode()) == algorithm["jwt_bytes"]
    checks += algorithm["checks"]
assert len(checks) == 22 and all(check["passed"] for check in checks)
print(f"HTTP boundaries: passed; actual TLS + JWT checks: {len(checks)}/{len(checks)}")
