"""Reproduce expected decisions via the real CLI in a fully offline exercise."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def call(command):
    p = subprocess.run([sys.executable, "-B", str(ROOT / "assure.py"), *command],
                       cwd=ROOT, capture_output=True, text=True, check=False)
    return p.returncode, json.loads(p.stdout)


def pin(name):
    return (ROOT / "fixtures" / f"{name}.pin").read_text().strip()


def main():
    reports = []
    scenarios = [
        ("candidate", 0, "READY_FOR_INDEPENDENT_REVIEW", []),
        ("expanded", 1, "HOLD", ["ACCESS_EXPANSION"]),
        ("regressed", 1, "HOLD", ["REQUIRED_ACCESS_REGRESSION"]),
        ("conflict", 0, "READY_FOR_INDEPENDENT_REVIEW", []),
    ]
    for name, expected_rc, expected_decision, expected_blockers in scenarios:
        rc, report = call(["compare", "fixtures/baseline.json", f"fixtures/{name}.json",
                          "--baseline-pin", pin("baseline"), "--candidate-pin", pin(name),
                          "--sample-limit", "2"])
        passed = (rc == expected_rc and report["decision"] == expected_decision
                  and report["blockers"] == expected_blockers
                  and report["authorized_to_deploy"] is False)
        reports.append({"scenario": name, "pass": passed, "decision": report["decision"],
                        "cases": report["synthetic_cases"], "blockers": report["blockers"],
                        "transitions": report["transitions"], "report_sha256": report["report_sha256"]})
    report = {"passed": all(r["pass"] for r in reports), "scenarios": reports}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
