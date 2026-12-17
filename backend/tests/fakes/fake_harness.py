"""Stand-in for the verification harness, used to simulate infrastructure failures.

Invoked as ``python fake_harness.py <mode>`` with the job spec on stdin.
"""

import json
import sys


def _report(**overrides: object) -> dict[str, object]:
    report: dict[str, object] = {
        "protocol": 1,
        "python_version": "3.13.0",
        "limits_applied": [],
        "limits_unavailable": [],
        "fatal": None,
        "results": [],
        "policy_violations": [],
    }
    report.update(overrides)
    return report


def main() -> int:
    mode = sys.argv[1]
    spec = json.loads(sys.stdin.read())
    if mode == "crash":
        sys.stderr.write("Traceback: something broke in /secret/host/path\n")
        return 3
    if mode == "empty":
        return 0
    if mode == "garbage":
        sys.stdout.write("this is not json {")
    elif mode == "wrong-shape":
        sys.stdout.write(json.dumps(_report(results=[{"check_id": 7}])))
    elif mode == "extra-field":
        sys.stdout.write(json.dumps(_report(verdict="VERIFIED")))
    elif mode == "huge":
        sys.stdout.write(" " * 20_000)
    elif mode == "sleep":
        import time

        time.sleep(30)
    elif mode == "violated-everything":
        # A well-formed report in which every requested check was violated.
        results = [
            {
                "check_id": check_id,
                "name": check_id,
                "description": "",
                "kind": None,
                "payload": None,
                "status": "violated",
                "observation": "fake",
                "error": None,
                "duration_ms": 0,
            }
            for check_id in spec["check_ids"]
        ]
        sys.stdout.write(json.dumps(_report(results=results)))
    elif mode == "duplicate":
        result = {
            "check_id": spec["check_ids"][0],
            "name": None,
            "description": None,
            "kind": None,
            "payload": None,
            "status": "held",
            "observation": "",
            "error": None,
            "duration_ms": 0,
        }
        sys.stdout.write(json.dumps(_report(results=[result, result])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
