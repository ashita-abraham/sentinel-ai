"""Stand-in for the Bandit CLI, used to simulate scanner failures.

Invoked as ``python fake_bandit.py <mode> <bandit args...>``. It only reads the
``--output`` argument and behaves according to ``mode``.
"""

import json
import os
import sys
import time


def main() -> int:
    mode = sys.argv[1]
    args = sys.argv[2:]
    output = args[args.index("--output") + 1]
    if mode == "sleep":
        time.sleep(30)
    elif mode == "crash":
        sys.stderr.write("Traceback: something broke in /secret/host/path\n")
        return 2
    elif mode == "no-report":
        return 0
    elif mode == "garbage":
        with open(output, "w") as handle:
            handle.write("this is not json {")
    elif mode == "wrong-shape":
        with open(output, "w") as handle:
            json.dump({"results": [{"filename": "x.py", "line_number": "seven"}]}, handle)
    elif mode == "outside-path":
        with open(output, "w") as handle:
            json.dump({"results": [_result("/etc/passwd")]}, handle)
    elif mode == "huge":
        with open(output, "w") as handle:
            handle.write(" " * 20_000)
    elif mode == "env":
        # Report the environment the scanner was given, as a finding message.
        with open(output, "w") as handle:
            result = _result("notes_app/store.py")
            result["issue_text"] = json.dumps(sorted(os.environ))
            json.dump({"results": [result], "errors": []}, handle)
    return 0


def _result(filename: str) -> dict[str, object]:
    return {
        "filename": filename,
        "line_number": 1,
        "line_range": [1],
        "col_offset": 0,
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
        "issue_severity": "MEDIUM",
        "issue_confidence": "LOW",
        "issue_text": "fake",
        "issue_cwe": {"id": 89, "link": None},
        "more_info": None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
