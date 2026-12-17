"""Command-line verification, using exactly the same code path as the API.

uv run python -m sentinel_api.verification sqli-001 sqli-001-parameterized
"""

import argparse
import sys

from sentinel_api.config import get_settings
from sentinel_api.main import build_verification_service
from sentinel_api.verification.catalog import CASES


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a bundled candidate patch for a security case and print JSON."
    )
    parser.add_argument("case_id", choices=[case.id for case in CASES])
    parser.add_argument("candidate_id")
    args = parser.parse_args()
    case = next(case for case in CASES if case.id == args.case_id)
    candidate_ids = [candidate.id for candidate in case.candidates]
    if args.candidate_id not in candidate_ids:
        parser.error(f"candidate must be one of: {', '.join(candidate_ids)}")
    service = build_verification_service(get_settings())
    report = service.verify(case.original_sample_id, case.id, args.candidate_id)
    sys.stdout.write(report.model_dump_json(indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
