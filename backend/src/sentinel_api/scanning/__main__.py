"""Command-line scan, using exactly the same code path as the API.

uv run python -m sentinel_api.scanning notes-app-vulnerable
"""

import argparse
import sys

from sentinel_api.config import get_settings
from sentinel_api.main import build_scan_service
from sentinel_api.samples import SAMPLES, UnknownSampleError


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a bundled sample app and print JSON.")
    parser.add_argument("sample_id", choices=[sample.id for sample in SAMPLES])
    args = parser.parse_args()
    service = build_scan_service(get_settings())
    try:
        result = service.scan(args.sample_id)
    except UnknownSampleError:  # pragma: no cover - argparse choices prevent it
        return 2
    sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
