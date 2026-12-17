"""The allowlist of sample apps Sentinel may scan, and safe path resolution.

Scans never take a path from the caller. The API accepts a sample *id*, which
must name an entry in ``SAMPLES``; the directory comes from this module. That
makes path traversal and "scan this URL" requests impossible by construction
rather than by filtering. ``resolve_sample_dir`` then checks the directory on
disk before a scanner sees it.
"""

import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

Variant = Literal["vulnerable", "secure"]

# Generous for hand-written samples; anything bigger means the folder is wrong.
MAX_SAMPLE_FILES = 500
MAX_SAMPLE_BYTES = 5_000_000


@dataclass(frozen=True)
class SampleApp:
    id: str
    name: str
    app: str
    variant: Variant
    language: Literal["python"]
    description: str
    # Relative to the samples directory. Only the app's source is scanned,
    # never its tests (which contain exploit payloads, not app code).
    source_dir: PurePosixPath


SAMPLES: tuple[SampleApp, ...] = (
    SampleApp(
        id="notes-app-vulnerable",
        name="Notes app",
        app="notes-app",
        variant="vulnerable",
        language="python",
        description=(
            "Multi-user notes store on SQLite with two seeded SQL injection bugs "
            "(sqli-001 in search, sqli-002 in delete)."
        ),
        source_dir=PurePosixPath("notes-app/vulnerable"),
    ),
    SampleApp(
        id="notes-app-secure",
        name="Notes app",
        app="notes-app",
        variant="secure",
        language="python",
        description=(
            "The same notes store with both bugs fixed using parameterized queries "
            "and input validation."
        ),
        source_dir=PurePosixPath("notes-app/secure"),
    ),
)

_BY_ID = {sample.id: sample for sample in SAMPLES}


class UnknownSampleError(LookupError):
    """The requested id is not in the allowlist."""


class SampleUnavailableError(RuntimeError):
    """The sample is allowlisted but its directory is missing or unsafe."""


def get_sample(sample_id: str) -> SampleApp:
    try:
        return _BY_ID[sample_id]
    except KeyError:
        raise UnknownSampleError(sample_id) from None


def resolve_sample_dir(samples_dir: Path, sample: SampleApp) -> Path:
    """Return the sample's absolute source directory after safety checks."""
    return check_tree(samples_dir, sample.source_dir, sample.id)


def check_tree(samples_dir: Path, relative: PurePosixPath, label: str) -> Path:
    """Resolve a directory named by the allowlist or catalog, after safety checks.

    Defence in depth: ``relative`` is a constant, but the files on disk are
    not, so the resolved directory must sit inside ``samples_dir`` and the tree
    must contain no symlinks (which could point a scanner or the verifier
    outside it) and stay under the size limits.
    """
    target = _resolve_inside(samples_dir, relative, label)
    if not target.is_dir():
        raise SampleUnavailableError(f"{label}: not a directory")

    file_count = 0
    total_bytes = 0
    for root, dirs, files in os.walk(target, followlinks=False):
        for name in (*dirs, *files):
            if os.path.islink(os.path.join(root, name)):
                raise SampleUnavailableError(f"{label}: contains a symbolic link")
        for name in files:
            file_count += 1
            total_bytes += os.path.getsize(os.path.join(root, name))
    if file_count > MAX_SAMPLE_FILES or total_bytes > MAX_SAMPLE_BYTES:
        raise SampleUnavailableError(f"{label}: exceeds the sample size limit")
    return target


def check_file(samples_dir: Path, relative: PurePosixPath, label: str) -> Path:
    """Resolve a single regular file inside ``samples_dir`` (no symlink, size-capped)."""
    unresolved = samples_dir / relative
    if unresolved.is_symlink():
        raise SampleUnavailableError(f"{label}: is a symbolic link")
    target = _resolve_inside(samples_dir, relative, label)
    if not target.is_file():
        raise SampleUnavailableError(f"{label}: not a file")
    if target.stat().st_size > MAX_SAMPLE_BYTES:
        raise SampleUnavailableError(f"{label}: exceeds the sample size limit")
    return target


def _resolve_inside(samples_dir: Path, relative: PurePosixPath, label: str) -> Path:
    try:
        base = samples_dir.resolve(strict=True)
        target = (base / relative).resolve(strict=True)
    except OSError as exc:
        raise SampleUnavailableError(f"{label}: not found") from exc
    if not target.is_relative_to(base):
        raise SampleUnavailableError(f"{label}: outside the samples folder")
    return target
