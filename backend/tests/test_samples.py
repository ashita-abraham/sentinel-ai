import os
from pathlib import Path, PurePosixPath

import pytest

from sentinel_api.samples import (
    SAMPLES,
    SampleApp,
    SampleUnavailableError,
    UnknownSampleError,
    get_sample,
    resolve_sample_dir,
)
from tests.conftest import SAMPLES_DIR


def _sample(source_dir: str) -> SampleApp:
    return SampleApp(
        id="test",
        name="Test",
        app="test",
        variant="vulnerable",
        language="python",
        description="",
        source_dir=PurePosixPath(source_dir),
    )


def test_every_allowlisted_sample_exists_and_passes_checks() -> None:
    for sample in SAMPLES:
        path = resolve_sample_dir(SAMPLES_DIR, sample)
        assert path.is_dir()
        assert path.is_relative_to(SAMPLES_DIR.resolve())


def test_sample_ids_are_unique() -> None:
    assert len({sample.id for sample in SAMPLES}) == len(SAMPLES)


@pytest.mark.parametrize(
    "sample_id",
    ["unknown", "../samples", "notes-app/vulnerable", "/etc/passwd", "NOTES-APP-VULNERABLE"],
)
def test_lookup_only_accepts_allowlisted_ids(sample_id: str) -> None:
    with pytest.raises(UnknownSampleError):
        get_sample(sample_id)


def test_rejects_directory_outside_samples_dir(tmp_path: Path) -> None:
    (tmp_path / "samples").mkdir()
    (tmp_path / "elsewhere").mkdir()
    with pytest.raises(SampleUnavailableError, match="outside"):
        resolve_sample_dir(tmp_path / "samples", _sample("../elsewhere"))


def test_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(SampleUnavailableError, match="not found"):
        resolve_sample_dir(tmp_path, _sample("does-not-exist"))


def test_rejects_symlinked_sample_directory(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    samples = tmp_path / "samples"
    samples.mkdir()
    os.symlink(outside, samples / "app")
    # The link resolves outside samples/, so it is rejected before the walk.
    with pytest.raises(SampleUnavailableError):
        resolve_sample_dir(samples, _sample("app"))


def test_rejects_symlink_inside_sample_tree(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "ok.py").write_text("x = 1\n")
    os.symlink("/etc/passwd", app / "leak.py")
    with pytest.raises(SampleUnavailableError, match="symbolic link"):
        resolve_sample_dir(tmp_path, _sample("app"))


def test_rejects_oversized_sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "big.py").write_text("x = 1\n" * 100)
    monkeypatch.setattr("sentinel_api.samples.MAX_SAMPLE_BYTES", 10)
    with pytest.raises(SampleUnavailableError, match="size limit"):
        resolve_sample_dir(tmp_path, _sample("app"))
