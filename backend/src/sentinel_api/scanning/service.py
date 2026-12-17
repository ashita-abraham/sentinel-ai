"""Scan orchestration: allowlisted sample -> scanner -> enriched findings.

Scans run synchronously inside the request (FastAPI runs sync endpoints in a
worker thread). A Bandit run over a sample takes well under a second, so a job
queue would add moving parts without a user-visible benefit yet. Only one scan
runs at a time; a second request gets ``ScanBusyError`` instead of queueing.
"""

import hashlib
import logging
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from uuid import UUID, uuid4

from sentinel_api.samples import SampleApp, get_sample, resolve_sample_dir
from sentinel_api.scanning.bandit import RawFinding, ScanReport
from sentinel_api.scanning.guidance import GUIDANCE
from sentinel_api.scanning.models import (
    Category,
    CodeLine,
    Confidence,
    Finding,
    Location,
    Remediation,
    RuleRef,
    SampleSummary,
    ScannerInfo,
    ScanResult,
    Severity,
)

logger = logging.getLogger(__name__)

EVIDENCE_CONTEXT_LINES = 2
MAX_EVIDENCE_LINES = 20
MAX_EVIDENCE_LINE_CHARS = 300
MAX_SOURCE_FILE_BYTES = 1_000_000

_SEVERITY: dict[str, Severity] = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_CONFIDENCE: dict[str, Confidence] = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

_UNSUPPORTED = Category(id="other", name="Other", cwe_id=None, cwe_url=None)


class Scanner(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def rule_ids(self) -> tuple[str, ...]: ...

    def version(self) -> str: ...

    def scan(self, target: Path) -> ScanReport: ...


# (sample id, sample source dir, finding file, finding line) -> security case id
CaseResolver = Callable[[str, Path, str, int], str | None]


class ScanBusyError(RuntimeError):
    pass


class ScanFailedError(Exception):
    """Wraps a scanner error with the id of the scan it belongs to."""

    def __init__(self, scan_id: UUID, cause: Exception) -> None:
        super().__init__(str(cause))
        self.scan_id = scan_id
        self.cause = cause


def sample_summary(sample: SampleApp) -> SampleSummary:
    return SampleSummary(
        id=sample.id,
        name=sample.name,
        app=sample.app,
        variant=sample.variant,
        language=sample.language,
        description=sample.description,
    )


class ScanService:
    def __init__(
        self,
        *,
        samples_dir: Path,
        scanner: Scanner,
        case_resolver: CaseResolver | None = None,
    ) -> None:
        self._samples_dir = samples_dir
        self._scanner = scanner
        # Links a finding to a verification case when Sentinel has one for it.
        self._case_resolver = case_resolver
        self._lock = threading.Lock()

    def scan(self, sample_id: str) -> ScanResult:
        sample = get_sample(sample_id)  # UnknownSampleError if not allowlisted
        target = resolve_sample_dir(self._samples_dir, sample)
        if not self._lock.acquire(blocking=False):
            raise ScanBusyError("Another scan is already running")
        try:
            return self._run(sample, target)
        finally:
            self._lock.release()

    def _run(self, sample: SampleApp, target: Path) -> ScanResult:
        scan_id = uuid4()
        started_at = datetime.now(UTC)
        clock = time.perf_counter()
        logger.info("scan %s started sample=%s scanner=%s", scan_id, sample.id, self._scanner.name)
        try:
            report = self._scanner.scan(target)
        except Exception as exc:
            logger.warning("scan %s failed: %s", scan_id, exc)
            raise ScanFailedError(scan_id, exc) from exc
        duration_ms = round((time.perf_counter() - clock) * 1000)

        findings = sorted(
            (self._enrich(sample, raw, target) for raw in report.findings),
            key=lambda f: (f.location.file, f.location.start_line, f.rule.rule_id),
        )
        counts = Counter(f.severity for f in findings)
        logger.info(
            "scan %s completed findings=%d duration_ms=%d", scan_id, len(findings), duration_ms
        )
        return ScanResult(
            scan_id=scan_id,
            status="completed",
            sample=sample_summary(sample),
            scanner=ScannerInfo(
                name="bandit",
                version=self._scanner.version(),
                rules=list(self._scanner.rule_ids),
            ),
            started_at=started_at,
            completed_at=datetime.now(UTC),
            duration_ms=duration_ms,
            files_scanned=report.files_scanned,
            total_findings=len(findings),
            severity_counts={level: counts.get(level, 0) for level in ("high", "medium", "low")},
            findings=findings,
            warnings=report.warnings,
        )

    def _enrich(self, sample: SampleApp, raw: RawFinding, target: Path) -> Finding:
        guidance = GUIDANCE.get(raw.rule_id)
        evidence = read_evidence(target, raw)
        case_id = (
            self._case_resolver(sample.id, target, raw.file.as_posix(), raw.start_line)
            if self._case_resolver
            else None
        )
        return Finding(
            id=fingerprint(raw, flagged_text(evidence)),
            category=guidance.category if guidance else _UNSUPPORTED,
            # Bandit uses UNDEFINED for checks without a rating; map it to the
            # lowest level rather than inventing one.
            severity=_SEVERITY.get(raw.severity, "low"),
            confidence=_CONFIDENCE.get(raw.confidence),
            rule=RuleRef(
                scanner="bandit",
                rule_id=raw.rule_id,
                rule_name=raw.rule_name,
                docs_url=raw.docs_url,
            ),
            location=Location(
                file=raw.file.as_posix(),
                start_line=raw.start_line,
                end_line=raw.end_line,
                column=raw.column,
            ),
            scanner_message=raw.message,
            evidence=evidence,
            explanation=guidance.explanation if guidance else raw.message,
            remediation=guidance.remediation
            if guidance
            else Remediation(
                summary="No curated guidance for this rule yet; see the rule documentation.",
                steps=[],
                references=[],
            ),
            verification_case_id=case_id,
        )


def flagged_text(evidence: list[CodeLine]) -> str:
    return " ".join(line.text.strip() for line in evidence if line.flagged)


def fingerprint(raw: RawFinding, flagged_text: str) -> str:
    """Stable id: same rule, file and flagged code give the same id across scans,
    even if unrelated edits shift line numbers."""
    material = f"{raw.rule_id}\0{raw.file.as_posix()}\0{' '.join(flagged_text.split())}"
    return "F-" + hashlib.sha256(material.encode()).hexdigest()[:12]


def read_evidence(target: Path, raw: RawFinding) -> list[CodeLine]:
    """Read the flagged lines plus a little context from the scanned file.

    ``raw.file`` was already checked to lie inside ``target``.
    """
    path = target / raw.file
    try:
        if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            return []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    first = max(1, raw.start_line - EVIDENCE_CONTEXT_LINES)
    last = min(len(lines), raw.end_line + EVIDENCE_CONTEXT_LINES, first + MAX_EVIDENCE_LINES - 1)
    return [
        CodeLine(
            number=number,
            text=lines[number - 1][:MAX_EVIDENCE_LINE_CHARS],
            flagged=raw.start_line <= number <= raw.end_line,
        )
        for number in range(first, last + 1)
    ]
