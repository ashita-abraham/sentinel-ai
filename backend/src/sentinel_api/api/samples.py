"""Lists the sample apps that can be scanned (the allowlist, nothing else)."""

from fastapi import APIRouter

from sentinel_api.samples import SAMPLES
from sentinel_api.scanning.models import SampleList
from sentinel_api.scanning.service import sample_summary

router = APIRouter(tags=["samples"])


@router.get("/samples", response_model=SampleList)
def list_samples() -> SampleList:
    return SampleList(samples=[sample_summary(sample) for sample in SAMPLES])
