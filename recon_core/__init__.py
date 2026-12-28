"""Modular async reconnaissance aggregation framework (`recon_core`)."""

from recon_core.audio import (
    AudioTranscriptModule,
    MockTranscriberBackend,
    TranscriberBackend,
    TranscriptReport,
    WhisperTranscriberBackend,
    extract_entities,
)
from recon_core.base import BaseCollector, BaseReport
from recon_core.breach import AccountAuditReport, BreachAndAccountModule
from recon_core.domain import DomainReconModule, DomainReport
from recon_core.graph import GraphSummary, NetworkGraphAnalyzer
from recon_core.media import (
    CloudVisionStubProvider,
    MediaMetadataModule,
    MediaReport,
    MockReverseSearchProvider,
    ReverseSearchProvider,
)
from recon_core.pipeline import main, run_pipeline

__all__ = [
    "BaseReport",
    "BaseCollector",
    "MediaReport",
    "MediaMetadataModule",
    "ReverseSearchProvider",
    "MockReverseSearchProvider",
    "CloudVisionStubProvider",
    "AccountAuditReport",
    "BreachAndAccountModule",
    "DomainReport",
    "DomainReconModule",
    "GraphSummary",
    "NetworkGraphAnalyzer",
    "TranscriptReport",
    "AudioTranscriptModule",
    "TranscriberBackend",
    "MockTranscriberBackend",
    "WhisperTranscriberBackend",
    "extract_entities",
    "run_pipeline",
    "main",
]
