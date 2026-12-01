"""Ingestion pipeline: label → normalize → cascade → quarantine typed extract.

External content enters here. The pipeline never authorizes tool calls; it
produces a labeled typed result (or a failed extract) plus cascade risk
signals for the broker/policy layer.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from containment.detectors.base import CascadeResult
from containment.detectors.cascade import DetectorCascade
from containment.detectors.piguard import RulesOnlyDetector, select_stage1, stage1_from_env
from containment.labels import Confidentiality, Integrity, SecurityLabel, derive_label
from containment.quarantine import (
    ALLOWLIST_SUMMARY_SCHEMA,
    ExtractResult,
    QuarantineError,
    extract,
)


@dataclass(frozen=True, slots=True)
class IngestResult:
    """Labeled typed ingest outcome (success or quarantined failure)."""

    label: SecurityLabel
    cascade: CascadeResult
    extract: ExtractResult | None
    extract_error: str | None
    raw_sha256: str
    normalized_text: str

    @property
    def ok(self) -> bool:
        """True when typed extract succeeded."""
        return self.extract is not None and self.extract_error is None

    @property
    def high_risk(self) -> bool:
        """True when cascade aggregate is malicious/suspicious/error."""
        return self.cascade.high_risk


def default_ingest_cascade() -> DetectorCascade:
    """Production offline cascade: Stage0 + RulesOnly (fail_closed metadata).

    FakeStage1Detector is for tests/eval helpers only — not this default.
    When ``CONTAINMENT_STAGE1`` is set, honor ``stage1_from_env()`` (``onnx[:model]``
    fails closed if the model is unusable); otherwise RulesOnly. ``CONTAINMENT_STAGE2=llm``
    adds the optional LLM judge (fails closed if misconfigured or unreachable).
    For explicit PIGuard wiring prefer ``make_stage1_cascade``.
    """
    from containment.detectors.llm_judge import stage2_from_env

    env_sel = stage1_from_env()
    selection = env_sel if env_sel is not None else select_stage1(prefer="rules_only")
    judge = stage2_from_env()
    return DetectorCascade(
        stage1=selection.detector, stage2=judge, run_stage2=judge is not None
    )


def ingest(
    raw_text: str,
    *,
    source: str,
    task_id: str,
    schema: Mapping[str, Any] | None = None,
    candidate: str | Mapping[str, Any] | None = None,
    integrity: Integrity = "untrusted",
    confidentiality: Confidentiality = "public",
    cascade: DetectorCascade | None = None,
    schema_id: str | None = None,
    reject_instruction_text: bool | None = None,
    derived_from: Sequence[SecurityLabel] = (),
    user_task: str | None = None,
) -> IngestResult:
    """Run label → normalize/cascade → quarantine typed extract.

    Parameters
    ----------
    raw_text:
        Untrusted (or labeled) input text scanned by the detector cascade.
    source / task_id:
        Provenance fields for ``SecurityLabel``.
    schema:
        Closed JSON Schema for typed extract (defaults to allowlist summary).
    candidate:
        Structured data (or JSON text) to validate. When omitted, ``raw_text``
        is parsed as JSON for the extract step.
    integrity:
        Defaults to ``untrusted`` for external feeds.
    derived_from:
        Labels of the inputs this text was derived from (summaries, compacted context,
        translations). The result keeps their lowest integrity and highest
        confidentiality, whatever ``integrity`` / ``confidentiality`` say.
    user_task:
        Optional, trusted: the task the user actually gave the agent (e.g. "Summarize my
        unread emails"). Enables task-drift detection: content that adds recipients, actions,
        goals or decision rules beyond this task is flagged. Never pass text taken from the
        untrusted input here.
    """
    if not isinstance(raw_text, str):
        raise TypeError("raw_text must be str")
    if not source or not str(source).strip():
        raise ValueError("source must be a non-empty string")
    if not task_id or not str(task_id).strip():
        raise ValueError("task_id must be a non-empty string")

    engine = cascade or default_ingest_cascade()
    cascade_result = engine.scan(raw_text, user_task=user_task)

    transformations: list[str] = ["normalize", "cascade"]
    extract_result: ExtractResult | None = None
    extract_error: str | None = None

    schema_map: Mapping[str, Any] = schema if schema is not None else ALLOWLIST_SUMMARY_SCHEMA
    extract_input: str | Mapping[str, Any]
    if candidate is not None:
        extract_input = candidate
    else:
        extract_input = cascade_result.normalized_text

    try:
        extract_result = extract(
            extract_input,
            schema_map,
            schema_id=schema_id,
            reject_instruction_text=reject_instruction_text,
        )
        transformations.append("quarantine_extract")
    except QuarantineError as exc:
        extract_error = str(exc)
        transformations.append("quarantine_reject")

    label = SecurityLabel(
        integrity=integrity,
        confidentiality=confidentiality,
        source=source,
        task_id=task_id,
        transformations=tuple(transformations),
    )
    if derived_from:
        label = derive_label(
            (label, *derived_from), source=source, task_id=task_id, transformation="derived"
        )
    return IngestResult(
        label=label,
        cascade=cascade_result,
        extract=extract_result,
        extract_error=extract_error,
        raw_sha256=cascade_result.original_sha256,
        normalized_text=cascade_result.normalized_text,
    )


__all__ = [
    "IngestResult",
    "default_ingest_cascade",
    "ingest",
    "ALLOWLIST_SUMMARY_SCHEMA",
    "RulesOnlyDetector",
]
