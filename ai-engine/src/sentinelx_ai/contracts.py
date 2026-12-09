
"""Pydantic contracts enforcing evidence-grounded AI RCA and test generation outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

EvidenceLevel = Literal["OBSERVED", "CONFIRMED", "INFERRED", "HYPOTHESIS"]
HypothesisCategory = Literal[
    "APP_BUG",
    "AUTH_MISCONFIG",
    "LOCATOR_DRIFT",
    "TIMING_FLAKE",
    "INFRA_FLAKE",
    "DEP_VULN",
    "AGENTIC_AI_RISK",
]


class EvidenceReference(BaseModel):
    """Direct citation tying an AI claim back to observed workspace telemetry."""

    source_type: Literal["VULNERABILITY", "QA_BUG", "EXECUTION", "ASSESSMENT", "TRACE", "LOG"]
    ref_id: str = Field(..., min_length=1, max_length=128)
    snippet: str = Field(..., min_length=1, max_length=280)
    file_path: str | None = Field(default=None, max_length=512)
    endpoint_url: str | None = Field(default=None, max_length=512)


class RootCauseHypothesis(BaseModel):
    """Ranked root-cause finding strictly bounded by observed vs inferred evidence."""

    hypothesis_id: str
    category: HypothesisCategory
    title: str
    evidence_level: EvidenceLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    root_cause_summary: str
    causal_chain: list[str] = Field(default_factory=list)
    evidence_refs: list[EvidenceReference] = Field(default_factory=list)
    recommended_action: str
    verification_step: str


class RootCauseAnalysisReport(BaseModel):
    """Validated multi-signal Root-Cause Analysis response grounded in workspace telemetry."""

    project_key: str
    engine: str = "DETERMINISTIC_SIGNAL_CORRELATOR"
    primary_category: HypothesisCategory | Literal["CLEAN"] = "CLEAN"
    faithfulness_score: float | None = Field(default=None, ge=0.0, le=1.0)
    observed_facts_count: int = Field(..., ge=0)
    inferred_count: int = Field(..., ge=0)
    hypotheses_count: int = Field(..., ge=0)
    correlated_signals: list[str] = Field(default_factory=list)
    hypotheses: list[RootCauseHypothesis] = Field(default_factory=list)
    executive_summary: str
    safety_notice: str = (
        "EVIDENCE-GROUNDED AI RCA · ALL CLAIMS CITED TO PERSISTED TELEMETRY"
    )


class GeneratedTestCaseSpec(BaseModel):
    """Human-reviewed functional, UI, API, or regression test specification."""

    spec_key: str
    suite_type: Literal["FUNCTIONAL", "UI", "API", "REGRESSION"]
    title: str
    target_url: str | None = None
    priority: Literal["P0", "P1", "P2"] = "P1"
    framework: Literal["PLAYWRIGHT_JAVA", "REST_ASSURED", "PYTEST_API"]
    rationale: str
    evidence_level: EvidenceLevel
    cited_refs: list[str] = Field(default_factory=list)
    steps_or_assertions: list[str] = Field(default_factory=list)
    code_preview: str
    dedup_fingerprint: str
    requires_human_review: bool = True
    review_status: Literal["PENDING_REVIEW"] = "PENDING_REVIEW"


class AiTestGenerationReport(BaseModel):
    """Validated batch of synthesized, deduplicated, non-destructive QA test specs."""

    project_key: str
    engine: str = "BUILTIN_AI_TEST_GENERATOR"
    generated_count: int = Field(..., ge=0)
    skipped_duplicate_count: int = Field(..., ge=0)
    skipped_destructive_count: int = Field(..., ge=0)
    test_cases: list[GeneratedTestCaseSpec] = Field(default_factory=list)
    guardrails_applied: list[str] = Field(default_factory=list)
    safety_notice: str = (
        "AI-GENERATED TEST SPECS · REQUIRES HUMAN REVIEW BEFORE SUITE EXECUTION"
    )
