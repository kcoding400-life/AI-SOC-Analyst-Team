"""
Shared, typed state object passed through the LangGraph workflow.

Every agent node receives the full InvestigationState and returns a *partial*
state (only the keys it writes). LangGraph merges partial updates into the
running state using the reducer declared on each Annotated field below.

Fields written by exactly one agent use a plain type (last-write-wins).
Fields written by agents that run in parallel (Threat Intel, Log Analysis,
MITRE Mapping all fan out from Triage) use `Annotated[list[...], operator.add]`
or a dict-merge reducer so concurrent writes don't clobber each other.
"""
from __future__ import annotations

import operator
from datetime import datetime
from enum import Enum
from typing import Annotated, Optional

from pydantic import BaseModel, ConfigDict, Field


def merge_dicts(left: dict, right: dict) -> dict:
    """Reducer: shallow-merge two dicts (used for parallel-branch outputs)."""
    merged = dict(left or {})
    merged.update(right or {})
    return merged


class AttackCategory(str, Enum):
    PASSWORD_SPRAYING = "password_spraying"
    BRUTE_FORCE = "brute_force"
    PHISHING = "phishing"
    CREDENTIAL_THEFT = "credential_theft"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    POWERSHELL_ABUSE = "powershell_abuse"
    DATA_EXFILTRATION = "data_exfiltration"
    MALWARE_EXECUTION = "malware_execution"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Indicator(BaseModel):
    type: str  # "ip" | "domain" | "hash"
    value: str


class TriageResult(BaseModel):
    attack_category: AttackCategory
    confidence: float = Field(ge=0.0, le=1.0)
    extracted_indicators: list[Indicator] = Field(default_factory=list)
    rationale: str


class ThreatIntelFinding(BaseModel):
    indicator: Indicator
    reputation_score: float  # 0 (benign) - 100 (malicious)
    source: str  # "virustotal" | "abuseipdb"
    context: str


class LogFinding(BaseModel):
    timestamp: datetime
    source: str  # "sysmon" | "windows_events" | "apache"
    description: str
    severity_hint: Optional[Severity] = None


class MitreMapping(BaseModel):
    technique_id: str  # e.g. "T1110.003"
    tactic: str  # e.g. "Credential Access"
    description: str
    confidence: float = Field(ge=0.0, le=1.0)


class RiskAssessment(BaseModel):
    severity: Severity
    score: float = Field(ge=0.0, le=100.0)
    factors: dict[str, float]  # e.g. {"asset_criticality": 0.8, ...}
    rationale: str


class RemediationPlan(BaseModel):
    containment_actions: list[str]
    eradication_actions: list[str]
    recovery_actions: list[str]


class ExecutiveSummary(BaseModel):
    soc_report_markdown: str
    management_summary: str


class AgentError(BaseModel):
    agent_name: str
    message: str
    retryable: bool
    occurred_at: datetime = Field(default_factory=datetime.utcnow)


class InvestigationState(BaseModel):
    """The single object threaded through every node in the LangGraph graph."""

    # --- input ---
    investigation_id: str
    alert_id: str
    alert_payload: dict
    log_snippets: list[str] = Field(default_factory=list)

    # --- written by Alert Triage (single writer) ---
    triage: Optional[TriageResult] = None

    # --- written in parallel by Threat Intel / Log Analysis / MITRE ---
    threat_intel: Annotated[list[ThreatIntelFinding], operator.add] = Field(
        default_factory=list
    )
    log_findings: Annotated[list[LogFinding], operator.add] = Field(
        default_factory=list
    )
    mitre_mappings: Annotated[list[MitreMapping], operator.add] = Field(
        default_factory=list
    )

    # --- downstream, single writer each ---
    risk_assessment: Optional[RiskAssessment] = None
    remediation: Optional[RemediationPlan] = None
    executive_summary: Optional[ExecutiveSummary] = None

    # --- bookkeeping ---
    errors: Annotated[list[AgentError], operator.add] = Field(default_factory=list)
    agent_timings_ms: Annotated[dict[str, float], merge_dicts] = Field(
        default_factory=dict
    )

    model_config = ConfigDict(arbitrary_types_allowed=True)
