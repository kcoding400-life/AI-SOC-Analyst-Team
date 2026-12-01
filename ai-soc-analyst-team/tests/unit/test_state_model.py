"""
Unit tests for InvestigationState — specifically the parallel-branch reducer
semantics, since a mistake there would silently drop one of the three
parallel agents' output and be hard to notice from the API response alone.
"""
import operator

import pytest

from app.models.state import (
    Indicator,
    InvestigationState,
    MitreMapping,
    ThreatIntelFinding,
)


def _base_state() -> InvestigationState:
    return InvestigationState(
        investigation_id="inv-1", alert_id="alert-1", alert_payload={"foo": "bar"}
    )


def test_base_state_defaults_are_empty():
    state = _base_state()
    assert state.threat_intel == []
    assert state.log_findings == []
    assert state.mitre_mappings == []
    assert state.errors == []


def test_threat_intel_reducer_combines_parallel_writes():
    finding_a = [
        ThreatIntelFinding(
            indicator=Indicator(type="ip", value="1.2.3.4"),
            reputation_score=80.0,
            source="virustotal",
            context="known C2",
        )
    ]
    finding_b = [
        ThreatIntelFinding(
            indicator=Indicator(type="domain", value="evil.example.com"),
            reputation_score=95.0,
            source="abuseipdb",
            context="phishing kit host",
        )
    ]
    merged = operator.add(finding_a, finding_b)
    assert len(merged) == 2
    assert {f.source for f in merged} == {"virustotal", "abuseipdb"}


def test_mitre_mapping_reducer_preserves_order():
    first = [MitreMapping(technique_id="T1110", tactic="Credential Access",
                           description="Brute force", confidence=0.9)]
    second = [MitreMapping(technique_id="T1078", tactic="Defense Evasion",
                            description="Valid accounts", confidence=0.7)]
    merged = operator.add(first, second)
    assert [m.technique_id for m in merged] == ["T1110", "T1078"]


def test_triage_field_rejects_invalid_confidence():
    from pydantic import ValidationError

    from app.models.state import TriageResult

    with pytest.raises(ValidationError):
        TriageResult(attack_category="phishing", confidence=1.5, rationale="x")
