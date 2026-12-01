"""
Risk Assessment Agent — STUB (Phase 3).

Contract:
  Input:  state.threat_intel, state.log_findings, state.mitre_mappings
  Output: {"risk_assessment": RiskAssessment}
  Must:   run only after all three parallel branches complete (graph-enforced
          fan-in); score must be explainable via the `factors` dict, not a
          bare number — this feeds the Analytics Dashboard's severity
          distribution view.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class RiskAssessmentAgent(BaseAgent):
    name = "risk_assessment"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 3: weighted scoring over fan-in state")
