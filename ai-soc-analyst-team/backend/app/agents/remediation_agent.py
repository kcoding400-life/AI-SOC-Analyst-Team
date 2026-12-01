"""
Remediation Agent — STUB (Phase 3).

Contract:
  Input:  state.risk_assessment, state.mitre_mappings
  Output: {"remediation": RemediationPlan}
  Must:   containment/eradication/recovery actions should be concrete and
          technique-specific (derived from state.mitre_mappings), not generic
          boilerplate ("reset passwords", "patch systems") with nothing tying
          them to the actual technique IDs found.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class RemediationAgent(BaseAgent):
    name = "remediation"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 3: playbook-grounded remediation generation")
