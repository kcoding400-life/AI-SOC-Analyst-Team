"""
Log Analysis Agent — STUB (Phase 2).

Contract:
  Input:  state.log_snippets, state.alert_payload
  Output: {"log_findings": list[LogFinding]}
  Must:   produce a time-ordered timeline; tag each finding with a
          severity_hint so Risk Assessment doesn't have to re-derive it.
Runs in parallel with ThreatIntelligenceAgent and MitreMappingAgent.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class LogAnalysisAgent(BaseAgent):
    name = "log_analysis"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 2: Sysmon/Windows Events/Apache log parsing")
