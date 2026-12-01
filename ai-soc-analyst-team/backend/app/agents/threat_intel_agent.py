"""
Threat Intelligence Agent — STUB (Phase 2).

Contract:
  Input:  state.triage.extracted_indicators (list[Indicator])
  Output: {"threat_intel": list[ThreatIntelFinding]}
  Tools:  VirusTotal + AbuseIPDB clients (see services/threat_intel_clients.py)
  Must:   check Redis cache before calling out; cache misses populate Redis
          with a TTL so repeated indicators across investigations are cheap.
Runs in parallel with LogAnalysisAgent and MitreMappingAgent.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class ThreatIntelligenceAgent(BaseAgent):
    name = "threat_intelligence"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 2: wire VirusTotal/AbuseIPDB + Redis cache")
