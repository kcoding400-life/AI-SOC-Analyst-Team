"""
MITRE Mapping Agent — STUB (Phase 2).

Contract:
  Input:  state.triage.attack_category, state.log_findings (if available)
  Output: {"mitre_mappings": list[MitreMapping]}
  Must:   retrieve from the MITRE ATT&CK Qdrant collection (RAG), not rely
          on the LLM's parametric knowledge of technique IDs — technique
          IDs are exactly the kind of fact that must be grounded.
Runs in parallel with ThreatIntelligenceAgent and LogAnalysisAgent.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class MitreMappingAgent(BaseAgent):
    name = "mitre_mapping"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 2: Qdrant RAG retrieval over ATT&CK KB")
