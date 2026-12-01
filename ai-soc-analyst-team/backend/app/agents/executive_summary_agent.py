"""
Executive Summary Agent — STUB (Phase 3), terminal node.

Contract:
  Input:  the full InvestigationState (every prior agent's output)
  Output: {"executive_summary": ExecutiveSummary}
  Must:   produce two distinct artifacts — a technical SOC report
          (soc_report_markdown) and a non-technical management_summary —
          not one document reused for both audiences.
"""
from app.agents.base import BaseAgent
from app.models.state import InvestigationState


class ExecutiveSummaryAgent(BaseAgent):
    name = "executive_summary"

    async def run(self, state: InvestigationState) -> dict:
        raise NotImplementedError("Phase 3: dual-audience report synthesis")
