"""
LangGraph wiring:

    START -> triage -> [threat_intel, log_analysis, mitre_mapping] (parallel)
          -> risk_assessment -> remediation -> executive_summary -> END

LangGraph fans a node out to multiple parallel nodes simply by adding
multiple edges from the same source; it fans back in by having every
parallel node point to the same next node (`risk_assessment` here), and only
proceeds once all three have completed (standard LangGraph fan-in
semantics) — no manual join/barrier code needed, which is the main reason
to use LangGraph over a hand-rolled asyncio.gather orchestrator: the graph
*is* the join.

Checkpointing: a Redis-backed checkpointer (`AsyncRedisSaver`, wired via
`redis_url`) persists state after every node, so a failed investigation can
resume from its last completed agent instead of restarting from Triage.
"""
from langgraph.graph import END, START, StateGraph

from app.agents.executive_summary_agent import ExecutiveSummaryAgent
from app.agents.log_analysis_agent import LogAnalysisAgent
from app.agents.mitre_mapping_agent import MitreMappingAgent
from app.agents.remediation_agent import RemediationAgent
from app.agents.risk_assessment_agent import RiskAssessmentAgent
from app.agents.threat_intel_agent import ThreatIntelligenceAgent
from app.agents.triage_agent import AlertTriageAgent
from app.models.state import InvestigationState

_triage = AlertTriageAgent()
_threat_intel = ThreatIntelligenceAgent()
_log_analysis = LogAnalysisAgent()
_mitre_mapping = MitreMappingAgent()
_risk_assessment = RiskAssessmentAgent()
_remediation = RemediationAgent()
_executive_summary = ExecutiveSummaryAgent()


def build_graph(checkpointer=None):
    """
    `checkpointer` is injected (not constructed here) so tests can pass an
    in-memory saver while production passes the Redis-backed one — see
    services/checkpointer.py (Phase 2) for `get_redis_checkpointer()`.
    """
    graph = StateGraph(InvestigationState)

    graph.add_node("triage", _triage.execute)
    graph.add_node("threat_intel", _threat_intel.execute)
    graph.add_node("log_analysis", _log_analysis.execute)
    graph.add_node("mitre_mapping", _mitre_mapping.execute)
    graph.add_node("risk_assessment", _risk_assessment.execute)
    graph.add_node("remediation", _remediation.execute)
    graph.add_node("executive_summary", _executive_summary.execute)

    graph.add_edge(START, "triage")

    # fan-out
    graph.add_edge("triage", "threat_intel")
    graph.add_edge("triage", "log_analysis")
    graph.add_edge("triage", "mitre_mapping")

    # fan-in: risk_assessment only runs once all three parallel nodes finish
    graph.add_edge("threat_intel", "risk_assessment")
    graph.add_edge("log_analysis", "risk_assessment")
    graph.add_edge("mitre_mapping", "risk_assessment")

    graph.add_edge("risk_assessment", "remediation")
    graph.add_edge("remediation", "executive_summary")
    graph.add_edge("executive_summary", END)

    return graph.compile(checkpointer=checkpointer)
