"""
SQLAlchemy 2.x ORM models for the 7 core tables:
alerts, incidents, investigations, agent_outputs, mitre_mappings,
threat_intelligence, evaluations.

Design notes:
- UUID primary keys (server-generated) so IDs are safe to hand to the
  frontend/API without leaking sequence info.
- `investigations` is the hub: FK'd from alerts, and fanned out to by
  agent_outputs / mitre_mappings / threat_intelligence / evaluations.
- Composite index on (investigation_id, agent_name) for agent_outputs since
  the dashboard's "Agent Workflow View" queries by that pair constantly.
- JSONB columns for agent payloads: typed at the Pydantic layer
  (models/state.py), stored flexibly at the DB layer since agent output
  shapes evolve faster than migrations should need to run.
"""
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


def _uuid_pk():
    return Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class Alert(Base):
    __tablename__ = "alerts"

    id = _uuid_pk()
    source = Column(String(100), nullable=False)  # e.g. "splunk", "edr"
    raw_payload = Column(JSONB, nullable=False)
    log_snippets = Column(JSONB, nullable=False, default=list)
    received_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String(30), nullable=False, default="received")
    # "received" | "investigating" | "resolved" | "false_positive"

    incidents = relationship("Incident", back_populates="alert")

    __table_args__ = (Index("ix_alerts_status_received_at", "status", "received_at"),)


class Incident(Base):
    __tablename__ = "incidents"

    id = _uuid_pk()
    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id"), nullable=False)
    severity = Column(String(20), nullable=True)  # low|medium|high|critical
    attack_category = Column(String(50), nullable=True)
    status = Column(String(30), nullable=False, default="open")
    opened_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    closed_at = Column(DateTime, nullable=True)

    alert = relationship("Alert", back_populates="incidents")
    investigations = relationship("Investigation", back_populates="incident")

    __table_args__ = (
        Index("ix_incidents_severity_status", "severity", "status"),
    )


class Investigation(Base):
    __tablename__ = "investigations"

    id = _uuid_pk()
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=False)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True)
    status = Column(String(30), nullable=False, default="running")
    # "running" | "completed" | "failed"
    checkpoint_key = Column(String(255), nullable=True)  # Redis checkpoint ref
    soc_report_markdown = Column(Text, nullable=True)
    management_summary = Column(Text, nullable=True)

    incident = relationship("Incident", back_populates="investigations")
    agent_outputs = relationship("AgentOutput", back_populates="investigation")
    mitre_mappings = relationship("MitreMappingRecord", back_populates="investigation")
    threat_intel = relationship("ThreatIntelligenceRecord", back_populates="investigation")
    evaluations = relationship("Evaluation", back_populates="investigation")

    __table_args__ = (Index("ix_investigations_status", "status"),)


class AgentOutput(Base):
    __tablename__ = "agent_outputs"

    id = _uuid_pk()
    investigation_id = Column(
        UUID(as_uuid=True), ForeignKey("investigations.id"), nullable=False
    )
    agent_name = Column(String(60), nullable=False)
    output_payload = Column(JSONB, nullable=False)
    started_at = Column(DateTime, nullable=False)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Float, nullable=True)
    succeeded = Column(Boolean, nullable=False, default=True)
    error_message = Column(Text, nullable=True)
    retry_count = Column(Integer, nullable=False, default=0)

    investigation = relationship("Investigation", back_populates="agent_outputs")

    __table_args__ = (
        Index("ix_agent_outputs_investigation_agent", "investigation_id", "agent_name"),
    )


class MitreMappingRecord(Base):
    __tablename__ = "mitre_mappings"

    id = _uuid_pk()
    investigation_id = Column(
        UUID(as_uuid=True), ForeignKey("investigations.id"), nullable=False
    )
    technique_id = Column(String(20), nullable=False)  # e.g. T1110.003
    tactic = Column(String(100), nullable=False)
    description = Column(Text, nullable=False)
    confidence = Column(Float, nullable=False)

    investigation = relationship("Investigation", back_populates="mitre_mappings")

    __table_args__ = (
        Index("ix_mitre_mappings_investigation", "investigation_id"),
        Index("ix_mitre_mappings_technique", "technique_id"),
    )


class ThreatIntelligenceRecord(Base):
    __tablename__ = "threat_intelligence"

    id = _uuid_pk()
    investigation_id = Column(
        UUID(as_uuid=True), ForeignKey("investigations.id"), nullable=False
    )
    indicator_type = Column(String(20), nullable=False)  # ip|domain|hash
    indicator_value = Column(String(500), nullable=False)
    source = Column(String(30), nullable=False)  # virustotal|abuseipdb
    reputation_score = Column(Float, nullable=False)
    context = Column(Text, nullable=True)
    cached_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="threat_intel")

    __table_args__ = (
        Index("ix_threat_intel_indicator", "indicator_type", "indicator_value"),
    )


class Evaluation(Base):
    __tablename__ = "evaluations"

    id = _uuid_pk()
    investigation_id = Column(
        UUID(as_uuid=True), ForeignKey("investigations.id"), nullable=False
    )
    classification_correct = Column(Boolean, nullable=True)
    mitre_mapping_accuracy = Column(Float, nullable=True)
    severity_correct = Column(Boolean, nullable=True)
    latency_ms = Column(Float, nullable=True)
    cost_usd = Column(Float, nullable=True)
    hallucination_flagged = Column(Boolean, nullable=True)
    judge_notes = Column(Text, nullable=True)
    evaluated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="evaluations")

    __table_args__ = (Index("ix_evaluations_investigation", "investigation_id"),)
