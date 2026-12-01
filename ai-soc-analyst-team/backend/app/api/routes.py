"""
API routes. Every request/response is a typed Pydantic model — nothing
returns a bare dict. Handlers for not-yet-implemented agent stages return a
501 with a clear message rather than fabricating a response.
"""
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_session
from app.graph.workflow import build_graph
from app.models.state import InvestigationState

router = APIRouter()


# ---------- schemas ----------

class AlertCreateRequest(BaseModel):
    source: str = Field(..., examples=["edr", "splunk"])
    raw_payload: dict
    log_snippets: list[str] = Field(default_factory=list)


class AlertResponse(BaseModel):
    id: uuid.UUID
    source: str
    status: str
    received_at: datetime


class InvestigateRequest(BaseModel):
    alert_id: uuid.UUID


class InvestigationResponse(BaseModel):
    investigation_id: str
    alert_id: str
    status: str
    triage: dict | None = None
    threat_intel: list[dict] = Field(default_factory=list)
    log_findings: list[dict] = Field(default_factory=list)
    mitre_mappings: list[dict] = Field(default_factory=list)
    risk_assessment: dict | None = None
    remediation: dict | None = None
    executive_summary: dict | None = None
    errors: list[dict] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str = "ok"
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class MetricsResponse(BaseModel):
    open_incidents: int
    investigations_in_progress: int
    avg_investigation_latency_ms: float | None = None


# ---------- routes ----------

@router.post("/alerts", response_model=AlertResponse, status_code=status.HTTP_201_CREATED)
async def create_alert(
    payload: AlertCreateRequest, session: AsyncSession = Depends(get_session)
) -> AlertResponse:
    from app.db.models import Alert

    alert = Alert(
        source=payload.source,
        raw_payload=payload.raw_payload,
        log_snippets=payload.log_snippets,
    )
    session.add(alert)
    await session.flush()
    return AlertResponse(
        id=alert.id, source=alert.source, status=alert.status, received_at=alert.received_at
    )


@router.get("/alerts", response_model=list[AlertResponse])
async def list_alerts(session: AsyncSession = Depends(get_session)) -> list[AlertResponse]:
    from sqlalchemy import select

    from app.db.models import Alert

    result = await session.execute(select(Alert).order_by(Alert.received_at.desc()))
    return [
        AlertResponse(id=a.id, source=a.source, status=a.status, received_at=a.received_at)
        for a in result.scalars().all()
    ]


@router.get("/alerts/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: uuid.UUID, session: AsyncSession = Depends(get_session)
) -> AlertResponse:
    from app.db.models import Alert

    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return AlertResponse(
        id=alert.id, source=alert.source, status=alert.status, received_at=alert.received_at
    )


@router.post("/investigate", response_model=InvestigationResponse)
async def investigate(
    payload: InvestigateRequest, session: AsyncSession = Depends(get_session)
) -> InvestigationResponse:
    from app.db.models import Alert

    alert = await session.get(Alert, payload.alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")

    investigation_id = str(uuid.uuid4())
    initial_state = InvestigationState(
        investigation_id=investigation_id,
        alert_id=str(alert.id),
        alert_payload=alert.raw_payload,
        log_snippets=alert.log_snippets or [],
    )

    graph = build_graph()
    try:
        final_state = await graph.ainvoke(initial_state)
    except NotImplementedError as exc:
        # Expected until Phase 2/3 agents land; surfaced honestly rather than faked.
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"investigation incomplete: {exc}",
        ) from exc

    return _state_to_response(final_state, investigation_id, str(alert.id))


@router.get("/investigations/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(investigation_id: str) -> InvestigationResponse:
    # Phase 2: persist/retrieve investigation state from Postgres instead of
    # requiring the caller to hold it in memory from the /investigate response.
    raise HTTPException(
        status_code=501, detail="investigation persistence lands in Phase 2"
    )


@router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse()


@router.get("/metrics", response_model=MetricsResponse)
async def metrics(session: AsyncSession = Depends(get_session)) -> MetricsResponse:
    from sqlalchemy import func, select

    from app.db.models import Incident, Investigation

    open_incidents = await session.scalar(
        select(func.count()).select_from(Incident).where(Incident.status == "open")
    )
    in_progress = await session.scalar(
        select(func.count()).select_from(Investigation).where(Investigation.status == "running")
    )
    return MetricsResponse(
        open_incidents=open_incidents or 0,
        investigations_in_progress=in_progress or 0,
    )


def _state_to_response(
    state: InvestigationState | dict, investigation_id: str, alert_id: str
) -> InvestigationResponse:
    # LangGraph may return a dict-like state depending on checkpointer config;
    # normalize before shaping the response.
    s = state if isinstance(state, InvestigationState) else InvestigationState(**state)
    return InvestigationResponse(
        investigation_id=investigation_id,
        alert_id=alert_id,
        status="completed" if not s.errors else "completed_with_errors",
        triage=s.triage.model_dump() if s.triage else None,
        threat_intel=[t.model_dump() for t in s.threat_intel],
        log_findings=[f.model_dump() for f in s.log_findings],
        mitre_mappings=[m.model_dump() for m in s.mitre_mappings],
        risk_assessment=s.risk_assessment.model_dump() if s.risk_assessment else None,
        remediation=s.remediation.model_dump() if s.remediation else None,
        executive_summary=s.executive_summary.model_dump() if s.executive_summary else None,
        errors=[e.model_dump() for e in s.errors],
    )
