"""FastAPI app factory. JWT auth + rate limiting middleware land in Phase 3
(SECURITY BEST PRACTICES section) alongside RBAC; this phase wires the
request pipeline so that work has a clean slot to land in."""
from fastapi import FastAPI

from app.api.routes import router
from app.core.config import get_settings
from app.core.logging import configure_logging

configure_logging()
settings = get_settings()

app = FastAPI(
    title="AI SOC Analyst Team",
    description="Multi-agent SOC incident investigation platform.",
    version="0.1.0-phase1",
)

app.include_router(router)


@app.get("/", include_in_schema=False)
async def root():
    return {"service": "ai-soc-analyst-team", "phase": 1}
