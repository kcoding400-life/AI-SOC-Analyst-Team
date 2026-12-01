"""
Common agent interface. Every agent:

- implements async `run(state) -> dict` returning only the keys it writes
- gets retry + timing + structured error capture for free from `execute()`,
  which is what the LangGraph node functions actually call

This is where "retry logic" and "agent tracing" (per-agent timing written
into `state.agent_timings_ms`) live centrally, instead of being reimplemented
per agent.
"""
import abc
import logging
import time
from datetime import datetime

from app.models.state import AgentError, InvestigationState

logger = logging.getLogger(__name__)


class TransientAgentError(Exception):
    """Raised by an agent for errors worth retrying (timeouts, 5xx, rate limits)."""


class BaseAgent(abc.ABC):
    name: str = "base_agent"
    max_retries: int = 2
    retry_backoff_seconds: float = 1.5

    @abc.abstractmethod
    async def run(self, state: InvestigationState) -> dict:
        """Do the agent's work; return a partial-state dict."""
        raise NotImplementedError

    async def execute(self, state: InvestigationState) -> dict:
        """Wraps `run()` with timing, retries, and error capture for the graph node."""
        start = time.perf_counter()
        attempt = 0
        last_exc: Exception | None = None

        while attempt <= self.max_retries:
            try:
                result = await self.run(state)
                elapsed_ms = (time.perf_counter() - start) * 1000
                result.setdefault("agent_timings_ms", {})[self.name] = elapsed_ms
                return result
            except TransientAgentError as exc:
                last_exc = exc
                attempt += 1
                logger.warning(
                    "agent %s transient failure (attempt %d/%d): %s",
                    self.name,
                    attempt,
                    self.max_retries,
                    exc,
                )
                if attempt <= self.max_retries:
                    import asyncio

                    await asyncio.sleep(self.retry_backoff_seconds * attempt)
            except Exception as exc:  # non-retryable
                last_exc = exc
                break

        elapsed_ms = (time.perf_counter() - start) * 1000
        error = AgentError(
            agent_name=self.name,
            message=str(last_exc),
            retryable=isinstance(last_exc, TransientAgentError),
            occurred_at=datetime.utcnow(),
        )
        logger.error("agent %s failed permanently: %s", self.name, last_exc)
        return {"errors": [error], "agent_timings_ms": {self.name: elapsed_ms}}
