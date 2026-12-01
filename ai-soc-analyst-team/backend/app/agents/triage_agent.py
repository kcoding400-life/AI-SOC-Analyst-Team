"""
Alert Triage Agent — the first node in the graph, and the reference
implementation the other six agents follow.

Responsibilities (per spec):
- Analyze the incoming alert + log snippets
- Determine attack category
- Calculate a confidence score
- Extract indicators (IP/domain/hash) so downstream agents don't have to
  re-parse the raw payload
"""
import json
import logging

from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import ValidationError

from app.agents.base import BaseAgent, TransientAgentError
from app.core.config import get_settings
from app.models.state import Indicator, InvestigationState, TriageResult

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are a Tier-1 SOC triage analyst. Given a security \
alert and any log snippets, classify the attack category, give a \
calibrated confidence (0-1, where 1 means certain), extract every \
indicator of compromise (IPs, domains, file hashes) you can find, and give \
a one or two sentence rationale.

Respond with ONLY a JSON object matching this shape, no prose, no markdown \
fences:
{
  "attack_category": one of ["password_spraying", "brute_force", "phishing",
    "credential_theft", "privilege_escalation", "powershell_abuse",
    "data_exfiltration", "malware_execution", "unknown"],
  "confidence": float between 0 and 1,
  "extracted_indicators": [{"type": "ip"|"domain"|"hash", "value": str}, ...],
  "rationale": str
}
"""


class AlertTriageAgent(BaseAgent):
    name = "alert_triage"

    def __init__(self, llm: ChatGoogleGenerativeAI | None = None):
        settings = get_settings()
        self._llm = llm or ChatGoogleGenerativeAI(
            model=settings.gemini_model,
            google_api_key=settings.gemini_api_key,
            temperature=0.0,  # triage should be deterministic, not creative
        )

    async def run(self, state: InvestigationState) -> dict:
        user_content = json.dumps(
            {
                "alert_payload": state.alert_payload,
                "log_snippets": state.log_snippets,
            },
            default=str,
        )

        try:
            response = await self._llm.ainvoke(
                [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ]
            )
        except Exception as exc:
            # Network/5xx/rate-limit errors from the Gemini client are treated
            # as transient; malformed-request errors are not, and will bubble
            # up as a permanent failure via BaseAgent.execute().
            raise TransientAgentError(str(exc)) from exc

        raw = response.content.strip()
        raw = raw.removeprefix("```json").removeprefix("```").removesuffix("```").strip()

        try:
            parsed = json.loads(raw)
            triage = TriageResult(
                attack_category=parsed["attack_category"],
                confidence=parsed["confidence"],
                extracted_indicators=[
                    Indicator(**i) for i in parsed.get("extracted_indicators", [])
                ],
                rationale=parsed["rationale"],
            )
        except (json.JSONDecodeError, ValidationError, KeyError) as exc:
            logger.error("triage agent produced unparseable output: %s", raw)
            raise TransientAgentError(
                f"model output failed validation: {exc}"
            ) from exc

        return {"triage": triage}
