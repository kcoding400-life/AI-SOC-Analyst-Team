"""
Structured, secure logging.

- JSON line output (easy to ship to a log aggregator).
- A redaction filter strips common secret patterns (API keys, JWTs, bearer
  tokens) before they ever hit a log sink — this is a SOC tool; its own logs
  are a plausible exfiltration target and get treated accordingly.
"""
import json
import logging
import re
import sys
from datetime import datetime, timezone

_REDACT_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-_\.]+", re.IGNORECASE),
    re.compile(r"(api[_-]?key[\"'=:\s]+)[A-Za-z0-9\-_]{16,}", re.IGNORECASE),
    re.compile(r"(eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)"),  # JWT shape
]


def _redact(message: str) -> str:
    for pattern in _REDACT_PATTERNS:
        message = pattern.sub(lambda m: m.group(1) + "[REDACTED]" if m.groups() else "[REDACTED]", message)
    return message


class JsonRedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": _redact(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = _redact(self.formatException(record.exc_info))
        return json.dumps(payload)


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonRedactingFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
