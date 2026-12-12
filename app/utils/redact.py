"""Secret redaction for logs and audit details."""
from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(r"(api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|authorization)", re.I)
SECRET_VALUE = re.compile(
    r"(gsk_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|sk-[A-Za-z0-9]{16,})"
)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("***REDACTED***" if SENSITIVE_KEY.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return SECRET_VALUE.sub("***REDACTED***", value)
    return value
