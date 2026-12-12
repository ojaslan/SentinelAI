"""Central configuration. Values come from environment variables / .env only."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _secret_key() -> str:
    env = os.getenv("SENTINEL_SECRET_KEY", "").strip()
    if env and not env.startswith("replace-"):
        return env
    path = Path(os.getenv("SENTINEL_DATA_DIR", str(ROOT / "data"))) / "secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(secrets.token_hex(32))
    return path.read_text().strip()


@dataclass(frozen=True)
class Settings:
    db_path: Path
    groq_api_key: str
    groq_model: str
    agent_mode: str  # "groq" (real LLM) or "demo" (deterministic, clearly labelled)
    agent_timeout_seconds: float
    temporal_address: str
    temporal_namespace: str
    temporal_task_queue: str
    default_approval_timeout_seconds: int
    api_base_url: str
    secret_key: str
    token_ttl_minutes: int

    @property
    def groq_configured(self) -> bool:
        key = self.groq_api_key
        return bool(key) and not key.startswith("your_") and not key.startswith("replace")


def get_settings() -> Settings:
    """Read settings fresh each call so tests can override environment variables."""
    return Settings(
        db_path=Path(os.getenv("SENTINEL_DB_PATH", str(ROOT / "data" / "sentinel.db"))),
        groq_api_key=os.getenv("GROQ_API_KEY", ""),
        groq_model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
        agent_mode=os.getenv("SENTINEL_AGENT_MODE", "groq").lower(),
        agent_timeout_seconds=float(os.getenv("SENTINEL_AGENT_TIMEOUT", "30")),
        temporal_address=os.getenv("TEMPORAL_ADDRESS", "localhost:7233"),
        temporal_namespace=os.getenv("TEMPORAL_NAMESPACE", "default"),
        temporal_task_queue=os.getenv("TEMPORAL_TASK_QUEUE", "sentinelai-approvals"),
        default_approval_timeout_seconds=int(os.getenv("SENTINEL_APPROVAL_TIMEOUT", "3600")),
        api_base_url=os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000"),
        secret_key=_secret_key(),
        token_ttl_minutes=int(os.getenv("SENTINEL_TOKEN_TTL_MINUTES", "480")),
    )
