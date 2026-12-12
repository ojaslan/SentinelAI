"""FastAPI application entrypoint:  uvicorn app.main:app"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.api import agent_routes, governance_routes, system_routes
from app.database.db import init_db
from app.services.policy_service import ensure_default_policy

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    ensure_default_policy()
    yield


app = FastAPI(title="SentinelAI", version="1.0.0", lifespan=lifespan,
              description="Agentic AI Security & Governance Platform")
app.include_router(system_routes.router)
app.include_router(agent_routes.router)
app.include_router(governance_routes.router)
