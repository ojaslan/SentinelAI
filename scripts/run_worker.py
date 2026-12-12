"""Temporal worker. Start with:  python scripts/run_worker.py"""
from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from temporalio.client import Client  # noqa: E402
from temporalio.worker import Worker  # noqa: E402

from app.activities.approval_activities import execute_approved_action, expire_approval, record_workflow_state  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.database.db import init_db  # noqa: E402
from app.services.policy_service import ensure_default_policy  # noqa: E402
from app.workflows.approval_workflow import ApprovalWorkflow  # noqa: E402


async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    init_db()
    ensure_default_policy()
    s = get_settings()
    client = await Client.connect(s.temporal_address, namespace=s.temporal_namespace)
    worker = Worker(client, task_queue=s.temporal_task_queue, workflows=[ApprovalWorkflow],
                    activities=[record_workflow_state, expire_approval, execute_approved_action])
    print(f"SentinelAI worker running on queue '{s.temporal_task_queue}' ({s.temporal_address})")
    await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
