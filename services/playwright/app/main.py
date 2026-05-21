import hashlib
import json
from dataclasses import asdict
from typing import List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from temporalio.client import Client
from app.workflows.runbook import RunbookWorkflow
from app.storage.s3_repo import load_playbook
from app.activities.ssl_checker import fetch_certificate_info

app = FastAPI()
temporal_client = None

@app.on_event("startup")
async def startup():
    global temporal_client
    temporal_client = await Client.connect("temporal:7233", namespace="default")

class ExecuteRequest(BaseModel):
    playbook_id: str
    parameters: dict
    triggered_by: str
    idempotency_key: str = None

class DomainCheckRequest(BaseModel):
    domains: List[str]

@app.get("/health")
async def health():
    return {"status": "ok"}

# ---- Domain / SSL compliance endpoints ----

@app.post("/api/v1/playwright/check-domains")
async def check_domains(req: DomainCheckRequest):
    results = []
    for domain in req.domains:
        info = fetch_certificate_info(domain.strip())
        results.append(asdict(info))
    return results

@app.get("/api/v1/playwright/check-domain/{domain}")
async def check_domain(domain: str):
    info = fetch_certificate_info(domain)
    return asdict(info)

# ---- Playbook execution endpoints ----

@app.post("/api/v1/playwright/execute")
async def execute(req: ExecuteRequest):
    if req.idempotency_key:
        workflow_id = f"playbook-{req.playbook_id}-{req.idempotency_key}"
    else:
        h = hashlib.sha256(json.dumps(req.parameters, sort_keys=True).encode()).hexdigest()[:8]
        workflow_id = f"playbook-{req.playbook_id}-{h}"
    playbook_yaml = await load_playbook(req.playbook_id)
    try:
        handle = await temporal_client.start_workflow(
            RunbookWorkflow.run,
            args=[playbook_yaml, req.parameters, req.triggered_by],
            id=workflow_id,
            task_queue="playwright-task-queue",
            id_reuse_policy="AllowDuplicateFailedOnly"
        )
        return {"execution_id": handle.id, "status": "started"}
    except Exception as e:
        if "already started" in str(e):
            return {"execution_id": workflow_id, "status": "already_running"}
        raise HTTPException(500, str(e))

@app.get("/api/v1/playwright/executions/{workflow_id}")
async def get_execution(workflow_id: str):
    handle = temporal_client.get_workflow_handle(workflow_id)
    try:
        status = await handle.query(RunbookWorkflow.status)
        return {"workflow_id": workflow_id, "status": status}
    except:
        return {"workflow_id": workflow_id, "status": "unknown"}