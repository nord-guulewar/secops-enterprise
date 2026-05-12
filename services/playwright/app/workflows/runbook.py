from temporalio import workflow
from datetime import timedelta
from typing import Dict, Any, List
import yaml

@workflow.defn
class RunbookWorkflow:
    def __init__(self):
        self._status = "initiated"
        self._current_step = 0
        self._approval_decision = None

    @workflow.query
    def status(self) -> str:
        return self._status

    @workflow.signal
    def approve(self, approved: bool):
        self._approval_decision = approved

    @workflow.run
    async def run(self, playbook_yaml: str, params: Dict, triggered_by: str) -> Dict:
        steps = yaml.safe_load(playbook_yaml)["steps"]
        for i, step in enumerate(steps):
            self._current_step = i
            if step["type"] == "http":
                result = await workflow.execute_activity(
                    "execute_http_action",
                    args=[step["url"], step["method"], step.get("headers", {}), step.get("body", {})],
                    start_to_close_timeout=timedelta(minutes=5),
                    retry_policy={"maximum_attempts": 3}
                )
            elif step["type"] == "lambda":
                result = await workflow.execute_activity(
                    "execute_aws_lambda",
                    args=[step["function"], step.get("payload", {})],
                    start_to_close_timeout=timedelta(minutes=2)
                )
            if step.get("requires_approval"):
                thread_ts = await workflow.execute_activity(
                    "send_slack_approval",
                    args=[step["slack_channel"], step["message"], triggered_by],
                    start_to_close_timeout=timedelta(seconds=30)
                )
                await workflow.wait_condition(
                    lambda: self._approval_decision is not None,
                    timeout=timedelta(minutes=step.get("timeout_minutes", 5))
                )
                if not self._approval_decision:
                    self._status = "rejected"
                    return {"status": "rejected", "step": step["id"]}
        self._status = "completed"
        return {"status": "completed"}