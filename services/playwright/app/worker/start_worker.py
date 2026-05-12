import asyncio
from temporalio.client import Client
from temporalio.worker import Worker
from app.activities.core import execute_http_action, send_slack_approval, await_slack_response, execute_aws_lambda
from app.workflows.runbook import RunbookWorkflow

async def main():
    client = await Client.connect("temporal:7233", namespace="default")
    worker = Worker(
        client,
        task_queue="playwright-task-queue",
        workflows=[RunbookWorkflow],
        activities=[execute_http_action, send_slack_approval, await_slack_response, execute_aws_lambda],
        max_concurrent_activities=100
    )
    await worker.run()

if __name__ == "__main__":
    asyncio.run(main())