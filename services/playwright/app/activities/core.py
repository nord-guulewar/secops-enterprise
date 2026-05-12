import asyncio
import json
import os
from typing import Dict, Optional
from temporalio import activity
import httpx
from slack_sdk import WebClient
import redis.asyncio as redis

redis_client = None

async def get_redis():
    global redis_client
    if redis_client is None:
        redis_client = redis.from_url("redis://redis:6379", decode_responses=True)
    return redis_client

@activity.defn
async def execute_http_action(url: str, method: str, headers: Dict, body: Optional[Dict] = None) -> Dict:
    idempotency_key = headers.get("Idempotency-Key")
    if idempotency_key:
        r = await get_redis()
        cached = await r.get(f"idempotent:{idempotency_key}")
        if cached:
            return {"cached": True, "data": json.loads(cached)}
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.request(method, url, headers=headers, json=body)
        resp.raise_for_status()
        result = resp.json()
    if idempotency_key:
        r = await get_redis()
        await r.setex(f"idempotent:{idempotency_key}", 86400, json.dumps(result))
    return result

@activity.defn
async def send_slack_approval(channel: str, message: str, user_id: str) -> str:
    client = WebClient(token=os.environ["SLACK_BOT_TOKEN"])
    resp = client.chat_postMessage(
        channel=channel,
        text=f"*Approval Required*\n{message}",
        blocks=[
            {"type": "section", "text": {"type": "mrkdwn", "text": message}},
            {"type": "actions", "elements": [
                {"type": "button", "text": {"type": "plain_text", "text": "✅ Approve"}, "value": "approve", "style": "primary"},
                {"type": "button", "text": {"type": "plain_text", "text": "❌ Reject"}, "value": "reject", "style": "danger"}
            ]}
        ]
    )
    return resp["ts"] # type: ignore

@activity.defn
async def await_slack_response(channel: str, thread_ts: str, timeout_seconds: int) -> str:
    r = await get_redis()
    key = f"slack:{channel}:{thread_ts}"
    start = asyncio.get_event_loop().time()
    while True:
        val = await r.get(key)
        if val:
            return val
        if asyncio.get_event_loop().time() - start > timeout_seconds:
            raise TimeoutError("Approval timeout")
        await asyncio.sleep(2)

@activity.defn
async def execute_aws_lambda(function_name: str, payload: Dict) -> Dict:
    import boto3
    client = boto3.client('lambda')
    resp = client.invoke(FunctionName=function_name, InvocationType='RequestResponse', Payload=json.dumps(payload))
    if resp['StatusCode'] != 200:
        raise Exception(f"Lambda failed: {resp}")
    return json.loads(resp['Payload'].read())