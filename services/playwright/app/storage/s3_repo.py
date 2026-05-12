import boto3
import yaml
import os
from botocore.exceptions import ClientError

_s3_client = None
_cache = {}

async def load_playbook(playbook_id: str) -> str:
    """Load playbook YAML from S3 (or local file if S3 not configured)"""
    # First check cache
    if playbook_id in _cache:
        return _cache[playbook_id]
    
    # Try S3 first if AWS configured
    s3_bucket = os.environ.get("PLAYBOOK_BUCKET")
    if s3_bucket:
        global _s3_client
        if _s3_client is None:
            _s3_client = boto3.client('s3')
        try:
            resp = _s3_client.get_object(Bucket=s3_bucket, Key=f"{playbook_id}.yaml")
            content = resp['Body'].read().decode('utf-8')
            _cache[playbook_id] = content
            return content
        except ClientError as e:
            if e.response['Error']['Code'] != 'NoSuchKey':
                raise
            # Fall through to local file
    
    # Fallback to local playbooks directory
    local_path = f"/playbooks/{playbook_id}.yaml"
    if os.path.exists(local_path):
        with open(local_path, 'r') as f:
            content = f.read()
            _cache[playbook_id] = content
            return content
    
    raise FileNotFoundError(f"Playbook {playbook_id} not found")