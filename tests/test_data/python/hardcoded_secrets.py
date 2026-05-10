# Vulnerable Python file: Hardcoded Secrets
# CWE-798 | OWASP A07:2021 Identification and Authentication Failures

import os
import boto3
import requests

# VULNERABILITY: Hardcoded database credentials
DB_HOST = "prod-db.example.com"
DB_USER = "admin"
DB_PASSWORD = "SuperSecret123!"  # noqa: S105
DB_NAME = "production"

# VULNERABILITY: Hardcoded API key
API_KEY = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234"

# VULNERABILITY: Hardcoded AWS credentials
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def connect_to_db():
    """Connect to the database using hardcoded credentials."""
    import psycopg2
    return psycopg2.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
    )


def call_external_api(endpoint: str):
    """Call an external API with a hardcoded key."""
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get(endpoint, headers=headers)


def upload_to_s3(file_path: str, bucket: str):
    """Upload a file to S3 using hardcoded AWS credentials."""
    client = boto3.client(
        "s3",
        aws_access_key_id=AWS_ACCESS_KEY_ID,
        aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
    )
    client.upload_file(file_path, bucket, os.path.basename(file_path))


# VULNERABILITY: JWT secret hardcoded
JWT_SECRET = "my-super-secret-jwt-key-do-not-share"
