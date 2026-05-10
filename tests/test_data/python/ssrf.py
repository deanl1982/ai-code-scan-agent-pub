# Vulnerable Python file: Server-Side Request Forgery (SSRF)
# CWE-918 | OWASP A10:2021 Server-Side Request Forgery

import requests
import urllib.request
from flask import Flask, request as flask_request

app = Flask(__name__)


@app.route("/fetch")
def fetch_url():
    """Fetch a URL — vulnerable to SSRF."""
    url = flask_request.args.get("url", "")
    # VULNERABILITY: Fetching arbitrary URLs from user input
    response = requests.get(url)
    return {"status": response.status_code, "body": response.text[:1000]}


@app.route("/preview")
def preview_link():
    """Preview a link — vulnerable to SSRF."""
    target = flask_request.args.get("target", "")
    # VULNERABILITY: urllib with user-controlled URL — can reach internal services
    with urllib.request.urlopen(target) as resp:
        content = resp.read().decode("utf-8")
    return {"preview": content[:500]}


@app.route("/webhook", methods=["POST"])
def register_webhook():
    """Register a webhook — vulnerable to SSRF on verification."""
    webhook_url = flask_request.json.get("callback_url", "")
    # VULNERABILITY: Server makes request to user-supplied URL
    # Attacker can probe internal network: http://169.254.169.254/latest/meta-data/
    verification = requests.post(
        webhook_url,
        json={"challenge": "verify-12345"},
        timeout=5,
    )
    return {"verified": verification.status_code == 200}


@app.route("/import-data")
def import_external_data():
    """Import data from external source — vulnerable to SSRF."""
    data_url = flask_request.args.get("source", "")
    # VULNERABILITY: No URL validation — can access internal resources
    resp = requests.get(data_url, allow_redirects=True)
    return {"records": len(resp.json())}
