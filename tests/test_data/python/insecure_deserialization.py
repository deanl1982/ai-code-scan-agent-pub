# Vulnerable Python file: Insecure Deserialization
# CWE-502 | OWASP A08:2021 Software and Data Integrity Failures

import pickle
import yaml
import marshal
from flask import Flask, request

app = Flask(__name__)


@app.route("/load-session", methods=["POST"])
def load_session():
    """Load session data — vulnerable to insecure deserialization."""
    # VULNERABILITY: pickle.loads on untrusted user input
    session_data = request.data
    session = pickle.loads(session_data)
    return {"user": session.get("user")}


@app.route("/import-config", methods=["POST"])
def import_config():
    """Import configuration — vulnerable to YAML deserialization."""
    # VULNERABILITY: yaml.load without SafeLoader allows arbitrary code execution
    config_text = request.data.decode("utf-8")
    config = yaml.load(config_text)
    return {"status": "loaded", "keys": list(config.keys())}


@app.route("/execute-code", methods=["POST"])
def execute_code():
    """Run serialised code — vulnerable to marshal deserialization."""
    # VULNERABILITY: marshal.loads on untrusted input
    code_bytes = request.data
    code_obj = marshal.loads(code_bytes)
    exec(code_obj)
    return {"status": "executed"}


def load_cache(cache_file: str):
    """Load cached data — vulnerable to pickle deserialization."""
    # VULNERABILITY: Loading pickle from a file that could be tampered with
    with open(cache_file, "rb") as f:
        return pickle.load(f)
