# Vulnerable Python file: Command Injection
# CWE-78 | OWASP A03:2021 Injection

import os
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    """Ping a host — vulnerable to OS command injection."""
    host = request.args.get("host", "localhost")
    # VULNERABILITY: os.system with unsanitised user input
    os.system(f"ping -c 1 {host}")
    return {"status": "pinged"}


@app.route("/lookup")
def dns_lookup():
    """DNS lookup — vulnerable to command injection via subprocess."""
    domain = request.args.get("domain", "example.com")
    # VULNERABILITY: subprocess with shell=True and user input
    result = subprocess.check_output(f"nslookup {domain}", shell=True)
    return {"output": result.decode()}


@app.route("/convert")
def convert_file():
    """Convert a file — vulnerable to command injection."""
    filename = request.args.get("file")
    output_format = request.args.get("format", "pdf")
    # VULNERABILITY: os.popen with user-controlled input
    stream = os.popen(f"convert {filename} output.{output_format}")
    return {"output": stream.read()}


@app.route("/backup")
def backup_db():
    """Backup database — vulnerable to command injection."""
    db_name = request.args.get("db")
    # VULNERABILITY: subprocess.run with shell=True
    subprocess.run(f"pg_dump {db_name} > /backups/{db_name}.sql", shell=True)
    return {"status": "backed up"}
