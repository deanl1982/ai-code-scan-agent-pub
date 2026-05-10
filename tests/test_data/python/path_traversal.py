# Vulnerable Python file: Path Traversal
# CWE-22 | OWASP A01:2021 Broken Access Control

import os
from flask import Flask, request, send_file

app = Flask(__name__)

UPLOAD_DIR = "/var/www/uploads"
STATIC_DIR = "/var/www/static"


@app.route("/download")
def download_file():
    """Download a file — vulnerable to path traversal."""
    filename = request.args.get("file", "")
    # VULNERABILITY: Direct path concatenation without sanitisation
    file_path = os.path.join(UPLOAD_DIR, filename)
    return send_file(file_path)


@app.route("/view")
def view_file():
    """View file content — vulnerable to path traversal."""
    filename = request.args.get("name", "")
    # VULNERABILITY: open() with unsanitised user input
    filepath = STATIC_DIR + "/" + filename
    with open(filepath, "r") as f:
        content = f.read()
    return {"content": content}


@app.route("/delete", methods=["POST"])
def delete_file():
    """Delete a file — vulnerable to path traversal."""
    filename = request.form.get("filename", "")
    # VULNERABILITY: os.remove with unsanitised path
    full_path = os.path.join(UPLOAD_DIR, filename)
    os.remove(full_path)
    return {"status": "deleted"}


@app.route("/image/<path:img_path>")
def serve_image(img_path):
    """Serve images — vulnerable to path traversal via URL parameter."""
    # VULNERABILITY: User-controlled path passed directly
    return send_file(f"/var/www/images/{img_path}")
