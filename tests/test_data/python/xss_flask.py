# Vulnerable Python file: Cross-Site Scripting (XSS) in Flask
# CWE-79 | OWASP A03:2021 Injection

from flask import Flask, request, make_response
from markupsafe import Markup

app = Flask(__name__)


@app.route("/greet")
def greet():
    """Greet a user — vulnerable to reflected XSS."""
    name = request.args.get("name", "World")
    # VULNERABILITY: User input rendered directly in HTML without escaping
    return f"<html><body><h1>Hello, {name}!</h1></body></html>"


@app.route("/search")
def search_results():
    """Display search results — vulnerable to reflected XSS."""
    query = request.args.get("q", "")
    # VULNERABILITY: Markup() explicitly marks string as safe, bypassing auto-escaping
    results_html = Markup(f"<p>Results for: {query}</p>")
    return f"<html><body>{results_html}</body></html>"


@app.route("/profile/<username>")
def profile(username):
    """User profile page — vulnerable to stored XSS."""
    # VULNERABILITY: make_response with unsanitised user input
    resp = make_response(f"<html><body><h1>Profile: {username}</h1></body></html>")
    return resp
