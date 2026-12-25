import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from flask import Flask, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4096

PATTERNS = {
    "SQL_INJECTION": r"union\s+select|'\s*or\s+'?\d|drop\s+table",
    "XSS": r"<script|onerror\s*=|javascript:",
    "PATH_TRAVERSAL": r"\.\./|/etc/passwd",
    "DO_QUET": r"/\.env|/\.git|phpmyadmin|wp-login",
}

PAGE = """<meta charset="utf-8"><h2>Admin Login</h2><form method="post">
<input name="username" placeholder="Username">
<input name="password" type="password" placeholder="Password">
<button>Login</button></form>"""


@app.route("/", defaults={"path": ""}, methods=["GET", "POST"])
@app.route("/<path:path>", methods=["GET", "POST"])
def trap(path):
    url = unquote_plus(request.full_path)
    user = request.form.get("username", "")[:100]
    password = request.form.get("password", "")[:100]
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "eventid": "web.login" if request.method == "POST" else "web.request",
        "protocol": "http", "src_ip": request.remote_addr,
        "url": url[:500], "username": user, "password": password,
    }
    text = f"{url} {user} {password}"
    for name, pattern in PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            event["attack"] = name
            break
    with open("/weblog/web.json", "a") as file:
        file.write(json.dumps(event) + "\n")
    return PAGE

    
app.run(host="0.0.0.0", port=8080)
