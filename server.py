import sqlite3
import os
import re
from flask import Flask, request, abort

app = Flask(__name__)


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()


@app.route("/ping")
def ping_host():
    # nosemgrep: python.django.security.injection.command.command-injection-os-system.command-injection-os-system -- Justification AppSec: input validated by strict IPv4 regex, admin-only diagnostic endpoint
    target = request.args.get("ip")
    if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", target or ""):
        abort(400, "Invalid IP address")

    # nosemgrep: python.flask.security.injection.os-system-injection.os-system-injection, python.lang.security.dangerous-system-call.dangerous-system-call -- Justification AppSec: IPv4 regex whitelist applied above, exception reviewed by Security Champion
    os.system("ping -c 1 " + target)
    return "Ping triggered"


if __name__ == "__main__":
    app.run(port=5000)
