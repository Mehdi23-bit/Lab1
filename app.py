"""
Deliberately vulnerable login app for a LOCAL brute-force + log-tampering lab.
Weaknesses on purpose:
  - Weak passwords, no rate limiting, no lockout, no CAPTCHA
  - A post-login "network diagnostics" tool vulnerable to OS command injection
Logs are HASH-CHAINED: each line's hash depends on its own content AND the
previous line's hash, so deleting or editing any line breaks the chain from
that point onward, while normal appends never do.
This lets the lab demonstrate a realistic chain:
  brute-force login -> authenticated access -> command injection -> shell
  access -> log tampering -> detection via hash-chain verification and
  centralized logging (Elasticsearch holds a copy the attacker can't reach).
Run only on your own lab machine / VM. Never expose it to the real internet
for longer than your lab session.
"""
import hashlib
import os
import subprocess
import threading
from datetime import datetime
from flask import Flask, request, render_template_string, session, redirect, url_for

app = Flask(__name__)
app.secret_key = "lab-only-insecure-key-change-me"   # weak on purpose

# Intentionally weak credentials (appear in common wordlists)
USERS = {
    "admin": "sunshine1",
    "mahdi": "password123",
    "student": "student2024",
}

os.makedirs("logs", exist_ok=True)

LOG_PATH = "logs/auth.log"
CHAIN_STATE_PATH = "logs/auth.log.chainstate"
GENESIS_HASH = "0" * 64

# A lock so concurrent requests can't race on reading/writing the chain state
_chain_lock = threading.Lock()


def _get_last_hash() -> str:
    if os.path.exists(CHAIN_STATE_PATH):
        with open(CHAIN_STATE_PATH) as f:
            value = f.read().strip()
            if value:
                return value
    return GENESIS_HASH


def _chain_hash(content: str, prev_hash: str) -> str:
    return hashlib.sha256((content + prev_hash).encode()).hexdigest()


def log_chained_event(message: str) -> None:
    """
    Writes one log line whose stored hash = SHA256(line_content + previous_hash).
    Thread-safe: appends are serialized so the chain never gets corrupted by
    two requests writing at the same time.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line_content = f"{timestamp} {message}"

    with _chain_lock:
        prev_hash = _get_last_hash()
        new_hash = _chain_hash(line_content, prev_hash)

        with open(LOG_PATH, "a") as f:
            f.write(f"{line_content} | chain_hash={new_hash}\n")

        with open(CHAIN_STATE_PATH, "w") as f:
            f.write(new_hash)


def verify_chain(path: str = LOG_PATH):
    """
    Walks the whole log file recomputing the chain from the genesis hash.
    Returns (is_valid, first_broken_line_number_or_None, total_lines).
    """
    prev_hash = GENESIS_HASH
    total = 0
    if not os.path.exists(path):
        return True, None, 0

    with open(path) as f:
        for i, raw_line in enumerate(f, start=1):
            total += 1
            line = raw_line.rstrip("\n")
            if " | chain_hash=" not in line:
                return False, i, total
            content, stored_hash = line.rsplit(" | chain_hash=", 1)
            expected_hash = _chain_hash(content, prev_hash)
            if expected_hash != stored_hash:
                return False, i, total
            prev_hash = stored_hash

    return True, None, total


BASE_CSS = """
:root {
  --navy: #0b2545; --navy-light: #13395e; --gold: #d4a017;
  --bg: #eef2f7; --error: #c0392b; --success: #1e8449;
  --card-shadow: 0 12px 40px rgba(11, 37, 69, 0.12);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  min-height: 100vh;
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
  background: linear-gradient(145deg, #e8eef6 0%, #d5e0ee 100%);
  color: #1a2a3a;
}
a { color: var(--navy-light); text-decoration: none; }
a:hover { text-decoration: underline; }
"""

LOGIN_PAGE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ENSIASD Portal - Sign in</title>
<style>
""" + BASE_CSS + """
body { display: flex; align-items: center; justify-content: center; }
.card {
  background: #fff; width: 400px; max-width: 92vw;
  padding: 42px 36px 32px; border-radius: 16px;
  box-shadow: var(--card-shadow); text-align: center;
}
.logo {
  width: 78px; height: 78px; margin: 0 auto 18px; border-radius: 50%;
  background: linear-gradient(145deg, var(--navy), var(--navy-light));
  display: flex; align-items: center; justify-content: center;
  color: var(--gold); font-weight: 700; font-size: 22px; letter-spacing: 1px;
  box-shadow: inset 0 0 0 3px rgba(212,160,23,0.55);
}
h1 { font-size: 22px; color: var(--navy); margin-bottom: 4px; letter-spacing: 0.3px; }
.subtitle { color: #6b7a90; font-size: 13.5px; margin-bottom: 28px; }
form { text-align: left; }
label { display: block; font-size: 12.5px; font-weight: 600; color: #44536b; margin-bottom: 6px; }
input {
  width: 100%; padding: 12px 14px; margin-bottom: 18px;
  border: 1.5px solid #d3dbe6; border-radius: 9px; font-size: 14.5px;
}
input:focus { outline: none; border-color: var(--navy-light); box-shadow: 0 0 0 3.5px rgba(19,57,94,0.14); }
button {
  width: 100%; padding: 13px; background: var(--navy); color: #fff;
  border: none; border-radius: 9px; font-size: 15px; font-weight: 600;
  letter-spacing: 0.3px; cursor: pointer;
}
button:hover { background: var(--navy-light); }
.msg { margin-top: 18px; font-size: 13.5px; min-height: 18px; }
.msg.error { color: var(--error); }
.msg.ok { color: var(--success); }
.footer { margin-top: 24px; font-size: 11.5px; color: #a3adbd; }
</style>
</head>
<body>
<div class="card">
  <div class="logo">EN</div>
  <h1>ENSIASD Portal</h1>
  <p class="subtitle">Student &amp; staff sign-in</p>
  <form method="POST" action="/login">
    <label for="username">Username</label>
    <input id="username" name="username" placeholder="e.g. mahdi" autocomplete="off" required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" placeholder="........" required>
    <button type="submit">Sign in</button>
  </form>
  <p class="msg {{ 'error' if error else ('ok' if msg else '') }}">{{ msg }}</p>
  <p class="footer">Lab environment - local use only</p>
</div>
</body>
</html>
"""

DASHBOARD = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ENSIASD Portal - Dashboard</title>
<style>
""" + BASE_CSS + """
.topbar {
  background: var(--navy); color: white; padding: 14px 28px;
  display: flex; justify-content: space-between; align-items: center;
  box-shadow: 0 2px 12px rgba(0,0,0,0.15);
}
.topbar .brand { font-weight: 700; font-size: 17px; letter-spacing: 0.5px; }
.topbar .brand span { color: var(--gold); }
.user-info { display: flex; align-items: center; gap: 16px; font-size: 14px; }
.logout {
  background: rgba(255,255,255,0.12); color: white;
  border: 1px solid rgba(255,255,255,0.25); padding: 6px 14px;
  border-radius: 6px; font-size: 13px; cursor: pointer;
}
.logout:hover { background: rgba(255,255,255,0.22); text-decoration: none; }
.container { max-width: 960px; margin: 36px auto; padding: 0 20px; }
.welcome {
  background: white; border-radius: 14px; padding: 28px 32px;
  box-shadow: var(--card-shadow); margin-bottom: 28px;
}
.welcome h2 { color: var(--navy); font-size: 24px; margin-bottom: 6px; }
.welcome p { color: #5a6a7e; font-size: 15px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 20px; }
.tile {
  background: white; border-radius: 12px; padding: 24px 22px;
  box-shadow: var(--card-shadow);
}
.tile .icon {
  width: 42px; height: 42px;
  background: linear-gradient(135deg, var(--navy), var(--navy-light));
  border-radius: 10px; display: flex; align-items: center; justify-content: center;
  color: var(--gold); font-size: 18px; font-weight: 700; margin-bottom: 14px;
}
.tile h3 { font-size: 16px; color: var(--navy); margin-bottom: 6px; }
.tile p { font-size: 13.5px; color: #6b7a90; line-height: 1.45; }
.notice {
  margin-top: 32px; background: #fff8e6; border-left: 4px solid var(--gold);
  padding: 14px 18px; border-radius: 0 8px 8px 0; font-size: 13.5px; color: #7a5c00;
}
.diag-form input {
  width: 70%; padding: 10px 12px; border: 1.5px solid #d3dbe6;
  border-radius: 8px; font-size: 14px; margin-right: 8px;
}
.diag-form button {
  padding: 10px 18px; background: var(--navy); color: #fff; border: none;
  border-radius: 8px; cursor: pointer; font-weight: 600;
}
.diag-output {
  margin-top: 16px; background: #0b2545; color: #d7e3f4;
  padding: 16px; border-radius: 8px; font-family: "Courier New", monospace;
  font-size: 12.5px; white-space: pre-wrap; max-height: 260px; overflow-y: auto;
}
.integrity {
  margin-top: 16px; padding: 14px 18px; border-radius: 8px; font-size: 13.5px;
}
.integrity.ok { background: #e8f8ee; color: var(--success); border-left: 4px solid var(--success); }
.integrity.bad { background: #fdecea; color: var(--error); border-left: 4px solid var(--error); }
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">EN<span>SIASD</span> Portal</div>
  <div class="user-info">
    <span>Signed in as <strong>{{ user }}</strong></span>
    <a class="logout" href="/logout">Sign out</a>
  </div>
</div>

<div class="container">
  <div class="welcome">
    <h2>Welcome back, {{ user }}</h2>
    <p>This is your personal student dashboard. Select a service below.</p>
  </div>

  <div class="grid">
    <div class="tile">
      <div class="icon">N</div>
      <h3>Network Diagnostics</h3>
      <p>Check connectivity to a host (used by IT support for troubleshooting).</p>
      <form class="diag-form" method="POST" action="/diagnostics">
        <input name="host" placeholder="e.g. 8.8.8.8" value="{{ host }}">
        <button type="submit">Ping</button>
      </form>
      {% if output %}
      <div class="diag-output">{{ output }}</div>
      {% endif %}
    </div>
    <div class="tile">
      <div class="icon">G</div>
      <h3>Grades</h3>
      <p>Check your latest exam results and GPA overview.</p>
    </div>
    <div class="tile">
      <div class="icon">T</div>
      <h3>Timetable</h3>
      <p>Weekly class schedule and upcoming deadlines.</p>
    </div>
  </div>

  <div class="notice">
    <strong>Lab note:</strong> This portal is intentionally vulnerable
    (no rate limiting / lockout, and the diagnostics tool is injectable).
    Use only inside an isolated lab environment.
  </div>
</div>
</body>
</html>
"""

INTEGRITY_PAGE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ENSIASD Portal - Log Integrity</title>
<style>
""" + BASE_CSS + """
body { display: flex; align-items: flex-start; justify-content: center; padding-top: 40px; }
.card {
  background: #fff; width: 560px; max-width: 92vw;
  padding: 32px 36px; border-radius: 16px; box-shadow: var(--card-shadow);
}
h1 { color: var(--navy); font-size: 20px; margin-bottom: 18px; }
.row { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #eef1f6; font-size: 14px; }
.row span:first-child { color: #6b7a90; }
.status { margin-top: 20px; padding: 14px 18px; border-radius: 8px; font-size: 14.5px; font-weight: 600; }
.status.ok { background: #e8f8ee; color: var(--success); }
.status.bad { background: #fdecea; color: var(--error); }
.back { display: inline-block; margin-top: 20px; font-size: 13.5px; }
</style>
</head>
<body>
<div class="card">
  <h1>Log integrity check (hash-chain verification)</h1>
  <div class="row"><span>Total lines in auth.log</span><span>{{ total }}</span></div>
  <div class="row"><span>Chain status</span><span>{{ 'VALID' if valid else 'BROKEN' }}</span></div>
  {% if not valid %}
  <div class="row"><span>First broken line</span><span>{{ broken_line }}</span></div>
  {% endif %}
  <div class="status {{ 'ok' if valid else 'bad' }}">
    {% if valid %}
      No tampering detected. Every line's hash matches what the chain predicts.
    {% else %}
      TAMPERING DETECTED. The chain breaks at line {{ broken_line }}, meaning
      the content at or before that point no longer matches what was
      originally logged (lines were deleted, edited, or reordered).
    {% endif %}
  </div>
  <a class="back" href="/dashboard">&larr; Back to dashboard</a>
</div>
</body>
</html>
"""


def client_ip():
    return request.remote_addr or "unknown"


@app.route("/")
def index():
    if session.get("user"):
        return redirect(url_for("dashboard"))
    return render_template_string(LOGIN_PAGE, msg="", error=False)


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("username", "").strip()
    pwd = request.form.get("password", "")
    ua = request.headers.get("User-Agent", "-").replace('"', "'")

    if USERS.get(user) == pwd:
        log_chained_event(f'event=login_success user="{user}" src_ip={client_ip()} user_agent="{ua}"')
        session["user"] = user
        return redirect(url_for("dashboard"))

    log_chained_event(f'event=login_failed user="{user}" src_ip={client_ip()} user_agent="{ua}"')
    return render_template_string(LOGIN_PAGE, msg="Invalid credentials", error=True), 200


@app.route("/dashboard")
def dashboard():
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))
    return render_template_string(DASHBOARD, user=user, host="", output="")


@app.route("/diagnostics", methods=["POST"])
def diagnostics():
    """
    VULNERABLE ON PURPOSE: the host field is concatenated straight into a
    shell command with shell=True and no sanitization. A real app would use
    subprocess.run(["ping", "-c", "4", host], shell=False) and validate
    `host` against a strict allow-list (e.g. a hostname/IP regex) instead.

    Try e.g.: 8.8.8.8; cat /etc/passwd
              8.8.8.8 && whoami
              8.8.8.8 | id
    Note: deleting lines from logs/auth.log through this vulnerability will
    NOT let the attacker cleanly erase their tracks anymore, see /integrity.
    """
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))

    host = request.form.get("host", "")
    ua = request.headers.get("User-Agent", "-").replace('"', "'")

    command = f"ping -c 2 {host}"
    log_chained_event(
        f'event=diagnostics_run user="{user}" src_ip={client_ip()} '
        f'host="{host}" user_agent="{ua}"'
    )

    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=10
        )
        output = result.stdout + result.stderr
    except Exception as e:
        output = f"Error: {e}"

    return render_template_string(DASHBOARD, user=user, host=host, output=output)


@app.route("/integrity")
def integrity():
    """
    The admin/defender view: walks the whole log file and recomputes the
    hash chain from scratch. If anyone deleted or edited a line (e.g. via
    the /diagnostics command injection), the chain breaks exactly at that
    point, and this page says so.
    """
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))

    valid, broken_line, total = verify_chain()
    return render_template_string(
        INTEGRITY_PAGE, valid=valid, broken_line=broken_line, total=total
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    print("Lab app running on http://0.0.0.0:5000")
    print("Accounts: admin / sunshine1  |  mahdi / password123  |  student / student2024")
    print("Integrity check available at /integrity once logged in")
    app.run(host="0.0.0.0", port=5000, debug=False)
