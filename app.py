"""
Deliberately vulnerable login app for a LOCAL brute-force detection lab.
Weaknesses on purpose: weak password, no rate limiting, no lockout, no CAPTCHA.
Run only on your own lab machine / VM. Never expose it to the internet.
"""

import logging
import os
from flask import Flask, request, render_template_string, session, redirect, url_for

app = Flask(__name__)
app.secret_key = "lab-only-insecure-key-change-me"   # still weak on purpose

# Intentionally weak credentials (appear in common wordlists)
USERS = {
    "admin": "sunshine1",
    "mahdi": "password123",
    "student": "student2024"
}

os.makedirs("logs", exist_ok=True)
logger = logging.getLogger("auth")
logger.setLevel(logging.INFO)
handler = logging.FileHandler("logs/auth.log")
handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S"))
logger.addHandler(handler)

# ─────────────────────────────────────────────
# CSS shared by both pages
# ─────────────────────────────────────────────
BASE_CSS = """
:root {
  --navy: #0b2545;
  --navy-light: #13395e;
  --gold: #d4a017;
  --bg: #eef2f7;
  --error: #c0392b;
  --success: #1e8449;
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

# ─────────────────────────────────────────────
# LOGIN PAGE
# ─────────────────────────────────────────────
LOGIN_PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ENSIASD Portal – Sign in</title>
  <style>
    """ + BASE_CSS + """
    body {
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .card {
      background: #fff;
      width: 400px;
      max-width: 92vw;
      padding: 42px 36px 32px;
      border-radius: 16px;
      box-shadow: var(--card-shadow);
      text-align: center;
    }
    .logo {
      width: 78px; height: 78px;
      margin: 0 auto 18px;
      border-radius: 50%;
      background: linear-gradient(145deg, var(--navy), var(--navy-light));
      display: flex; align-items: center; justify-content: center;
      color: var(--gold);
      font-weight: 700; font-size: 22px; letter-spacing: 1px;
      box-shadow: inset 0 0 0 3px rgba(212,160,23,0.55);
    }
    h1 {
      font-size: 22px; color: var(--navy);
      margin-bottom: 4px; letter-spacing: 0.3px;
    }
    .subtitle {
      color: #6b7a90; font-size: 13.5px; margin-bottom: 28px;
    }
    form { text-align: left; }
    label {
      display: block; font-size: 12.5px; font-weight: 600;
      color: #44536b; margin-bottom: 6px;
    }
    input {
      width: 100%; padding: 12px 14px; margin-bottom: 18px;
      border: 1.5px solid #d3dbe6; border-radius: 9px;
      font-size: 14.5px; transition: all 0.15s;
    }
    input:focus {
      outline: none; border-color: var(--navy-light);
      box-shadow: 0 0 0 3.5px rgba(19,57,94,0.14);
    }
    button {
      width: 100%; padding: 13px;
      background: var(--navy); color: #fff;
      border: none; border-radius: 9px;
      font-size: 15px; font-weight: 600; letter-spacing: 0.3px;
      cursor: pointer; transition: background 0.15s;
    }
    button:hover { background: var(--navy-light); }
    .msg {
      margin-top: 18px; font-size: 13.5px; min-height: 18px;
    }
    .msg.error { color: var(--error); }
    .msg.ok { color: var(--success); }
    .footer {
      margin-top: 24px; font-size: 11.5px; color: #a3adbd;
    }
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
      <input id="password" name="password" type="password" placeholder="••••••••" required>

      <button type="submit">Sign in</button>
    </form>

    <p class="msg {{ 'error' if error else ('ok' if msg else '') }}">{{ msg }}</p>
    <p class="footer">Lab environment — local use only</p>
  </div>
</body>
</html>
"""

# ─────────────────────────────────────────────
# DASHBOARD (after successful login)
# ─────────────────────────────────────────────
DASHBOARD = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ENSIASD Portal – Dashboard</title>
  <style>
    """ + BASE_CSS + """
    .topbar {
      background: var(--navy);
      color: white;
      padding: 14px 28px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      box-shadow: 0 2px 12px rgba(0,0,0,0.15);
    }
    .topbar .brand {
      font-weight: 700; font-size: 17px; letter-spacing: 0.5px;
    }
    .topbar .brand span { color: var(--gold); }
    .user-info {
      display: flex; align-items: center; gap: 16px; font-size: 14px;
    }
    .logout {
      background: rgba(255,255,255,0.12);
      color: white; border: 1px solid rgba(255,255,255,0.25);
      padding: 6px 14px; border-radius: 6px; font-size: 13px;
      cursor: pointer; transition: background 0.15s;
    }
    .logout:hover { background: rgba(255,255,255,0.22); text-decoration: none; }
    .container {
      max-width: 960px; margin: 36px auto; padding: 0 20px;
    }
    .welcome {
      background: white;
      border-radius: 14px;
      padding: 28px 32px;
      box-shadow: var(--card-shadow);
      margin-bottom: 28px;
    }
    .welcome h2 {
      color: var(--navy); font-size: 24px; margin-bottom: 6px;
    }
    .welcome p { color: #5a6a7e; font-size: 15px; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 20px;
    }
    .tile {
      background: white;
      border-radius: 12px;
      padding: 24px 22px;
      box-shadow: var(--card-shadow);
      transition: transform 0.15s, box-shadow 0.15s;
    }
    .tile:hover {
      transform: translateY(-3px);
      box-shadow: 0 16px 40px rgba(11,37,69,0.14);
    }
    .tile .icon {
      width: 42px; height: 42px;
      background: linear-gradient(135deg, var(--navy), var(--navy-light));
      border-radius: 10px;
      display: flex; align-items: center; justify-content: center;
      color: var(--gold); font-size: 18px; font-weight: 700;
      margin-bottom: 14px;
    }
    .tile h3 {
      font-size: 16px; color: var(--navy); margin-bottom: 6px;
    }
    .tile p { font-size: 13.5px; color: #6b7a90; line-height: 1.45; }
    .notice {
      margin-top: 32px;
      background: #fff8e6;
      border-left: 4px solid var(--gold);
      padding: 14px 18px;
      border-radius: 0 8px 8px 0;
      font-size: 13.5px; color: #7a5c00;
    }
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
      <h2>Welcome back, {{ user }} 👋</h2>
      <p>This is your personal student dashboard. Select a service below.</p>
    </div>

    <div class="grid">
      <div class="tile">
        <div class="icon">📚</div>
        <h3>Courses</h3>
        <p>View your enrolled modules, schedules and materials.</p>
      </div>
      <div class="tile">
        <div class="icon">📝</div>
        <h3>Grades</h3>
        <p>Check your latest exam results and GPA overview.</p>
      </div>
      <div class="tile">
        <div class="icon">📅</div>
        <h3>Timetable</h3>
        <p>Weekly class schedule and upcoming deadlines.</p>
      </div>
      <div class="tile">
        <div class="icon">💬</div>
        <h3>Messages</h3>
        <p>Announcements from teachers and administration.</p>
      </div>
    </div>

    <div class="notice">
      <strong>Lab note:</strong> This portal is intentionally vulnerable (no rate limiting / lockout).
      Use only inside an isolated lab environment.
    </div>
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
        logger.info(f'event=login_success user="{user}" src_ip={client_ip()} user_agent="{ua}"')
        session["user"] = user
        return redirect(url_for("dashboard"))

    logger.info(f'event=login_failed user="{user}" src_ip={client_ip()} user_agent="{ua}"')
    return render_template_string(LOGIN_PAGE, msg="Invalid credentials", error=True), 401


@app.route("/dashboard")
def dashboard():
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))
    return render_template_string(DASHBOARD, user=user)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    # Bound to localhost only. Change to 0.0.0.0 only inside an isolated lab network.
    print("Lab app running on http://127.0.0.1:5000")
    print("Accounts: admin / sunshine1  |  mahdi / password123  |  student / student2024")
    app.run(host="127.0.0.1", port=5000, debug=False)
