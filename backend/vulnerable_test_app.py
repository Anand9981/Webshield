"""
WebShield — Local Vulnerable Test Target
Run: python backend/vulnerable_test_app.py           (vulnerable mode)
     python backend/vulnerable_test_app.py --secure  (patched mode)
"""
import sys
import os
import sqlite3
from flask import Flask, request, make_response
from markupsafe import Markup, escape

app = Flask(__name__)
SECURE_MODE = False


@app.route("/")
def index():
    q = request.args.get("q", "")

    if SECURE_MODE:
        output = str(escape(q))
        debug_comment = ""
    else:
        output = str(Markup(q))  # XSS vulnerability!
        debug_comment = "<!-- DEBUG_MODE=True; INTERNAL_API=/api/v1/debug -->"

    html = f"""<!DOCTYPE html>
<html>
<head><title>Vulnerable Demo App</title></head>
<body>
    <h1>Welcome to Vulnerable Test App</h1>
    <form action="/" method="GET">
        <input type="text" name="q" placeholder="Search..." value="">
        <button type="submit">Search</button>
    </form>
    <div id="results">
        <p>You searched: {output}</p>
    </div>
    <nav>
        <a href="/user?id=1">User Profile</a> |
        <a href="/login">Login</a> |
        <a href="/update">Update Profile</a> |
        <a href="/redirect?next=/about">Redirect</a> |
        <a href="/api/data">API Data</a> |
        <a href="/about">About</a>
    </nav>
    <script>
        // Client-side analytics & background fetch
        fetch('/api/v1/metrics').then(r => r.json());
        const dataUrl = '/api/data';
    </script>
    {debug_comment}
</body>
</html>"""

    resp = make_response(html)

    if SECURE_MODE:
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
        resp.headers["Server"] = "webserver"
    else:
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"

    return resp


@app.route("/user")
def user():
    uid = request.args.get("id", "1")

    if SECURE_MODE:
        # Parameterized query — safe
        if not uid.isdigit():
            return "Invalid user ID", 400
        result = f"User ID: {uid}"
    else:
        # Simulated SQL injection — unsafe
        try:
            conn = sqlite3.connect(":memory:")
            query = f"SELECT * FROM users WHERE id = '{uid}'"
            conn.execute(query)  # intentional error
            result = f"User ID: {uid}"
        except sqlite3.OperationalError as e:
            return f"sqlite3.OperationalError: {str(e)}", 500
        finally:
            try:
                conn.close()
            except Exception:
                pass

    resp = make_response(f"<h1>User Profile</h1><p>{result}</p>")
    if SECURE_MODE:
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "webserver"
    else:
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"
    return resp


@app.route("/login")
def login():
    resp = make_response("<h1>Login Page</h1><p>Demo login</p>")

    if SECURE_MODE:
        resp.set_cookie(
            "session_id", "demo123",
            httponly=True, secure=False, samesite="Strict"
        )
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "webserver"
    else:
        resp.set_cookie("session_id", "demo123")  # no flags!
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"

    return resp


@app.route("/about")
def about():
    resp = make_response("<h1>About</h1><p>Demo app</p>")
    if SECURE_MODE:
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "webserver"
    else:
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"
    return resp


@app.route("/.env")
def env_file():
    """Simulated exposed .env file (for info disclosure testing)."""
    if SECURE_MODE:
        return "Not Found", 404
    return "DB_PASSWORD=supersecret123\nSECRET_KEY=abc123xyz", 200


@app.route("/update", methods=["GET", "POST"])
def update_profile():
    """Demo endpoint for CSRF testing."""
    if SECURE_MODE:
        csrf_field = '<input type="hidden" name="csrf_token" value="secure_token_123">'
    else:
        csrf_field = ""

    html = f"""<!DOCTYPE html>
<html><body>
  <h1>Update Profile</h1>
  <form id="update-profile" method="POST" action="/update">
    {csrf_field}
    <input type="text" name="display_name" value="Alice">
    <button type="submit">Save</button>
  </form>
</body></html>"""
    resp = make_response(html)
    if SECURE_MODE:
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Server"] = "webserver"
    else:
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"
    return resp


@app.route("/redirect")
def open_redirect_demo():
    """Demo endpoint for Open Redirect testing."""
    target = request.args.get("next", "/")
    if SECURE_MODE:
        allowed = {"/", "/about", "/login"}
        dest = target if target in allowed else "/"
        resp = make_response("Redirecting...", 302)
        resp.headers["Location"] = dest
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "webserver"
        return resp

    resp = make_response("Redirecting...", 302)
    resp.headers["Location"] = target
    resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"
    return resp


@app.route("/openapi.json")
def openapi_spec():
    """Valid OpenAPI 3.0.0 specification for API endpoint discovery and fuzzing."""
    import json as _json
    spec = {
        "openapi": "3.0.0",
        "info": {
            "title": "WebShield Demo Target API",
            "version": "1.0.0",
            "description": "API endpoints for automated vulnerability assessment."
        },
        "paths": {
            "/api/data": {
                "get": {
                    "summary": "Retrieve data items with optional filter",
                    "parameters": [
                        {"name": "id", "in": "query", "required": False, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Data response"}}
                }
            },
            "/api/users/{id}": {
                "get": {
                    "summary": "Fetch user profile by ID",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "responses": {"200": {"description": "User profile"}}
                }
            },
            "/api/orders/{id}": {
                "get": {
                    "summary": "Fetch order details by ID",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "responses": {"200": {"description": "Order details"}}
                }
            },
            "/api/login": {
                "post": {
                    "summary": "User Authentication",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"}
                                    }
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "Login token"}}
                }
            }
        }
    }
    resp = make_response(_json.dumps(spec), 200)
    resp.headers["Content-Type"] = "application/json"
    return resp


@app.route("/api/users/<int:user_id>")
def api_user_detail(user_id):
    """Fetch user by id."""
    import json as _json
    for u in _MOCK_USERS.values():
        if u["id"] == user_id:
            safe = dict(u)
            del safe["password"]
            return make_response(_json.dumps(safe), 200, {"Content-Type": "application/json"})
    return make_response('{"error":"User not found"}', 404, {"Content-Type": "application/json"})


@app.route("/api/data")
def api_data():
    """Demo JSON endpoint with CORS and SQLi vulnerability on ?id=."""
    origin = request.headers.get("Origin")
    data_id = request.args.get("id")

    # SQL Injection simulation on ?id=
    if data_id:
        if SECURE_MODE:
            try:
                # Safe parameterized query / integer validation
                clean_id = int(data_id)
                body = f'{{"status":"ok","items":[{{"id":{clean_id},"name":"Item {clean_id}"}}]}}'
            except ValueError:
                body = '{"status":"ok","items":[],"warning":"Invalid ID parameter format"}'
        else:
            # Vulnerable SQL execution
            try:
                conn = sqlite3.connect(":memory:")
                query = f"SELECT id, name FROM users WHERE id = '{data_id}'"
                conn.execute(query)
                body = '{"status":"ok","items":[{"id":1,"name":"Alice"}]}'
            except sqlite3.OperationalError as e:
                # Exposes raw SQLite syntax error
                return make_response(f'{{"error":"Database error: sqlite3.OperationalError: {e}"}}', 500, {"Content-Type": "application/json"})
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
    else:
        body = '{"status":"ok","items":[1,2,3]}'

    resp = make_response(body, 200)
    resp.headers["Content-Type"] = "application/json"

    if SECURE_MODE:
        if origin == "http://127.0.0.1:5000":
            resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "webserver"
    else:
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Server"] = "Werkzeug/3.0.1 Python/3.11"
    return resp


# ============ AUTH & IDOR DEMO ENDPOINTS ============
_MOCK_USERS = {
    "alice": {"id": 1, "username": "alice", "email": "alice@example.com", "role": "admin", "password": "password123"},
    "bob": {"id": 2, "username": "bob", "email": "bob@example.com", "role": "user", "password": "password123"},
}

_MOCK_ORDERS = {
    1: {"order_id": 1, "owner": "alice", "item": "Executive Audit Package #1", "total": 99.99},
    2: {"order_id": 2, "owner": "bob", "item": "Basic Vulnerability Scan #2", "total": 19.99},
}


@app.route("/api/login", methods=["GET", "POST"])
def api_login():
    """Demo login endpoint for automated session acquisition."""
    if request.method == "GET":
        html = """<!DOCTYPE html>
<html><body>
  <h1>API Login</h1>
  <form method="POST" action="/api/login">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">
    <button type="submit">Sign In</button>
  </form>
</body></html>"""
        return make_response(html, 200)

    # Extract credentials from JSON or Form Data
    data = request.get_json(silent=True) or request.form.to_dict() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    user = _MOCK_USERS.get(username)
    if not user or user["password"] != password:
        return make_response('{"status":"error","message":"Invalid credentials"}', 401, {"Content-Type": "application/json"})

    if SECURE_MODE:
        # Secure signed session token
        token_val = f"secure_sig_{username}_valid"
        resp = make_response(f'{{"status":"ok","message":"Logged in as {username}","user":"{username}","token":"{token_val}"}}', 200)
        resp.headers["Content-Type"] = "application/json"
        resp.set_cookie("session_token", token_val, httponly=True, secure=False, samesite="Strict")
    else:
        # Vulnerable JWT with alg: none simulation
        import base64
        import json as _json
        hdr = base64.urlsafe_b64encode(_json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(_json.dumps({"sub": user["id"], "user": username, "role": user["role"]}).encode()).decode().rstrip("=")
        jwt_alg_none = f"{hdr}.{payload}."

        resp = make_response(f'{{"status":"ok","message":"Logged in as {username}","user":"{username}","token":"{jwt_alg_none}"}}', 200)
        resp.headers["Content-Type"] = "application/json"
        resp.set_cookie("session_token", jwt_alg_none)

    return resp


@app.route("/api/me")
def api_me():
    """Demo endpoint returning authenticated user profile."""
    cookie = request.cookies.get("session_token", "")

    if SECURE_MODE:
        if not cookie or not cookie.startswith("secure_sig_"):
            return make_response('{"error":"Unauthorized"}', 401, {"Content-Type": "application/json"})

        # Determine user from secure session token
        for uname in _MOCK_USERS:
            if f"secure_sig_{uname}_valid" == cookie:
                u = dict(_MOCK_USERS[uname])
                del u["password"]
                return make_response(str(u).replace("'", '"'), 200, {"Content-Type": "application/json"})

        return make_response('{"error":"Unauthorized"}', 401, {"Content-Type": "application/json"})

    # VULNERABLE MODE: Ignores authentication or leaks Alice's profile to anyone (unauthenticated or other users)
    user_id = request.args.get("id")
    target_user = _MOCK_USERS["alice"]
    if user_id:
        for u in _MOCK_USERS.values():
            if str(u["id"]) == str(user_id):
                target_user = u
                break

    safe_u = dict(target_user)
    del safe_u["password"]
    import json as _json
    return make_response(_json.dumps(safe_u), 200, {"Content-Type": "application/json"})


@app.route("/api/orders/<int:order_id>")
def api_order_detail(order_id):
    """Demo endpoint for order lookup and IDOR testing."""
    import json as _json
    order = _MOCK_ORDERS.get(order_id)
    if not order:
        return make_response('{"error":"Order not found"}', 404, {"Content-Type": "application/json"})

    if SECURE_MODE:
        cookie = request.cookies.get("session_token", "")
        if not cookie or not cookie.startswith("secure_sig_"):
            return make_response('{"error":"Unauthorized"}', 401, {"Content-Type": "application/json"})

        curr_user = None
        for uname in _MOCK_USERS:
            if f"secure_sig_{uname}_valid" == cookie:
                curr_user = uname
                break

        if not curr_user or curr_user != order["owner"]:
            return make_response('{"error":"Forbidden: Not your order"}', 403, {"Content-Type": "application/json"})

        return make_response(_json.dumps(order), 200, {"Content-Type": "application/json"})

    # VULNERABLE MODE: No authorization or ownership checks!
    return make_response(_json.dumps(order), 200, {"Content-Type": "application/json"})



@app.route("/__set_mode/<mode>")
def set_mode(mode):
    """Dynamically toggle secure mode for test suite."""
    global SECURE_MODE
    SECURE_MODE = (mode.lower() in ("secure", "1", "true"))
    return f"Mode: {'SECURE' if SECURE_MODE else 'VULNERABLE'}", 200


@app.route("/__shutdown")
def shutdown_app():
    """Shutdown endpoint for test suite server switching."""
    import threading
    threading.Timer(0.1, lambda: os._exit(0)).start()
    return "Shutting down...", 200


if __name__ == "__main__":
    if "--secure" in sys.argv:
        SECURE_MODE = True
        print("=" * 60)
        print("  SECURE MODE — All vulnerabilities patched")
        print("=" * 60)
    else:
        print("=" * 60)
        print("  VULNERABLE MODE — Intentional vulnerabilities enabled")
        print("=" * 60)

    print(f"  Server: http://127.0.0.1:5000")
    print(f"  Mode: {'SECURE' if SECURE_MODE else 'VULNERABLE'}")
    print("=" * 60)

    app.run(host="127.0.0.1", port=5000, debug=False)
