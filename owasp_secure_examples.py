"""
OWASP Top 10 – Secure Python Examples in ONE file.

This module groups secure patterns corresponding to the vulnerable
snippets in the assignment. It uses Flask-style endpoints plus some
helper functions to illustrate best practices.

NOTE:
- Database and User model calls are illustrative (pseudo-ORM).
- Focus is on security patterns, not on being fully runnable.
"""

from flask import Flask, request, jsonify, g, abort, session
import os
import base64
import hashlib
import hmac
from datetime import datetime, timedelta
from urllib.parse import urlparse
import requests

# -----------------------------------------------------------------------------
# Basic Flask app setup (for all web-based examples)
# -----------------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = "dev-secret-key-change-me"  # demo only

# -----------------------------------------------------------------------------
# Helper: Password hashing & verification (PBKDF2) – used by multiple sections
# -----------------------------------------------------------------------------

ALGORITHM = "sha256"
ITERATIONS = 200_000
KEY_LENGTH = 32  # 256-bit derived key


def hash_password(password: str) -> str:
    """
    Securely hash a password using PBKDF2-HMAC-SHA256 with a per-password salt.
    Returns a string of the form: iterations$salt$hash (all base64).
    """
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac(ALGORITHM, password.encode(), salt, ITERATIONS, dklen=KEY_LENGTH)
    return f"{ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    """
    Verify a plaintext password against a stored PBKDF2 hash.
    """
    iterations_str, salt_b64, hash_b64 = stored.split("$")
    iterations = int(iterations_str)
    salt = base64.b64decode(salt_b64)
    expected = base64.b64decode(hash_b64)

    candidate = hashlib.pbkdf2_hmac(
        ALGORITHM,
        password.encode(),
        salt,
        iterations,
        dklen=len(expected),
    )
    return hmac.compare_digest(candidate, expected)


# -----------------------------------------------------------------------------
# Dummy "User" object and DB helpers (pseudo-code)
# -----------------------------------------------------------------------------

class User:
    """
    Simple placeholder user object for demonstration.
    In a real app, this would be an ORM model (e.g., SQLAlchemy).
    """

    def __init__(self, user_id, username, email, is_admin=False):
        self.id = user_id
        self.username = username
        self.email = email
        self.is_admin = is_admin
        self.password_hash = hash_password("defaultPassword123!")
        self.reset_token = None
        self.reset_token_expires = None

    def to_dict_safely(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "is_admin": self.is_admin,
        }


# Very small in-memory "DB" just for illustration:
USERS = {
    1: User(1, "alice", "alice@example.com", is_admin=False),
    2: User(2, "bob", "bob@example.com", is_admin=True),
}


def get_user_by_id(user_id: int) -> User | None:
    return USERS.get(user_id)


def get_user_by_email(email: str) -> User | None:
    for u in USERS.values():
        if u.email == email:
            return u
    return None


def get_user_by_username(username: str) -> User | None:
    for u in USERS.values():
        if u.username == username:
            return u
    return None


# -----------------------------------------------------------------------------
# A01:2021 Broken Access Control – secure account/profile endpoint
# -----------------------------------------------------------------------------

@app.before_request
def load_current_user():
    """
    Simple simulation of authentication middleware.
    In a real app, you'd load from session / token.
    """
    user_id = session.get("user_id")
    g.current_user = get_user_by_id(user_id) if user_id else None


@app.route("/account/<int:user_id>", methods=["GET"])
def get_account(user_id: int):
    """
    Secure version of:
        /account/<user_id>
    with proper authorization checks.
    """
    if not g.current_user:
        abort(401)  # Not authenticated

    # Only allow a user to see THEIR own account or admins to see any
    if g.current_user.id != user_id and not g.current_user.is_admin:
        abort(403)  # Forbidden

    user = get_user_by_id(user_id)
    if not user:
        abort(404)

    return jsonify(user.to_dict_safely())


# -----------------------------------------------------------------------------
# A02:2021 Cryptographic Failures – secure password hashing (already above)
# -----------------------------------------------------------------------------
# hash_password() and verify_password() above replace MD5 / SHA-1 examples.


# -----------------------------------------------------------------------------
# A03:2021 Injection – SQL & NoSQL styled examples
# -----------------------------------------------------------------------------

import sqlite3

def get_user_by_username_sql(conn: sqlite3.Connection, username: str):
    """
    Secure SQL query using parameter binding instead of string concatenation.
    Replaces:
        "SELECT * FROM users WHERE username = '" + username + "'"
    """
    query = "SELECT * FROM users WHERE username = ?"
    cursor = conn.execute(query, (username,))
    return cursor.fetchone()


def is_valid_username(username: str) -> bool:
    """
    Simple validation to mitigate NoSQL injection-like patterns.
    Real checks may be stricter.
    """
    return username.isalnum() and 3 <= len(username) <= 30


# Placeholder for a MongoDB-like collection
class FakeMongoCollection:
    def __init__(self, users_dict):
        self.users_dict = users_dict

    def find_one(self, filter_dict):
        username = filter_dict.get("username")
        return next((u.to_dict_safely() for u in self.users_dict.values()
                     if u.username == username), None)


users_collection = FakeMongoCollection(USERS)


@app.route("/user", methods=["GET"])
def get_user_mongo():
    """
    Secure-ish NoSQL-style endpoint:
    - Validates username.
    - Uses a fixed filter { "username": <value> }.
    """
    username = request.args.get("username", "")

    if not is_valid_username(username):
        abort(400)  # Bad request

    user_doc = users_collection.find_one({"username": username})
    if not user_doc:
        abort(404)

    return jsonify(user_doc)


# -----------------------------------------------------------------------------
# A04:2021 Insecure Design – secure password reset flow
# -----------------------------------------------------------------------------

RESET_TOKEN_TTL = timedelta(hours=1)


@app.route("/reset-password/request", methods=["POST"])
def request_password_reset():
    """
    STEP 1: Request a password reset.
    Secure design: uses a secret token emailed to the user instead of
    immediately changing password based on email alone.
    """
    email = request.form.get("email", "")
    user = get_user_by_email(email)

    if user:
        # Generate a secure random token
        token = os.urandom(32)
        token_str = base64.urlsafe_b64encode(token).decode()
        user.reset_token = token_str
        user.reset_token_expires = datetime.utcnow() + RESET_TOKEN_TTL
        # In a real app, send this token by email:
        # send_reset_email(user.email, token_str)

    # Same response whether user exists or not to avoid email enumeration
    return "If that email exists, a reset link has been sent."


@app.route("/reset-password/confirm", methods=["POST"])
def confirm_password_reset():
    """
    STEP 2: Confirm password reset with token + new password.
    """
    token = request.form.get("token", "")
    new_password = request.form.get("new_password", "")

    if not token or not new_password:
        abort(400)

    # Find user by reset token
    target_user = None
    for user in USERS.values():
        if user.reset_token == token:
            target_user = user
            break

    if (
        not target_user
        or not target_user.reset_token_expires
        or target_user.reset_token_expires < datetime.utcnow()
    ):
        abort(400)  # invalid or expired token

    # Use strong hash instead of storing plaintext
    target_user.password_hash = hash_password(new_password)
    target_user.reset_token = None
    target_user.reset_token_expires = None

    return "Password reset successful."


# -----------------------------------------------------------------------------
# A05:2021 Security Misconfiguration – (not directly in your snippets)
# -----------------------------------------------------------------------------
# Not required by your assignment snippets; skipping explicit code here.


# -----------------------------------------------------------------------------
# A06:2021 Vulnerable and Outdated Components /
# A08:2021 Software and Data Integrity Failures – SRI example
# -----------------------------------------------------------------------------

SRI_HTML_EXAMPLE = """
<!-- Example of using Subresource Integrity (SRI) in a template.
     This is how you would safely load a third-party script
     instead of blindly trusting CDN content. -->

<script src="https://cdn.example.com/lib-1.2.3.min.js"
        integrity="sha384-BASE64HASHGOESHERE"
        crossorigin="anonymous"></script>
"""


# -----------------------------------------------------------------------------
# A10:2021 Server-Side Request Forgery (SSRF) – secure URL fetching
# -----------------------------------------------------------------------------

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_HOSTS = {"example.com", "api.example.com"}


def is_safe_url(url: str) -> bool:
    """
    Basic SSRF protection:
    - Limit schemes to http/https.
    - Allow-list specific hostnames.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    if parsed.scheme not in ALLOWED_SCHEMES:
        return False

    hostname = parsed.hostname
    if hostname not in ALLOWED_HOSTS:
        return False

    return True


def fetch_safe_url(url: str) -> str:
    """
    Fetch content from a URL, enforcing SSRF protections.
    """
    if not is_safe_url(url):
        raise ValueError("Unsafe URL")

    resp = requests.get(url, timeout=5, allow_redirects=False)
    resp.raise_for_status()
    return resp.text


@app.route("/fetch", methods=["GET"])
def fetch_endpoint():
    """
    Simple HTTP endpoint to demonstrate SSRF-safe fetching.
    Usage: /fetch?url=https://example.com/path
    """
    url = request.args.get("url", "")
    if not url:
        abort(400, "Missing url parameter")

    try:
        content = fetch_safe_url(url)
    except ValueError:
        abort(400, "Unsafe URL")
    except requests.RequestException:
        abort(502, "Error fetching remote resource")

    return content


# -----------------------------------------------------------------------------
# A07:2021 Identification and Authentication Failures – secure login
# -----------------------------------------------------------------------------

@app.route("/login", methods=["POST"])
def login():
    """
    Secure login that:
    - Looks up user by username.
    - Verifies PBKDF2 password hash (not plaintext).
    - Starts a session on success.
    """
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    user = get_user_by_username(username)
    if not user:
        abort(401)

    if not verify_password(password, user.password_hash):
        abort(401)

    # Authentication success: start user session
    session["user_id"] = user.id
    return "Logged in"


@app.route("/logout", methods=["POST"])
def logout():
    """
    Simple logout endpoint to clear session.
    """
    session.pop("user_id", None)
    return "Logged out"


# -----------------------------------------------------------------------------
# Main entry point for manual testing (optional)
# -----------------------------------------------------------------------------

if __name__ == "__main__":
    # Running this file will start the Flask app
    app.run(debug=True)
