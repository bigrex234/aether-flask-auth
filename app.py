import os
import re
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, flash, g, redirect, render_template, request, url_for, make_response
from flask_wtf.csrf import CSRFProtect
from supabase import create_client

load_dotenv()

app = Flask(
    __name__,
    static_folder="public/static",
    static_url_path="/static"
)
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    # Fail closed in production instead of silently using a public default.
    if os.environ.get("VERCEL"):
        raise RuntimeError("SECRET_KEY must be configured in Vercel Environment Variables.")
    secret_key = "local-development-only-change-this-secret-key"

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true" if os.environ.get("VERCEL") else "false").lower() == "true",
    MAX_CONTENT_LENGTH=16 * 1024,
)
CSRFProtect(app)

ACCESS_COOKIE = "aether_access_token"
REFRESH_COOKIE = "aether_refresh_token"
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true" if os.environ.get("VERCEL") else "false").lower() == "true"


def get_supabase_client():
    """Create a request-scoped Supabase client (no shared user session)."""
    project_url = os.environ.get("SUPABASE_URL")
    publishable_key = os.environ.get("SUPABASE_PUBLISHABLE_KEY") or os.environ.get("SUPABASE_ANON_KEY")
    if not project_url or not publishable_key:
        raise RuntimeError("Set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY in your environment.")
    return create_client(project_url, publishable_key)


def valid_email(email):
    return re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) is not None


def auth_error_message(error):
    """Return a safe, user-facing message without exposing provider internals."""
    message = str(error).lower()
    if "already registered" in message or "already been registered" in message or "user already registered" in message:
        return "An account with that email already exists. Try signing in."
    if "invalid login credentials" in message or "invalid credentials" in message:
        return "Email or password is incorrect."
    if "email not confirmed" in message:
        return "Please confirm your email address before signing in."
    return "We couldn't complete that request. Check your details and try again."


def set_auth_cookies(response, auth_session):
    response.set_cookie(
        ACCESS_COOKIE,
        auth_session.access_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="Lax",
        max_age=auth_session.expires_in,
        path="/",
    )
    response.set_cookie(
        REFRESH_COOKIE,
        auth_session.refresh_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="Lax",
        max_age=60 * 60 * 24 * 30,
        path="/",
    )
    return response


def clear_auth_cookies(response):
    response.delete_cookie(ACCESS_COOKIE, path="/", httponly=True, secure=COOKIE_SECURE, samesite="Lax")
    response.delete_cookie(REFRESH_COOKIE, path="/", httponly=True, secure=COOKIE_SECURE, samesite="Lax")
    return response


@app.before_request
def load_authenticated_user():
    """Validate the access token with Supabase and refresh it when necessary."""
    g.current_user = None
    g.refreshed_auth_session = None
    access_token = request.cookies.get(ACCESS_COOKIE)
    refresh_token = request.cookies.get(REFRESH_COOKIE)
    if not access_token:
        return

    try:
        client = get_supabase_client()
        try:
            user_response = client.auth.get_user(access_token)
            user = user_response.user
        except Exception:
            if not refresh_token:
                return
            refresh_response = client.auth.refresh_session(refresh_token)
            refreshed = refresh_response.session
            if not refreshed:
                return
            g.refreshed_auth_session = refreshed
            user = client.auth.get_user(refreshed.access_token).user

        metadata = getattr(user, "user_metadata", None) or {}
        g.current_user = {
            "id": user.id,
            "email": user.email,
            "username": metadata.get("username") or (user.email.split("@")[0] if user.email else "there"),
        }
    except Exception:
        # Invalid/expired credentials are treated as signed out.
        g.current_user = None


@app.after_request
def update_auth_cookies(response):
    if getattr(g, "refreshed_auth_session", None):
        set_auth_cookies(response, g.refreshed_auth_session)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.current_user:
            flash("Please sign in to view your dashboard.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/static/<path:filename>")
def local_static(filename):
    """Serve Vercel public assets during local Flask development too."""
    if os.environ.get("VERCEL"):
        return "Not found", 404
    return send_from_directory(os.path.join(os.path.dirname(__file__), "public", "static"), filename)


@app.route("/")
def home():
    if g.current_user:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.current_user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(username) < 2 or len(username) > 40:
            flash("Name must be between 2 and 40 characters.", "error")
        elif not valid_email(email):
            flash("Enter a valid email address.", "error")
        elif len(password) < 8:
            flash("Your password must contain at least 8 characters.", "error")
        elif password != confirm_password:
            flash("Your passwords do not match.", "error")
        else:
            try:
                client = get_supabase_client()
                result = client.auth.sign_up({
                    "email": email,
                    "password": password,
                    "options": {"data": {"username": username}},
                })
                auth_session = result.session
                if auth_session:
                    response = make_response(redirect(url_for("dashboard")))
                    set_auth_cookies(response, auth_session)
                    flash("Your Aether account is ready. Welcome!", "success")
                    return response

                flash("Account created! Check your email to confirm your address, then sign in.", "success")
                return redirect(url_for("login"))
            except Exception as error:
                flash(auth_error_message(error), "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.current_user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not valid_email(email) or not password:
            flash("Enter a valid email and password.", "error")
            return render_template("login.html")

        try:
            client = get_supabase_client()
            result = client.auth.sign_in_with_password({"email": email, "password": password})
            if not result.session:
                flash("We couldn't start your session. Please try again.", "error")
                return render_template("login.html")
            response = make_response(redirect(url_for("dashboard")))
            set_auth_cookies(response, result.session)
            flash("Welcome back! You're signed in.", "success")
            return response
        except Exception as error:
            flash(auth_error_message(error), "error")

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", username=g.current_user["username"], email=g.current_user["email"])


@app.route("/logout", methods=["POST"])
def logout():
    # Clear local auth cookies. Supabase refresh tokens are rotated and revoked
    # by Supabase on sign-out when the server can validate the current token.
    try:
        access_token = request.cookies.get(ACCESS_COOKIE)
        refresh_token = request.cookies.get(REFRESH_COOKIE)
        if access_token and refresh_token:
            client = get_supabase_client()
            client.auth.set_session(access_token, refresh_token)
            client.auth.sign_out()
    except Exception:
        pass
    response = make_response(redirect(url_for("home")))
    clear_auth_cookies(response)
    flash("You've been signed out.", "success")
    return response


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
