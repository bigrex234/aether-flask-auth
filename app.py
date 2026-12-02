
import os
import re
import logging
from functools import wraps
from datetime import timedelta

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
    make_response,
    session,
)
from flask_wtf.csrf import CSRFProtect
from supabase import create_client


# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    static_folder=os.path.join(BASE_DIR, "public", "static"),
    static_url_path="/static",
)

app.logger.setLevel(logging.INFO)

SECRET_KEY = os.environ.get("SECRET_KEY")

if not SECRET_KEY:
    if os.environ.get("VERCEL"):
        raise RuntimeError(
            "SECRET_KEY is missing from Vercel Environment Variables."
        )

    SECRET_KEY = "local-development-only-change-this-key"

COOKIE_SECURE = os.environ.get(
    "COOKIE_SECURE",
    "true" if os.environ.get("VERCEL") else "false"
).lower() == "true"

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=16 * 1024,
)

# CSRF protection for forms
csrf = CSRFProtect(app)


# --------------------------------------------------
# 2. AUTHENTICATION COOKIE SETTINGS
# --------------------------------------------------

ACCESS_COOKIE = "aether_access_token"
REFRESH_COOKIE = "aether_refresh_token"

COOKIE_SETTINGS = {
    "httponly": True,
    "secure": COOKIE_SECURE,
    "samesite": "Lax",
    "path": "/",
}


# --------------------------------------------------
# 3. SUPABASE CONNECTION
# --------------------------------------------------

def get_supabase_client():
    """
    Create a Supabase client using environment variables.
    Never use the service-role key for this application.
    """

    supabase_url = os.environ.get("SUPABASE_URL")

    supabase_key = (
        os.environ.get("SUPABASE_PUBLISHABLE_KEY")
        or os.environ.get("SUPABASE_ANON_KEY")
    )

    if not supabase_url or not supabase_key:
        raise RuntimeError(
            "Missing SUPABASE_URL or SUPABASE_PUBLISHABLE_KEY."
        )

    return create_client(supabase_url, supabase_key)


# --------------------------------------------------
# 4. VALIDATION
# --------------------------------------------------

def valid_email(email):
    return bool(
        re.fullmatch(
            r"[^\s@]+@[^\s@]+\.[^\s@]+",
            email
        )
    )


def auth_error_message(error):
    """
    Convert Supabase errors into safe user-facing messages.
    """

    message = str(error).lower()

    if (
        "already registered" in message
        or "already been registered" in message
        or "user already registered" in message
    ):
        return "An account with this email already exists. Please sign in."

    if (
        "invalid login credentials" in message
        or "invalid credentials" in message
    ):
        return "Incorrect email or password."

    if "email not confirmed" in message:
        return "Please confirm your email address before signing in."

    if "password should be at least" in message:
        return "Your password does not meet the minimum requirements."

    if "email rate limit exceeded" in message:
        return "Too many attempts. Please wait before trying again."

    return "We couldn't complete your request. Please try again."


# --------------------------------------------------
# 5. COOKIE MANAGEMENT
# --------------------------------------------------

def set_auth_cookies(response, auth_session):
    """
    Store Supabase tokens in HTTP-only cookies.
    JavaScript cannot directly access these cookies.
    """

    response.set_cookie(
        ACCESS_COOKIE,
        auth_session.access_token,
        max_age=auth_session.expires_in or 3600,
        **COOKIE_SETTINGS
    )

    response.set_cookie(
        REFRESH_COOKIE,
        auth_session.refresh_token,
        max_age=60 * 60 * 24 * 30,
        **COOKIE_SETTINGS
    )

    return response


def clear_auth_cookies(response):
    response.delete_cookie(
        ACCESS_COOKIE,
        **COOKIE_SETTINGS
    )

    response.delete_cookie(
        REFRESH_COOKIE,
        **COOKIE_SETTINGS
    )

    return response


# --------------------------------------------------
# 6. LOAD AUTHENTICATED USER
# --------------------------------------------------

@app.before_request
def load_authenticated_user():
    """
    Validate the Supabase access token on each request.
    Refresh expired access tokens when possible.
    """

    g.current_user = None
    g.refreshed_auth_session = None
    g.clear_auth_cookies = False

    access_token = request.cookies.get(ACCESS_COOKIE)
    refresh_token = request.cookies.get(REFRESH_COOKIE)

    if not access_token and not refresh_token:
        session.pop("user_id", None)
        session.pop("username", None)
        return

    try:
        client = get_supabase_client()

        user = None

        # Try the existing access token first.
        if access_token:
            try:
                response = client.auth.get_user(access_token)
                user = response.user
            except Exception:
                app.logger.info(
                    "Access token expired or invalid; attempting refresh."
                )

        # Refresh the session if necessary.
        if user is None and refresh_token:
            try:
                refresh_response = client.auth.refresh_session(
                    refresh_token
                )

                refreshed = refresh_response.session

                if refreshed:
                    g.refreshed_auth_session = refreshed

                    user_response = client.auth.get_user(
                        refreshed.access_token
                    )

                    user = user_response.user

            except Exception:
                app.logger.warning(
                    "Supabase token refresh failed.",
                    exc_info=True
                )

        if user is None:
            g.clear_auth_cookies = True
            session.pop("user_id", None)
            session.pop("username", None)
            return

        metadata = getattr(user, "user_metadata", None) or {}

        username = (
            metadata.get("username")
            or (
                user.email.split("@")[0]
                if user.email
                else "there"
            )
        )

        g.current_user = {
            "id": user.id,
            "email": user.email,
            "username": username,
        }

        # Keep compatibility with the existing base.html template.
        session["user_id"] = user.id
        session["username"] = username

    except Exception:
        app.logger.exception(
            "Failed to validate the Supabase authentication session."
        )

        g.current_user = None
        session.pop("user_id", None)
        session.pop("username", None)


# --------------------------------------------------
# 7. RESPONSE SECURITY
# --------------------------------------------------

@app.after_request
def update_response(response):

    if g.get("refreshed_auth_session"):
        set_auth_cookies(
            response,
            g.refreshed_auth_session
        )

    if g.get("clear_auth_cookies"):
        clear_auth_cookies(response)

    response.headers.setdefault(
        "X-Content-Type-Options",
        "nosniff"
    )

    response.headers.setdefault(
        "X-Frame-Options",
        "DENY"
    )

    response.headers.setdefault(
        "Referrer-Policy",
        "strict-origin-when-cross-origin"
    )

    response.headers.setdefault(
        "Cache-Control",
        "no-store"
    )

    return response


# --------------------------------------------------
# 8. LOGIN REQUIRED DECORATOR
# --------------------------------------------------

def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if not g.current_user:
            flash(
                "Please sign in to access your dashboard.",
                "info"
            )

            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


# --------------------------------------------------
# 9. HOME PAGE
# --------------------------------------------------

@app.route("/")
def home():

    if g.current_user:
        return redirect(url_for("dashboard"))

    return render_template("index.html")


# --------------------------------------------------
# 10. REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if g.current_user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Input validation

        if len(username) < 2 or len(username) > 40:
            flash(
                "Your name must contain between 2 and 40 characters.",
                "error"
            )

            return render_template("register.html")

        if not valid_email(email):
            flash(
                "Please enter a valid email address.",
                "error"
            )

            return render_template("register.html")

        if len(password) < 8:
            flash(
                "Your password must contain at least 8 characters.",
                "error"
            )

            return render_template("register.html")

        if password != confirm_password:
            flash(
                "Your passwords do not match.",
                "error"
            )

            return render_template("register.html")

        try:
            client = get_supabase_client()

            result = client.auth.sign_up({
                "email": email,
                "password": password,
                "options": {
                    "data": {
                        "username": username
                    }
                }
            })

            auth_session = result.session

            if auth_session:

                response = make_response(
                    redirect(url_for("dashboard"))
                )

                set_auth_cookies(
                    response,
                    auth_session
                )

                flash(
                    "Welcome to Aether! Your account has been created.",
                    "success"
                )

                return response

            flash(
                "Your account was created! Check your email to confirm your address, then sign in.",
                "success"
            )

            return redirect(url_for("login"))

        except Exception as error:

            app.logger.exception(
                "SUPABASE SIGNUP FAILED"
            )

            flash(
                auth_error_message(error),
                "error"
            )

    return render_template("register.html")


# --------------------------------------------------
# 11. LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if g.current_user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        if not valid_email(email) or not password:

            flash(
                "Please enter a valid email and password.",
                "error"
            )

            return render_template("login.html")

        try:
            client = get_supabase_client()

            result = client.auth.sign_in_with_password({
                "email": email,
                "password": password
            })

            auth_session = result.session

            if not auth_session:

                flash(
                    "Unable to establish your session. Please try again.",
                    "error"
                )

                return render_template("login.html")

            response = make_response(
                redirect(url_for("dashboard"))
            )

            set_auth_cookies(
                response,
                auth_session
            )

            session.permanent = True

            flash(
                "Welcome back! You've successfully signed in.",
                "success"
            )

            return response

        except Exception as error:

            app.logger.exception(
                "SUPABASE LOGIN FAILED"
            )

            flash(
                auth_error_message(error),
                "error"
            )

    return render_template("login.html")


# --------------------------------------------------
# 12. DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        username=g.current_user["username"],
        email=g.current_user["email"]
    )


# --------------------------------------------------
# 13. LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    try:
        access_token = request.cookies.get(
            ACCESS_COOKIE
        )

        refresh_token = request.cookies.get(
            REFRESH_COOKIE
        )

        if access_token and refresh_token:

            client = get_supabase_client()

            client.auth.set_session(
                access_token,
                refresh_token
            )

            client.auth.sign_out()

    except Exception:
        app.logger.warning(
            "Supabase sign-out failed; clearing local authentication cookies.",
            exc_info=True
        )

    session.clear()

    response = make_response(
        redirect(url_for("home"))
    )

    clear_auth_cookies(response)

    flash(
        "You've successfully signed out.",
        "success"
    )

    return response


# --------------------------------------------------
# 14. HEALTH CHECK
# --------------------------------------------------

@app.route("/health")
def health():

    return {
        "status": "ok",
        "application": "Aether",
        "authentication": "Supabase"
    }, 200


# --------------------------------------------------
# 15. LOCAL DEVELOPMENT
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )
