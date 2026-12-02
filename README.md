# Aether — Flask Authentication Starter

A polished, responsive authentication starter built with Flask, Jinja templates, SQLite, and Werkzeug password hashing.

## Features

- User registration with input validation and duplicate-email handling
- Secure password hashing (Werkzeug; no plain-text passwords)
- Login and server-side session checks
- Protected dashboard and POST-only logout
- CSRF protection on forms with Flask-WTF
- Responsive dark UI, flash messages, and password visibility toggle
- SQLite database created automatically on startup

## Requirements

- Python 3.10+

## Run locally

```bash
# Create and activate a virtual environment
python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Set a secret key (recommended)
# macOS / Linux:
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
# Windows PowerShell:
# $env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"

# Start the app
python app.py
```

Open http://127.0.0.1:5000.

## Routes

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/` | Landing page |
| GET, POST | `/register` | Create an account |
| GET, POST | `/login` | Sign in |
| GET | `/dashboard` | Protected user dashboard |
| POST | `/logout` | End the current session |

## Project structure

```text
.
├── app.py
├── requirements.txt
├── database.db          # created locally; ignored by Git
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   └── dashboard.html
└── static/
    ├── main.js
    └── style.css
```

## Security notes

- Passwords are stored as salted hashes using Werkzeug.
- SQL statements use parameter placeholders.
- Flask-WTF protects POST forms against CSRF.
- Session cookies are HTTP-only and use `SameSite=Lax`.
- Set a long, random `SECRET_KEY` in the environment before deployment. Never commit secrets or your local database.
- This is a learning project, not a fully hardened production identity service. Add HTTPS, rate limiting, password reset, email verification, and deployment-specific configuration before exposing it publicly.
