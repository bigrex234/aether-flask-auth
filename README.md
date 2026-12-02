# Aether — Flask + Supabase Authentication

A polished Flask authentication starter using **Supabase Auth** for account registration, email confirmation, password hashing, sign-in and token management. The app is structured for deployment on Vercel.

## Features

- Responsive Aether landing, registration, login and dashboard pages
- Supabase Auth handles user accounts and secure password hashing
- Username stored as Supabase user metadata
- Email confirmation supported (controlled by your Supabase Auth settings)
- Server-validated access tokens and refresh-token rotation
- HttpOnly, SameSite cookies for auth tokens
- CSRF protection on forms
- Protected dashboard and POST-only logout
- Vercel-compatible static assets in `public/static/`

## 1. Create a Supabase project

1. Create a project at https://supabase.com/dashboard.
2. Open **Project Settings → API** (or the project's Connect panel).
3. Copy the **Project URL** and **Publishable key**. The legacy `anon` key is also accepted by this app.
4. In **Authentication → URL Configuration**, set your Site URL to your deployed Vercel URL after deployment. Add your local and production URLs to the allowed redirect URLs if you later add email-link callbacks.
5. Decide whether to require email confirmation in **Authentication → Providers → Email**. With confirmation enabled, users are asked to confirm before signing in.

No SQL table is required: Supabase Auth stores the user identity in `auth.users`, and the username is stored in user metadata. Do not use a Supabase `service_role` / secret key in this app.

## 2. Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and set `SECRET_KEY`, `SUPABASE_URL`, and `SUPABASE_PUBLISHABLE_KEY`. Generate a secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Then run:

```bash
python app.py
```

Open http://127.0.0.1:5000. `COOKIE_SECURE=false` is for local HTTP only.

## 3. Deploy to Vercel

1. Push this project to GitHub.
2. In Vercel, import the repository. Vercel detects the Flask app from the root `app.py`.
3. Add these Environment Variables for **Production** (and Preview if needed):
   - `SECRET_KEY` — a long random value generated with the command above
   - `SUPABASE_URL` — your Supabase project URL
   - `SUPABASE_PUBLISHABLE_KEY` — your Supabase publishable key (or `SUPABASE_ANON_KEY` for the legacy anon key)
   - `COOKIE_SECURE` — `true`
4. Deploy. No custom build or start command is needed for Vercel's Flask integration.
5. In Supabase Auth URL Configuration, set the Site URL to your Vercel production URL.

Static assets are in `public/static/`; Vercel serves them from `/static/...`. Flask's built-in static handler is disabled.

## Security notes

- Never commit `.env`, access tokens, passwords, or Supabase secret/service-role keys.
- The publishable key is designed to be used in client-facing applications; it is not an admin key.
- Supabase Auth, not this Flask app, hashes and verifies account passwords.
- Auth tokens are stored in HttpOnly cookies. Flask's signed session cookie is not used to store bearer tokens.
- For a larger production application, consider a dedicated server-side session store, rate limiting, monitoring and a custom domain.

## Tech stack

Python · Flask · Supabase Auth · Flask-WTF · Jinja2 · HTML · CSS · JavaScript · Vercel
