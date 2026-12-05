# X OAuth 2.0 Login (Vercel)

A minimal zero-dependency web app demonstrating the X API OAuth 2.0 Authorization Code Flow with PKCE. Once signed in, it displays your X display name, `@username`, avatar, and a logout button.

## How It Works

1. `GET /api/auth/login` generates a PKCE `code_verifier`, `S256` `code_challenge`, and CSRF `state`, saves them in a short-lived signed `HttpOnly` cookie, and redirects to `https://x.com/i/oauth2/authorize`.
2. `GET /api/auth/callback` validates `state`, exchanges the authorization `code` at `https://api.x.com/2/oauth2/token`, fetches your profile from `https://api.x.com/2/users/me?user.fields=profile_image_url`, and stores your profile in a signed `HttpOnly` session cookie.
3. `GET /api/me` returns the current authenticated user from the session cookie.
4. `POST /api/auth/logout` clears the session cookie.

## Setup in X Developer Portal

1. Open your app in the [X Developer Portal](https://developer.x.com/).
2. Enable **OAuth 2.0** under **User authentication settings** (App type: **Web App, Automated App or Bot** for confidential client, or **Native App** for public client).
3. Add your Callback URI(s):
   - Production: `https://<your-vercel-domain>/api/auth/callback`
   - Local dev: `http://localhost:3000/api/auth/callback`
4. Copy your **OAuth 2.0 Client ID** and (for Web Apps) **Client Secret**.

## Deploy to Vercel

1. Import this repository in Vercel (no build command or framework preset needed; Vercel automatically serves `public/` and deploys `api/`).
2. Set the following Environment Variables in your Vercel project:
   - `X_CLIENT_ID` — your X OAuth 2.0 Client ID
   - `X_CLIENT_SECRET` — your X OAuth 2.0 Client Secret (omit only if using a Public client)
   - `SESSION_SECRET` — a random secret for signing cookies (e.g. `openssl rand -hex 32`)
   - `X_REDIRECT_URI` *(optional)* — override callback URL if needed (defaults to `https://<host>/api/auth/callback`)
3. Deploy and visit your Vercel URL.

## Run Locally

```bash
cp .env.example .env.local
# Fill in X_CLIENT_ID, X_CLIENT_SECRET, and SESSION_SECRET in .env.local
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).
