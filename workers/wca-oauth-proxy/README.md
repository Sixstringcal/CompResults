# CompResults WCA OAuth Cloudflare Worker

Lightweight zero-dependency Cloudflare Worker that enables **OAuth 2.0 Authorization Code + Refresh Tokens** for the static GitHub Pages CompResults app while keeping `WCA_CLIENT_SECRET` strictly server-side.

## Endpoints

- `GET /health` — Health check (`{ ok: true, configured: true }`)
- `POST /oauth/exchange` — Exchanges `{ code, redirect_uri, env? }` for `{ access_token, refresh_token, expires_in }`
- `POST /oauth/refresh` — Exchanges `{ refresh_token, env? }` for a fresh `{ access_token, refresh_token, expires_in }`

## Quick Deploy (Free Cloudflare Workers Tier)

```bash
cd workers/wca-oauth-proxy

# 1. Authenticate with Cloudflare
npx wrangler login

# 2. Store your WCA OAuth Application ID & Secret safely in Cloudflare
npx wrangler secret put WCA_CLIENT_ID
npx wrangler secret put WCA_CLIENT_SECRET

# 3. Deploy!
npx wrangler deploy
```

Wrangler will output your Worker URL, e.g.:
`https://compresults-wca-oauth.<your-subdomain>.workers.dev`

## Connect CompResults

1. **GitHub Pages (Production)**: In your GitHub repo **Settings → Secrets and variables → Actions → Variables**, add:
   - `VITE_WCA_OAUTH_PROXY_URL` = `https://compresults-wca-oauth.<your-subdomain>.workers.dev`
2. **Local Development**: Add the same line to your local `.env`:
   ```env
   VITE_WCA_OAUTH_PROXY_URL=https://compresults-wca-oauth.<your-subdomain>.workers.dev
   ```
3. **WCA OAuth Application**: Make sure your redirect URI (`https://results.calvinnielson.com/` and `http://localhost:3000/` for local dev) is listed in your WCA OAuth Application settings — no extra callback path needed!

Once `VITE_WCA_OAUTH_PROXY_URL` is configured, CompResults automatically switches from Implicit Grant (`response_type=token`) to Authorization Code Grant (`response_type=code`) and silently refreshes access tokens in the background so you stay signed in across sessions.
