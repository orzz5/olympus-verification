# Olympus Open-Source Verification Web App

A lightweight, zero-dependency, 100% open-source Vercel verification frontend for **Olympus Support Bot**. Built for full transparency and easy security auditing.

## Privacy Guarantee

Every file in this repository is short, plain Node.js (`>=18`) with **zero third-party runtime dependencies** (`dependencies: {}`).

1. **Discord `identify` Scope Only**
   - `/api/start` hardcodes `scope=identify`.
   - It can ONLY read your Discord user ID and username.
   - It NEVER requests `email`, `guilds`, or `guilds.join` (cannot add you to servers or read your server list).
2. **Zero Raw IP Storage or Forwarding**
   - In `/api/callback`, the client IP from `x-forwarded-for` / `x-real-ip` is hashed strictly in RAM using one-way `HMAC-SHA256(VERIFY_IP_PEPPER, normalizedIp)` and immediately discarded.
   - The raw IP is **never** logged, **never** stored in cookies or databases, **never** rendered in HTML, and **never** sent to OlyBot.
   - Only the irreversible hex `ipHash` is sent to OlyBot for alt/ban-evasion matching.
3. **Cryptographically Signed & Replay-Protected**
   - `/api/start` binds OlyBot's signed one-time `state` token and a random OAuth CSRF nonce inside an HMAC-SHA256 signed `HttpOnly; SameSite=Lax; Secure` cookie (`oly_verify_ctx`), verified via `crypto.timingSafeEqual` and cleared immediately on `/api/callback`.
   - Webhook POSTs to OlyBot are signed with `X-Oly-Signature: sha256=<HMAC-SHA256(VERIFY_WEBHOOK_SECRET, rawBody)>` and `X-Oly-Timestamp: <unix_ms>`.
4. **No Third-Party Trackers or Fonts**
   - Pure inline CSS with system fonts and strict `Content-Security-Policy` headers.
   - Cloudflare Turnstile loads ONLY when `TURNSTILE_SITE_KEY` is configured.

---

## Project Structure

```text
vercel-verify/
├── api/
│   ├── index.js        # GET /            -> Olympus verification page + optional Turnstile
│   ├── start.js        # POST /api/start  -> Validates state & Turnstile, redirects to Discord OAuth2 (identify)
│   └── callback.js     # GET /api/callback -> Exchanges code, hashes IP in RAM, sends signed webhook to OlyBot
├── lib/
│   ├── security.js     # HMAC signing, timingSafeEqual, in-RAM IP hashing, signed cookie & body helpers
│   └── html.js         # Strict HTML escaping (zero XSS) & dark Olympus templates
├── .env.example        # Environment variable reference
├── package.json        # Zero runtime dependencies (Node >= 18)
├── vercel.json         # Rewrite / -> /api/index + security headers
└── README.md
```

---

## Setup Guide

### Step 1: Discord Developer Portal

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) and open your Olympus application (or create one dedicated to verification).
2. Open **OAuth2** in the left sidebar.
3. Copy your **Client ID** (`DISCORD_CLIENT_ID`) and **Client Secret** (`DISCORD_CLIENT_SECRET`).
4. Under **Redirects**, add your Vercel callback URL:
   ```text
   https://your-project.vercel.app/api/callback
   ```
5. Click **Save Changes**.

### Step 2: Generate Secrets

Generate two distinct 256-bit random hex secrets (Node.js):

```bash
# 1. Shared webhook secret (put the SAME value in both Vercel and OlyBot config.json)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# 2. Vercel-only IP pepper (put ONLY in Vercel, keep secret)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

### Step 3: Deploy to Vercel

1. Push the `vercel-verify` folder to a public GitHub repository (so members can freely audit the live code), or import your repo in [Vercel](https://vercel.com/new) and set **Root Directory** to `vercel-verify`.
2. In **Vercel Project Settings -> Environment Variables**, add:

| Variable | Required | Description |
| --- | --- | --- |
| `DISCORD_CLIENT_ID` | Yes | Discord Application Client ID |
| `DISCORD_CLIENT_SECRET` | Yes | Discord Application Client Secret |
| `VERIFY_BASE_URL` | Yes | Your Vercel URL without trailing slash (e.g. `https://olympus-verify.vercel.app`) |
| `BOT_WEBHOOK_URL` | Yes | OlyBot internal webhook URL (e.g. `http://93.115.101.178:11063/internal/verify-complete`) |
| `VERIFY_WEBHOOK_SECRET` | Yes | Shared 64-char hex HMAC secret matching OlyBot's `VERIFY_WEBHOOK_SECRET` |
| `VERIFY_IP_PEPPER` | Yes | Secret 64-char hex key for one-way HMAC-SHA256 IP hashing in RAM |
| `TURNSTILE_SITE_KEY` | Optional | Cloudflare Turnstile site key (leave empty to disable CAPTCHA) |
| `TURNSTILE_SECRET_KEY` | Optional | Cloudflare Turnstile secret key (set together with `TURNSTILE_SITE_KEY`) |

3. Deploy (or redeploy after setting environment variables).
4. Make sure `VERIFY_BASE_URL` and `VERIFY_WEBHOOK_SECRET` in OlyBot's `config.json` match your Vercel settings, and that OlyBot's verification webhook port (`VERIFY_PORT`, e.g. `11063`) is reachable from Vercel.

### Optional: Enabling Cloudflare Turnstile

1. In the [Cloudflare Dashboard](https://dash.cloudflare.com/), open **Turnstile** -> **Add Widget**.
2. Add your Vercel hostname (e.g. `olympus-verify.vercel.app`) and choose **Managed** or **Non-Interactive**.
3. Copy the **Site Key** into `TURNSTILE_SITE_KEY` and **Secret Key** into `TURNSTILE_SECRET_KEY` in Vercel, then redeploy.

---

## Webhook Contract (Vercel -> OlyBot)

- **Method & URL:** `POST ${BOT_WEBHOOK_URL}` (default path `/internal/verify-complete`)
- **Headers:**
  - `Content-Type: application/json`
  - `X-Oly-Signature: sha256=<hex HMAC-SHA256(VERIFY_WEBHOOK_SECRET, rawBody)>`
  - `X-Oly-Timestamp: <unix_ms>`
- **Body:**
  ```json
  {
    "userId": "123456789012345678",
    "username": "exampleuser",
    "state": "<signed_one_time_token_from_olybot>",
    "ipHash": "<64_char_hex_hmac_sha256>",
    "timestamp": 1735689600000
  }
  ```
- **Expected Response:**
  ```json
  {
    "status": "verified",
    "message": "You are now verified in Olympus!"
  }
  ```
  Supported `status` values: `"verified"`, `"pending"`, `"blocked"`, `"error"`.
