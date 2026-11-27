'use strict';

const {
  getBaseUrl,
  isHttpsRequest,
  isValidStateParam,
  hashFingerprint,
  generateOAuthNonce,
  createContextCookieValue,
  buildSetCookieHeader,
  getQueryParams,
  parseRequestBody,
  fetchWithTimeout,
  getMissingEnvVars,
} = require('../lib/security');
const { sendHtml, renderResultPage } = require('../lib/html');

const DISCORD_AUTHORIZE_URL = 'https://discord.com/oauth2/authorize';
const TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

module.exports = async function handler(req, res) {
  const turnstileSecret = (process.env.TURNSTILE_SECRET_KEY || '').trim();
  const turnstileEnabled = Boolean(turnstileSecret);

  if (req.method !== 'POST' && !(req.method === 'GET' && !turnstileEnabled)) {
    res.setHeader('Allow', turnstileEnabled ? 'POST' : 'GET, POST');
    return sendHtml(
      res,
      405,
      renderResultPage({
        status: 'error',
        title: 'Method Not Allowed',
        message: 'Please start verification from the Olympus verification page.',
      })
    );
  }

  const missing = getMissingEnvVars([
    'DISCORD_CLIENT_ID',
    'VERIFY_BASE_URL',
    'VERIFY_WEBHOOK_SECRET',
  ]);
  if (missing.length > 0) {
    console.error('[verify/start] Missing required env vars:', missing.join(', '));
    return sendHtml(
      res,
      500,
      renderResultPage({
        status: 'error',
        title: 'Service Not Configured',
        message: 'The verification service is temporarily unavailable. Please contact Olympus staff.',
      })
    );
  }

  let state = '';
  let turnstileToken = '';
  let rawFp = '';

  if (req.method === 'POST') {
    let body;
    try {
      body = await parseRequestBody(req);
    } catch {
      return sendHtml(
        res,
        400,
        renderResultPage({
          status: 'error',
          title: 'Invalid Request',
          message: 'Unable to process verification form data. Please try again.',
        })
      );
    }
    state = typeof body.state === 'string' ? body.state : '';
    rawFp = typeof body.fp === 'string' ? body.fp : '';
    turnstileToken =
      typeof body['cf-turnstile-response'] === 'string'
        ? body['cf-turnstile-response'].trim()
        : '';
  } else {
    const query = getQueryParams(req);
    const rawState = Array.isArray(query.state) ? query.state[0] : query.state;
    state = typeof rawState === 'string' ? rawState : '';
  }

  if (!isValidStateParam(state)) {
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: 'Missing Verification Session',
        message:
          'Your verification session token is missing or invalid. Please click the Verify button in Discord to get a new link.',
      })
    );
  }

  // Verify Cloudflare Turnstile CAPTCHA if configured (without sending raw IP to Cloudflare)
  if (turnstileEnabled) {
    const retryHref = `/?state=${encodeURIComponent(state)}`;
    if (!turnstileToken) {
      return sendHtml(
        res,
        400,
        renderResultPage({
          status: 'error',
          title: 'CAPTCHA Required',
          message: 'Please complete the human verification challenge before continuing.',
          retryHref,
        })
      );
    }

    try {
      const form = new URLSearchParams({
        secret: turnstileSecret,
        response: turnstileToken,
      });
      const verifyRes = await fetchWithTimeout(
        TURNSTILE_VERIFY_URL,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
        },
        10_000
      );
      const verifyData = await verifyRes.json().catch(() => null);
      if (!verifyRes.ok || !verifyData || verifyData.success !== true) {
        return sendHtml(
          res,
          400,
          renderResultPage({
            status: 'error',
            title: 'CAPTCHA Check Failed',
            message: 'The security check did not pass or expired. Please try again.',
            retryHref,
          })
        );
      }
    } catch {
      console.error('[verify/start] Turnstile siteverify request failed');
      return sendHtml(
        res,
        502,
        renderResultPage({
          status: 'error',
          title: 'CAPTCHA Service Unavailable',
          message: 'Could not reach the CAPTCHA verification service. Please try again.',
          retryHref,
        })
      );
    }
  }

  const baseUrl = getBaseUrl();
  const redirectUri = `${baseUrl}/api/callback`;
  const oauthNonce = generateOAuthNonce();
  const webhookSecret = process.env.VERIFY_WEBHOOK_SECRET.trim();
  const ipPepper = (process.env.VERIFY_IP_PEPPER || '').trim();
  const fpHash = hashFingerprint(rawFp, ipPepper || webhookSecret);

  // Bind the OlyBot state token, OAuth CSRF nonce, and hashed device fingerprint inside an HMAC-signed HttpOnly cookie
  const cookieValue = createContextCookieValue(state, oauthNonce, webhookSecret, fpHash);
  res.setHeader('Set-Cookie', buildSetCookieHeader(cookieValue, isHttpsRequest(req)));
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Referrer-Policy', 'no-referrer');

  // Strictly request ONLY the Discord `identify` scope
  const authorizeUrl = new URL(DISCORD_AUTHORIZE_URL);
  authorizeUrl.searchParams.set('client_id', process.env.DISCORD_CLIENT_ID.trim());
  authorizeUrl.searchParams.set('redirect_uri', redirectUri);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('scope', 'identify');
  authorizeUrl.searchParams.set('state', oauthNonce);

  res.statusCode = 302;
  res.setHeader('Location', authorizeUrl.toString());
  res.end();
};
