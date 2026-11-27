'use strict';

const {
  COOKIE_NAME,
  getBaseUrl,
  isHttpsRequest,
  timingSafeEqualStrings,
  extractClientIp,
  hashClientIp,
  checkVpnProxyCheck,
  signWebhookBody,
  verifyContextCookieValue,
  parseCookies,
  buildClearCookieHeader,
  getQueryParams,
  fetchWithTimeout,
  getMissingEnvVars,
} = require('../lib/security');
const { sendHtml, renderResultPage } = require('../lib/html');

const DISCORD_TOKEN_URL = 'https://discord.com/api/v10/oauth2/token';
const DISCORD_ME_URL = 'https://discord.com/api/v10/users/@me';
const SNOWFLAKE_RE = /^\d{15,22}$/;
const ALLOWED_STATUSES = new Set(['verified', 'pending', 'blocked', 'error']);

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return sendHtml(
      res,
      405,
      renderResultPage({
        status: 'error',
        title: 'Method Not Allowed',
        message: 'Invalid verification callback method.',
      })
    );
  }

  const secureCookie = isHttpsRequest(req);
  // Always clear the one-time OAuth context cookie on callback
  res.setHeader('Set-Cookie', buildClearCookieHeader(secureCookie));

  const missing = getMissingEnvVars([
    'DISCORD_CLIENT_ID',
    'DISCORD_CLIENT_SECRET',
    'VERIFY_BASE_URL',
    'BOT_WEBHOOK_URL',
    'VERIFY_WEBHOOK_SECRET',
    'VERIFY_IP_PEPPER',
  ]);
  if (missing.length > 0) {
    console.error('[verify/callback] Missing required env vars:', missing.join(', '));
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

  const query = getQueryParams(req);
  const oauthError = Array.isArray(query.error) ? query.error[0] : query.error;
  if (oauthError) {
    const cancelled = oauthError === 'access_denied';
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: cancelled ? 'Authorization Cancelled' : 'Discord Authorization Failed',
        message: cancelled
          ? 'You cancelled Discord authorization. Return to Olympus and click Verify if you want to try again.'
          : 'Discord could not complete authorization. Please return to Olympus and click Verify again.',
      })
    );
  }

  const code = Array.isArray(query.code) ? query.code[0] : query.code;
  const returnedNonce = Array.isArray(query.state) ? query.state[0] : query.state;

  if (
    typeof code !== 'string' ||
    !code.trim() ||
    typeof returnedNonce !== 'string' ||
    !returnedNonce.trim()
  ) {
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: 'Invalid Callback',
        message:
          'Missing authorization parameters. Please click the Verify button in Discord to start a fresh session.',
      })
    );
  }

  const webhookSecret = process.env.VERIFY_WEBHOOK_SECRET.trim();
  const cookies = parseCookies(req.headers && req.headers.cookie);
  const ctx = verifyContextCookieValue(cookies.get(COOKIE_NAME), webhookSecret);

  if (!ctx || !timingSafeEqualStrings(ctx.nonce, returnedNonce)) {
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: 'Session Expired or Invalid',
        message:
          'Your verification session expired or cookies were blocked. Please return to Discord and click the Verify button again.',
      })
    );
  }

  const baseUrl = getBaseUrl();
  const redirectUri = `${baseUrl}/api/callback`;

  // 1. Exchange OAuth2 code for access token (identify scope only)
  let tokenData;
  try {
    const tokenParams = new URLSearchParams({
      client_id: process.env.DISCORD_CLIENT_ID.trim(),
      client_secret: process.env.DISCORD_CLIENT_SECRET.trim(),
      grant_type: 'authorization_code',
      code: code.trim(),
      redirect_uri: redirectUri,
    });

    const tokenRes = await fetchWithTimeout(
      DISCORD_TOKEN_URL,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: tokenParams.toString(),
      },
      10_000
    );

    tokenData = await tokenRes.json().catch(() => null);
    if (!tokenRes.ok || !tokenData || typeof tokenData.access_token !== 'string') {
      console.error('[verify/callback] Discord token exchange failed with status:', tokenRes.status);
      return sendHtml(
        res,
        502,
        renderResultPage({
          status: 'error',
          title: 'Discord Verification Failed',
          message:
            'Could not verify your Discord authorization code (it may have expired). Please return to Discord and click Verify again.',
        })
      );
    }
  } catch {
    console.error('[verify/callback] Discord token request error');
    return sendHtml(
      res,
      502,
      renderResultPage({
        status: 'error',
        title: 'Discord Unreachable',
        message: 'Could not communicate with Discord right now. Please try again in a moment.',
      })
    );
  }

  // 2. Fetch Discord user identity (/users/@me -> id, username)
  let discordUser;
  try {
    const meRes = await fetchWithTimeout(
      DISCORD_ME_URL,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      },
      10_000
    );

    discordUser = await meRes.json().catch(() => null);
    if (
      !meRes.ok ||
      !discordUser ||
      typeof discordUser.id !== 'string' ||
      !SNOWFLAKE_RE.test(discordUser.id)
    ) {
      console.error('[verify/callback] Discord /users/@me failed with status:', meRes.status);
      return sendHtml(
        res,
        502,
        renderResultPage({
          status: 'error',
          title: 'Could Not Read Discord Profile',
          message: 'Discord did not return a valid account identity. Please try again.',
        })
      );
    }
  } catch {
    console.error('[verify/callback] Discord /users/@me request error');
    return sendHtml(
      res,
      502,
      renderResultPage({
        status: 'error',
        title: 'Discord Unreachable',
        message: 'Could not read your Discord profile right now. Please try again in a moment.',
      })
    );
  }

  // 3. Hash client IP strictly in RAM with HMAC-SHA256 & run fail-open VPN check (2.5s timeout); raw IP is NEVER logged, stored, or sent to OlyBot
  const ipPepper = process.env.VERIFY_IP_PEPPER.trim();
  const rawIpInRam = extractClientIp(req);
  const ipHash = hashClientIp(req, ipPepper);
  if (!ipHash) {
    console.error('[verify/callback] Unable to derive client IP hash');
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: 'Network Check Unavailable',
        message: 'Could not complete the security check for this request. Please try again.',
      })
    );
  }
  const vpnCheck = await checkVpnProxyCheck(rawIpInRam);

  // 4. Build signed webhook payload and POST to OlyBot with 10s timeout
  const timestamp = Date.now();
  const username =
    typeof discordUser.username === 'string' && discordUser.username.trim()
      ? discordUser.username.trim()
      : 'unknown';

  const payload = {
    userId: discordUser.id,
    username,
    state: ctx.state,
    ipHash,
    fpHash: ctx.fpHash || null,
    isVpn: Boolean(vpnCheck.isVpn),
    vpnType: vpnCheck.vpnType || null,
    timestamp,
  };
  const rawBody = JSON.stringify(payload);
  const signature = signWebhookBody(rawBody, webhookSecret);

  const botWebhookUrl = process.env.BOT_WEBHOOK_URL.trim();

  let botResponse;
  let botHttpOk = false;
  try {
    const webhookRes = await fetchWithTimeout(
      botWebhookUrl,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Oly-Signature': signature,
          'X-Oly-Timestamp': String(timestamp),
          'User-Agent': 'Olympus-Verify/1.0',
        },
        body: rawBody,
      },
      10_000
    );

    botHttpOk = webhookRes.ok;
    botResponse = await webhookRes.json().catch(() => null);
  } catch {
    console.error('[verify/callback] OlyBot webhook request failed or timed out');
    return sendHtml(
      res,
      502,
      renderResultPage({
        status: 'error',
        title: 'Bot Temporarily Unreachable',
        message:
          'Could not reach Olympus Support Bot to finalize your verification. Please try again in a moment or contact staff.',
        username,
      })
    );
  }

  let finalStatus = 'error';
  if (botResponse && typeof botResponse.status === 'string' && ALLOWED_STATUSES.has(botResponse.status)) {
    // Only treat 'verified' as verified when the bot also returned HTTP 2xx
    finalStatus = botResponse.status === 'verified' && !botHttpOk ? 'error' : botResponse.status;
  }

  const finalMessage =
    botResponse && typeof botResponse.message === 'string' && botResponse.message.trim()
      ? botResponse.message.trim()
      : undefined;

  const httpStatus = finalStatus === 'verified' || finalStatus === 'pending' ? 200 : 400;

  return sendHtml(
    res,
    httpStatus,
    renderResultPage({
      status: finalStatus,
      message: finalMessage,
      username,
    })
  );
};
