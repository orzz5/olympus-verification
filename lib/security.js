'use strict';

const crypto = require('crypto');

const COOKIE_NAME = 'oly_verify_ctx';
const COOKIE_MAX_AGE_SECONDS = 600; // 10 minutes
const MAX_STATE_LENGTH = 2048;
const MAX_BODY_BYTES = 16 * 1024; // 16 KB

/**
 * Return configured VERIFY_BASE_URL without trailing slashes.
 */
function getBaseUrl() {
  const raw = (process.env.VERIFY_BASE_URL || '').trim();
  return raw.replace(/\/+$/, '');
}

/**
 * Determine whether cookies should carry the Secure attribute.
 */
function isHttpsRequest(req) {
  const baseUrl = getBaseUrl();
  if (baseUrl.startsWith('https://')) {
    return true;
  }
  const proto = req && req.headers ? req.headers['x-forwarded-proto'] : '';
  if (typeof proto === 'string') {
    return proto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return false;
}

/**
 * Validate state token shape (non-empty, bounded length, no control chars).
 */
function isValidStateParam(state) {
  return (
    typeof state === 'string' &&
    state.length > 0 &&
    state.length <= MAX_STATE_LENGTH &&
    !/[\r\n\0]/.test(state)
  );
}

/**
 * Constant-time UTF-8 string comparison using crypto.timingSafeEqual.
 */
function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Extract normalized client IP strictly in RAM.
 * NEVER log, store, return, or forward this raw IP to OlyBot.
 */
function extractClientIp(req) {
  if (!req) return null;
  const headers = req.headers || {};
  let rawIp = '';

  const vercelFwd = headers['x-vercel-forwarded-for'];
  const xRealIp = headers['x-real-ip'];
  const xff = headers['x-forwarded-for'];
  if (typeof vercelFwd === 'string' && vercelFwd.trim()) {
    rawIp = vercelFwd.split(',')[0].trim();
  } else if (typeof xRealIp === 'string' && xRealIp.trim()) {
    rawIp = xRealIp.trim();
  } else if (typeof xff === 'string' && xff.trim()) {
    rawIp = xff.split(',')[0].trim();
  } else if (Array.isArray(xff) && xff.length > 0 && typeof xff[0] === 'string') {
    rawIp = xff[0].split(',')[0].trim();
  } else if (req.socket && typeof req.socket.remoteAddress === 'string') {
    rawIp = req.socket.remoteAddress.trim();
  }

  if (!rawIp) return null;

  let normalized = rawIp.toLowerCase();
  if (normalized.startsWith('::ffff:')) {
    normalized = normalized.slice(7);
  }
  return normalized || null;
}

/**
 * One-way HMAC-SHA256 hash of the client IP computed strictly in memory.
 * The raw IP is never returned, logged, stored, or forwarded.
 */
function hashClientIp(req, pepper) {
  if (!req || !pepper) {
    return null;
  }
  const normalized = extractClientIp(req);
  if (!normalized) {
    return null;
  }

  return crypto
    .createHmac('sha256', pepper)
    .update(normalized, 'utf8')
    .digest('hex');
}

/**
 * One-way HMAC-SHA256 hash of the browser fingerprint (Canvas + WebGL + device signals).
 */
function hashFingerprint(rawFp, pepper) {
  if (typeof rawFp !== 'string' || !pepper) return null;
  const clean = rawFp.trim();
  if (clean.length < 8 || clean.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(clean)) {
    return null;
  }
  return crypto
    .createHmac('sha256', pepper)
    .update(`fp:${clean}`, 'utf8')
    .digest('hex');
}

/**
 * Check whether an IP belongs to a VPN / Proxy / Datacenter via proxycheck.io (HTTPS).
 * Strictly fail-open with a 2.5s timeout so outages never block legitimate users.
 */
async function checkVpnProxyCheck(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') {
    return { isVpn: false, vpnType: null };
  }
  // Skip local/private IPs
  if (
    rawIp === '127.0.0.1' ||
    rawIp === '::1' ||
    rawIp.startsWith('10.') ||
    rawIp.startsWith('192.168.') ||
    rawIp.startsWith('172.16.')
  ) {
    return { isVpn: false, vpnType: null };
  }

  try {
    const apiKey = (process.env.PROXYCHECK_API_KEY || '').trim();
    const params = new URLSearchParams({ vpn: '1', asn: '1' });
    if (apiKey) params.set('key', apiKey);
    const url = `https://proxycheck.io/v2/${encodeURIComponent(rawIp)}?${params.toString()}`;

    const res = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json', 'User-Agent': 'Olympus-Verify/1.0' },
      signal: AbortSignal.timeout(2500),
    });
    if (!res.ok) return { isVpn: false, vpnType: null };

    const data = await res.json().catch(() => null);
    if (!data || data.status !== 'ok') return { isVpn: false, vpnType: null };

    const info = data[rawIp];
    if (!info || typeof info !== 'object') return { isVpn: false, vpnType: null };

    const proxyFlag = String(info.proxy || '').toLowerCase() === 'yes';
    const typeStr = typeof info.type === 'string' ? info.type.trim() : '';
    const isVpnType = /(vpn|proxy|hosting|tor|compromised)/i.test(typeStr);

    if (proxyFlag || isVpnType) {
      return { isVpn: true, vpnType: typeStr || 'VPN/Proxy' };
    }
    return { isVpn: false, vpnType: null };
  } catch {
    // Fail-open on timeout or network error
    return { isVpn: false, vpnType: null };
  }
}

/**
 * Sign raw JSON body for the OlyBot internal webhook.
 * Matches OlyBot contract: X-Oly-Signature: sha256=<hex>
 */
function signWebhookBody(rawBody, secret) {
  const hex = crypto
    .createHmac('sha256', secret)
    .update(rawBody, 'utf8')
    .digest('hex');
  return `sha256=${hex}`;
}

/**
 * Generate a random OAuth2 CSRF nonce.
 */
function generateOAuthNonce() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Create an HMAC-signed cookie payload binding the OlyBot state token and OAuth nonce.
 */
function createContextCookieValue(state, nonce, secret, fpHash = null) {
  const payload = JSON.stringify({
    state,
    nonce,
    fpHash: fpHash || null,
    iat: Date.now(),
  });
  const payloadB64 = Buffer.from(payload, 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`oly-verify-ctx-v1:${payloadB64}`, 'utf8')
    .digest('hex');
  return `${payloadB64}.${sig}`;
}

/**
 * Verify and decode the HMAC-signed context cookie using constant-time comparison.
 */
function verifyContextCookieValue(cookieValue, secret) {
  if (typeof cookieValue !== 'string' || !secret) {
    return null;
  }
  const parts = cookieValue.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return null;
  }

  const [payloadB64, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`oly-verify-ctx-v1:${payloadB64}`, 'utf8')
    .digest('hex');

  if (!timingSafeEqualStrings(providedSig, expectedSig)) {
    return null;
  }

  let parsed;
  try {
    const json = Buffer.from(payloadB64, 'base64url').toString('utf8');
    parsed = JSON.parse(json);
  } catch {
    return null;
  }

  if (
    !parsed ||
    !isValidStateParam(parsed.state) ||
    typeof parsed.nonce !== 'string' ||
    parsed.nonce.length < 16 ||
    typeof parsed.iat !== 'number' ||
    !Number.isFinite(parsed.iat)
  ) {
    return null;
  }

  const ageMs = Date.now() - parsed.iat;
  if (ageMs < -60_000 || ageMs > COOKIE_MAX_AGE_SECONDS * 1000) {
    return null;
  }

  return {
    state: parsed.state,
    nonce: parsed.nonce,
    fpHash: typeof parsed.fpHash === 'string' && /^[a-f0-9]{64}$/.test(parsed.fpHash) ? parsed.fpHash : null,
    iat: parsed.iat,
  };
}

/**
 * Parse Cookie header into a Map (immune to prototype pollution).
 */
function parseCookies(cookieHeader) {
  const map = new Map();
  if (typeof cookieHeader !== 'string' || !cookieHeader) {
    return map;
  }
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) continue;
    const name = pair.slice(0, eqIndex).trim();
    const rawVal = pair.slice(eqIndex + 1).trim();
    if (!name) continue;
    try {
      map.set(name, decodeURIComponent(rawVal));
    } catch {
      map.set(name, rawVal);
    }
  }
  return map;
}

/**
 * Build Set-Cookie header for the signed OAuth context cookie.
 */
function buildSetCookieHeader(value, isSecure) {
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(value)}`,
    'HttpOnly',
    'Path=/api/callback',
    'SameSite=Lax',
    `Max-Age=${COOKIE_MAX_AGE_SECONDS}`,
  ];
  if (isSecure) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

/**
 * Build Set-Cookie header that immediately clears the OAuth context cookie.
 */
function buildClearCookieHeader(isSecure) {
  const attrs = [
    `${COOKIE_NAME}=`,
    'HttpOnly',
    'Path=/api/callback',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (isSecure) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

/**
 * Read query parameters safely regardless of whether req.query was pre-populated by Vercel.
 */
function getQueryParams(req) {
  if (req && req.query && typeof req.query === 'object') {
    return req.query;
  }
  const urlStr = (req && req.url) || '/';
  const parsed = new URL(urlStr, 'http://localhost');
  const out = Object.create(null);
  for (const [k, v] of parsed.searchParams.entries()) {
    if (!(k in out)) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Parse request body (URL-encoded form or JSON), supporting both Vercel's pre-parsed req.body
 * and raw Node IncomingMessage streams.
 */
async function parseRequestBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }

  let raw = '';
  if (typeof req.body === 'string') {
    raw = req.body;
  } else if (Buffer.isBuffer(req.body)) {
    raw = req.body.toString('utf8');
  } else if (req && typeof req.on === 'function' && !req.readableEnded) {
    raw = await new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          reject(new Error('Request body too large'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  if (!raw) {
    return Object.create(null);
  }

  const contentType = String((req.headers && req.headers['content-type']) || '').toLowerCase();
  if (contentType.includes('application/json')) {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : Object.create(null);
    } catch {
      return Object.create(null);
    }
  }

  const params = new URLSearchParams(raw);
  const out = Object.create(null);
  for (const [k, v] of params.entries()) {
    if (!(k in out)) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Fetch wrapper with a strict AbortController timeout.
 */
async function fetchWithTimeout(url, options = {}, timeoutMs = 10_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Return an array of missing required environment variable names.
 */
function getMissingEnvVars(names) {
  return names.filter((name) => !process.env[name] || !String(process.env[name]).trim());
}

module.exports = {
  COOKIE_NAME,
  COOKIE_MAX_AGE_SECONDS,
  MAX_STATE_LENGTH,
  getBaseUrl,
  isHttpsRequest,
  isValidStateParam,
  timingSafeEqualStrings,
  extractClientIp,
  hashClientIp,
  hashFingerprint,
  checkVpnProxyCheck,
  signWebhookBody,
  generateOAuthNonce,
  createContextCookieValue,
  verifyContextCookieValue,
  parseCookies,
  buildSetCookieHeader,
  buildClearCookieHeader,
  getQueryParams,
  parseRequestBody,
  fetchWithTimeout,
  getMissingEnvVars,
};
