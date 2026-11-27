'use strict';

/**
 * Strictly escape dynamic text for safe HTML interpolation (zero XSS).
 */
function escapeHtml(value) {
  if (value === null || value === undefined) {
    return '';
  }
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}

/**
 * Send an HTML response with hardened security headers and strict CSP.
 */
function sendHtml(res, statusCode, html, options = {}) {
  const allowTurnstile = Boolean(options.allowTurnstile);
  const scriptNonce = typeof options.scriptNonce === 'string' && /^[a-zA-Z0-9+/=_-]+$/.test(options.scriptNonce)
    ? options.scriptNonce
    : '';
  const scriptSrcParts = [];
  if (scriptNonce) scriptSrcParts.push(`'nonce-${scriptNonce}'`);
  if (allowTurnstile) scriptSrcParts.push('https://challenges.cloudflare.com');

  const cspDirectives = [
    "default-src 'none'",
    ...(scriptSrcParts.length > 0 ? [`script-src ${scriptSrcParts.join(' ')}`] : []),
    ...(allowTurnstile ? ['frame-src https://challenges.cloudflare.com', 'connect-src https://challenges.cloudflare.com'] : []),
    "style-src 'unsafe-inline'",
    "img-src 'self' data:",
    "form-action 'self' https://discord.com",
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ];
  const csp = cspDirectives.join('; ');

  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.end(html);
}

const BASE_STYLES = `
  :root {
    --bg: #080b12;
    --bg-accent: radial-gradient(circle at 50% 0%, rgba(212, 175, 55, 0.14), transparent 55%);
    --card: #111623;
    --card-border: rgba(212, 175, 55, 0.22);
    --surface: #171e30;
    --text: #f3f5fa;
    --muted: #9aa4b8;
    --gold: #e6c35c;
    --gold-soft: rgba(230, 195, 92, 0.14);
    --discord: #5865f2;
    --discord-hover: #4752c4;
    --green: #22c55e;
    --green-soft: rgba(34, 197, 94, 0.14);
    --amber: #f59e0b;
    --amber-soft: rgba(245, 158, 11, 0.14);
    --red: #ef4444;
    --red-soft: rgba(239, 68, 68, 0.14);
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    min-height: 100%;
    background: var(--bg);
    background-image: var(--bg-accent);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  .wrap {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
  }
  .card {
    width: 100%;
    max-width: 460px;
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 16px;
    padding: 32px 28px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 18px;
  }
  .emblem {
    width: 36px;
    height: 36px;
    border-radius: 10px;
    background: var(--gold-soft);
    border: 1px solid rgba(230, 195, 92, 0.35);
    color: var(--gold);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .brand-name {
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--gold);
  }
  h1 {
    margin: 0 0 8px;
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .subtitle {
    margin: 0 0 22px;
    color: var(--muted);
    font-size: 14px;
  }
  .privacy-box {
    background: var(--surface);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 22px;
  }
  .privacy-title {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--gold);
    margin: 0 0 10px;
  }
  .privacy-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: grid;
    gap: 8px;
    font-size: 13px;
    color: #d6dce9;
  }
  .privacy-list li {
    display: flex;
    gap: 8px;
    align-items: flex-start;
  }
  .check {
    color: var(--green);
    font-weight: 700;
    flex-shrink: 0;
  }
  .turnstile-wrap {
    display: flex;
    justify-content: center;
    margin-bottom: 18px;
    min-height: 65px;
  }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    width: 100%;
    padding: 13px 18px;
    border: 0;
    border-radius: 10px;
    background: var(--discord);
    color: #ffffff;
    font-size: 15px;
    font-weight: 600;
    text-decoration: none;
    cursor: pointer;
    transition: background 0.15s ease, transform 0.1s ease;
  }
  .btn:hover { background: var(--discord-hover); }
  .btn:active { transform: translateY(1px); }
  .btn-secondary {
    background: var(--surface);
    border: 1px solid rgba(255, 255, 255, 0.12);
    color: var(--text);
    margin-top: 14px;
  }
  .btn-secondary:hover { background: #1f2840; }
  .status-badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    margin-bottom: 14px;
  }
  .status-verified { background: var(--green-soft); color: var(--green); border: 1px solid rgba(34, 197, 94, 0.3); }
  .status-pending { background: var(--amber-soft); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.3); }
  .status-blocked { background: var(--red-soft); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.3); }
  .status-error { background: var(--red-soft); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.3); }
  .message-box {
    background: var(--surface);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    padding: 16px;
    font-size: 14px;
    color: #e4e9f5;
    word-break: break-word;
  }
  .user-pill {
    margin-top: 14px;
    font-size: 13px;
    color: var(--muted);
  }
  .user-pill strong { color: var(--text); }
  .footer {
    margin-top: 22px;
    padding-top: 16px;
    border-top: 1px solid rgba(255, 255, 255, 0.07);
    font-size: 12px;
    color: var(--muted);
    text-align: center;
  }
  code {
    background: rgba(255, 255, 255, 0.08);
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 12px;
    color: var(--gold);
  }
`;

function renderLayout({ title, bodyHtml, headExtra = '' }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>${escapeHtml(title)} — Olympus</title>
  <style>${BASE_STYLES}</style>
  ${headExtra}
</head>
<body>
  <main class="wrap">
    <section class="card">
      <div class="brand">
        <div class="emblem" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </div>
        <span class="brand-name">Olympus Verification</span>
      </div>
      ${bodyHtml}
      <div class="footer">
        Open-source verification &middot; No raw IPs stored &middot; Discord <code>identify</code> scope only
      </div>
    </section>
  </main>
</body>
</html>`;
}

/**
 * Render the main verification page served at /.
 */
function renderVerifyPage({ state, turnstileSiteKey, scriptNonce = '' }) {
  const safeState = escapeHtml(state);
  const safeNonce = escapeHtml(scriptNonce);
  const hasTurnstile = Boolean(turnstileSiteKey && String(turnstileSiteKey).trim());
  const headExtra = hasTurnstile
    ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
    : '';

  const turnstileHtml = hasTurnstile
    ? `<div class="turnstile-wrap"><div class="cf-turnstile" data-sitekey="${escapeHtml(
        String(turnstileSiteKey).trim()
      )}" data-theme="dark"></div></div>`
    : '';

  const fpScript = safeNonce
    ? `<script nonce="${safeNonce}">
(function(){
  async function computeFp(){
    var parts = [];
    try {
      parts.push(navigator.userAgent || '');
      parts.push(navigator.language || '');
      parts.push(String(navigator.hardwareConcurrency || ''));
      parts.push(String(navigator.deviceMemory || ''));
      parts.push((screen.width || 0) + 'x' + (screen.height || 0) + 'x' + (screen.colorDepth || 0));
      parts.push((Intl && Intl.DateTimeFormat ? Intl.DateTimeFormat().resolvedOptions().timeZone : '') || '');
    } catch(e) {}
    try {
      var c = document.createElement('canvas');
      c.width = 240; c.height = 60;
      var ctx = c.getContext('2d');
      if (ctx) {
        ctx.textBaseline = 'top';
        ctx.font = '14px Arial, sans-serif';
        ctx.fillStyle = '#f60';
        ctx.fillRect(10, 8, 90, 22);
        ctx.fillStyle = '#069';
        ctx.fillText('Olympus-FP-v1 🏐', 14, 12);
        ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
        ctx.beginPath(); ctx.arc(160, 30, 18, 0, Math.PI * 2); ctx.fill();
        parts.push(c.toDataURL());
      }
    } catch(e) {}
    try {
      var glCanvas = document.createElement('canvas');
      var gl = glCanvas.getContext('webgl') || glCanvas.getContext('experimental-webgl');
      if (gl) {
        var dbg = gl.getExtension('WEBGL_debug_renderer_info');
        if (dbg) {
          parts.push(String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || ''));
          parts.push(String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || ''));
        }
        parts.push(String(gl.getParameter(gl.VERSION) || ''));
      }
    } catch(e) {}
    var raw = parts.join('|');
    try {
      if (window.crypto && crypto.subtle && typeof TextEncoder !== 'undefined') {
        var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
        var arr = Array.from(new Uint8Array(buf));
        return arr.map(function(b){ return b.toString(16).padStart(2, '0'); }).join('');
      }
    } catch(e) {}
    var h = 2166136261;
    for (var i = 0; i < raw.length; i++) {
      h ^= raw.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ('00000000' + (h >>> 0).toString(16)).slice(-8);
  }
  var fpInput = document.getElementById('oly-fp');
  var fpPromise = computeFp().then(function(hash){ if (fpInput) fpInput.value = hash; return hash; });
  var form = document.getElementById('oly-verify-form');
  if (form) {
    form.addEventListener('submit', function(ev){
      if (fpInput && !fpInput.value) {
        ev.preventDefault();
        fpPromise.finally(function(){ form.submit(); });
      }
    });
  }
})();
</script>`
    : '';

  const bodyHtml = `
    <h1>Verify Your Account</h1>
    <p class="subtitle">Complete a quick one-time Discord check to access Olympus.</p>

    <div class="privacy-box">
      <p class="privacy-title">Privacy Guarantee</p>
      <ul class="privacy-list">
        <li><span class="check">&#10003;</span><span><strong>No raw IPs stored:</strong> Your IP and device fingerprint are one-way HMAC-SHA256 hashed in memory for anti-alt checks and immediately discarded.</span></li>
        <li><span class="check">&#10003;</span><span><strong>Identify-only OAuth:</strong> Requests only Discord <code>identify</code> (user ID &amp; username). Never asks for email, servers, or auto-join.</span></li>
        <li><span class="check">&#10003;</span><span><strong>100% open-source:</strong> Zero tracking scripts, zero third-party fonts, fully auditable code.</span></li>
      </ul>
    </div>

    <form id="oly-verify-form" method="POST" action="/api/start">
      <input type="hidden" name="state" value="${safeState}">
      <input type="hidden" name="fp" id="oly-fp" value="">
      ${turnstileHtml}
      <button type="submit" class="btn">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994a.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028z"/>
        </svg>
        Verify with Discord
      </button>
    </form>
    ${fpScript}
  `;

  return renderLayout({
    title: 'Verify Your Account',
    bodyHtml,
    headExtra,
  });
}

const STATUS_META = {
  verified: {
    badge: 'Verified',
    badgeClass: 'status-verified',
    defaultTitle: 'Verification Complete',
    defaultMessage: 'You are now verified in Olympus! You can close this tab and return to Discord.',
  },
  pending: {
    badge: 'Pending Staff Review',
    badgeClass: 'status-pending',
    defaultTitle: 'Pending Staff Review',
    defaultMessage: 'Your verification has been queued for a quick review by Olympus staff. Please wait for a staff member to approve your access.',
  },
  blocked: {
    badge: 'Blocked',
    badgeClass: 'status-blocked',
    defaultTitle: 'Verification Blocked',
    defaultMessage: 'Your account could not be automatically verified. Please contact Olympus staff if you believe this is an error.',
  },
  error: {
    badge: 'Error',
    badgeClass: 'status-error',
    defaultTitle: 'Verification Failed',
    defaultMessage: 'Something went wrong during verification. Please return to Discord and click the Verify button again.',
  },
};

/**
 * Render an escaped HTML status/result page for Verified / Pending / Blocked / Error states.
 */
function renderResultPage({ status, title, message, username, retryHref }) {
  const normalizedStatus = Object.prototype.hasOwnProperty.call(STATUS_META, status)
    ? status
    : 'error';
  const meta = STATUS_META[normalizedStatus];

  const finalTitle = title || meta.defaultTitle;
  const finalMessage = message || meta.defaultMessage;

  const userHtml = username
    ? `<p class="user-pill">Discord account: <strong>${escapeHtml(username)}</strong></p>`
    : '';

  // Only allow safe relative retry paths starting with /
  const safeRetry =
    typeof retryHref === 'string' && retryHref.startsWith('/') && !retryHref.startsWith('//')
      ? `<a class="btn btn-secondary" href="${escapeHtml(retryHref)}">Try Again</a>`
      : '';

  const bodyHtml = `
    <div class="status-badge ${meta.badgeClass}">${escapeHtml(meta.badge)}</div>
    <h1>${escapeHtml(finalTitle)}</h1>
    <div class="message-box">${escapeHtml(finalMessage)}</div>
    ${userHtml}
    ${safeRetry}
  `;

  return renderLayout({
    title: finalTitle,
    bodyHtml,
  });
}

module.exports = {
  escapeHtml,
  sendHtml,
  renderVerifyPage,
  renderResultPage,
};
