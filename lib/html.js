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
  .card-wide {
    max-width: 660px;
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
  .footer-links {
    margin-top: 8px;
    display: flex;
    justify-content: center;
    flex-wrap: wrap;
    gap: 12px;
  }
  .link-gold {
    color: var(--gold);
    text-decoration: none;
    font-weight: 600;
  }
  .link-gold:hover {
    text-decoration: underline;
  }
  .steps {
    display: grid;
    gap: 12px;
    margin-bottom: 20px;
  }
  .step {
    display: flex;
    gap: 14px;
    align-items: flex-start;
    background: var(--surface);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 12px;
    padding: 15px 16px;
  }
  .step-num {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    background: var(--gold-soft);
    border: 1px solid rgba(230, 195, 92, 0.35);
    color: var(--gold);
    font-size: 13px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 1px;
  }
  .step-title {
    margin: 0 0 4px;
    font-size: 14px;
    font-weight: 700;
    color: var(--text);
  }
  .step-desc {
    margin: 0;
    font-size: 13px;
    color: #cfd6e6;
  }
  .compare-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .compare-card {
    background: var(--surface);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 12px;
    padding: 15px 16px;
  }
  .compare-card h2 {
    margin: 0 0 10px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }
  .compare-card.is-yes h2 { color: var(--green); }
  .compare-card.is-no h2 { color: var(--red); }
  .cross {
    color: var(--red);
    font-weight: 700;
    flex-shrink: 0;
  }
  .btn-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 6px;
  }
  .btn-row .btn {
    flex: 1 1 200px;
    margin-top: 0;
  }
  code {
    background: rgba(255, 255, 255, 0.08);
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 12px;
    color: var(--gold);
  }
`;

const GITHUB_REPO_URL = 'https://github.com/orzz5/olympus-verification';

function renderLayout({ title, bodyHtml, headExtra = '', wide = false, showHowItWorksLink = true }) {
  const cardClass = wide ? 'card card-wide' : 'card';
  const howLinkHtml = showHowItWorksLink
    ? `<a class="link-gold" href="/how-it-works" target="_blank" rel="noopener noreferrer">How does it work?</a>`
    : '';
  const sourceLinkHtml = `<a class="link-gold" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">View Source on GitHub</a>`;
  const footerLinks = [howLinkHtml, sourceLinkHtml].filter(Boolean).join(' &middot; ');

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
    <section class="${cardClass}">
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
        <div class="footer-links">${footerLinks}</div>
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
    <a class="btn btn-secondary" href="/how-it-works" target="_blank" rel="noopener noreferrer">
      How does it work?
    </a>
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

/**
 * Render the public "How does it work?" transparency page served at /how-it-works.
 */
function renderHowItWorksPage() {
  const bodyHtml = `
    <h1>How Does Verification Work?</h1>
    <p class="subtitle">Olympus uses a privacy-first, open-source verification flow designed to stop alt accounts and ban evaders without ever storing your real IP address.</p>

    <div class="steps">
      <div class="step">
        <div class="step-num">1</div>
        <div class="step-body">
          <p class="step-title">One-Time Personal Link</p>
          <p class="step-desc">When you click <strong>Verify</strong> in Discord, the bot creates a single-use, cryptographically signed link tied to your Discord account. Each link expires after 15 minutes and can only be used once.</p>
        </div>
      </div>

      <div class="step">
        <div class="step-num">2</div>
        <div class="step-body">
          <p class="step-title">Minimal Discord Login (<code>identify</code> only)</p>
          <p class="step-desc">You sign in with Discord OAuth2 using only the <code>identify</code> scope, which confirms your Discord User ID and username. We never request your email, server list, messages, or permission to join servers on your behalf.</p>
        </div>
      </div>

      <div class="step">
        <div class="step-num">3</div>
        <div class="step-body">
          <p class="step-title">Privacy-First Anti-Alt &amp; VPN Check</p>
          <p class="step-desc">During the callback, your IP is checked in memory for VPN or proxy usage and immediately turned into an irreversible one-way cryptographic hash (<code>HMAC-SHA256</code>), then discarded from RAM. An anonymous browser fingerprint (Canvas &amp; WebGL renderer) is also one-way hashed to detect ban evaders switching networks on the same device. <strong>No raw IP address is ever stored, logged, or visible to staff or owners.</strong></p>
        </div>
      </div>

      <div class="step">
        <div class="step-num">4</div>
        <div class="step-body">
          <p class="step-title">Signed Handoff &amp; Instant Access</p>
          <p class="step-desc">The verification server sends only your Discord ID, one-way hashes, and VPN flag to the Olympus bot over an encrypted, HMAC-signed request. Clean accounts receive the Verified role immediately. Flagged accounts (shared network/device, active VPN/proxy, or accounts under 7 days old) are queued for a quick manual review by Olympus Staff.</p>
        </div>
      </div>
    </div>

    <div class="compare-grid">
      <div class="compare-card is-yes">
        <h2>What We Use</h2>
        <ul class="privacy-list">
          <li><span class="check">&#10003;</span><span>Discord User ID &amp; username (<code>identify</code>)</span></li>
          <li><span class="check">&#10003;</span><span>One-way hashed IP &amp; device fingerprint (irreversible)</span></li>
          <li><span class="check">&#10003;</span><span>VPN / proxy detection flag</span></li>
          <li><span class="check">&#10003;</span><span>Discord account creation date</span></li>
        </ul>
      </div>

      <div class="compare-card is-no">
        <h2>What We Never Store</h2>
        <ul class="privacy-list">
          <li><span class="cross">&#10007;</span><span>Your real IP address or physical location</span></li>
          <li><span class="cross">&#10007;</span><span>Your email address or phone number</span></li>
          <li><span class="cross">&#10007;</span><span>Your Discord servers, DMs, or friends</span></li>
          <li><span class="cross">&#10007;</span><span><code>guilds.join</code> or any write permissions</span></li>
        </ul>
      </div>
    </div>

    <div class="privacy-box">
      <p class="privacy-title">Why Was My Account Flagged for Staff Review?</p>
      <ul class="privacy-list">
        <li><span class="check">&#10003;</span><span><strong>VPN or Proxy enabled:</strong> Disable your VPN and try again, or wait for a staff member to approve you.</span></li>
        <li><span class="check">&#10003;</span><span><strong>Shared Wi-Fi or device:</strong> Playing from the same home network or PC as a sibling/friend triggers a manual check so staff can confirm you are not ban evading.</span></li>
        <li><span class="check">&#10003;</span><span><strong>New Discord account:</strong> Accounts created within the last 7 days are briefly reviewed by staff to prevent raid bots.</span></li>
      </ul>
    </div>

    <div class="btn-row">
      <a class="btn" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">
        Inspect Open-Source Code on GitHub
      </a>
    </div>
  `;

  return renderLayout({
    title: 'How Does It Work?',
    bodyHtml,
    wide: true,
    showHowItWorksLink: false,
  });
}

module.exports = {
  escapeHtml,
  sendHtml,
  renderVerifyPage,
  renderResultPage,
  renderHowItWorksPage,
};
