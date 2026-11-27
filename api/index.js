'use strict';

const crypto = require('crypto');
const { getQueryParams, isValidStateParam } = require('../lib/security');
const { sendHtml, renderVerifyPage, renderResultPage } = require('../lib/html');

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    return sendHtml(
      res,
      405,
      renderResultPage({
        status: 'error',
        title: 'Method Not Allowed',
        message: 'Please open your verification link directly in a browser.',
      })
    );
  }

  const query = getQueryParams(req);
  const rawState = Array.isArray(query.state) ? query.state[0] : query.state;

  if (!isValidStateParam(rawState)) {
    return sendHtml(
      res,
      400,
      renderResultPage({
        status: 'error',
        title: 'Invalid Verification Link',
        message:
          'This verification link is missing its session token. Please click the Verify button in the Olympus Discord server to generate a fresh link.',
      })
    );
  }

  const turnstileSiteKey = (process.env.TURNSTILE_SITE_KEY || '').trim();
  const scriptNonce = crypto.randomBytes(16).toString('base64');
  const html = renderVerifyPage({
    state: rawState,
    turnstileSiteKey,
    scriptNonce,
  });

  return sendHtml(res, 200, html, {
    allowTurnstile: Boolean(turnstileSiteKey),
    scriptNonce,
  });
};
