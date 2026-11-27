'use strict';

const { sendHtml, renderHowItWorksPage } = require('../lib/html');

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    return sendHtml(res, 405, '<h1>405 Method Not Allowed</h1>');
  }

  return sendHtml(res, 200, renderHowItWorksPage());
};
