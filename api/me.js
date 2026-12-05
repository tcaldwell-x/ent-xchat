'use strict';

const {
  SESSION_COOKIE_NAME,
  parseCookies,
  verifyPayload,
  sendJson,
} = require('../lib/oauth');

module.exports = function handler(req, res) {
  if (req.method !== 'GET') {
    res.statusCode = 405;
    res.setHeader('Allow', 'GET');
    res.end('Method Not Allowed');
    return;
  }

  const cookies = parseCookies(req);
  const session = verifyPayload(cookies[SESSION_COOKIE_NAME]);

  if (!session || !session.user) {
    sendJson(res, 200, { authenticated: false, user: null });
    return;
  }

  sendJson(res, 200, {
    authenticated: true,
    user: session.user,
  });
};
