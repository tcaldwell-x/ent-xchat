'use strict';

const {
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  isSecureRequest,
  serializeCookie,
  appendSetCookie,
  sendJson,
  redirect,
} = require('../../lib/oauth');

module.exports = function handler(req, res) {
  if (req.method !== 'POST' && req.method !== 'GET') {
    res.statusCode = 405;
    res.setHeader('Allow', 'POST, GET');
    res.end('Method Not Allowed');
    return;
  }

  const secure = isSecureRequest(req);

  appendSetCookie(
    res,
    serializeCookie(SESSION_COOKIE_NAME, '', {
      maxAge: 0,
      secure,
      sameSite: 'Lax',
      httpOnly: true,
    })
  );
  appendSetCookie(
    res,
    serializeCookie(STATE_COOKIE_NAME, '', {
      maxAge: 0,
      secure,
      sameSite: 'Lax',
      httpOnly: true,
    })
  );

  if (req.method === 'GET') {
    redirect(res, '/');
    return;
  }

  sendJson(res, 200, { ok: true });
};
