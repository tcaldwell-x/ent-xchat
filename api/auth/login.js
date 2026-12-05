'use strict';

const {
  STATE_COOKIE_NAME,
  STATE_TTL_SECONDS,
  generateRandomString,
  generateCodeChallenge,
  signPayload,
  isSecureRequest,
  serializeCookie,
  appendSetCookie,
  getRedirectUri,
  buildAuthorizeUrl,
  redirect,
} = require('../../lib/oauth');

module.exports = function handler(req, res) {
  if (req.method !== 'GET') {
    res.statusCode = 405;
    res.setHeader('Allow', 'GET');
    res.end('Method Not Allowed');
    return;
  }

  const clientId = process.env.X_CLIENT_ID;
  if (!clientId) {
    redirect(res, '/?error=' + encodeURIComponent('Missing X_CLIENT_ID environment variable.'));
    return;
  }

  const state = generateRandomString(24);
  const codeVerifier = generateRandomString(48);
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const redirectUri = getRedirectUri(req);

  let signedState;
  try {
    signedState = signPayload({
      state,
      codeVerifier,
      redirectUri,
      exp: Date.now() + STATE_TTL_SECONDS * 1000,
    });
  } catch (err) {
    redirect(res, '/?error=' + encodeURIComponent(err.message));
    return;
  }

  appendSetCookie(
    res,
    serializeCookie(STATE_COOKIE_NAME, signedState, {
      maxAge: STATE_TTL_SECONDS,
      secure: isSecureRequest(req),
      sameSite: 'Lax',
      httpOnly: true,
    })
  );

  const authorizeUrl = buildAuthorizeUrl({
    clientId,
    redirectUri,
    state,
    codeChallenge,
  });

  redirect(res, authorizeUrl);
};
