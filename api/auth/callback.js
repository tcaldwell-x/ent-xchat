'use strict';

const {
  STATE_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  signPayload,
  verifyPayload,
  timingSafeEqualString,
  parseCookies,
  isSecureRequest,
  serializeCookie,
  appendSetCookie,
  exchangeCodeForToken,
  fetchCurrentUser,
  redirect,
} = require('../../lib/oauth');

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.statusCode = 405;
    res.setHeader('Allow', 'GET');
    res.end('Method Not Allowed');
    return;
  }

  const secure = isSecureRequest(req);

  // Always clear the temporary PKCE/state cookie once the callback is reached.
  appendSetCookie(
    res,
    serializeCookie(STATE_COOKIE_NAME, '', {
      maxAge: 0,
      secure,
      sameSite: 'Lax',
      httpOnly: true,
    })
  );

  const url = new URL(req.url, 'http://localhost');
  const error = url.searchParams.get('error');
  const errorDescription = url.searchParams.get('error_description');
  if (error) {
    const message = errorDescription || error;
    redirect(res, '/?error=' + encodeURIComponent(message));
    return;
  }

  const code = url.searchParams.get('code');
  const returnedState = url.searchParams.get('state');
  if (!code || !returnedState) {
    redirect(res, '/?error=' + encodeURIComponent('Missing authorization code or state.'));
    return;
  }

  const cookies = parseCookies(req);
  const oauthState = verifyPayload(cookies[STATE_COOKIE_NAME]);
  if (!oauthState || !timingSafeEqualString(oauthState.state, returnedState)) {
    redirect(
      res,
      '/?error=' + encodeURIComponent('Invalid or expired OAuth state. Please try logging in again.')
    );
    return;
  }

  try {
    const tokenResponse = await exchangeCodeForToken({
      code,
      codeVerifier: oauthState.codeVerifier,
      redirectUri: oauthState.redirectUri,
    });

    const user = await fetchCurrentUser(tokenResponse.access_token);

    const sessionToken = signPayload({
      user,
      iat: Date.now(),
      exp: Date.now() + SESSION_TTL_SECONDS * 1000,
    });

    appendSetCookie(
      res,
      serializeCookie(SESSION_COOKIE_NAME, sessionToken, {
        maxAge: SESSION_TTL_SECONDS,
        secure,
        sameSite: 'Lax',
        httpOnly: true,
      })
    );

    redirect(res, '/');
  } catch (err) {
    redirect(res, '/?error=' + encodeURIComponent(err.message || 'Authentication failed.'));
  }
};
