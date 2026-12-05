'use strict';

const crypto = require('crypto');
const https = require('https');

const STATE_COOKIE_NAME = 'x_oauth_state';
const SESSION_COOKIE_NAME = 'x_session';
const STATE_TTL_SECONDS = 600;
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;

const X_AUTHORIZE_URL = 'https://x.com/i/oauth2/authorize';
const X_TOKEN_URL = 'https://api.x.com/2/oauth2/token';
const X_USERS_ME_URL = 'https://api.x.com/2/users/me?user.fields=profile_image_url';

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  let padded = str.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) {
    padded += '=';
  }
  return Buffer.from(padded, 'base64').toString('utf8');
}

function generateRandomString(byteLength = 32) {
  return base64UrlEncode(crypto.randomBytes(byteLength));
}

function generateCodeChallenge(verifier) {
  const hash = crypto.createHash('sha256').update(verifier).digest();
  return base64UrlEncode(hash);
}

function getSessionSecret() {
  if (process.env.SESSION_SECRET) {
    return process.env.SESSION_SECRET;
  }
  if (process.env.X_CLIENT_SECRET) {
    return crypto
      .createHash('sha256')
      .update('x-oauth-session:' + process.env.X_CLIENT_SECRET)
      .digest('hex');
  }
  throw new Error(
    'Missing SESSION_SECRET environment variable (set SESSION_SECRET or X_CLIENT_SECRET).'
  );
}

function signPayload(payload) {
  const secret = getSessionSecret();
  const data = base64UrlEncode(JSON.stringify(payload));
  const sig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(data).digest()
  );
  return `${data}.${sig}`;
}

function verifyPayload(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;

  let secret;
  try {
    secret = getSessionSecret();
  } catch (_) {
    return null;
  }

  const [data, sig] = parts;
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(data).digest()
  );

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const payload = JSON.parse(base64UrlDecode(data));
    if (payload.exp && Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch (_) {
    return null;
  }
}

function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(req) {
  const header = req.headers && req.headers.cookie;
  const result = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      result[key] = decodeURIComponent(val);
    }
  }
  return result;
}

function isSecureRequest(req) {
  const forwardedProto = req.headers && req.headers['x-forwarded-proto'];
  if (forwardedProto) {
    return forwardedProto.split(',')[0].trim() === 'https';
  }
  return process.env.VERCEL === '1' || process.env.NODE_ENV === 'production';
}

function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path || '/'}`);
  if (options.httpOnly !== false) parts.push('HttpOnly');
  parts.push(`SameSite=${options.sameSite || 'Lax'}`);
  if (typeof options.maxAge === 'number') {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  }
  if (options.secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function appendSetCookie(res, cookieHeader) {
  const existing = res.getHeader('Set-Cookie');
  if (!existing) {
    res.setHeader('Set-Cookie', [cookieHeader]);
  } else if (Array.isArray(existing)) {
    res.setHeader('Set-Cookie', [...existing, cookieHeader]);
  } else {
    res.setHeader('Set-Cookie', [existing, cookieHeader]);
  }
}

function getOrigin(req) {
  const protoHeader = req.headers && req.headers['x-forwarded-proto'];
  const hostHeader =
    (req.headers && (req.headers['x-forwarded-host'] || req.headers.host)) ||
    'localhost:3000';
  const host = hostHeader.split(',')[0].trim();
  const proto = protoHeader
    ? protoHeader.split(',')[0].trim()
    : host.startsWith('localhost') || host.startsWith('127.0.0.1')
    ? 'http'
    : 'https';
  return `${proto}://${host}`;
}

function getRedirectUri(req) {
  if (process.env.X_REDIRECT_URI) {
    return process.env.X_REDIRECT_URI;
  }
  return `${getOrigin(req)}/api/auth/callback`;
}

function getScopes() {
  return process.env.X_OAUTH_SCOPES || 'users.read tweet.read';
}

function buildAuthorizeUrl({ clientId, redirectUri, state, codeChallenge }) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: getScopes(),
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  });
  return `${X_AUTHORIZE_URL}?${params.toString()}`;
}

function httpsRequest(urlString, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlString);
    const req = https.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || 443,
        path: url.pathname + url.search,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (_) {
            // Non-JSON response body
          }
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            text,
            json,
          });
        });
      }
    );

    req.on('error', reject);
    if (body) {
      req.write(body);
    }
    req.end();
  });
}

async function exchangeCodeForToken({ code, codeVerifier, redirectUri }) {
  const clientId = process.env.X_CLIENT_ID;
  const clientSecret = process.env.X_CLIENT_SECRET;

  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });

  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
  };

  if (clientSecret) {
    const credentials = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
    headers.Authorization = `Basic ${credentials}`;
  } else {
    form.set('client_id', clientId);
  }

  const body = form.toString();
  headers['Content-Length'] = Buffer.byteLength(body);

  const response = await httpsRequest(X_TOKEN_URL, {
    method: 'POST',
    headers,
    body,
  });

  if (response.status < 200 || response.status >= 300 || !response.json || !response.json.access_token) {
    const detail =
      (response.json && (response.json.error_description || response.json.error)) ||
      response.text ||
      `HTTP ${response.status}`;
    throw new Error(`Token exchange failed: ${detail}`);
  }

  return response.json;
}

async function fetchCurrentUser(accessToken) {
  const response = await httpsRequest(X_USERS_ME_URL, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (response.status < 200 || response.status >= 300 || !response.json || !response.json.data) {
    const detail =
      (response.json && (response.json.detail || response.json.title)) ||
      response.text ||
      `HTTP ${response.status}`;
    throw new Error(`Failed to fetch X user profile: ${detail}`);
  }

  const { id, name, username, profile_image_url } = response.json.data;
  return {
    id,
    name,
    username,
    profile_image_url: profile_image_url || '',
  };
}

function sendJson(res, statusCode, payload) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(payload));
}

function redirect(res, location) {
  res.statusCode = 302;
  res.setHeader('Location', location);
  res.setHeader('Cache-Control', 'no-store');
  res.end();
}

module.exports = {
  STATE_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  STATE_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  generateRandomString,
  generateCodeChallenge,
  signPayload,
  verifyPayload,
  timingSafeEqualString,
  parseCookies,
  isSecureRequest,
  serializeCookie,
  appendSetCookie,
  getRedirectUri,
  buildAuthorizeUrl,
  exchangeCodeForToken,
  fetchCurrentUser,
  sendJson,
  redirect,
};
