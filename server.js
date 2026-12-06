'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3000);
const APP_URL = (process.env.APP_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const KEYCLOAK_ISSUER = (
  process.env.KEYCLOAK_ISSUER ||
  'https://keycloak.dev.k8s.trypair.ai/auth/realms/trypair'
).replace(/\/+$/, '');
const CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID || 'jwt-inspector';
const CLIENT_SECRET = process.env.KEYCLOAK_CLIENT_SECRET || '';
const SCOPES = process.env.KEYCLOAK_SCOPES || 'openid profile email';
const SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour

const indexHtml = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');

const sessions = new Map();
const pendingAuth = new Map();

function cleanupExpired() {
  const now = Date.now();
  for (const [k, v] of sessions) {
    if (v.expiresAt <= now) sessions.delete(k);
  }
  for (const [k, v] of pendingAuth) {
    if (v.expiresAt <= now) pendingAuth.delete(k);
  }
}
setInterval(cleanupExpired, 5 * 60 * 1000).unref();

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function cookieFlags() {
  const secure = APP_URL.startsWith('https://') ? '; Secure' : '';
  return `Path=/; HttpOnly; SameSite=Lax${secure}`;
}

function decodeJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length < 2) return { raw: token, header: null, payload: null };
  const decodePart = (b64) => {
    try {
      const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
    } catch {
      return null;
    }
  };
  return {
    raw: token,
    header: decodePart(parts[0]),
    payload: decodePart(parts[1]),
  };
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function redirect(res, location, extraHeaders = {}) {
  res.writeHead(302, { Location: location, ...extraHeaders });
  res.end();
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, APP_URL);
  const cookies = parseCookies(req.headers.cookie);

  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('ok');
  }

  if (url.pathname === '/' && req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    return res.end(indexHtml);
  }

  if (url.pathname === '/login' && req.method === 'GET') {
    const state = crypto.randomBytes(24).toString('base64url');
    const nonce = crypto.randomBytes(24).toString('base64url');
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier)
      .digest('base64url');

    pendingAuth.set(state, {
      nonce,
      codeVerifier,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    const authUrl = new URL(`${KEYCLOAK_ISSUER}/protocol/openid-connect/auth`);
    authUrl.searchParams.set('client_id', CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', `${APP_URL}/callback`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('scope', SCOPES);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    return redirect(res, authUrl.toString());
  }

  if (url.pathname === '/callback' && req.method === 'GET') {
    const err = url.searchParams.get('error');
    if (err) {
      const desc = url.searchParams.get('error_description') || err;
      return sendJson(res, 400, { error: err, description: desc });
    }

    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const pending = state ? pendingAuth.get(state) : null;
    if (!code || !pending) {
      return sendJson(res, 400, { error: 'invalid_state', description: 'Missing or expired OIDC state.' });
    }
    pendingAuth.delete(state);

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: CLIENT_ID,
      code,
      redirect_uri: `${APP_URL}/callback`,
      code_verifier: pending.codeVerifier,
    });
    if (CLIENT_SECRET) form.set('client_secret', CLIENT_SECRET);

    try {
      const tokenResp = await fetch(`${KEYCLOAK_ISSUER}/protocol/openid-connect/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      });
      const tokenData = await tokenResp.json();
      if (!tokenResp.ok) {
        return sendJson(res, 502, { error: 'token_exchange_failed', details: tokenData });
      }

      let userinfo = null;
      if (tokenData.access_token) {
        try {
          const uiResp = await fetch(`${KEYCLOAK_ISSUER}/protocol/openid-connect/userinfo`, {
            headers: { Authorization: `Bearer ${tokenData.access_token}` },
          });
          if (uiResp.ok) userinfo = await uiResp.json();
        } catch {
          userinfo = null;
        }
      }

      const sid = crypto.randomBytes(24).toString('base64url');
      sessions.set(sid, {
        createdAt: Date.now(),
        expiresAt: Date.now() + SESSION_TTL_MS,
        accessToken: decodeJwt(tokenData.access_token),
        idToken: decodeJwt(tokenData.id_token),
        hasRefreshToken: Boolean(tokenData.refresh_token),
        tokenType: tokenData.token_type || 'Bearer',
        expiresIn: tokenData.expires_in || null,
        scope: tokenData.scope || null,
        userinfo,
      });

      return redirect(res, '/', {
        'Set-Cookie': `jwt_sid=${encodeURIComponent(sid)}; ${cookieFlags()}; Max-Age=3600`,
      });
    } catch (e) {
      return sendJson(res, 502, { error: 'oidc_error', message: e.message });
    }
  }

  if (url.pathname === '/api/session' && req.method === 'GET') {
    const authHeader = req.headers['authorization'] || '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const bffAccessRaw =
      req.headers['x-auth-request-access-token'] ||
      req.headers['x-forwarded-access-token'] ||
      bearerToken;
    const bffUser = req.headers['x-auth-request-user'] || '';
    const bffEmail = req.headers['x-auth-request-email'] || '';

    if (bffAccessRaw || bffUser || bffEmail) {
      const bffHeaders = {};
      for (const k of [
        'x-auth-request-user',
        'x-auth-request-email',
        'x-auth-request-preferred-username',
        'x-auth-request-groups',
        'x-auth-request-access-token',
        'x-forwarded-access-token',
        'authorization',
      ]) {
        if (req.headers[k]) {
          bffHeaders[k] =
            k.includes('token') || k === 'authorization'
              ? `${String(req.headers[k]).slice(0, 32)}... (${String(req.headers[k]).length} chars)`
              : req.headers[k];
        }
      }
      const decodedAccess = decodeJwt(bffAccessRaw);
      const decodedId = decodeJwt(bearerToken || bffAccessRaw);
      const p = decodedAccess?.payload || decodedId?.payload || {};
      return sendJson(res, 200, {
        authenticated: true,
        mode: 'bff',
        issuer: KEYCLOAK_ISSUER,
        clientId: 'oauth2-proxy-bff (Envoy extAuth)',
        bffHeaders,
        accessToken: decodedAccess,
        idToken: decodedId,
        userinfo: {
          sub: p.sub || bffUser || null,
          username: p.preferred_username || req.headers['x-auth-request-preferred-username'] || null,
          email: p.email || bffEmail || null,
          name: p.name || null,
          organization: p.organization || null,
          groups: p.groups || req.headers['x-auth-request-groups'] || null,
          roles: p.realm_access?.roles || null,
        },
      });
    }

    const sid = cookies.jwt_sid;
    const sess = sid ? sessions.get(sid) : null;
    if (!sess || sess.expiresAt <= Date.now()) {
      return sendJson(res, 200, {
        authenticated: false,
        issuer: KEYCLOAK_ISSUER,
        clientId: CLIENT_ID,
      });
    }
    return sendJson(res, 200, {
      authenticated: true,
      issuer: KEYCLOAK_ISSUER,
      clientId: CLIENT_ID,
      tokenType: sess.tokenType,
      expiresIn: sess.expiresIn,
      scope: sess.scope,
      hasRefreshToken: sess.hasRefreshToken,
      accessToken: sess.accessToken,
      idToken: sess.idToken,
      userinfo: sess.userinfo,
    });
  }

  if (url.pathname === '/logout' && req.method === 'GET') {
    const sid = cookies.jwt_sid;
    const sess = sid ? sessions.get(sid) : null;
    if (sid) sessions.delete(sid);

    const endUrl = new URL(`${KEYCLOAK_ISSUER}/protocol/openid-connect/logout`);
    endUrl.searchParams.set('post_logout_redirect_uri', APP_URL);
    endUrl.searchParams.set('client_id', CLIENT_ID);
    if (sess?.idToken?.raw) {
      endUrl.searchParams.set('id_token_hint', sess.idToken.raw);
    }

    return redirect(res, endUrl.toString(), {
      'Set-Cookie': `jwt_sid=; ${cookieFlags()}; Max-Age=0`,
    });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`keycloak-jwt-inspector listening on :${PORT} (issuer=${KEYCLOAK_ISSUER})`);
});
