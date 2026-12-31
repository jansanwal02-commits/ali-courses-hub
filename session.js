import crypto from 'node:crypto';

const COOKIE_NAME = 'ach_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function getSecret() {
  return process.env.SESSION_SECRET || EPHEMERAL_SECRET;
}

function sign(payloadB64) {
  return crypto
    .createHmac('sha256', getSecret())
    .update(payloadB64)
    .digest('base64url');
}

function parseCookies(header) {
  const result = {};
  if (!header) return result;
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

function readSessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const payloadB64 = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = sign(payloadB64);
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!data || typeof data !== 'object') return null;
    if (typeof data.exp !== 'number' || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

export function isSecureRequest(req) {
  return Boolean(
    req.secure ||
    req.get('x-forwarded-proto') === 'https' ||
    process.env.VERCEL === '1' ||
    process.env.NODE_ENV === 'production',
  );
}

export function attachSession(req, res, next) {
  const cookies = parseCookies(req.headers.cookie);
  const parsed = readSessionToken(cookies[COOKIE_NAME]);
  req.sessionData = parsed || { exp: Date.now() + SESSION_TTL_MS };
  req.sessionDirty = false;

  req.saveSession = (data) => {
    const payload = {
      ...data,
      exp: Date.now() + SESSION_TTL_MS,
    };
    const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const token = `${payloadB64}.${sign(payloadB64)}`;
    req.sessionData = payload;

    const secure = isSecureRequest(req);
    const parts = [
      `${COOKIE_NAME}=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    ];
    if (secure) {
      parts.push('Secure', 'SameSite=None', 'Partitioned');
    } else {
      parts.push('SameSite=Lax');
    }
    res.setHeader('Set-Cookie', parts.join('; '));
  };

  req.clearSession = () => {
    req.sessionData = {};
    const secure = isSecureRequest(req);
    const parts = [
      `${COOKIE_NAME}=`,
      'Path=/',
      'HttpOnly',
      'Max-Age=0',
    ];
    if (secure) {
      parts.push('Secure', 'SameSite=None', 'Partitioned');
    } else {
      parts.push('SameSite=Lax');
    }
    res.setHeader('Set-Cookie', parts.join('; '));
  };

  next();
}

export function ensureCsrf(req, res) {
  if (!req.sessionData.csrf) {
    req.saveSession({
      ...req.sessionData,
      csrf: crypto.randomBytes(32).toString('hex'),
    });
  }
  return req.sessionData.csrf;
}

export function verifyOrigin(req) {
  const origin = req.get('origin');
  if (!origin) return true;
  const host = (req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim();
  if (!host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host === host;
  } catch {
    return false;
  }
}

export function verifyCsrf(req) {
  if (!verifyOrigin(req)) return false;
  const sessionToken = req.sessionData?.csrf || '';
  const bodyToken = String(req.body?.csrf || '');
  if (!sessionToken || !bodyToken) return false;
  const a = Buffer.from(sessionToken, 'utf8');
  const b = Buffer.from(bodyToken, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function hashOtp(email, role, code) {
  const secret = getSecret();
  return crypto
    .createHmac('sha256', secret)
    .update(`${String(email).trim().toLowerCase()}:${role}:${String(code).trim()}`)
    .digest('hex');
}

export function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}
