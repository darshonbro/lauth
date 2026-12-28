import type { MiddlewareHandler } from 'hono';
import {
  bytesToUtf8,
  constantTimeEqual,
  fromBase64Url,
  isKnownInsecureDevSecret,
  utf8ToBytes,
} from '../crypto';
import type { Env } from '../types';

export interface AdminVariables {
  adminActor: string;
}

interface CfAccessJwk extends JsonWebKey {
  kid: string;
  alg?: string;
}

interface JwksCacheEntry {
  keys: CfAccessJwk[];
  fetchedAtMs: number;
}

const jwksCache = new Map<string, JwksCacheEntry>();
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const ADMIN_FAIL_LIMIT = 10;
const ADMIN_FAIL_WINDOW_SEC = 300;

async function fetchCfAccessJwks(teamDomain: string, forceRefresh = false): Promise<CfAccessJwk[]> {
  const normalized = teamDomain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const now = Date.now();
  const cached = jwksCache.get(normalized);
  if (!forceRefresh && cached && now - cached.fetchedAtMs < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }

  const res = await fetch(`https://${normalized}/cdn-cgi/access/certs`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch CF Access JWKS (${res.status})`);
  }
  const data = (await res.json()) as { keys?: CfAccessJwk[] };
  const keys = data.keys ?? [];
  jwksCache.set(normalized, { keys, fetchedAtMs: now });
  return keys;
}

/**
 * Cryptographically verifies a Cloudflare Access RS256 JWT against the team's JWKS.
 */
export async function verifyCloudflareAccessJwt(
  jwt: string,
  teamDomain: string,
  expectedAud: string,
  jwksOverride?: CfAccessJwk[]
): Promise<{ email: string; sub: string } | null> {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;

  let header: { alg?: string; kid?: string };
  let payload: {
    aud?: string | string[];
    iss?: string;
    exp?: number;
    nbf?: number;
    email?: string;
    sub?: string;
  };
  try {
    header = JSON.parse(bytesToUtf8(fromBase64Url(parts[0])));
    payload = JSON.parse(bytesToUtf8(fromBase64Url(parts[1])));
  } catch {
    return null;
  }

  if (header.alg !== 'RS256' || !header.kid) {
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= nowSec) return null;
  if (payload.nbf && payload.nbf > nowSec + 60) return null;

  const normalizedDomain = teamDomain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const expectedIssuer = `https://${normalizedDomain}`;
  if (payload.iss !== expectedIssuer) return null;

  const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  if (!audList.includes(expectedAud)) return null;

  let keys = jwksOverride ?? (await fetchCfAccessJwks(normalizedDomain, false).catch(() => []));
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk && !jwksOverride) {
    keys = await fetchCfAccessJwks(normalizedDomain, true).catch(() => []);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) return null;

  try {
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const signingInput = utf8ToBytes(`${parts[0]}.${parts[1]}`);
    const sigBytes = fromBase64Url(parts[2]);
    const valid = await crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      cryptoKey,
      sigBytes,
      signingInput
    );
    if (!valid) return null;
    return {
      email: payload.email || payload.sub || 'unknown',
      sub: payload.sub || '',
    };
  } catch {
    return null;
  }
}

function getAdminClientIp(req: Request, env: Env): string | null {
  const cfIp = req.headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) return cfIp;
  if (env.ALLOW_LOCAL_DEV_IP === 'true') return '127.0.0.1';
  return null;
}

async function checkAdminLockout(env: Env, ip: string): Promise<Response> {
  const id = env.IP_LIMITER.idFromName(`admin-fail:${ip}`);
  const stub = env.IP_LIMITER.get(id);
  return stub.fetch('https://ip-limiter/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mode: 'check_lockout',
      limit: ADMIN_FAIL_LIMIT,
      windowSeconds: ADMIN_FAIL_WINDOW_SEC,
    }),
  });
}

async function recordAdminFailure(
  env: Env,
  ip: string,
  reason: string,
  path: string
): Promise<{ lockedOut: boolean; retryAfter: number }> {
  try {
    await env.DB.prepare(
      `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
       VALUES (NULL, NULL, 'unknown', 'admin_auth_failed', ?, ?, ?)`
    )
      .bind(ip, JSON.stringify({ reason, path }), Math.floor(Date.now() / 1000))
      .run();
  } catch {
    // Do not fail auth rejection if audit insert fails
  }

  const id = env.IP_LIMITER.idFromName(`admin-fail:${ip}`);
  const stub = env.IP_LIMITER.get(id);
  const res = await stub.fetch('https://ip-limiter/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mode: 'record_failure',
      limit: ADMIN_FAIL_LIMIT,
      windowSeconds: ADMIN_FAIL_WINDOW_SEC,
    }),
  });
  if (res.status === 429) {
    const data = (await res.json().catch(() => ({}))) as { retry_after?: number };
    return { lockedOut: true, retryAfter: data.retry_after ?? ADMIN_FAIL_WINDOW_SEC };
  }
  return { lockedOut: false, retryAfter: 0 };
}

export const adminAuth: MiddlewareHandler<{ Bindings: Env; Variables: AdminVariables }> = async (
  c,
  next
) => {
  // H3: CSRF protection for cookie-bearing Cloudflare Access sessions
  const origin = c.req.header('Origin');
  if (origin) {
    const allowed = (c.env.ALLOWED_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (!allowed.includes(origin)) {
      return c.json({ error: 'Forbidden: disallowed origin' }, 403);
    }
  }

  if (c.req.header('X-LAUTH-Admin') !== '1') {
    return c.json({ error: 'Forbidden: missing required X-LAUTH-Admin header' }, 403);
  }

  const method = c.req.method.toUpperCase();
  if (method === 'POST' || method === 'PATCH' || method === 'PUT') {
    const ct = (c.req.header('Content-Type') ?? '').toLowerCase();
    if (!ct.startsWith('application/json')) {
      return c.json({ error: 'Unsupported Media Type: expected application/json' }, 415);
    }
  }

  // [6] Startup/request guard: fail closed if known dev or placeholder secrets are configured
  if (
    isKnownInsecureDevSecret(c.env.ADMIN_API_KEY) ||
    isKnownInsecureDevSecret(c.env.MASTER_ENCRYPTION_KEY)
  ) {
    return c.json(
      {
        error:
          'Server misconfigured: default or known development secrets detected in ADMIN_API_KEY / MASTER_ENCRYPTION_KEY. Rotate secrets before serving admin routes.',
      },
      500
    );
  }

  // P3: Require CF-Connecting-IP (no shared fallback bucket)
  const ip = getAdminClientIp(c.req.raw, c.env);
  if (!ip) {
    return c.json({ error: 'Bad Request: missing CF-Connecting-IP header' }, 400);
  }

  // H7: IP-based lockout on repeated failed admin authentication attempts
  const lockoutCheck = await checkAdminLockout(c.env, ip);
  if (lockoutCheck.status === 429) {
    const data = (await lockoutCheck.json().catch(() => ({}))) as { retry_after?: number };
    if (data.retry_after) c.header('Retry-After', String(data.retry_after));
    return c.json({ error: 'Too many failed admin auth attempts', retry_after: data.retry_after }, 429);
  }

  // Option 1: Cryptographically verified Cloudflare Access Zero Trust JWT
  const cfJwt = c.req.header('Cf-Access-Jwt-Assertion');
  if (cfJwt) {
    if (!c.env.CF_ACCESS_TEAM_DOMAIN || !c.env.CF_ACCESS_AUD) {
      await recordAdminFailure(c.env, ip, 'cf_access_unconfigured', c.req.path);
      return c.json({ error: 'Unauthorized: Cloudflare Access is not configured' }, 401);
    }
    const verified = await verifyCloudflareAccessJwt(
      cfJwt,
      c.env.CF_ACCESS_TEAM_DOMAIN,
      c.env.CF_ACCESS_AUD
    );
    if (!verified) {
      const fail = await recordAdminFailure(c.env, ip, 'invalid_cf_access_jwt', c.req.path);
      if (fail.lockedOut) {
        c.header('Retry-After', String(fail.retryAfter));
        return c.json({ error: 'Too many failed admin auth attempts' }, 429);
      }
      return c.json({ error: 'Unauthorized: invalid Cloudflare Access JWT signature or claims' }, 401);
    }
    c.set('adminActor', `cf-access:${verified.email}`);
    await next();
    return;
  }

  // Option 2: Bearer Admin API Key (constant-time comparison, >= 32 chars required)
  const configuredKey = c.env.ADMIN_API_KEY;
  if (!configuredKey || configuredKey.length < 32) {
    return c.json(
      { error: 'Admin authentication is not securely configured on this server (>= 32 chars required)' },
      500
    );
  }

  const authHeader = c.req.header('Authorization') ?? '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    const fail = await recordAdminFailure(c.env, ip, 'missing_credentials', c.req.path);
    if (fail.lockedOut) {
      c.header('Retry-After', String(fail.retryAfter));
      return c.json({ error: 'Too many failed admin auth attempts' }, 429);
    }
    return c.json({ error: 'Unauthorized: missing Bearer token or valid CF Access JWT' }, 401);
  }

  const expected = utf8ToBytes(configuredKey);
  const provided = utf8ToBytes(token);
  if (!constantTimeEqual(expected, provided)) {
    const fail = await recordAdminFailure(c.env, ip, 'invalid_bearer_key', c.req.path);
    if (fail.lockedOut) {
      c.header('Retry-After', String(fail.retryAfter));
      return c.json({ error: 'Too many failed admin auth attempts' }, 429);
    }
    return c.json({ error: 'Unauthorized: invalid admin key' }, 401);
  }

  c.set('adminActor', 'admin-api-key');
  await next();
};
