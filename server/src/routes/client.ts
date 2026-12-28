import { Hono } from 'hono';
import {
  decryptAtRest,
  fromBase64Url,
  sha256,
  toHex,
  utf8ToBytes,
  verifyLicenseToken,
} from '../crypto';
import { matchHwid, type HwidComponents } from '../hwid';
import {
  ChallengeRequestSchema,
  ComputeRequestSchema,
  HeartbeatRequestSchema,
  VerifyRequestSchema,
  type ActivationRow,
  type Env,
  type HwidPayload,
  type LicenseRow,
  type ProjectKeyRow,
  type SignedTokenClaims,
} from '../types';

const COMPUTE_ACTION_ENTITLEMENTS: Record<string, string> = {
  'derive-export-token': 'export',
};

export const clientRoutes = new Hono<{ Bindings: Env }>();

function getClientIp(req: Request, env: Env): string | null {
  const cfIp = req.headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) return cfIp;
  if (env.ALLOW_LOCAL_DEV_IP === 'true') {
    return '127.0.0.1';
  }
  return null;
}

async function enforceIpRateLimit(env: Env, ip: string, limit = 60, windowSeconds = 60) {
  const id = env.IP_LIMITER.idFromName(ip);
  const stub = env.IP_LIMITER.get(id);
  const res = await stub.fetch('https://ip-limiter/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ limit, windowSeconds }),
  });
  return res;
}

function resolveLiveEntitlements(
  license: LicenseRow | null | undefined,
  fallback: string[]
): string[] {
  if (license && typeof license.entitlements_json === 'string') {
    try {
      const parsed = JSON.parse(license.entitlements_json);
      if (Array.isArray(parsed)) {
        return parsed.filter((x): x is string => typeof x === 'string');
      }
      return [];
    } catch {
      return [];
    }
  }
  return Array.isArray(fallback) ? fallback : [];
}

async function shouldWriteDeduplicatedAudit(
  env: Env,
  projectId: string,
  licenseKey: string,
  reason: string
): Promise<boolean> {
  const gateId = env.LICENSE_GATE.idFromName(`${projectId}:${licenseKey}`);
  const gate = env.LICENSE_GATE.get(gateId);
  const res = await gate.fetch('https://license-gate/audit-dedupe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason }),
  });
  const data = (await res.json().catch(() => ({ should_log: true }))) as { should_log?: boolean };
  return data.should_log !== false;
}

async function matchActivationBaseline(
  env: Env,
  licenseId: number,
  hwid: HwidPayload
): Promise<{ matchedAct: ActivationRow | null; bestScore: number }> {
  const actResult = await env.DB.prepare(
    `SELECT * FROM activations WHERE license_id = ? ORDER BY id ASC`
  )
    .bind(licenseId)
    .all<ActivationRow>();

  let matchedAct: ActivationRow | null = null;
  let bestScore = 0;
  for (const act of actResult.results ?? []) {
    let storedComp: HwidComponents = { smbios: '', machine_guid: '', disk: '', cpu: '' };
    try {
      storedComp = JSON.parse(act.components_json) as HwidComponents;
    } catch {
      // ignore malformed row
    }
    const res = matchHwid(act.machine_id, storedComp, hwid);
    if (res.score > bestScore) bestScore = res.score;
    if (res.matched) {
      matchedAct = act;
      break;
    }
  }
  return { matchedAct, bestScore };
}

/**
 * Verifies an offline-signed Ed25519 token against ONLY the project's active key
 * (plus any recently retired key inside KEY_ROTATION_GRACE_SECONDS when configured > 0).
 */
async function verifyIncomingToken(
  env: Env,
  projectId: string,
  token: { payload: string; signature: string }
): Promise<{ claims: SignedTokenClaims; license: LicenseRow; keyRow: ProjectKeyRow } | { error: string; status: 401 | 403 }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const graceSec = Math.max(0, Number(env.KEY_ROTATION_GRACE_SECONDS ?? '0'));

  const keysResult =
    graceSec > 0
      ? await env.DB.prepare(
          `SELECT * FROM project_keys
           WHERE project_id = ?
             AND (is_active = 1 OR (retired_at IS NOT NULL AND retired_at >= ?))
           ORDER BY is_active DESC, id DESC`
        )
          .bind(projectId, nowSec - graceSec)
          .all<ProjectKeyRow>()
      : await env.DB.prepare(
          `SELECT * FROM project_keys
           WHERE project_id = ? AND is_active = 1
           ORDER BY id DESC
           LIMIT 1`
        )
          .bind(projectId)
          .all<ProjectKeyRow>();

  const keys = keysResult.results ?? [];
  let claims: SignedTokenClaims | null = null;
  let matchedKey: ProjectKeyRow | null = null;

  for (const k of keys) {
    const pubRaw = fromBase64Url(k.ed25519_public_key);
    const parsed = await verifyLicenseToken<SignedTokenClaims>(token, pubRaw);
    if (
      parsed &&
      parsed.project_id === projectId &&
      typeof parsed.kid === 'string' &&
      parsed.kid === k.kid
    ) {
      claims = parsed;
      matchedKey = k;
      break;
    }
  }

  if (!claims || !matchedKey) {
    return { error: 'invalid_token_signature', status: 401 };
  }

  if (claims.exp <= nowSec) {
    return { error: 'token_expired', status: 401 };
  }

  const license = await env.DB.prepare(
    `SELECT * FROM licenses WHERE id = ? AND project_id = ? LIMIT 1`
  )
    .bind(claims.license_id, projectId)
    .first<LicenseRow>();

  if (!license || license.status === 'revoked' || license.status === 'suspended') {
    return { error: 'license_denied', status: 403 };
  }

  if (license.status === 'expired' || (license.expires_at !== null && license.expires_at <= nowSec)) {
    return { error: 'license_expired', status: 403 };
  }

  return { claims, license, keyRow: matchedKey };
}

/**
 * Step 1 of Auth: Issue a short-lived one-time cryptographic challenge nonce.
 * Validates project + license existence in D1 BEFORE instantiating a LicenseGate Durable Object
 * to prevent DO exhaustion and unbounded audit-log spam from arbitrary random keys.
 */
clientRoutes.post('/challenge', async (c) => {
  const ip = getClientIp(c.req.raw, c.env);
  if (!ip) {
    return c.json({ status: 'denied', reason: 'missing_client_ip' }, 400);
  }

  const ipCheck = await enforceIpRateLimit(c.env, ip, 60, 60);
  if (ipCheck.status === 429) {
    const data = (await ipCheck.json()) as { retry_after?: number };
    if (data.retry_after) c.header('Retry-After', String(data.retry_after));
    return c.json({ status: 'denied', reason: 'ip_rate_limited', ...data }, 429);
  }

  const parsed = ChallengeRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ status: 'denied', reason: 'invalid_request', errors: parsed.error.flatten() }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const existing = await c.env.DB.prepare(
    `SELECT l.id, l.status, l.expires_at
     FROM licenses l
     JOIN projects p ON p.id = l.project_id
     WHERE l.project_id = ? AND l.license_key = ?
     LIMIT 1`
  )
    .bind(parsed.data.project_id, parsed.data.license_key)
    .first<{ id: number; status: LicenseRow['status']; expires_at: number | null }>();

  if (!existing) {
    return c.json({ status: 'denied', reason: 'license_denied' }, 403);
  }

  if (existing.status === 'revoked' || existing.status === 'suspended') {
    const reason = `license_${existing.status}`;
    if (await shouldWriteDeduplicatedAudit(c.env, parsed.data.project_id, parsed.data.license_key, reason)) {
      await c.env.DB.prepare(
        `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
         VALUES (?, ?, 'client', 'challenge_denied', ?, ?, ?)`
      )
        .bind(
          parsed.data.project_id,
          parsed.data.license_key,
          ip,
          JSON.stringify({ reason }),
          nowSec
        )
        .run();
    }
    return c.json({ status: 'denied', reason: 'license_denied' }, 403);
  }

  if (existing.status === 'expired' || (existing.expires_at !== null && existing.expires_at <= nowSec)) {
    if (existing.status !== 'expired') {
      await c.env.DB.prepare(`UPDATE licenses SET status = 'expired' WHERE id = ?`)
        .bind(existing.id)
        .run();
    }
    if (await shouldWriteDeduplicatedAudit(c.env, parsed.data.project_id, parsed.data.license_key, 'license_expired')) {
      await c.env.DB.prepare(
        `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
         VALUES (?, ?, 'client', 'challenge_denied', ?, ?, ?)`
      )
        .bind(
          parsed.data.project_id,
          parsed.data.license_key,
          ip,
          JSON.stringify({ reason: 'license_expired' }),
          nowSec
        )
        .run();
    }
    return c.json({ status: 'denied', reason: 'license_expired' }, 403);
  }

  const gateId = c.env.LICENSE_GATE.idFromName(`${parsed.data.project_id}:${parsed.data.license_key}`);
  const gate = c.env.LICENSE_GATE.get(gateId);
  const resp = await gate.fetch('https://license-gate/challenge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...parsed.data, ip }),
  });

  const retryAfter = resp.headers.get('Retry-After');
  if (retryAfter) c.header('Retry-After', retryAfter);
  const body = await resp.json();
  return c.json(body, resp.status as 200 | 400 | 401 | 403 | 429 | 500);
});

/**
 * Step 2 of Auth: Verify license + HWID + one-time nonce, bind seat atomically,
 * and return an X25519+AES-256-GCM sealed envelope containing the Ed25519 token + asset key.
 */
clientRoutes.post('/verify', async (c) => {
  const ip = getClientIp(c.req.raw, c.env);
  if (!ip) {
    return c.json({ status: 'denied', reason: 'missing_client_ip' }, 400);
  }

  const ipCheck = await enforceIpRateLimit(c.env, ip, 60, 60);
  if (ipCheck.status === 429) {
    const data = (await ipCheck.json()) as { retry_after?: number };
    if (data.retry_after) c.header('Retry-After', String(data.retry_after));
    return c.json({ status: 'denied', reason: 'ip_rate_limited', ...data }, 429);
  }

  const parsed = VerifyRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ status: 'denied', reason: 'invalid_request', errors: parsed.error.flatten() }, 400);
  }

  // Prevent DO instantiation for unknown (project_id, license_key) pairs
  const exists = await c.env.DB.prepare(
    `SELECT l.id
     FROM licenses l
     JOIN projects p ON p.id = l.project_id
     WHERE l.project_id = ? AND l.license_key = ?
     LIMIT 1`
  )
    .bind(parsed.data.project_id, parsed.data.license_key)
    .first<{ id: number }>();

  if (!exists) {
    return c.json({ status: 'denied', reason: 'license_denied' }, 403);
  }

  const gateId = c.env.LICENSE_GATE.idFromName(`${parsed.data.project_id}:${parsed.data.license_key}`);
  const gate = c.env.LICENSE_GATE.get(gateId);
  const resp = await gate.fetch('https://license-gate/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...parsed.data, ip }),
  });

  const retryAfter = resp.headers.get('Retry-After');
  if (retryAfter) c.header('Retry-After', retryAfter);
  const body = await resp.json();
  return c.json(body, resp.status as 200 | 400 | 401 | 403 | 429 | 500);
});

/**
 * Optional low-frequency heartbeat:
 * Called on soft-refresh failure, suspicious local anomaly, or revocation check.
 */
clientRoutes.post('/heartbeat', async (c) => {
  const ip = getClientIp(c.req.raw, c.env);
  if (!ip) {
    return c.json({ status: 'denied', reason: 'missing_client_ip' }, 400);
  }

  const ipCheck = await enforceIpRateLimit(c.env, ip, 20, 60);
  if (ipCheck.status === 429) {
    const data = (await ipCheck.json()) as { retry_after?: number };
    if (data.retry_after) c.header('Retry-After', String(data.retry_after));
    return c.json({ status: 'denied', reason: 'ip_rate_limited', ...data }, 429);
  }

  const parsed = HeartbeatRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ status: 'denied', reason: 'invalid_request' }, 400);
  }

  const { project_id, token, hwid, integrity_ok, client_time } = parsed.data;
  const verified = await verifyIncomingToken(c.env, project_id, token);
  if ('error' in verified) {
    return c.json({ status: 'denied', reason: verified.error }, verified.status);
  }

  const { claims, license } = verified;
  const nowSec = Math.floor(Date.now() / 1000);

  // H1: Match incoming HWID against server-side D1 activation baselines (not token payload)
  const { matchedAct, bestScore } = await matchActivationBaseline(c.env, license.id, hwid);

  if (!matchedAct) {
    await c.env.DB.prepare(
      `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
       VALUES (?, ?, 'client', 'heartbeat_hwid_mismatch', ?, ?, ?)`
    )
      .bind(project_id, license.license_key, ip, JSON.stringify({ score: bestScore }), nowSec)
      .run();
    return c.json({ status: 'denied', reason: 'hwid_mismatch' }, 403);
  }

  const clockDrift = client_time ? Math.abs(nowSec - client_time) : 0;
  if (!integrity_ok || clockDrift > 3600) {
    await c.env.DB.prepare(
      `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
       VALUES (?, ?, 'client', 'client_anomaly', ?, ?, ?)`
    )
      .bind(
        project_id,
        license.license_key,
        ip,
        JSON.stringify({ integrity_ok, clock_drift_sec: clockDrift, jti: claims.jti }),
        nowSec
      )
      .run();
  }

  await c.env.DB.prepare(
    `UPDATE activations SET last_ip = ?, last_seen = ? WHERE id = ?`
  )
    .bind(ip, nowSec, matchedAct.id)
    .run();

  // F1: Resolve live entitlements from D1 (token claims only as fallback if row missing)
  const liveEntitlements = resolveLiveEntitlements(license, claims.entitlements);
  const tokenEntitlements = Array.isArray(claims.entitlements) ? claims.entitlements : [];
  const entitlementsChanged =
    liveEntitlements.length !== tokenEntitlements.length ||
    liveEntitlements.some((ent, idx) => ent !== tokenEntitlements[idx]);

  return c.json({
    status: 'ok',
    license_status: license.status,
    entitlements: liveEntitlements,
    should_refresh: nowSec >= claims.refresh_after || entitlementsChanged,
    server_time: nowSec,
  });
});

/**
 * Tier-3 Server-Offloaded Core Logic endpoint:
 * Executes protected server-side computation that never exists in the client binary.
 */
clientRoutes.post('/compute/:action', async (c) => {
  const ip = getClientIp(c.req.raw, c.env);
  if (!ip) {
    return c.json({ status: 'denied', reason: 'missing_client_ip' }, 400);
  }

  const ipCheck = await enforceIpRateLimit(c.env, ip, 60, 60);
  if (ipCheck.status === 429) {
    const data = (await ipCheck.json()) as { retry_after?: number };
    if (data.retry_after) c.header('Retry-After', String(data.retry_after));
    return c.json({ status: 'denied', reason: 'ip_rate_limited', ...data }, 429);
  }

  const action = c.req.param('action');
  const parsed = ComputeRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ status: 'denied', reason: 'invalid_request' }, 400);
  }

  const verified = await verifyIncomingToken(c.env, parsed.data.project_id, parsed.data.token);
  if ('error' in verified) {
    return c.json({ status: 'denied', reason: verified.error }, verified.status);
  }

  const { claims, license, keyRow } = verified;
  const requiredEntitlement = COMPUTE_ACTION_ENTITLEMENTS[action];
  if (!requiredEntitlement) {
    return c.json({ status: 'denied', reason: 'unknown_compute_action' }, 404);
  }

  // F2: Per-license compute quota via LicenseGate DO (in addition to per-IP limiter)
  const gateId = c.env.LICENSE_GATE.idFromName(`${parsed.data.project_id}:${license.license_key}`);
  const gate = c.env.LICENSE_GATE.get(gateId);
  const quotaRes = await gate.fetch('https://license-gate/compute-quota', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  if (quotaRes.status === 429) {
    const retryAfter = quotaRes.headers.get('Retry-After');
    if (retryAfter) c.header('Retry-After', retryAfter);
    const data = (await quotaRes.json().catch(() => ({}))) as Record<string, unknown>;
    return c.json({ status: 'denied', reason: 'compute_rate_limited', ...data }, 429);
  }

  // F1 / H6: Enforce live D1 entitlements (not stale token claims) before protected compute
  const liveEntitlements = resolveLiveEntitlements(license, claims.entitlements);
  if (!liveEntitlements.includes(requiredEntitlement)) {
    return c.json({ status: 'denied', reason: 'missing_entitlement' }, 403);
  }

  // [5] Enforce machine binding on /api/compute/:action against stored activation baselines
  const { matchedAct, bestScore } = await matchActivationBaseline(c.env, license.id, parsed.data.hwid);
  if (!matchedAct) {
    await c.env.DB.prepare(
      `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
       VALUES (?, ?, 'client', 'compute_hwid_mismatch', ?, ?, ?)`
    )
      .bind(
        parsed.data.project_id,
        license.license_key,
        ip,
        JSON.stringify({ action, score: bestScore }),
        Math.floor(Date.now() / 1000)
      )
      .run();
    return c.json({ status: 'denied', reason: 'hwid_mismatch' }, 403);
  }

  const assetKey = await decryptAtRest(
    keyRow.asset_key_enc,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-asset:${keyRow.project_id}:${keyRow.kid}`,
    c.env.MASTER_ENCRYPTION_KEY_PREV
  );

  // Example protected server-side actions that require a valid non-revoked license + entitlement
  if (action === 'derive-export-token') {
    const target = String(parsed.data.input.target ?? 'default');
    const digest = await sha256(
      utf8ToBytes(`${toHex(assetKey)}:${claims.project_id}:${claims.license_id}:${target}`)
    );
    return c.json({
      status: 'ok',
      action,
      result: {
        export_signature: toHex(digest),
        entitlements: liveEntitlements,
        computed_at: Math.floor(Date.now() / 1000),
      },
    });
  }

  return c.json({ status: 'denied', reason: 'unknown_compute_action' }, 404);
});
