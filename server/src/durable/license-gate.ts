import { DurableObject } from 'cloudflare:workers';
import {
  decryptAtRest,
  randomBytes,
  sealResponseEnvelope,
  signLicenseToken,
  toBase64Url,
} from '../crypto';
import { countPopulatedComponents, extractComponents, matchHwid, type HwidComponents } from '../hwid';
import type {
  ActivationRow,
  Env,
  HwidPayload,
  LicenseRow,
  ProjectKeyRow,
  ProjectRow,
  SignedTokenClaims,
} from '../types';

// mintIp is used ONLY for fair challenge-cap eviction (so another IP cannot evict a client's
// unexpired nonce); verify intentionally does not reject mobile/CGNAT IP switches.
interface ChallengeEntry {
  expiresAtMs: number;
  mintIp?: string;
}

interface AbuseWindowState {
  reqTimestamps: number[];
  computeTimestamps: number[];
  auditDedupe: Record<string, number>; // reason -> lastLoggedMs (1h window)
  deniedHwids: Record<string, number>; // machine_id -> lastSeenMs (1h window)
  sharingIps: Record<string, Record<string, number>>; // machine_id -> { ip -> lastSeenMs } (1h window)
  cooldownUntilMs: number;
}

interface InternalChallengeBody {
  project_id: string;
  license_key: string;
  ip: string;
}

interface InternalVerifyBody {
  project_id: string;
  license_key: string;
  nonce: string;
  client_eph_pub: string;
  hwid: HwidPayload;
  client_version: string;
  ip: string;
}

/**
 * LicenseGate Durable Object:
 * One isolated instance per valid (project_id : license_key).
 * Guarantees:
 *   1. Persisted per-key sliding-window rate limiting + key-sharing abuse detection
 *   2. Persisted one-time challenge nonce creation & atomic consumption (replay prevention)
 *   3. Strictly serialized seat activation against max_machines (zero race conditions)
 *   4. Authenticated X25519 KEX transcript signing (kex_sig) against active MITM
 */
export class LicenseGate extends DurableObject<Env> {
  private challenges = new Map<string, ChallengeEntry>();
  private loaded = false;
  private abuse: AbuseWindowState = {
    reqTimestamps: [],
    computeTimestamps: [],
    auditDedupe: {},
    deniedHwids: {},
    sharingIps: {},
    cooldownUntilMs: 0,
  };

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    const savedAbuse = await this.ctx.storage.get<Partial<AbuseWindowState>>('abuse_state');
    if (savedAbuse) {
      this.abuse = {
        reqTimestamps: savedAbuse.reqTimestamps ?? [],
        computeTimestamps: savedAbuse.computeTimestamps ?? [],
        auditDedupe: savedAbuse.auditDedupe ?? {},
        deniedHwids: savedAbuse.deniedHwids ?? {},
        sharingIps: savedAbuse.sharingIps ?? {},
        cooldownUntilMs: savedAbuse.cooldownUntilMs ?? 0,
      };
    }

    const savedChallenges = await this.ctx.storage.get<Record<string, ChallengeEntry>>('challenges');
    if (savedChallenges) {
      for (const [k, v] of Object.entries(savedChallenges)) {
        this.challenges.set(k, v);
      }
    }
    this.loaded = true;
  }

  private async persistState(): Promise<void> {
    const obj: Record<string, ChallengeEntry> = {};
    for (const [k, v] of this.challenges.entries()) {
      obj[k] = v;
    }
    await this.ctx.storage.put({
      abuse_state: this.abuse,
      challenges: obj,
    });
  }

  private checkPerKeyRateLimit(limit = 15, windowSec = 60): { allowed: boolean; retryAfter: number } {
    const now = Date.now();
    if (this.abuse.cooldownUntilMs > now) {
      return {
        allowed: false,
        retryAfter: Math.max(1, Math.ceil((this.abuse.cooldownUntilMs - now) / 1000)),
      };
    }

    const cutoff = now - windowSec * 1000;
    this.abuse.reqTimestamps = this.abuse.reqTimestamps.filter((t) => t > cutoff);
    if (this.abuse.reqTimestamps.length >= limit) {
      const retryAfter = Math.max(
        1,
        Math.ceil((this.abuse.reqTimestamps[0] + windowSec * 1000 - now) / 1000)
      );
      return { allowed: false, retryAfter };
    }
    this.abuse.reqTimestamps.push(now);
    return { allowed: true, retryAfter: 0 };
  }

  private pruneExpiredChallenges(nowMs: number): void {
    for (const [k, v] of this.challenges.entries()) {
      if (v.expiresAtMs <= nowMs) {
        this.challenges.delete(k);
      }
    }
  }

  private getCooldownMs(): number {
    const sec = Number(this.env.ABUSE_COOLDOWN_SECONDS ?? '600');
    const clamped = Number.isFinite(sec) ? Math.max(10, Math.min(86400, sec)) : 600;
    return clamped * 1000;
  }

  private shouldLogAuditDedupe(reason: string, nowMs: number, windowMs = 3600 * 1000): boolean {
    const cutoff = nowMs - windowMs;
    for (const [k, ts] of Object.entries(this.abuse.auditDedupe)) {
      if (ts <= cutoff) delete this.abuse.auditDedupe[k];
    }
    const prev = this.abuse.auditDedupe[reason];
    if (prev !== undefined && prev > cutoff) {
      return false;
    }
    this.abuse.auditDedupe[reason] = nowMs;
    return true;
  }

  private async handleComputeQuota(): Promise<Response> {
    const now = Date.now();
    const rawLimit = Number(this.env.COMPUTE_PER_LICENSE_PER_MINUTE ?? '30');
    const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.floor(rawLimit)) : 30;
    const windowMs = 60 * 1000;
    const cutoff = now - windowMs;

    this.abuse.computeTimestamps = this.abuse.computeTimestamps.filter((t) => t > cutoff);
    if (this.abuse.computeTimestamps.length >= limit) {
      const retryAfter = Math.max(
        1,
        Math.ceil((this.abuse.computeTimestamps[0] + windowMs - now) / 1000)
      );
      await this.persistState();
      return Response.json(
        { status: 'denied', reason: 'compute_rate_limited', retry_after: retryAfter },
        { status: 429, headers: { 'Retry-After': String(retryAfter) } }
      );
    }

    this.abuse.computeTimestamps.push(now);
    await this.persistState();
    return Response.json({
      allowed: true,
      remaining: limit - this.abuse.computeTimestamps.length,
    });
  }

  private async handleAuditDedupe(request: Request): Promise<Response> {
    const body = (await request.json().catch(() => ({}))) as { reason?: string };
    const reason = typeof body.reason === 'string' && body.reason.length > 0 ? body.reason : 'unknown';
    const shouldLog = this.shouldLogAuditDedupe(reason, Date.now());
    if (shouldLog) {
      await this.persistState();
    }
    return Response.json({ should_log: shouldLog });
  }

  private recordUnauthorizedMachineAttempt(
    machineId: string,
    nowMs: number,
    flagThreshold: number
  ): number {
    const oneHourAgo = nowMs - 3600 * 1000;
    for (const [mid, ts] of Object.entries(this.abuse.deniedHwids)) {
      if (ts < oneHourAgo) delete this.abuse.deniedHwids[mid];
    }
    this.abuse.deniedHwids[machineId] = nowMs;
    const distinctCount = Object.keys(this.abuse.deniedHwids).length;
    if (distinctCount >= flagThreshold) {
      this.abuse.cooldownUntilMs = nowMs + this.getCooldownMs();
    }
    return distinctCount;
  }

  private recordActivationIpSignal(
    machineId: string,
    ip: string,
    baselineIps: string[],
    nowMs: number,
    cooldownThreshold = 3
  ): { distinctIps: number; isNewIp: boolean; cooldownTriggered: boolean } {
    const oneHourAgo = nowMs - 3600 * 1000;
    const map = this.abuse.sharingIps[machineId] ?? {};
    for (const [k, ts] of Object.entries(map)) {
      if (ts < oneHourAgo) delete map[k];
    }
    for (const bip of baselineIps) {
      if (bip && !map[bip]) {
        map[bip] = nowMs;
      }
    }
    const isNewIp = !baselineIps.includes(ip) && baselineIps.some((b) => b.length > 0);
    map[ip] = nowMs;
    this.abuse.sharingIps[machineId] = map;

    const distinctIps = Object.keys(map).length;
    let cooldownTriggered = false;
    if (distinctIps >= cooldownThreshold) {
      this.abuse.cooldownUntilMs = nowMs + this.getCooldownMs();
      cooldownTriggered = true;
    }
    return { distinctIps, isNewIp, cooldownTriggered };
  }

  private async logAudit(
    projectId: string,
    licenseKey: string,
    eventType: string,
    ip: string,
    details: Record<string, unknown>
  ): Promise<void> {
    try {
      await this.env.DB.prepare(
        `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
         VALUES (?, ?, 'client', ?, ?, ?, ?)`
      )
        .bind(projectId, licenseKey, eventType, ip, JSON.stringify(details), Math.floor(Date.now() / 1000))
        .run();
    } catch {
      // Never block auth response on audit insert failure
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST') {
      return Response.json({ status: 'denied', reason: 'method_not_allowed' }, { status: 405 });
    }

    await this.ensureLoaded();

    // F2 / F3: Dedicated per-license compute quota & audit-log dedupe run independently of auth budget
    if (url.pathname === '/compute-quota') {
      return this.handleComputeQuota();
    }
    if (url.pathname === '/audit-dedupe') {
      return this.handleAuditDedupe(request);
    }

    const rate = this.checkPerKeyRateLimit(15, 60);
    if (!rate.allowed) {
      await this.persistState();
      return Response.json(
        { status: 'denied', reason: 'rate_limited', retry_after: rate.retryAfter },
        { status: 429, headers: { 'Retry-After': String(rate.retryAfter) } }
      );
    }

    if (url.pathname === '/challenge') {
      return this.handleChallenge(request);
    }
    if (url.pathname === '/verify') {
      return this.handleVerify(request);
    }

    return Response.json({ status: 'denied', reason: 'not_found' }, { status: 404 });
  }

  private async handleChallenge(request: Request): Promise<Response> {
    const body = (await request.json()) as InternalChallengeBody;
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    this.pruneExpiredChallenges(nowMs);

    // Defense-in-depth D1 existence & status check before minting a nonce
    const existing = await this.env.DB.prepare(
      `SELECT l.id, l.status, l.expires_at
       FROM licenses l
       JOIN projects p ON p.id = l.project_id
       WHERE l.project_id = ? AND l.license_key = ?
       LIMIT 1`
    )
      .bind(body.project_id, body.license_key)
      .first<{ id: number; status: LicenseRow['status']; expires_at: number | null }>();

    if (!existing) {
      return Response.json({ status: 'denied', reason: 'license_denied' }, { status: 403 });
    }

    if (existing.status === 'revoked' || existing.status === 'suspended') {
      const reason = `license_${existing.status}`;
      if (this.shouldLogAuditDedupe(reason, nowMs)) {
        await this.persistState();
        await this.logAudit(body.project_id, body.license_key, 'challenge_denied', body.ip, {
          reason,
        });
      }
      return Response.json({ status: 'denied', reason: 'license_denied' }, { status: 403 });
    }

    if (existing.status === 'expired' || (existing.expires_at !== null && existing.expires_at <= nowSec)) {
      if (this.shouldLogAuditDedupe('license_expired', nowMs)) {
        await this.persistState();
        await this.logAudit(body.project_id, body.license_key, 'challenge_denied', body.ip, {
          reason: 'license_expired',
        });
      }
      return Response.json({ status: 'denied', reason: 'license_expired' }, { status: 403 });
    }

    const ttlSec = Math.max(15, Math.min(300, Number(this.env.CHALLENGE_TTL_SECONDS ?? '60')));
    const nonce = toBase64Url(randomBytes(32));

    // P3: Cap at 64 pending nonces; never evict another IP's unexpired nonce.
    if (this.challenges.size >= 64) {
      let evictedKey: string | null = null;
      for (const [k, v] of this.challenges.entries()) {
        if (!v.mintIp || v.mintIp === body.ip) {
          evictedKey = k;
          break;
        }
      }
      if (!evictedKey) {
        return Response.json(
          { status: 'denied', reason: 'rate_limited', retry_after: 15 },
          { status: 429, headers: { 'Retry-After': '15' } }
        );
      }
      this.challenges.delete(evictedKey);
    }

    this.challenges.set(nonce, {
      expiresAtMs: nowMs + ttlSec * 1000,
      mintIp: body.ip,
    });

    await this.persistState();

    return Response.json({
      nonce,
      server_time: nowSec,
      expires_in: ttlSec,
    });
  }

  private async handleVerify(request: Request): Promise<Response> {
    const body = (await request.json()) as InternalVerifyBody;
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    this.pruneExpiredChallenges(nowMs);

    // 1. Atomically verify and consume one-time challenge nonce
    const challenge = this.challenges.get(body.nonce);
    if (!challenge || challenge.expiresAtMs <= nowMs) {
      await this.persistState();
      await this.logAudit(body.project_id, body.license_key, 'verify_denied', body.ip, {
        reason: 'invalid_or_expired_nonce',
      });
      return Response.json({ status: 'denied', reason: 'invalid_or_expired_nonce' }, { status: 401 });
    }
    this.challenges.delete(body.nonce);
    await this.persistState();

    // 2. Basic HWID entropy check (exact >=3 vs 2-component baseline rule enforced against D1 below)
    const incomingComponents = extractComponents(body.hwid);
    const incomingPopulated = countPopulatedComponents(incomingComponents);
    if (incomingPopulated < 2) {
      return Response.json({ status: 'denied', reason: 'insufficient_hwid_entropy' }, { status: 400 });
    }

    // 3. Load license, project, and active signing key from D1
    const license = await this.env.DB.prepare(
      `SELECT * FROM licenses WHERE license_key = ? AND project_id = ? LIMIT 1`
    )
      .bind(body.license_key, body.project_id)
      .first<LicenseRow>();

    if (!license) {
      return Response.json({ status: 'denied', reason: 'license_denied' }, { status: 403 });
    }

    if (license.status === 'revoked' || license.status === 'suspended') {
      await this.logAudit(body.project_id, body.license_key, 'verify_denied', body.ip, {
        reason: `license_${license.status}`,
      });
      return Response.json({ status: 'denied', reason: 'license_denied' }, { status: 403 });
    }

    if (license.status === 'expired' || (license.expires_at !== null && license.expires_at <= nowSec)) {
      if (license.status !== 'expired') {
        await this.env.DB.prepare(`UPDATE licenses SET status = 'expired' WHERE id = ?`)
          .bind(license.id)
          .run();
      }
      await this.logAudit(body.project_id, body.license_key, 'verify_denied', body.ip, {
        reason: 'license_expired',
      });
      return Response.json({ status: 'denied', reason: 'license_expired' }, { status: 403 });
    }

    const project = await this.env.DB.prepare(`SELECT * FROM projects WHERE id = ? LIMIT 1`)
      .bind(body.project_id)
      .first<ProjectRow>();

    const activeKey = await this.env.DB.prepare(
      `SELECT * FROM project_keys WHERE project_id = ? AND is_active = 1 ORDER BY id DESC LIMIT 1`
    )
      .bind(body.project_id)
      .first<ProjectKeyRow>();

    if (!project || !activeKey) {
      return Response.json({ status: 'denied', reason: 'project_not_configured' }, { status: 500 });
    }

    // 4. Atomic seat check + fuzzy HWID matching (serialized inside this Durable Object)
    const activationsResult = await this.env.DB.prepare(
      `SELECT * FROM activations WHERE license_id = ? ORDER BY id ASC`
    )
      .bind(license.id)
      .all<ActivationRow>();

    const activations = activationsResult.results ?? [];
    let matchedActivation: ActivationRow | null = null;
    let hwidDrifted = false;
    let matchScore = 4;

    for (const act of activations) {
      let storedComp: HwidComponents = { smbios: '', machine_guid: '', disk: '', cpu: '' };
      try {
        storedComp = JSON.parse(act.components_json) as HwidComponents;
      } catch {
        // ignore malformed legacy row
      }
      const res = matchHwid(act.machine_id, storedComp, body.hwid);
      if (res.matched) {
        matchedActivation = act;
        hwidDrifted = !res.exact;
        matchScore = res.score;
        break;
      }
    }

    const normalizedMachineId = body.hwid.machine_id.toLowerCase();

    if (matchedActivation) {
      // [4] / F5b: Track distinct IPs for the same (license_id, machine_id) to surface replayed HWID sharing.
      // Flags at >= 2 distinct IPs and triggers configurable cooldown at >= 3 distinct IPs (auto-suspend stays off).
      const baselineIps = [matchedActivation.first_ip, matchedActivation.last_ip].filter(Boolean);
      const ipSignal = this.recordActivationIpSignal(
        matchedActivation.machine_id,
        body.ip,
        baselineIps,
        nowMs,
        3
      );
      await this.persistState();

      if (ipSignal.distinctIps >= 2 && (ipSignal.isNewIp || ipSignal.cooldownTriggered)) {
        await this.logAudit(body.project_id, body.license_key, 'suspected_key_sharing', body.ip, {
          activation_id: matchedActivation.id,
          machine_id: matchedActivation.machine_id,
          first_ip: matchedActivation.first_ip,
          previous_ip: matchedActivation.last_ip,
          observed_ip: body.ip,
          distinct_ips_1h: ipSignal.distinctIps,
          cooldown_triggered: ipSignal.cooldownTriggered,
        });
      }

      // H2: Never overwrite stored machine_id / components_json on a drifted match —
      // preserves original hardware baseline and defeats incremental HWID drift laundering.
      await this.env.DB.prepare(
        `UPDATE activations
         SET client_version = ?, last_ip = ?, last_seen = ?
         WHERE id = ?`
      )
        .bind(body.client_version, body.ip, nowSec, matchedActivation.id)
        .run();

      // F5b: Make same-IP sharing visible (log-only, no block) when >= 2 seats use identical HWID in 1h window
      if (ipSignal.distinctIps === 1) {
        const sameHwidSeats = await this.env.DB.prepare(
          `SELECT COUNT(*) AS cnt, COUNT(DISTINCT last_ip) AS distinct_ips
           FROM activations
           WHERE project_id = ? AND machine_id = ? AND last_seen >= ?`
        )
          .bind(body.project_id, matchedActivation.machine_id, nowSec - 3600)
          .first<{ cnt: number; distinct_ips: number }>();

        if ((sameHwidSeats?.cnt ?? 0) >= 2 && (sameHwidSeats?.distinct_ips ?? 0) === 1) {
          await this.logAudit(body.project_id, body.license_key, 'suspected_key_sharing', body.ip, {
            reason: 'same_ip_duplicate_hwid',
            activation_id: matchedActivation.id,
            machine_id: matchedActivation.machine_id,
            seats_with_hwid_1h: sameHwidSeats?.cnt ?? 2,
            distinct_ips_1h: 1,
            cooldown_triggered: false,
          });
        }
      }

      if (hwidDrifted) {
        await this.logAudit(body.project_id, body.license_key, 'hwid_drift_accepted', body.ip, {
          activation_id: matchedActivation.id,
          match_score: matchScore,
          baseline_machine_id: matchedActivation.machine_id,
          observed_machine_id: normalizedMachineId,
        });
      }
    } else {
      // [4] Require >= 3 populated hardware components for new activations (reject weak 2-component HWIDs)
      if (incomingPopulated < 3) {
        return Response.json({ status: 'denied', reason: 'insufficient_hwid_entropy' }, { status: 400 });
      }

      if (activations.length >= license.max_machines) {
        const flagThreshold = Math.max(2, Number(this.env.ABUSE_FLAG_THRESHOLD ?? '5'));
        const autoSuspendThreshold = Math.max(0, Number(this.env.ABUSE_AUTO_SUSPEND_THRESHOLD ?? '0'));

        const distinctDenied = this.recordUnauthorizedMachineAttempt(
          normalizedMachineId,
          nowMs,
          flagThreshold
        );
        await this.persistState();

        // M4: Optional configurable auto-suspend; defaults to flagging for admin review + cooldown
        // to avoid DoS against legitimate licenses on shared NAT/VM clusters.
        if (autoSuspendThreshold > 0 && distinctDenied >= autoSuspendThreshold) {
          await this.env.DB.prepare(`UPDATE licenses SET status = 'suspended' WHERE id = ?`)
            .bind(license.id)
            .run();
          await this.logAudit(body.project_id, body.license_key, 'license_auto_suspended', body.ip, {
            reason: 'suspected_key_leak',
            distinct_denied_machines_1h: distinctDenied,
            auto_suspend_threshold: autoSuspendThreshold,
          });
          return Response.json({ status: 'denied', reason: 'license_denied' }, { status: 403 });
        }

        if (distinctDenied >= flagThreshold) {
          await this.logAudit(body.project_id, body.license_key, 'suspected_key_leak_flagged', body.ip, {
            reason: 'machine_limit_reached',
            distinct_denied_machines_1h: distinctDenied,
            flag_threshold: flagThreshold,
            max_machines: license.max_machines,
            attempted_machine_id: normalizedMachineId,
          });
        } else {
          await this.logAudit(body.project_id, body.license_key, 'verify_denied', body.ip, {
            reason: 'machine_limit_reached',
            max_machines: license.max_machines,
            active_machines: activations.length,
            attempted_machine_id: normalizedMachineId,
            distinct_denied_machines_1h: distinctDenied,
          });
        }

        return Response.json(
          {
            status: 'denied',
            reason: 'machine_limit_reached',
            max_machines: license.max_machines,
          },
          { status: 403 }
        );
      }

      await this.env.DB.prepare(
        `INSERT INTO activations
           (license_id, project_id, machine_id, components_json, client_version, first_ip, last_ip, activated_at, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          license.id,
          body.project_id,
          normalizedMachineId,
          JSON.stringify(incomingComponents),
          body.client_version,
          body.ip,
          body.ip,
          nowSec,
          nowSec
        )
        .run();

      await this.logAudit(body.project_id, body.license_key, 'machine_activated', body.ip, {
        machine_id: normalizedMachineId,
        client_version: body.client_version,
        seat_number: activations.length + 1,
        max_machines: license.max_machines,
      });

      // F5b: Log-only visibility when >= 2 seats share identical HWID JSON on a single IP in the 1h window
      const sameHwidSeats = await this.env.DB.prepare(
        `SELECT COUNT(*) AS cnt, COUNT(DISTINCT last_ip) AS distinct_ips
         FROM activations
         WHERE project_id = ? AND machine_id = ? AND last_seen >= ?`
      )
        .bind(body.project_id, normalizedMachineId, nowSec - 3600)
        .first<{ cnt: number; distinct_ips: number }>();

      if ((sameHwidSeats?.cnt ?? 0) >= 2 && (sameHwidSeats?.distinct_ips ?? 0) === 1) {
        await this.logAudit(body.project_id, body.license_key, 'suspected_key_sharing', body.ip, {
          reason: 'same_ip_duplicate_hwid',
          machine_id: normalizedMachineId,
          seats_with_hwid_1h: sameHwidSeats?.cnt ?? 2,
          distinct_ips_1h: 1,
          cooldown_triggered: false,
        });
      }
    }

    // 5. Decrypt project signing private key and project asset encryption key from D1
    const ed25519PrivateSeed = await decryptAtRest(
      activeKey.ed25519_private_key_enc,
      this.env.MASTER_ENCRYPTION_KEY,
      `project-ed25519:${activeKey.project_id}:${activeKey.kid}`,
      this.env.MASTER_ENCRYPTION_KEY_PREV
    );
    const assetKeyRaw = await decryptAtRest(
      activeKey.asset_key_enc,
      this.env.MASTER_ENCRYPTION_KEY,
      `project-asset:${activeKey.project_id}:${activeKey.kid}`,
      this.env.MASTER_ENCRYPTION_KEY_PREV
    );

    // 6. Construct & sign offline-verifiable Ed25519 license token
    const softRefreshSec = Number(this.env.TOKEN_SOFT_REFRESH_SECONDS ?? '21600'); // 6h
    const hardExpirySec = Number(this.env.TOKEN_HARD_EXPIRY_SECONDS ?? '43200'); // 12h

    let hardExp = nowSec + hardExpirySec;
    if (license.expires_at !== null && license.expires_at < hardExp) {
      hardExp = license.expires_at;
    }
    const refreshAfter = Math.min(nowSec + softRefreshSec, hardExp);

    let entitlements: string[] = ['standard'];
    try {
      entitlements = JSON.parse(license.entitlements_json) as string[];
    } catch {
      // keep default
    }

    // H1: Omit raw hwid_components from signed plaintext token payload to prevent HWID replay
    const claims: SignedTokenClaims = {
      v: 1,
      jti: crypto.randomUUID(),
      kid: activeKey.kid,
      project_id: body.project_id,
      license_id: license.id,
      machine_id: normalizedMachineId,
      entitlements,
      nonce: body.nonce,
      iat: nowSec,
      nbf: nowSec,
      refresh_after: refreshAfter,
      exp: hardExp,
    };

    const signedToken = await signLicenseToken(
      claims as unknown as Record<string, unknown>,
      ed25519PrivateSeed
    );

    let featureConfig: Record<string, unknown> = {};
    try {
      featureConfig = JSON.parse(project.feature_config_json) as Record<string, unknown>;
    } catch {
      // keep empty
    }

    // 7. Seal confidential bundle with authenticated X25519 KEX transcript signature (kex_sig)
    const confidentialBundle = {
      token: signedToken,
      asset_key: toBase64Url(assetKeyRaw),
      feature_config: featureConfig,
      server_time: nowSec,
    };

    try {
      const envelope = await sealResponseEnvelope(
        confidentialBundle,
        body.client_eph_pub,
        body.project_id,
        body.nonce,
        activeKey.kid,
        ed25519PrivateSeed
      );

      await this.logAudit(body.project_id, body.license_key, 'token_issued', body.ip, {
        jti: claims.jti,
        kid: claims.kid,
        machine_id: normalizedMachineId,
        exp: hardExp,
      });

      return Response.json({
        status: 'ok',
        ...envelope,
        server_time: nowSec,
      });
    } catch (err) {
      return Response.json(
        {
          status: 'denied',
          reason: 'invalid_client_ephemeral_key',
          detail: err instanceof Error ? err.message : 'Envelope encryption failed',
        },
        { status: 400 }
      );
    }
  }
}
