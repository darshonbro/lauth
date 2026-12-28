import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { describe, expect, it, vi } from 'vitest';

// Mock Cloudflare Workers runtime base class for Vitest execution in Node 24
vi.mock('cloudflare:workers', () => ({
  DurableObject: class MockDurableObjectBase {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

import app, { IpLimiter, LicenseGate } from '../src/index';
import {
  decryptAtRest,
  fromBase64Url,
  openResponseEnvelope,
  sha256,
  signLicenseToken,
  toBase64Url,
  toHex,
  utf8ToBytes,
  type SealedEnvelope,
} from '../src/crypto';
import type { Env, HwidPayload, SignedTokenClaims } from '../src/types';

/**
 * Real SQLite-backed D1 shim using Node 24's built-in node:sqlite,
 * executing the exact migrations from server/migrations/.
 */
class SqliteD1Shim {
  public db: DatabaseSync;

  constructor() {
    this.db = new DatabaseSync(':memory:');
    this.db.exec('PRAGMA foreign_keys = ON;');
    const migDir = path.resolve(import.meta.dirname, '../migrations');
    const files = fs.readdirSync(migDir).filter((f) => f.endsWith('.sql')).sort();
    for (const f of files) {
      this.db.exec(fs.readFileSync(path.join(migDir, f), 'utf8'));
    }
  }

  prepare(query: string) {
    const db = this.db;
    const makeBound = (params: SQLInputValue[]) => ({
      bind: (...next: SQLInputValue[]) => makeBound(next),
      first: async <T = Record<string, unknown>>(): Promise<T | null> => {
        const stmt = db.prepare(query);
        const row = stmt.get(...params);
        return (row ?? null) as T | null;
      },
      all: async <T = Record<string, unknown>>() => {
        const stmt = db.prepare(query);
        const results = stmt.all(...params) as T[];
        return { results, success: true };
      },
      run: async () => {
        const stmt = db.prepare(query);
        const info = stmt.run(...params);
        return { success: true, meta: { changes: info.changes } };
      },
      _execSync: () => {
        const stmt = db.prepare(query);
        return stmt.run(...params);
      },
    });
    return makeBound([]);
  }

  async batch(statements: Array<{ _execSync: () => unknown }>) {
    this.db.exec('BEGIN');
    try {
      const results = statements.map((s) => ({ success: true, result: s._execSync() }));
      this.db.exec('COMMIT');
      return results;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }
}

/**
 * Serialized in-memory DurableObjectNamespace shim matching Cloudflare DO semantics:
 * - Tracks created instance names (verifies no DO exhaustion on unknown keys)
 * - Serializes concurrent calls to the same instance via an async lock queue
 */
class MockDurableObjectNamespace<T extends { fetch(req: Request): Promise<Response> }> {
  public createdNames = new Set<string>();
  private instances = new Map<string, { obj: T; queue: Promise<unknown> }>();

  constructor(
    private ctor: new (ctx: DurableObjectState, env: Env) => T,
    private getEnv: () => Env
  ) {}

  idFromName(name: string): DurableObjectId {
    return { toString: () => name, name } as unknown as DurableObjectId;
  }

  get(id: DurableObjectId): DurableObjectStub {
    const name = id.toString();
    let entry = this.instances.get(name);
    if (!entry) {
      this.createdNames.add(name);
      const kv = new Map<string, unknown>();
      const ctx = {
        storage: {
          get: async (k: string) => {
            const v = kv.get(k);
            return v === undefined ? undefined : structuredClone(v);
          },
          put: async (kOrMap: string | Record<string, unknown>, val?: unknown) => {
            if (typeof kOrMap === 'string') {
              kv.set(kOrMap, structuredClone(val));
            } else {
              for (const [k, v] of Object.entries(kOrMap)) {
                kv.set(k, structuredClone(v));
              }
            }
          },
        },
      } as unknown as DurableObjectState;
      entry = { obj: new this.ctor(ctx, this.getEnv()), queue: Promise.resolve() };
      this.instances.set(name, entry);
    }

    const captured = entry;
    return {
      fetch: (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const req = input instanceof Request ? input : new Request(input, init);
        const next = captured.queue.then(() => captured.obj.fetch(req));
        captured.queue = next.catch(() => undefined);
        return next;
      },
    } as unknown as DurableObjectStub;
  }
}

function createTestHarness(envOverrides: Partial<Env> = {}) {
  const sqlite = new SqliteD1Shim();
  let envRef!: Env;
  const licenseGateNs = new MockDurableObjectNamespace(LicenseGate, () => envRef);
  const ipLimiterNs = new MockDurableObjectNamespace(IpLimiter, () => envRef);

  envRef = {
    DB: sqlite as unknown as D1Database,
    LICENSE_GATE: licenseGateNs as unknown as DurableObjectNamespace,
    IP_LIMITER: ipLimiterNs as unknown as DurableObjectNamespace,
    MASTER_ENCRYPTION_KEY: 'test-master-secret-key-0123456789abcdef',
    ADMIN_API_KEY: 'test-admin-bearer-key-0123456789abcdef',
    TOKEN_SOFT_REFRESH_SECONDS: '21600',
    TOKEN_HARD_EXPIRY_SECONDS: '43200',
    CHALLENGE_TTL_SECONDS: '60',
    KEY_ROTATION_GRACE_SECONDS: '0',
    ...envOverrides,
  };

  return { sqlite, licenseGateNs, ipLimiterNs, env: envRef };
}

async function makeHwid(seed: string): Promise<HwidPayload> {
  const hash = async (tag: string) => toHex(await sha256(utf8ToBytes(`${seed}:${tag}`)));
  const smbios = await hash('smbios');
  const machine_guid = await hash('mguid');
  const disk = await hash('disk');
  const cpu = await hash('cpu');
  const machine_id = toHex(await sha256(utf8ToBytes(`${smbios}|${machine_guid}|${disk}|${cpu}`)));
  return { machine_id, smbios, machine_guid, disk, cpu };
}

async function makeClientX25519() {
  const pair = (await crypto.subtle.generateKey({ name: 'X25519' }, true, [
    'deriveBits',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer
  );
  const pubRaw = spki.slice(spki.length - 32);
  const privRaw = pkcs8.slice(pkcs8.length - 32);
  return { pubB64: toBase64Url(pubRaw), privRaw };
}

async function callApp(
  env: Env,
  pathUrl: string,
  options: {
    method?: string;
    body?: unknown;
    headers?: Record<string, string>;
    cfIp?: string | null;
  } = {}
) {
  const headers: Record<string, string> = {
    ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(options.cfIp !== null ? { 'CF-Connecting-IP': options.cfIp ?? '198.51.100.10' } : {}),
    ...(options.headers ?? {}),
  };
  const req = new Request(`https://auth.example.com${pathUrl}`, {
    method: options.method ?? 'POST',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const res = await app.fetch(req, env);
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, data, headers: res.headers };
}

async function seedProjectAndLicense(
  env: Env,
  opts: {
    projectId?: string;
    maxMachines?: number;
    expiresInDays?: number | null;
    entitlements?: string[];
  } = {}
) {
  const projectId = opts.projectId ?? 'test_proj';
  const adminHeaders = {
    Authorization: `Bearer ${env.ADMIN_API_KEY}`,
    'X-LAUTH-Admin': '1',
  };

  const pRes = await callApp(env, '/api/admin/projects', {
    method: 'POST',
    headers: adminHeaders,
    body: {
      id: projectId,
      name: 'Test Project',
      description: 'Unit test app',
      feature_config: { tier: 'pro' },
    },
  });
  expect(pRes.status).toBe(201);

  const lRes = await callApp(env, '/api/admin/licenses', {
    method: 'POST',
    headers: adminHeaders,
    body: {
      project_id: projectId,
      customer_label: 'Test Customer',
      max_machines: opts.maxMachines ?? 1,
      entitlements: opts.entitlements ?? ['pro', 'export'],
      expires_in_days: opts.expiresInDays === undefined ? 30 : opts.expiresInDays,
      count: 1,
    },
  });
  expect(lRes.status).toBe(201);

  const keys = lRes.data.license_keys as string[];
  return {
    projectId,
    publicKeyB64: String(pRes.data.ed25519_public_key),
    assetKeyB64: String(pRes.data.asset_key),
    licenseKey: keys[0],
  };
}

describe('L_AUTH API routes, Durable Objects & security controls', () => {
  it('completes challenge + verify flow with authenticated KEX and 12h default hard expiry', async () => {
    const { env } = createTestHarness();
    const { projectId, publicKeyB64, assetKeyB64, licenseKey } = await seedProjectAndLicense(env);

    // Challenge from IP A, verify from IP B (proves mobile/CGNAT IP switches succeed cleanly)
    const chal = await callApp(env, '/api/challenge', {
      cfIp: '198.51.100.1',
      body: { project_id: projectId, license_key: licenseKey },
    });
    expect(chal.status).toBe(200);
    const nonce = String(chal.data.nonce);
    expect(nonce.length).toBeGreaterThan(20);

    const eph = await makeClientX25519();
    const hwid = await makeHwid('laptop-1');
    const ver = await callApp(env, '/api/verify', {
      cfIp: '198.51.100.2',
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce,
        client_eph_pub: eph.pubB64,
        hwid,
        client_version: '2.0.0',
      },
    });
    expect(ver.status).toBe(200);
    expect(ver.data.status).toBe('ok');

    const bundle = await openResponseEnvelope<{
      token: { payload: string; signature: string };
      asset_key: string;
      feature_config: { tier: string };
      server_time: number;
    }>(
      ver.data as unknown as SealedEnvelope,
      eph.privRaw,
      eph.pubB64,
      fromBase64Url(publicKeyB64),
      projectId,
      nonce
    );

    expect(bundle.asset_key).toBe(assetKeyB64);
    expect(bundle.feature_config.tier).toBe('pro');

    const claims = JSON.parse(
      new TextDecoder().decode(fromBase64Url(bundle.token.payload))
    ) as SignedTokenClaims & Record<string, unknown>;
    expect(claims.project_id).toBe(projectId);
    expect(claims.exp - claims.iat).toBe(43200); // 12 hours default
    // H1: Token payload must NOT expose raw hwid_components
    expect('hwid_components' in claims).toBe(false);
  });

  it('rejects unknown project/license at /api/challenge and /api/verify without creating DOs or audit rows', async () => {
    const { env, licenseGateNs, sqlite } = createTestHarness();
    const hwid = await makeHwid('stranger-pc');
    const eph = await makeClientX25519();

    const chal = await callApp(env, '/api/challenge', {
      body: { project_id: 'nonexistent_proj', license_key: 'RAND-AAAA-BBBB-CCCC-DDDD' },
    });
    expect(chal.status).toBe(403);
    expect(chal.data.reason).toBe('license_denied');

    const ver = await callApp(env, '/api/verify', {
      body: {
        project_id: 'nonexistent_proj',
        license_key: 'RAND-AAAA-BBBB-CCCC-DDDD',
        nonce: 'a'.repeat(32),
        client_eph_pub: eph.pubB64,
        hwid,
      },
    });
    expect(ver.status).toBe(403);
    expect(ver.data.reason).toBe('license_denied');

    // Critical check: zero Durable Objects instantiated and zero audit rows written!
    expect(licenseGateNs.createdNames.size).toBe(0);
    const auditCount = sqlite.db.prepare('SELECT COUNT(*) AS cnt FROM audit_logs').get() as {
      cnt: number;
    };
    expect(auditCount.cnt).toBe(0);
  });

  it('rejects nonce replay on second /api/verify call', async () => {
    const { env } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env);

    const chal = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph = await makeClientX25519();
    const payload = {
      project_id: projectId,
      license_key: licenseKey,
      nonce: String(chal.data.nonce),
      client_eph_pub: eph.pubB64,
      hwid: await makeHwid('replay-host'),
    };

    const first = await callApp(env, '/api/verify', { body: payload });
    expect(first.status).toBe(200);

    const second = await callApp(env, '/api/verify', { body: payload });
    expect(second.status).toBe(401);
    expect(second.data.reason).toBe('invalid_or_expired_nonce');
  });

  it('enforces max_machines atomically under concurrent /api/verify requests', async () => {
    const { env } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env, { maxMachines: 1 });

    const count = 6;
    const nonces: string[] = [];
    for (let i = 0; i < count; i++) {
      const c = await callApp(env, '/api/challenge', {
        body: { project_id: projectId, license_key: licenseKey },
      });
      expect(c.status).toBe(200);
      nonces.push(String(c.data.nonce));
    }

    const hwids = await Promise.all(nonces.map((_, i) => makeHwid(`concurrent-pc-${i}`)));
    const ephs = await Promise.all(nonces.map(() => makeClientX25519()));

    const results = await Promise.all(
      nonces.map((nonce, i) =>
        callApp(env, '/api/verify', {
          body: {
            project_id: projectId,
            license_key: licenseKey,
            nonce,
            client_eph_pub: ephs[i].pubB64,
            hwid: hwids[i],
          },
        })
      )
    );

    const ok = results.filter((r) => r.status === 200);
    const limitReached = results.filter(
      (r) => r.status === 403 && r.data.reason === 'machine_limit_reached'
    );
    expect(ok.length).toBe(1);
    expect(limitReached.length).toBe(count - 1);
  });

  it('denies revoked/suspended keys with generic license_denied and expired keys with license_expired while keeping detailed audit logs', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env);
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };

    // Pre-fetch a nonce BEFORE revoking to test LicenseGate.handleVerify directly too
    const preNonceRes = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    expect(preNonceRes.status).toBe(200);

    // Revoke license
    const revokeRes = await callApp(env, '/api/admin/licenses/1', {
      method: 'PATCH',
      headers: adminHeaders,
      body: { status: 'revoked' },
    });
    expect(revokeRes.status).toBe(200);

    // Both /api/challenge and /api/verify return generic "license_denied" (no key enumeration)
    const revChal = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    expect(revChal.status).toBe(403);
    expect(revChal.data.reason).toBe('license_denied');

    const revVer = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(preNonceRes.data.nonce),
        client_eph_pub: (await makeClientX25519()).pubB64,
        hwid: await makeHwid('revoked-host'),
      },
    });
    expect(revVer.status).toBe(403);
    expect(revVer.data.reason).toBe('license_denied');

    // Audit log preserves detailed "license_revoked" server-side
    const revAudit = sqlite.db
      .prepare(`SELECT details_json FROM audit_logs WHERE event_type = 'verify_denied' ORDER BY id DESC LIMIT 1`)
      .get() as { details_json: string };
    expect(JSON.parse(revAudit.details_json).reason).toBe('license_revoked');

    // Reactivate with past expires_at -> returns license_expired
    await callApp(env, '/api/admin/licenses/1', {
      method: 'PATCH',
      headers: adminHeaders,
      body: { status: 'active', expires_at: Math.floor(Date.now() / 1000) - 60 },
    });

    const expChal = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    expect(expChal.status).toBe(403);
    expect(expChal.data.reason).toBe('license_expired');
  });

  it('enforces Admin CSRF protections (Origin, X-LAUTH-Admin, JSON Content-Type), auth reject paths, weak-secret fail-closed, and failure lockout', async () => {
    const { env, sqlite } = createTestHarness({
      CF_ACCESS_TEAM_DOMAIN: 'team.cloudflareaccess.com',
      CF_ACCESS_AUD: 'aud-tag-123',
      ALLOWED_ORIGINS: 'https://admin.example.com',
    });
    const csrfOk = { 'X-LAUTH-Admin': '1' };

    // H3: Missing X-LAUTH-Admin header -> 403
    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
        })
      ).status
    ).toBe(403);

    // H3: Disallowed cross-origin Origin header -> 403
    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          headers: {
            ...csrfOk,
            Origin: 'https://evil.attacker.example',
            Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          },
        })
      ).status
    ).toBe(403);

    // H3: Cross-origin simple POST with text/plain Content-Type -> 415
    const rawFormReq = new Request('https://auth.example.com/api/admin/projects', {
      method: 'POST',
      headers: {
        'CF-Connecting-IP': '198.51.100.20',
        'X-LAUTH-Admin': '1',
        'Content-Type': 'text/plain',
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      },
      body: JSON.stringify({ id: 'csrf_proj', name: 'CSRF' }),
    });
    expect((await app.fetch(rawFormReq, env)).status).toBe(415);

    // Auth reject paths (with valid CSRF header)
    expect((await callApp(env, '/api/admin/projects', { method: 'GET', headers: csrfOk })).status).toBe(401);

    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          headers: { ...csrfOk, Authorization: 'Bearer totally-wrong-secret-key-0123456789' },
        })
      ).status
    ).toBe(401);

    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          headers: { ...csrfOk, 'Cf-Access-Authenticated-User-Email': 'boss@company.com' },
        })
      ).status
    ).toBe(401);

    const forgedJwt = `${toBase64Url(utf8ToBytes('{"alg":"RS256","kid":"k"}'))}.${toBase64Url(
      utf8ToBytes('{"email":"boss@company.com","aud":["aud-tag-123"],"iss":"https://team.cloudflareaccess.com","exp":9999999999}')
    )}.${toBase64Url(new Uint8Array(256))}`;

    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          headers: {
            ...csrfOk,
            'Cf-Access-Authenticated-User-Email': 'boss@company.com',
            'Cf-Access-Jwt-Assertion': forgedJwt,
          },
        })
      ).status
    ).toBe(401);

    // H7: Weak ADMIN_API_KEY (< 32 chars) fails closed with 500
    const weakEnv = { ...env, ADMIN_API_KEY: 'short-key-16char' };
    expect(
      (
        await callApp(weakEnv, '/api/admin/projects', {
          method: 'GET',
          cfIp: '198.51.100.33',
          headers: { ...csrfOk, Authorization: 'Bearer short-key-16char' },
        })
      ).status
    ).toBe(500);

    // Valid Bearer + allowed Origin + CSRF header -> 200
    expect(
      (
        await callApp(env, '/api/admin/projects', {
          method: 'GET',
          cfIp: '198.51.100.44',
          headers: {
            ...csrfOk,
            Origin: 'https://admin.example.com',
            Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          },
        })
      ).status
    ).toBe(200);

    // H7: Repeated failed admin auth attempts trigger 429 lockout & audit log rows
    let gotLockout = false;
    for (let i = 0; i < 12; i++) {
      const r = await callApp(env, '/api/admin/projects', {
        method: 'GET',
        cfIp: '198.51.100.99',
        headers: { ...csrfOk, Authorization: `Bearer wrong-guess-${i}-0123456789abcdef` },
      });
      if (r.status === 429) {
        gotLockout = true;
        break;
      }
    }
    expect(gotLockout).toBe(true);
    const failAudit = sqlite.db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'admin_auth_failed'`)
      .get() as { cnt: number };
    expect(failAudit.cnt).toBeGreaterThanOrEqual(10);
  });

  it('enforces active-key-only verification and bounded KEY_ROTATION_GRACE_SECONDS after rotation', async () => {
    const { env, sqlite } = createTestHarness({ KEY_ROTATION_GRACE_SECONDS: '0' });
    const { projectId, publicKeyB64, licenseKey } = await seedProjectAndLicense(env);
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };

    // Mint token with k1
    const hwid = await makeHwid('rot-host');
    const c1 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph1 = await makeClientX25519();
    const v1 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c1.data.nonce),
        client_eph_pub: eph1.pubB64,
        hwid,
      },
    });
    const b1 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v1.data as unknown as SealedEnvelope,
      eph1.privRaw,
      eph1.pubB64,
      fromBase64Url(publicKeyB64),
      projectId,
      String(c1.data.nonce)
    );

    // k1 works before rotation
    const hbBefore = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b1.token, hwid },
    });
    expect(hbBefore.status).toBe(200);

    // Rotate key k1 -> k2 (M6: returns warning when KEY_ROTATION_GRACE_SECONDS is 0)
    const rot = await callApp(env, `/api/admin/projects/${projectId}/rotate-key`, {
      method: 'POST',
      headers: adminHeaders,
      body: { rotate_asset_key: false },
    });
    expect(rot.status).toBe(200);
    expect(String(rot.data.warning ?? '')).toContain('KEY_ROTATION_GRACE_SECONDS is 0');
    const newPubB64 = String(rot.data.ed25519_public_key);

    // With KEY_ROTATION_GRACE_SECONDS="0": old k1 token is immediately rejected!
    const hbAfterZeroGrace = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b1.token, hwid },
    });
    expect(hbAfterZeroGrace.status).toBe(401);
    expect(hbAfterZeroGrace.data.reason).toBe('invalid_token_signature');

    // New k2 token is accepted
    const c2 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph2 = await makeClientX25519();
    const v2 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c2.data.nonce),
        client_eph_pub: eph2.pubB64,
        hwid,
      },
    });
    const b2 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v2.data as unknown as SealedEnvelope,
      eph2.privRaw,
      eph2.pubB64,
      fromBase64Url(newPubB64),
      projectId,
      String(c2.data.nonce)
    );
    const hbK2 = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b2.token, hwid },
    });
    expect(hbK2.status).toBe(200);

    // With explicit KEY_ROTATION_GRACE_SECONDS="3600": recently retired k1 is accepted during grace...
    env.KEY_ROTATION_GRACE_SECONDS = '3600';
    const hbWithinGrace = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b1.token, hwid },
    });
    expect(hbWithinGrace.status).toBe(200);

    // ...and rejected once retired_at is older than the grace window!
    const expiredRetirement = Math.floor(Date.now() / 1000) - 7200;
    sqlite.db
      .prepare(`UPDATE project_keys SET retired_at = ? WHERE project_id = ? AND is_active = 0`)
      .run(expiredRetirement, projectId);

    const hbPastGrace = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b1.token, hwid },
    });
    expect(hbPastGrace.status).toBe(401);
    expect(hbPastGrace.data.reason).toBe('invalid_token_signature');
  });

  it('requires CF-Connecting-IP (ignores X-Forwarded-For) unless ALLOW_LOCAL_DEV_IP=true and hides internal 500 messages', async () => {
    const { env } = createTestHarness();

    // Missing CF-Connecting-IP with spoofed X-Forwarded-For -> rejected with 400
    const noCfIp = await callApp(env, '/api/challenge', {
      cfIp: null,
      headers: { 'X-Forwarded-For': '203.0.113.7' },
      body: { project_id: 'any_proj', license_key: 'ANY-KEY-1234-5678' },
    });
    expect(noCfIp.status).toBe(400);
    expect(noCfIp.data.reason).toBe('missing_client_ip');

    // Explicit dev flag allows local fallback without CF-Connecting-IP
    env.ALLOW_LOCAL_DEV_IP = 'true';
    const withDevFlag = await callApp(env, '/api/challenge', {
      cfIp: null,
      body: { project_id: 'any_proj', license_key: 'ANY-KEY-1234-5678' },
    });
    expect(withDevFlag.status).toBe(403);
    expect(withDevFlag.data.reason).toBe('license_denied');

    // 500 error handler logs server-side and returns ONLY generic error (never err.message)
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const brokenEnv = {
      ...env,
      DB: {
        prepare: () => {
          throw new Error('SECRET_SQLITE_INTERNAL_DETAIL_DO_NOT_LEAK');
        },
      } as unknown as D1Database,
    };
    const errRes = await callApp(brokenEnv, '/api/challenge', {
      body: { project_id: 'any_proj', license_key: 'ANY-KEY-1234-5678' },
    });
    expect(errRes.status).toBe(500);
    expect(errRes.data).toEqual({ error: 'Internal Server Error' });
    expect(JSON.stringify(errRes.data)).not.toContain('SECRET_SQLITE_INTERNAL_DETAIL');
    errSpy.mockRestore();
  });

  it('prevents HWID drift laundering (H2) and validates heartbeat against D1 baseline without token hwid_components (H1)', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId, publicKeyB64, licenseKey } = await seedProjectAndLicense(env, {
      maxMachines: 1,
    });

    const baseHwid = await makeHwid('original-pc');

    // Step 1: Initial activation binds original baseline [smbios, mguid, disk, cpu]
    const c1 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph1 = await makeClientX25519();
    const v1 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c1.data.nonce),
        client_eph_pub: eph1.pubB64,
        hwid: baseHwid,
      },
    });
    expect(v1.status).toBe(200);

    // Step 2: 3/4 drift (upgraded disk) succeeds, but MUST NOT overwrite stored baseline!
    const alt = await makeHwid('attacker-pc');
    const drift1: HwidPayload = {
      ...baseHwid,
      disk: alt.disk,
      machine_id: toHex(
        await sha256(utf8ToBytes(`${baseHwid.smbios}|${baseHwid.machine_guid}|${alt.disk}|${baseHwid.cpu}`))
      ),
    };
    const c2 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph2 = await makeClientX25519();
    const v2 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c2.data.nonce),
        client_eph_pub: eph2.pubB64,
        hwid: drift1,
      },
    });
    expect(v2.status).toBe(200);

    const storedAct = sqlite.db
      .prepare(`SELECT machine_id, components_json FROM activations LIMIT 1`)
      .get() as { machine_id: string; components_json: string };
    expect(storedAct.machine_id).toBe(baseHwid.machine_id);
    expect(JSON.parse(storedAct.components_json).disk).toBe(baseHwid.disk);

    // Step 3: Laundering attempt (now change CPU too -> 3/4 of drift1, but only 2/4 of original baseline!)
    const drift2: HwidPayload = {
      ...drift1,
      cpu: alt.cpu,
      machine_id: toHex(
        await sha256(utf8ToBytes(`${baseHwid.smbios}|${baseHwid.machine_guid}|${alt.disk}|${alt.cpu}`))
      ),
    };
    const c3 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const v3 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c3.data.nonce),
        client_eph_pub: (await makeClientX25519()).pubB64,
        hwid: drift2,
      },
    });
    expect(v3.status).toBe(403);
    expect(v3.data.reason).toBe('machine_limit_reached');

    // Heartbeat with drifted token verifies against D1 baseline cleanly, rejects 2/4 mismatch
    const b2 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v2.data as unknown as SealedEnvelope,
      eph2.privRaw,
      eph2.pubB64,
      fromBase64Url(publicKeyB64),
      projectId,
      String(c2.data.nonce)
    );
    expect(
      (await callApp(env, '/api/heartbeat', { body: { project_id: projectId, token: b2.token, hwid: drift1 } }))
        .status
    ).toBe(200);
    expect(
      (await callApp(env, '/api/heartbeat', { body: { project_id: projectId, token: b2.token, hwid: drift2 } }))
        .status
    ).toBe(403);
  });

  it('enforces per-action entitlements on /api/compute/:action (H6) and flags abuse without DoS auto-suspend by default (M4)', async () => {
    const { env, sqlite } = createTestHarness();
    // Standard license WITHOUT 'export' entitlement
    const std = await seedProjectAndLicense(env, {
      projectId: 'ent_proj',
      maxMachines: 1,
      entitlements: ['standard'],
    });

    const hwid = await makeHwid('ent-pc');
    const c1 = await callApp(env, '/api/challenge', {
      body: { project_id: std.projectId, license_key: std.licenseKey },
    });
    const eph = await makeClientX25519();
    const v1 = await callApp(env, '/api/verify', {
      body: {
        project_id: std.projectId,
        license_key: std.licenseKey,
        nonce: String(c1.data.nonce),
        client_eph_pub: eph.pubB64,
        hwid,
      },
    });
    const b1 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v1.data as unknown as SealedEnvelope,
      eph.privRaw,
      eph.pubB64,
      fromBase64Url(std.publicKeyB64),
      std.projectId,
      String(c1.data.nonce)
    );

    // H6: Missing 'export' entitlement -> 403 missing_entitlement
    const deniedComp = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: std.projectId, token: b1.token, hwid, input: { target: '4k' } },
    });
    expect(deniedComp.status).toBe(403);
    expect(deniedComp.data.reason).toBe('missing_entitlement');

    // Grant 'export' entitlement on a second license -> 200 ok
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };
    const proLic = await callApp(env, '/api/admin/licenses', {
      method: 'POST',
      headers: adminHeaders,
      body: {
        project_id: std.projectId,
        max_machines: 1,
        entitlements: ['standard', 'export'],
      },
    });
    const proKey = (proLic.data.license_keys as string[])[0];
    const c2 = await callApp(env, '/api/challenge', {
      body: { project_id: std.projectId, license_key: proKey },
    });
    const eph2 = await makeClientX25519();
    const v2 = await callApp(env, '/api/verify', {
      body: {
        project_id: std.projectId,
        license_key: proKey,
        nonce: String(c2.data.nonce),
        client_eph_pub: eph2.pubB64,
        hwid,
      },
    });
    const b2 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v2.data as unknown as SealedEnvelope,
      eph2.privRaw,
      eph2.pubB64,
      fromBase64Url(std.publicKeyB64),
      std.projectId,
      String(c2.data.nonce)
    );
    const okComp = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: std.projectId, token: b2.token, hwid, input: { target: '4k' } },
    });
    expect(okComp.status).toBe(200);
    expect(okComp.data.status).toBe('ok');

    // [5] Token + WRONG HWID on /api/compute -> 403 hwid_mismatch
    const wrongHwidComp = await callApp(env, '/api/compute/derive-export-token', {
      body: {
        project_id: std.projectId,
        token: b2.token,
        hwid: await makeHwid('different-stolen-pc'),
        input: { target: '4k' },
      },
    });
    expect(wrongHwidComp.status).toBe(403);
    expect(wrongHwidComp.data.reason).toBe('hwid_mismatch');

    // M4: 5 unauthorized distinct HWIDs flag suspected_key_leak_flagged without suspending the license
    for (let i = 0; i < 5; i++) {
      const ch = await callApp(env, '/api/challenge', {
        body: { project_id: std.projectId, license_key: std.licenseKey },
      });
      if (ch.status !== 200) break;
      await callApp(env, '/api/verify', {
        body: {
          project_id: std.projectId,
          license_key: std.licenseKey,
          nonce: String(ch.data.nonce),
          client_eph_pub: (await makeClientX25519()).pubB64,
          hwid: await makeHwid(`flood-pc-${i}`),
        },
      });
    }
    const licRow = sqlite.db
      .prepare(`SELECT status FROM licenses WHERE license_key = ?`)
      .get(std.licenseKey) as { status: string };
    expect(licRow.status).toBe('active');
    const flagged = sqlite.db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'suspected_key_leak_flagged'`)
      .get() as { cnt: number };
    expect(flagged.cnt).toBeGreaterThanOrEqual(1);
  });

  it('logs suspected_key_sharing on exact HWID from a second IP and rejects 2-component HWID ([4])', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env, { projectId: 'share_proj' });
    const hwid = await makeHwid('shared-clone-pc');

    // 1st activation from IP 1
    const c1 = await callApp(env, '/api/challenge', {
      cfIp: '203.0.113.10',
      body: { project_id: projectId, license_key: licenseKey },
    });
    const v1 = await callApp(env, '/api/verify', {
      cfIp: '203.0.113.10',
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c1.data.nonce),
        client_eph_pub: (await makeClientX25519()).pubB64,
        hwid,
      },
    });
    expect(v1.status).toBe(200);

    // Same exact HWID replayed from a 2nd distinct IP -> logs suspected_key_sharing
    const c2 = await callApp(env, '/api/challenge', {
      cfIp: '203.0.113.20',
      body: { project_id: projectId, license_key: licenseKey },
    });
    const v2 = await callApp(env, '/api/verify', {
      cfIp: '203.0.113.20',
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c2.data.nonce),
        client_eph_pub: (await makeClientX25519()).pubB64,
        hwid,
      },
    });
    expect(v2.status).toBe(200);
    const shareLog = sqlite.db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'suspected_key_sharing'`)
      .get() as { cnt: number };
    expect(shareLog.cnt).toBeGreaterThanOrEqual(1);

    // 2-component HWID against 4-component baseline -> rejected (400 insufficient_hwid_entropy)
    const sparseHwid: HwidPayload = {
      machine_id: '7'.repeat(64),
      smbios: hwid.smbios,
      machine_guid: hwid.machine_guid,
      disk: '',
      cpu: '',
    };
    const c3 = await callApp(env, '/api/challenge', {
      cfIp: '203.0.113.10',
      body: { project_id: projectId, license_key: licenseKey },
    });
    const v3 = await callApp(env, '/api/verify', {
      cfIp: '203.0.113.10',
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c3.data.nonce),
        client_eph_pub: (await makeClientX25519()).pubB64,
        hwid: sparseHwid,
      },
    });
    expect(v3.status).toBe(400);
    expect(v3.data.reason).toBe('insufficient_hwid_entropy');
  });

  it('rejects token without kid ([5]), blocks known dev secrets ([6]), requires CF-Connecting-IP on admin, and omits wildcard CORS (P3)', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env, { projectId: 'strict_proj' });
    const hwid = await makeHwid('strict-pc');

    // Sign a token with the active private key but OMITTING `kid`
    const keyRow = sqlite.db
      .prepare(`SELECT * FROM project_keys WHERE project_id = ? AND is_active = 1 LIMIT 1`)
      .get(projectId) as { kid: string; ed25519_private_key_enc: string };
    const privSeed = await decryptAtRest(
      keyRow.ed25519_private_key_enc,
      env.MASTER_ENCRYPTION_KEY,
      `project-ed25519:${projectId}:${keyRow.kid}`
    );
    const now = Math.floor(Date.now() / 1000);
    const noKidToken = await signLicenseToken(
      {
        v: 1,
        jti: 'jti-no-kid',
        project_id: projectId,
        license_id: 1,
        machine_id: hwid.machine_id,
        entitlements: ['pro', 'export'],
        nonce: 'n',
        iat: now,
        nbf: now,
        refresh_after: now + 3600,
        exp: now + 7200,
      },
      privSeed
    );

    const noKidRes = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: projectId, token: noKidToken, hwid, input: { target: 'x' } },
    });
    expect(noKidRes.status).toBe(401);
    expect(noKidRes.data.reason).toBe('invalid_token_signature');

    // [6] Known dev secret guard returns 500 on admin routes
    const devSecretEnv = {
      ...env,
      ADMIN_API_KEY: 'lauth-local-dev-admin-key-4c8a1e9f3b7d2056a4c9e1f8b3d7250a',
    };
    const devRes = await callApp(devSecretEnv, '/api/admin/projects', {
      method: 'GET',
      headers: {
        'X-LAUTH-Admin': '1',
        Authorization: `Bearer ${devSecretEnv.ADMIN_API_KEY}`,
      },
    });
    expect(devRes.status).toBe(500);
    expect(String(devRes.data.error)).toContain('Rotate secrets');

    // P3: Admin route without CF-Connecting-IP returns 400 (no shared fallback bucket)
    const noIpAdmin = await callApp(env, '/api/admin/projects', {
      method: 'GET',
      cfIp: null,
      headers: {
        'X-LAUTH-Admin': '1',
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      },
    });
    expect(noIpAdmin.status).toBe(400);

    // P3: No Origin header -> CORS must NOT emit Access-Control-Allow-Origin: *
    const noOriginRes = await callApp(env, '/api/admin/projects', {
      method: 'GET',
      headers: {
        'X-LAUTH-Admin': '1',
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      },
    });
    expect(noOriginRes.status).toBe(200);
    expect(noOriginRes.headers.get('Access-Control-Allow-Origin')).toBeNull();
  });

  it('enforces live D1 entitlements on /api/compute and /api/heartbeat immediately after downgrade (F1)', async () => {
    const { env } = createTestHarness();
    const { projectId, publicKeyB64, licenseKey } = await seedProjectAndLicense(env, {
      projectId: 'live_ent_proj',
      entitlements: ['standard', 'export'],
    });
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };

    const hwid = await makeHwid('ent-live-pc');
    const c1 = await callApp(env, '/api/challenge', {
      body: { project_id: projectId, license_key: licenseKey },
    });
    const eph = await makeClientX25519();
    const v1 = await callApp(env, '/api/verify', {
      body: {
        project_id: projectId,
        license_key: licenseKey,
        nonce: String(c1.data.nonce),
        client_eph_pub: eph.pubB64,
        hwid,
      },
    });
    expect(v1.status).toBe(200);
    const b1 = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
      v1.data as unknown as SealedEnvelope,
      eph.privRaw,
      eph.pubB64,
      fromBase64Url(publicKeyB64),
      projectId,
      String(c1.data.nonce)
    );

    // Before downgrade: compute succeeds with 'export'
    const beforeComp = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: projectId, token: b1.token, hwid, input: { target: 'v1' } },
    });
    expect(beforeComp.status).toBe(200);

    // Downgrade entitlements in D1 (remove 'export') while old token is still unexpired
    const patchRes = await callApp(env, '/api/admin/licenses/1', {
      method: 'PATCH',
      headers: adminHeaders,
      body: { entitlements: ['standard'] },
    });
    expect(patchRes.status).toBe(200);

    // Old token must immediately get 403 missing_entitlement on /api/compute
    const afterComp = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: projectId, token: b1.token, hwid, input: { target: 'v1' } },
    });
    expect(afterComp.status).toBe(403);
    expect(afterComp.data.reason).toBe('missing_entitlement');

    // /api/heartbeat reflects live D1 entitlements and flags should_refresh=true
    const hb = await callApp(env, '/api/heartbeat', {
      body: { project_id: projectId, token: b1.token, hwid },
    });
    expect(hb.status).toBe(200);
    expect(hb.data.entitlements).toEqual(['standard']);
    expect(hb.data.should_refresh).toBe(true);
  });

  it('enforces per-license compute quota without affecting other licenses (F2)', async () => {
    const { env } = createTestHarness({ COMPUTE_PER_LICENSE_PER_MINUTE: '3' });
    const { projectId, publicKeyB64, licenseKey: keyA } = await seedProjectAndLicense(env, {
      projectId: 'quota_proj',
      entitlements: ['standard', 'export'],
    });
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };
    const licBRes = await callApp(env, '/api/admin/licenses', {
      method: 'POST',
      headers: adminHeaders,
      body: { project_id: projectId, max_machines: 1, entitlements: ['standard', 'export'] },
    });
    const keyB = (licBRes.data.license_keys as string[])[0];

    const activate = async (key: string, seed: string) => {
      const hwid = await makeHwid(seed);
      const ch = await callApp(env, '/api/challenge', {
        body: { project_id: projectId, license_key: key },
      });
      const eph = await makeClientX25519();
      const ver = await callApp(env, '/api/verify', {
        body: {
          project_id: projectId,
          license_key: key,
          nonce: String(ch.data.nonce),
          client_eph_pub: eph.pubB64,
          hwid,
        },
      });
      const bundle = await openResponseEnvelope<{ token: { payload: string; signature: string } }>(
        ver.data as unknown as SealedEnvelope,
        eph.privRaw,
        eph.pubB64,
        fromBase64Url(publicKeyB64),
        projectId,
        String(ch.data.nonce)
      );
      return { token: bundle.token, hwid };
    };

    const sessA = await activate(keyA, 'quota-host-a');
    const sessB = await activate(keyB, 'quota-host-b');

    // First 3 calls succeed, 4th (N+1) hits 429 compute_rate_limited
    for (let i = 0; i < 3; i++) {
      const r = await callApp(env, '/api/compute/derive-export-token', {
        body: { project_id: projectId, token: sessA.token, hwid: sessA.hwid, input: { target: `t${i}` } },
      });
      expect(r.status).toBe(200);
    }
    const overLimit = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: projectId, token: sessA.token, hwid: sessA.hwid, input: { target: 't3' } },
    });
    expect(overLimit.status).toBe(429);
    expect(overLimit.data.reason).toBe('compute_rate_limited');
    expect(overLimit.headers.get('Retry-After')).toBeTruthy();

    // License B on the same IP is completely unaffected
    const otherRes = await callApp(env, '/api/compute/derive-export-token', {
      body: { project_id: projectId, token: sessB.token, hwid: sessB.hwid, input: { target: 'tb' } },
    });
    expect(otherRes.status).toBe(200);
  });

  it('deduplicates challenge_denied audit rows to 1 per (license_key, reason) per hour across 100 calls (F3)', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId, licenseKey } = await seedProjectAndLicense(env, { projectId: 'dedupe_proj' });
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };

    await callApp(env, '/api/admin/licenses/1', {
      method: 'PATCH',
      headers: adminHeaders,
      body: { status: 'revoked' },
    });

    // Send 100 challenge calls across 2 IPs (50 each, under 60/min IP limit so all 100 reach the handler)
    for (let i = 0; i < 100; i++) {
      const ip = i < 50 ? '198.51.100.71' : '198.51.100.72';
      const r = await callApp(env, '/api/challenge', {
        cfIp: ip,
        body: { project_id: projectId, license_key: licenseKey },
      });
      expect(r.status).toBe(403);
      expect(r.data.reason).toBe('license_denied');
    }

    const row = sqlite.db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'challenge_denied' AND license_key = ?`)
      .get(licenseKey) as { cnt: number };
    expect(row.cnt).toBe(1);
  });

  it('derives unique next kid from max existing suffix even after deleting an old project_keys row (F4)', async () => {
    const { env, sqlite } = createTestHarness();
    const { projectId } = await seedProjectAndLicense(env, { projectId: 'rot_gap_proj' });
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };

    // Rotate k1 -> k2
    const r1 = await callApp(env, `/api/admin/projects/${projectId}/rotate-key`, {
      method: 'POST',
      headers: adminHeaders,
      body: { rotate_asset_key: true },
    });
    expect(r1.status).toBe(200);
    expect(r1.data.kid).toBe(`${projectId}_k2`);

    // Delete retired k1 row so COUNT(*) drops back to 1
    sqlite.db
      .prepare(`DELETE FROM project_keys WHERE project_id = ? AND kid = ?`)
      .run(projectId, `${projectId}_k1`);

    // Rotate again -> must mint k3 (no UNIQUE collision on k2!)
    const r2 = await callApp(env, `/api/admin/projects/${projectId}/rotate-key`, {
      method: 'POST',
      headers: adminHeaders,
      body: { rotate_asset_key: true },
    });
    expect(r2.status).toBe(200);
    expect(r2.data.kid).toBe(`${projectId}_k3`);
  });

  it('logs same-IP duplicate HWID sharing across 2 activations and triggers configurable cooldown at 3 distinct IPs (F5b)', async () => {
    const { env, sqlite } = createTestHarness({ ABUSE_COOLDOWN_SECONDS: '90' });
    const { projectId, licenseKey: key1 } = await seedProjectAndLicense(env, {
      projectId: 'f5b_proj',
    });
    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      'X-LAUTH-Admin': '1',
    };
    const lic2Res = await callApp(env, '/api/admin/licenses', {
      method: 'POST',
      headers: adminHeaders,
      body: { project_id: projectId, max_machines: 1 },
    });
    const key2 = (lic2Res.data.license_keys as string[])[0];

    // Part 1: Two distinct activations with identical HWID JSON on ONE IP -> log-only suspected_key_sharing
    const sharedHwid = await makeHwid('same-ip-cloned-vm');
    const singleIp = '203.0.113.55';
    for (const k of [key1, key2]) {
      const ch = await callApp(env, '/api/challenge', {
        cfIp: singleIp,
        body: { project_id: projectId, license_key: k },
      });
      expect(ch.status).toBe(200);
      const ver = await callApp(env, '/api/verify', {
        cfIp: singleIp,
        body: {
          project_id: projectId,
          license_key: k,
          nonce: String(ch.data.nonce),
          client_eph_pub: (await makeClientX25519()).pubB64,
          hwid: sharedHwid,
        },
      });
      expect(ver.status).toBe(200);
    }

    const sameIpLogs = sqlite.db
      .prepare(
        `SELECT details_json FROM audit_logs WHERE project_id = ? AND event_type = 'suspected_key_sharing'`
      )
      .all(projectId) as Array<{ details_json: string }>;
    expect(sameIpLogs.length).toBeGreaterThanOrEqual(1);
    expect(sameIpLogs.some((r) => JSON.parse(r.details_json).reason === 'same_ip_duplicate_hwid')).toBe(
      true
    );

    // Part 2: Cooldown fires at distinct_ips >= 3 with configurable ABUSE_COOLDOWN_SECONDS (90s), auto-suspend stays off
    for (const ip of ['203.0.113.61', '203.0.113.62']) {
      const ch = await callApp(env, '/api/challenge', {
        cfIp: ip,
        body: { project_id: projectId, license_key: key1 },
      });
      expect(ch.status).toBe(200);
      const ver = await callApp(env, '/api/verify', {
        cfIp: ip,
        body: {
          project_id: projectId,
          license_key: key1,
          nonce: String(ch.data.nonce),
          client_eph_pub: (await makeClientX25519()).pubB64,
          hwid: sharedHwid,
        },
      });
      expect(ver.status).toBe(200);
    }

    // Now key1 has seen 3 distinct IPs (.55, .61, .62) -> next call immediately hits 429 cooldown (~90s)
    const cooled = await callApp(env, '/api/challenge', {
      cfIp: '203.0.113.62',
      body: { project_id: projectId, license_key: key1 },
    });
    expect(cooled.status).toBe(429);
    expect(cooled.data.reason).toBe('rate_limited');
    expect(Number(cooled.data.retry_after)).toBeGreaterThan(60);

    // Auto-suspend threshold remains 0 -> license is still active
    const licRow = sqlite.db
      .prepare(`SELECT status FROM licenses WHERE license_key = ?`)
      .get(key1) as { status: string };
    expect(licRow.status).toBe('active');
  });

  it('rejects retired plaintext .dev.vars secrets with 500 on admin routes (F6)', async () => {
    const { env } = createTestHarness();
    const oldAdminEnv = {
      ...env,
      ADMIN_API_KEY: '3e9b5c1f8a2d6047e1c9a5b3f8d27406a9c1e5b7d3f28064c1a9e7b5d3f10824',
    };
    const r1 = await callApp(oldAdminEnv, '/api/admin/projects', {
      method: 'GET',
      headers: {
        'X-LAUTH-Admin': '1',
        Authorization: `Bearer ${oldAdminEnv.ADMIN_API_KEY}`,
      },
    });
    expect(r1.status).toBe(500);

    const oldMasterEnv = {
      ...env,
      MASTER_ENCRYPTION_KEY: '7a4d91c8e503f2b6a18d7e42c9f053b16e8a4c2d9f7103b5e8a2c4f6d901b7e3',
    };
    const r2 = await callApp(oldMasterEnv, '/api/admin/projects', {
      method: 'GET',
      headers: {
        'X-LAUTH-Admin': '1',
        Authorization: `Bearer ${oldMasterEnv.ADMIN_API_KEY}`,
      },
    });
    expect(r2.status).toBe(500);
  });
});
