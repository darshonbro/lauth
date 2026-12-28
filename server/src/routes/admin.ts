import { Hono } from 'hono';
import {
  decryptAtRest,
  encryptAtRest,
  generateEd25519KeyPair,
  generateLicenseKey,
  randomBytes,
  toBase64Url,
} from '../crypto';
import { adminAuth, type AdminVariables } from '../middleware/admin-auth';
import {
  CreateLicenseSchema,
  CreateProjectSchema,
  UpdateLicenseSchema,
  UpdateProjectSchema,
  type Env,
  type LicenseRow,
  type ProjectKeyRow,
  type ProjectRow,
} from '../types';

export const adminRoutes = new Hono<{ Bindings: Env; Variables: AdminVariables }>();

adminRoutes.use('*', adminAuth);

async function writeAdminAudit(
  env: Env,
  actor: string,
  eventType: string,
  projectId: string | null,
  licenseKey: string | null,
  details: Record<string, unknown>
) {
  await env.DB.prepare(
    `INSERT INTO audit_logs (project_id, license_key, actor, event_type, ip_address, details_json, created_at)
     VALUES (?, ?, ?, ?, '', ?, ?)`
  )
    .bind(projectId, licenseKey, actor, eventType, JSON.stringify(details), Math.floor(Date.now() / 1000))
    .run();
}

/**
 * Dashboard summary stats
 */
adminRoutes.get('/stats', async (c) => {
  const [projects, activeLicenses, revokedLicenses, activations, recentEvents] = await Promise.all([
    c.env.DB.prepare(`SELECT COUNT(*) AS count FROM projects`).first<{ count: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS count FROM licenses WHERE status = 'active'`).first<{ count: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS count FROM licenses WHERE status != 'active'`).first<{ count: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS count FROM activations`).first<{ count: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS count FROM audit_logs WHERE created_at > ?`)
      .bind(Math.floor(Date.now() / 1000) - 86400)
      .first<{ count: number }>(),
  ]);

  return c.json({
    projects: projects?.count ?? 0,
    active_licenses: activeLicenses?.count ?? 0,
    inactive_licenses: revokedLicenses?.count ?? 0,
    total_activations: activations?.count ?? 0,
    events_24h: recentEvents?.count ?? 0,
  });
});

/**
 * List all projects with active Ed25519 public key & license/activation counts
 */
adminRoutes.get('/projects', async (c) => {
  const rows = await c.env.DB.prepare(
    `SELECT
       p.*,
       k.kid AS active_kid,
       k.ed25519_public_key AS public_key,
       (SELECT COUNT(*) FROM licenses l WHERE l.project_id = p.id) AS license_count,
       (SELECT COUNT(*) FROM activations a WHERE a.project_id = p.id) AS activation_count
     FROM projects p
     LEFT JOIN project_keys k ON k.project_id = p.id AND k.is_active = 1
     ORDER BY p.created_at DESC`
  ).all();

  const projects = (rows.results ?? []).map((row: Record<string, unknown>) => ({
    ...row,
    feature_config: JSON.parse(String(row.feature_config_json ?? '{}')),
  }));

  return c.json({ projects });
});

/**
 * Create a new project + auto-generate isolated Ed25519 keypair + 32-byte AES asset key
 */
adminRoutes.post('/projects', async (c) => {
  const parsed = CreateProjectSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: 'Invalid project payload', details: parsed.error.flatten() }, 400);
  }

  const { id, name, description, feature_config } = parsed.data;
  const nowSec = Math.floor(Date.now() / 1000);

  const existing = await c.env.DB.prepare(`SELECT id FROM projects WHERE id = ?`).bind(id).first();
  if (existing) {
    return c.json({ error: `Project '${id}' already exists` }, 409);
  }

  const keyPair = await generateEd25519KeyPair();
  const assetKey = randomBytes(32);
  const kid = `${id}_k1`;

  const privEnc = await encryptAtRest(
    keyPair.privateKey,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-ed25519:${id}:${kid}`
  );
  const assetKeyEnc = await encryptAtRest(
    assetKey,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-asset:${id}:${kid}`
  );
  const pubB64 = toBase64Url(keyPair.publicKey);

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO projects (id, name, description, feature_config_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(id, name, description, JSON.stringify(feature_config), nowSec, nowSec),
    c.env.DB.prepare(
      `INSERT INTO project_keys (project_id, kid, ed25519_public_key, ed25519_private_key_enc, asset_key_enc, is_active, created_at)
       VALUES (?, ?, ?, ?, ?, 1, ?)`
    ).bind(id, kid, pubB64, privEnc, assetKeyEnc, nowSec),
  ]);

  await writeAdminAudit(c.env, c.get('adminActor'), 'project_created', id, null, { kid, name });

  return c.json(
    {
      project: { id, name, description, feature_config, created_at: nowSec },
      active_kid: kid,
      ed25519_public_key: pubB64,
      asset_key: toBase64Url(assetKey),
    },
    201
  );
});

/**
 * Update project metadata / feature_config
 */
adminRoutes.patch('/projects/:id', async (c) => {
  const id = c.req.param('id');
  const parsed = UpdateProjectSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: 'Invalid update payload', details: parsed.error.flatten() }, 400);
  }

  const existing = await c.env.DB.prepare(`SELECT * FROM projects WHERE id = ?`).bind(id).first<ProjectRow>();
  if (!existing) {
    return c.json({ error: 'Project not found' }, 404);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const nextName = parsed.data.name ?? existing.name;
  const nextDesc = parsed.data.description ?? existing.description;
  const nextCfg = parsed.data.feature_config
    ? JSON.stringify(parsed.data.feature_config)
    : existing.feature_config_json;

  await c.env.DB.prepare(
    `UPDATE projects SET name = ?, description = ?, feature_config_json = ?, updated_at = ? WHERE id = ?`
  )
    .bind(nextName, nextDesc, nextCfg, nowSec, id)
    .run();

  await writeAdminAudit(c.env, c.get('adminActor'), 'project_updated', id, null, { name: nextName });

  return c.json({
    project: {
      id,
      name: nextName,
      description: nextDesc,
      feature_config: JSON.parse(nextCfg),
      updated_at: nowSec,
    },
  });
});

/**
 * Retrieve decrypted build-time asset key for a project (used by lauth-cli encrypt-asset)
 */
adminRoutes.get('/projects/:id/asset-key', async (c) => {
  const id = c.req.param('id');
  const activeKey = await c.env.DB.prepare(
    `SELECT * FROM project_keys WHERE project_id = ? AND is_active = 1 ORDER BY id DESC LIMIT 1`
  )
    .bind(id)
    .first<ProjectKeyRow>();

  if (!activeKey) {
    return c.json({ error: 'Project or active key not found' }, 404);
  }

  const assetKey = await decryptAtRest(
    activeKey.asset_key_enc,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-asset:${activeKey.project_id}:${activeKey.kid}`,
    c.env.MASTER_ENCRYPTION_KEY_PREV
  );

  await writeAdminAudit(c.env, c.get('adminActor'), 'asset_key_exported', id, null, {
    kid: activeKey.kid,
  });

  return c.json({
    project_id: id,
    kid: activeKey.kid,
    ed25519_public_key: activeKey.ed25519_public_key,
    asset_key: toBase64Url(assetKey),
  });
});

/**
 * Rotate project signing keypair (and optionally asset key)
 */
adminRoutes.post('/projects/:id/rotate-key', async (c) => {
  const id = c.req.param('id');
  const body = (await c.req.json().catch(() => ({}))) as { rotate_asset_key?: boolean };

  const currentKey = await c.env.DB.prepare(
    `SELECT * FROM project_keys WHERE project_id = ? AND is_active = 1 ORDER BY id DESC LIMIT 1`
  )
    .bind(id)
    .first<ProjectKeyRow>();

  if (!currentKey) {
    return c.json({ error: 'Project not found' }, 404);
  }

  // F4: Derive next kid suffix from the highest existing numeric suffix (immune to deleted rows)
  const existingKeys = await c.env.DB.prepare(
    `SELECT kid FROM project_keys WHERE project_id = ?`
  )
    .bind(id)
    .all<{ kid: string }>();

  const kidPrefix = `${id}_k`;
  let maxSuffix = 0;
  for (const row of existingKeys.results ?? []) {
    if (row.kid.startsWith(kidPrefix)) {
      const n = Number.parseInt(row.kid.slice(kidPrefix.length), 10);
      if (Number.isFinite(n) && n > maxSuffix) {
        maxSuffix = n;
      }
    }
  }
  const nextVersion = maxSuffix + 1;
  const kid = `${id}_k${nextVersion}`;
  const nowSec = Math.floor(Date.now() / 1000);

  const keyPair = await generateEd25519KeyPair();
  const shouldRotateAsset = body.rotate_asset_key !== false;
  const assetKey = shouldRotateAsset
    ? randomBytes(32)
    : await decryptAtRest(
        currentKey.asset_key_enc,
        c.env.MASTER_ENCRYPTION_KEY,
        `project-asset:${currentKey.project_id}:${currentKey.kid}`,
        c.env.MASTER_ENCRYPTION_KEY_PREV
      );

  const privEnc = await encryptAtRest(
    keyPair.privateKey,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-ed25519:${id}:${kid}`
  );
  const assetKeyEnc = await encryptAtRest(
    assetKey,
    c.env.MASTER_ENCRYPTION_KEY,
    `project-asset:${id}:${kid}`
  );
  const pubB64 = toBase64Url(keyPair.publicKey);

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE project_keys SET is_active = 0, retired_at = COALESCE(retired_at, ?) WHERE project_id = ? AND is_active = 1`
    ).bind(nowSec, id),
    c.env.DB.prepare(
      `INSERT INTO project_keys (project_id, kid, ed25519_public_key, ed25519_private_key_enc, asset_key_enc, is_active, retired_at, created_at)
       VALUES (?, ?, ?, ?, ?, 1, NULL, ?)`
    ).bind(id, kid, pubB64, privEnc, assetKeyEnc, nowSec),
  ]);

  await writeAdminAudit(c.env, c.get('adminActor'), 'project_key_rotated', id, null, {
    new_kid: kid,
    rotated_asset_key: Boolean(body.rotate_asset_key),
  });

  const graceSec = Math.max(0, Number(c.env.KEY_ROTATION_GRACE_SECONDS ?? '0'));
  const warning =
    graceSec === 0
      ? 'KEY_ROTATION_GRACE_SECONDS is 0: existing tokens signed by the retired key are immediately rejected by server endpoints (/api/heartbeat, /api/compute) until clients re-verify.'
      : undefined;

  return c.json({
    project_id: id,
    kid,
    ed25519_public_key: pubB64,
    asset_key: toBase64Url(assetKey),
    ...(warning ? { warning } : {}),
  });
});

/**
 * List licenses with filters
 */
adminRoutes.get('/licenses', async (c) => {
  const projectId = c.req.query('project_id');
  const status = c.req.query('status');
  const q = c.req.query('q')?.trim();

  const clauses: string[] = [];
  const params: unknown[] = [];

  if (projectId) {
    clauses.push('l.project_id = ?');
    params.push(projectId);
  }
  if (status) {
    clauses.push('l.status = ?');
    params.push(status);
  }
  if (q) {
    clauses.push('(l.license_key LIKE ? OR l.customer_label LIKE ? OR l.notes LIKE ?)');
    params.push(`%${q}%`, `%${q}%`, `%${q}%`);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const sql = `
    SELECT
      l.*,
      (SELECT COUNT(*) FROM activations a WHERE a.license_id = l.id) AS activation_count
    FROM licenses l
    ${where}
    ORDER BY l.created_at DESC
    LIMIT 200
  `;

  const result = await c.env.DB.prepare(sql).bind(...params).all();
  const licenses = (result.results ?? []).map((row: Record<string, unknown>) => ({
    ...row,
    entitlements: JSON.parse(String(row.entitlements_json ?? '["standard"]')),
  }));

  return c.json({ licenses });
});

/**
 * Create 1..100 license keys for a project
 */
adminRoutes.post('/licenses', async (c) => {
  const parsed = CreateLicenseSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: 'Invalid license payload', details: parsed.error.flatten() }, 400);
  }

  const { project_id, customer_label, max_machines, entitlements, expires_in_days, expires_at, count, notes } =
    parsed.data;

  const project = await c.env.DB.prepare(`SELECT id FROM projects WHERE id = ?`)
    .bind(project_id)
    .first();
  if (!project) {
    return c.json({ error: `Project '${project_id}' not found` }, 404);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const resolvedExpiry =
    expires_at !== undefined
      ? expires_at
      : expires_in_days
      ? nowSec + expires_in_days * 86400
      : null;

  const prefix = project_id.replace(/[^a-zA-Z0-9]/g, '').slice(0, 5).toUpperCase() || 'LAUTH';
  const createdKeys: string[] = [];
  const statements: D1PreparedStatement[] = [];

  for (let i = 0; i < count; i++) {
    const key = generateLicenseKey(prefix);
    createdKeys.push(key);
    statements.push(
      c.env.DB.prepare(
        `INSERT INTO licenses (license_key, project_id, customer_label, status, max_machines, entitlements_json, notes, created_at, expires_at)
         VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)`
      ).bind(
        key,
        project_id,
        customer_label,
        max_machines,
        JSON.stringify(entitlements),
        notes,
        nowSec,
        resolvedExpiry
      )
    );
  }

  await c.env.DB.batch(statements);

  await writeAdminAudit(c.env, c.get('adminActor'), 'licenses_created', project_id, createdKeys[0], {
    count,
    max_machines,
    entitlements,
    expires_at: resolvedExpiry,
  });

  return c.json(
    {
      project_id,
      count: createdKeys.length,
      license_keys: createdKeys,
      expires_at: resolvedExpiry,
    },
    201
  );
});

/**
 * Update license status (revoke/suspend/reactivate), seats, expiry, entitlements
 */
adminRoutes.patch('/licenses/:id', async (c) => {
  const id = Number(c.req.param('id'));
  if (!Number.isInteger(id)) {
    return c.json({ error: 'Invalid license ID' }, 400);
  }

  const parsed = UpdateLicenseSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: 'Invalid update payload', details: parsed.error.flatten() }, 400);
  }

  const existing = await c.env.DB.prepare(`SELECT * FROM licenses WHERE id = ?`)
    .bind(id)
    .first<LicenseRow>();
  if (!existing) {
    return c.json({ error: 'License not found' }, 404);
  }

  const nextStatus = parsed.data.status ?? existing.status;
  const nextMax = parsed.data.max_machines ?? existing.max_machines;
  const nextEnt = parsed.data.entitlements
    ? JSON.stringify(parsed.data.entitlements)
    : existing.entitlements_json;
  const nextLabel = parsed.data.customer_label ?? existing.customer_label;
  const nextNotes = parsed.data.notes ?? existing.notes;
  const nextExp =
    parsed.data.expires_at !== undefined ? parsed.data.expires_at : existing.expires_at;

  await c.env.DB.prepare(
    `UPDATE licenses
     SET status = ?, max_machines = ?, entitlements_json = ?, customer_label = ?, notes = ?, expires_at = ?
     WHERE id = ?`
  )
    .bind(nextStatus, nextMax, nextEnt, nextLabel, nextNotes, nextExp, id)
    .run();

  await writeAdminAudit(
    c.env,
    c.get('adminActor'),
    'license_updated',
    existing.project_id,
    existing.license_key,
    { status: nextStatus, max_machines: nextMax, expires_at: nextExp }
  );

  return c.json({
    license: {
      ...existing,
      status: nextStatus,
      max_machines: nextMax,
      entitlements: JSON.parse(nextEnt),
      customer_label: nextLabel,
      notes: nextNotes,
      expires_at: nextExp,
    },
  });
});

/**
 * Delete a license
 */
adminRoutes.delete('/licenses/:id', async (c) => {
  const id = Number(c.req.param('id'));
  const existing = await c.env.DB.prepare(`SELECT * FROM licenses WHERE id = ?`)
    .bind(id)
    .first<LicenseRow>();
  if (!existing) {
    return c.json({ error: 'License not found' }, 404);
  }

  await c.env.DB.prepare(`DELETE FROM licenses WHERE id = ?`).bind(id).run();
  await writeAdminAudit(
    c.env,
    c.get('adminActor'),
    'license_deleted',
    existing.project_id,
    existing.license_key,
    { id }
  );

  return c.json({ deleted: true, id });
});

/**
 * List activations for a specific license (or all recent activations)
 */
adminRoutes.get('/activations', async (c) => {
  const licenseId = c.req.query('license_id');
  const projectId = c.req.query('project_id');

  const clauses: string[] = [];
  const params: unknown[] = [];

  if (licenseId) {
    clauses.push('a.license_id = ?');
    params.push(Number(licenseId));
  }
  if (projectId) {
    clauses.push('a.project_id = ?');
    params.push(projectId);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = await c.env.DB.prepare(
    `SELECT a.*, l.license_key, l.customer_label
     FROM activations a
     JOIN licenses l ON l.id = a.license_id
     ${where}
     ORDER BY a.last_seen DESC
     LIMIT 200`
  )
    .bind(...params)
    .all();

  return c.json({ activations: rows.results ?? [] });
});

/**
 * Unbind / reset a specific machine activation
 */
adminRoutes.delete('/activations/:id', async (c) => {
  const id = Number(c.req.param('id'));
  const existing = await c.env.DB.prepare(
    `SELECT a.*, l.license_key FROM activations a JOIN licenses l ON l.id = a.license_id WHERE a.id = ?`
  )
    .bind(id)
    .first<{ id: number; project_id: string; license_key: string; machine_id: string }>();

  if (!existing) {
    return c.json({ error: 'Activation not found' }, 404);
  }

  await c.env.DB.prepare(`DELETE FROM activations WHERE id = ?`).bind(id).run();
  await writeAdminAudit(
    c.env,
    c.get('adminActor'),
    'activation_unbound',
    existing.project_id,
    existing.license_key,
    { activation_id: id, machine_id: existing.machine_id }
  );

  return c.json({ unbound: true, id });
});

/**
 * Audit logs feed
 */
adminRoutes.get('/audit', async (c) => {
  const projectId = c.req.query('project_id');
  const limit = Math.max(1, Math.min(200, Number(c.req.query('limit') ?? '100')));

  const sql = projectId
    ? `SELECT * FROM audit_logs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?`
    : `SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?`;

  const result = projectId
    ? await c.env.DB.prepare(sql).bind(projectId, limit).all()
    : await c.env.DB.prepare(sql).bind(limit).all();

  const logs = (result.results ?? []).map((row: Record<string, unknown>) => ({
    ...row,
    details: JSON.parse(String(row.details_json ?? '{}')),
  }));

  return c.json({ logs });
});
