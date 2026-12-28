import { z } from 'zod';

export interface Env {
  DB: D1Database;
  LICENSE_GATE: DurableObjectNamespace;
  IP_LIMITER: DurableObjectNamespace;
  MASTER_ENCRYPTION_KEY: string;
  MASTER_ENCRYPTION_KEY_PREV?: string;
  ADMIN_API_KEY: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  TOKEN_SOFT_REFRESH_SECONDS?: string;
  TOKEN_HARD_EXPIRY_SECONDS?: string;
  CHALLENGE_TTL_SECONDS?: string;
  KEY_ROTATION_GRACE_SECONDS?: string;
  COMPUTE_PER_LICENSE_PER_MINUTE?: string;
  ABUSE_FLAG_THRESHOLD?: string;
  ABUSE_COOLDOWN_SECONDS?: string;
  ABUSE_AUTO_SUSPEND_THRESHOLD?: string;
  ALLOW_LOCAL_DEV_IP?: string;
  ALLOWED_ORIGINS?: string;
}

export const HwidSchema = z.object({
  machine_id: z.string().regex(/^[a-f0-9]{64}$/i, 'Invalid machine_id SHA-256 hex'),
  smbios: z.string().regex(/^[a-f0-9]{64}$/i).or(z.literal('')),
  machine_guid: z.string().regex(/^[a-f0-9]{64}$/i).or(z.literal('')),
  disk: z.string().regex(/^[a-f0-9]{64}$/i).or(z.literal('')),
  cpu: z.string().regex(/^[a-f0-9]{64}$/i).or(z.literal('')),
});

export type HwidPayload = z.infer<typeof HwidSchema>;

export const ChallengeRequestSchema = z.object({
  project_id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  license_key: z.string().min(8).max(128),
});

export const VerifyRequestSchema = z.object({
  project_id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  license_key: z.string().min(8).max(128),
  nonce: z.string().min(16).max(128),
  client_eph_pub: z.string().min(40).max(64),
  hwid: HwidSchema,
  client_version: z.string().min(1).max(32).optional().default('1.0.0'),
});

export const HeartbeatRequestSchema = z.object({
  project_id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  token: z.object({
    payload: z.string().min(16),
    signature: z.string().min(40),
  }),
  hwid: HwidSchema,
  integrity_ok: z.boolean().optional().default(true),
  client_time: z.number().int().optional(),
});

export const ComputeRequestSchema = z.object({
  project_id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  token: z.object({
    payload: z.string().min(16),
    signature: z.string().min(40),
  }),
  hwid: HwidSchema,
  input: z.record(z.unknown()),
});

export const CreateProjectSchema = z.object({
  id: z.string().min(2).max(64).regex(/^[a-z0-9_-]+$/, 'Project ID must be lowercase alphanumeric, _ or -'),
  name: z.string().min(1).max(120),
  description: z.string().max(500).optional().default(''),
  feature_config: z.record(z.unknown()).optional().default({}),
});

export const UpdateProjectSchema = z.object({
  name: z.string().min(1).max(120).optional(),
  description: z.string().max(500).optional(),
  feature_config: z.record(z.unknown()).optional(),
});

export const CreateLicenseSchema = z.object({
  project_id: z.string().min(2).max(64),
  customer_label: z.string().max(120).optional().default(''),
  max_machines: z.number().int().min(1).max(1000).optional().default(1),
  entitlements: z.array(z.string().min(1).max(40)).min(1).optional().default(['standard']),
  expires_in_days: z.number().int().min(1).max(3650).nullable().optional(),
  expires_at: z.number().int().nullable().optional(),
  count: z.number().int().min(1).max(100).optional().default(1),
  notes: z.string().max(500).optional().default(''),
});

export const UpdateLicenseSchema = z.object({
  status: z.enum(['active', 'revoked', 'suspended', 'expired']).optional(),
  max_machines: z.number().int().min(1).max(1000).optional(),
  entitlements: z.array(z.string().min(1).max(40)).min(1).optional(),
  customer_label: z.string().max(120).optional(),
  notes: z.string().max(500).optional(),
  expires_at: z.number().int().nullable().optional(),
});

export interface SignedTokenClaims {
  v: 1;
  jti: string;
  kid: string;
  project_id: string;
  license_id: number;
  machine_id: string;
  entitlements: string[];
  nonce: string;
  iat: number;
  nbf: number;
  refresh_after: number;
  exp: number;
}

export interface ProjectRow {
  id: string;
  name: string;
  description: string;
  feature_config_json: string;
  created_at: number;
  updated_at: number;
}

export interface ProjectKeyRow {
  id: number;
  project_id: string;
  kid: string;
  ed25519_public_key: string;
  ed25519_private_key_enc: string;
  asset_key_enc: string;
  is_active: number;
  retired_at?: number | null;
  created_at: number;
}

export interface LicenseRow {
  id: number;
  license_key: string;
  project_id: string;
  customer_label: string;
  status: 'active' | 'revoked' | 'suspended' | 'expired';
  max_machines: number;
  entitlements_json: string;
  notes: string;
  created_at: number;
  expires_at: number | null;
}

export interface ActivationRow {
  id: number;
  license_id: number;
  project_id: string;
  machine_id: string;
  components_json: string;
  client_version: string;
  first_ip: string;
  last_ip: string;
  activated_at: number;
  last_seen: number;
}
