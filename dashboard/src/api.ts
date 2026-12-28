import type {
  ActivationItem,
  AuditLogItem,
  DashboardStats,
  LicenseItem,
  ProjectItem,
} from './types';

export interface ConnectionConfig {
  serverUrl: string;
  adminKey?: string;
}

async function apiRequest<T>(
  cfg: ConnectionConfig,
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const base = cfg.serverUrl.trim().replace(/\/$/, '');
  const url = `${base}${path}`;
  const res = await fetch(url, {
    ...options,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      'X-LAUTH-Admin': '1',
      ...(cfg.adminKey ? { Authorization: `Bearer ${cfg.adminKey}` } : {}),
      ...(options.headers ?? {}),
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getStats: (cfg: ConnectionConfig) => apiRequest<DashboardStats>(cfg, '/api/admin/stats'),

  listProjects: (cfg: ConnectionConfig) =>
    apiRequest<{ projects: ProjectItem[] }>(cfg, '/api/admin/projects'),

  createProject: (
    cfg: ConnectionConfig,
    payload: { id: string; name: string; description: string; feature_config: Record<string, unknown> }
  ) =>
    apiRequest<{
      project: ProjectItem;
      active_kid: string;
      ed25519_public_key: string;
      asset_key: string;
    }>(cfg, '/api/admin/projects', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  exportAssetKey: (cfg: ConnectionConfig, projectId: string) =>
    apiRequest<{ project_id: string; kid: string; ed25519_public_key: string; asset_key: string }>(
      cfg,
      `/api/admin/projects/${encodeURIComponent(projectId)}/asset-key`
    ),

  rotateProjectKey: (cfg: ConnectionConfig, projectId: string, rotateAssetKey: boolean) =>
    apiRequest<{ project_id: string; kid: string; ed25519_public_key: string; asset_key: string }>(
      cfg,
      `/api/admin/projects/${encodeURIComponent(projectId)}/rotate-key`,
      {
        method: 'POST',
        body: JSON.stringify({ rotate_asset_key: rotateAssetKey }),
      }
    ),

  listLicenses: (cfg: ConnectionConfig, params?: { project_id?: string; status?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.project_id) qs.set('project_id', params.project_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ licenses: LicenseItem[] }>(cfg, `/api/admin/licenses${suffix}`);
  },

  createLicenses: (
    cfg: ConnectionConfig,
    payload: {
      project_id: string;
      customer_label: string;
      max_machines: number;
      entitlements: string[];
      expires_in_days: number | null;
      count: number;
      notes: string;
    }
  ) =>
    apiRequest<{ license_keys: string[]; count: number }>(cfg, '/api/admin/licenses', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateLicense: (
    cfg: ConnectionConfig,
    id: number,
    payload: Partial<{ status: string; max_machines: number; notes: string }>
  ) =>
    apiRequest<{ license: LicenseItem }>(cfg, `/api/admin/licenses/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteLicense: (cfg: ConnectionConfig, id: number) =>
    apiRequest<{ deleted: boolean }>(cfg, `/api/admin/licenses/${id}`, { method: 'DELETE' }),

  listActivations: (cfg: ConnectionConfig, projectId?: string) => {
    const suffix = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
    return apiRequest<{ activations: ActivationItem[] }>(cfg, `/api/admin/activations${suffix}`);
  },

  unbindActivation: (cfg: ConnectionConfig, id: number) =>
    apiRequest<{ unbound: boolean }>(cfg, `/api/admin/activations/${id}`, { method: 'DELETE' }),

  listAuditLogs: (cfg: ConnectionConfig, projectId?: string) => {
    const suffix = projectId ? `?project_id=${encodeURIComponent(projectId)}&limit=100` : '?limit=100';
    return apiRequest<{ logs: AuditLogItem[] }>(cfg, `/api/admin/audit${suffix}`);
  },
};
