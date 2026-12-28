export interface DashboardStats {
  projects: number;
  active_licenses: number;
  inactive_licenses: number;
  total_activations: number;
  events_24h: number;
}

export interface ProjectItem {
  id: string;
  name: string;
  description: string;
  feature_config: Record<string, unknown>;
  active_kid: string;
  public_key: string;
  license_count: number;
  activation_count: number;
  created_at: number;
  updated_at: number;
}

export interface LicenseItem {
  id: number;
  license_key: string;
  project_id: string;
  customer_label: string;
  status: 'active' | 'revoked' | 'suspended' | 'expired';
  max_machines: number;
  activation_count: number;
  entitlements: string[];
  notes: string;
  created_at: number;
  expires_at: number | null;
}

export interface ActivationItem {
  id: number;
  license_id: number;
  license_key: string;
  customer_label: string;
  project_id: string;
  machine_id: string;
  client_version: string;
  first_ip: string;
  last_ip: string;
  activated_at: number;
  last_seen: number;
}

export interface AuditLogItem {
  id: number;
  project_id: string | null;
  license_key: string | null;
  actor: string;
  event_type: string;
  ip_address: string;
  details: Record<string, unknown>;
  created_at: number;
}
