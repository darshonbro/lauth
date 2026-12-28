import React, { useCallback, useEffect, useState } from 'react';
import { api, type ConnectionConfig } from './api';
import type {
  ActivationItem,
  AuditLogItem,
  DashboardStats,
  LicenseItem,
  ProjectItem,
} from './types';

type Tab = 'projects' | 'licenses' | 'activations' | 'audit';

function formatTs(ts: number | null): string {
  if (!ts) return 'Never';
  return new Date(ts * 1000).toLocaleString();
}

export function App() {
  const [serverUrl, setServerUrl] = useState(
    () => sessionStorage.getItem('lauth_server_url') || ''
  );
  // Preferred mode: Cloudflare Access SSO (edge injects Cf-Access-Jwt-Assertion).
  // Fallback Bearer key is kept strictly in memory only — never written to sessionStorage/localStorage.
  const [useBearerFallback, setUseBearerFallback] = useState(false);
  const [adminKey, setAdminKey] = useState('');
  const [connected, setConnected] = useState(false);
  const [tab, setTab] = useState<Tab>('projects');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [licenses, setLicenses] = useState<LicenseItem[]>([]);
  const [activations, setActivations] = useState<ActivationItem[]>([]);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);

  // Create Project form
  const [newProjId, setNewProjId] = useState('');
  const [newProjName, setNewProjName] = useState('');
  const [newProjDesc, setNewProjDesc] = useState('');
  const [newProjConfig, setNewProjConfig] = useState('{"tier":"pro"}');
  const [secretResult, setSecretResult] = useState<string>('');

  // Create License form
  const [licProjectId, setLicProjectId] = useState('');
  const [licCustomer, setLicCustomer] = useState('');
  const [licSeats, setLicSeats] = useState('1');
  const [licDays, setLicDays] = useState('365');
  const [licEntitlements, setLicEntitlements] = useState('standard,pro');
  const [licCount, setLicCount] = useState('1');
  const [filterProject, setFilterProject] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const cfg: ConnectionConfig = {
    serverUrl,
    adminKey: useBearerFallback ? adminKey : undefined,
  };

  const refreshAll = useCallback(async (overrideCfg?: ConnectionConfig) => {
    const activeCfg = overrideCfg ?? cfg;
    setLoading(true);
    setError('');
    try {
      const [s, p, l, a, au] = await Promise.all([
        api.getStats(activeCfg),
        api.listProjects(activeCfg),
        api.listLicenses(activeCfg, {
          project_id: filterProject || undefined,
          q: searchQuery || undefined,
        }),
        api.listActivations(activeCfg, filterProject || undefined),
        api.listAuditLogs(activeCfg, filterProject || undefined),
      ]);
      setStats(s);
      setProjects(p.projects);
      setLicenses(l.licenses);
      setActivations(a.activations);
      setLogs(au.logs);
      if (!licProjectId && p.projects.length > 0) {
        setLicProjectId(p.projects[0].id);
      }
      setConnected(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Connection failed');
      setConnected(false);
    } finally {
      setLoading(false);
    }
  }, [serverUrl, adminKey, useBearerFallback, filterProject, searchQuery, licProjectId]);

  // Auto-probe Cloudflare Access SSO session on mount (no stored Bearer secret required)
  useEffect(() => {
    sessionStorage.removeItem('lauth_admin_key');
    void refreshAll({ serverUrl });
  }, []);

  const handleConnect = (e: React.FormEvent) => {
    e.preventDefault();
    sessionStorage.setItem('lauth_server_url', serverUrl);
    void refreshAll({
      serverUrl,
      adminKey: useBearerFallback ? adminKey : undefined,
    });
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const parsedConfig = JSON.parse(newProjConfig || '{}');
      const res = await api.createProject(cfg, {
        id: newProjId.trim(),
        name: newProjName.trim(),
        description: newProjDesc.trim(),
        feature_config: parsedConfig,
      });
      setSecretResult(
        `Project "${res.project.id}" created (${res.active_kid})\n` +
          `Ed25519 Public Key (embed in EXE): ${res.ed25519_public_key}\n` +
          `Build-Time Asset Key (use with lauth-cli): ${res.asset_key}`
      );
      setNewProjId('');
      setNewProjName('');
      setNewProjDesc('');
      setNotice(`Project "${res.project.id}" created with isolated Ed25519 & AES asset keys.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project');
    }
  };

  const handleExportAssetKey = async (projectId: string) => {
    setError('');
    try {
      const res = await api.exportAssetKey(cfg, projectId);
      setSecretResult(
        `Project: ${res.project_id} (${res.kid})\n` +
          `Ed25519 Public Key: ${res.ed25519_public_key}\n` +
          `Build-Time Asset Key: ${res.asset_key}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export asset key');
    }
  };

  const handleRotateKey = async (projectId: string) => {
    if (!confirm(`Rotate Ed25519 signing key for "${projectId}"? Existing clients will need the new public key on update.`)) {
      return;
    }
    setError('');
    try {
      const res = await api.rotateProjectKey(cfg, projectId, false);
      setSecretResult(
        `Rotated "${res.project_id}" -> new kid: ${res.kid}\n` +
          `New Ed25519 Public Key: ${res.ed25519_public_key}`
      );
      setNotice(`Signing key rotated to ${res.kid}.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed');
    }
  };

  const handleCreateLicense = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await api.createLicenses(cfg, {
        project_id: licProjectId,
        customer_label: licCustomer.trim(),
        max_machines: Number(licSeats) || 1,
        entitlements: licEntitlements
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        expires_in_days: licDays.trim() ? Number(licDays) : null,
        count: Number(licCount) || 1,
        notes: '',
      });
      setSecretResult(`Generated ${res.count} license key(s):\n${res.license_keys.join('\n')}`);
      setLicCustomer('');
      setNotice(`Generated ${res.count} license key(s) for ${licProjectId}.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create licenses');
    }
  };

  const handleToggleLicenseStatus = async (lic: LicenseItem, nextStatus: string) => {
    setError('');
    try {
      await api.updateLicense(cfg, lic.id, { status: nextStatus });
      setNotice(`License ${lic.license_key} marked as ${nextStatus}.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed');
    }
  };

  const handleUnbind = async (act: ActivationItem) => {
    if (!confirm(`Unbind machine ${act.machine_id.slice(0, 12)}... from ${act.license_key}?`)) return;
    setError('');
    try {
      await api.unbindActivation(cfg, act.id);
      setNotice(`Machine seat unbound from ${act.license_key}.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unbind failed');
    }
  };

  const copyText = (txt: string) => {
    void navigator.clipboard.writeText(txt);
    setNotice('Copied to clipboard.');
  };

  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">
          <h1>L_AUTH CONTROL PLANE</h1>
          <span>Multi-Project Ed25519 + X25519 License & Anti-Tamper Service</span>
        </div>

        <form className="auth-bar" onSubmit={handleConnect}>
          <input
            type="text"
            placeholder="Worker URL (empty = same origin / proxy)"
            value={serverUrl}
            onChange={(e) => setServerUrl(e.target.value)}
            style={{ width: 230 }}
          />
          {useBearerFallback ? (
            <input
              type="password"
              placeholder="Bearer Key (in-memory fallback only)"
              value={adminKey}
              onChange={(e) => setAdminKey(e.target.value)}
              style={{ width: 230 }}
              autoComplete="off"
            />
          ) : (
            <span className="pill active" title="Uses Cloudflare Access JWT cookie automatically">
              CF Access SSO
            </span>
          )}
          <button
            type="button"
            className="secondary small"
            onClick={() => {
              const next = !useBearerFallback;
              setUseBearerFallback(next);
              if (!next) setAdminKey('');
            }}
          >
            {useBearerFallback ? 'Use CF Access' : 'Bearer Fallback'}
          </button>
          <button type="submit" disabled={loading}>
            {connected ? 'Refresh' : 'Connect'}
          </button>
        </form>
      </header>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}
      {secretResult && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>Key / Secret Output</strong>
            <div className="actions">
              <button className="secondary small" onClick={() => copyText(secretResult)}>
                Copy
              </button>
              <button className="secondary small" onClick={() => setSecretResult('')}>
                Dismiss
              </button>
            </div>
          </div>
          <pre className="secret-box">{secretResult}</pre>
        </div>
      )}

      {stats && (
        <section className="stats-grid">
          <div className="stat-card">
            <div className="stat-label">Projects</div>
            <div className="stat-value">{stats.projects}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Active Licenses</div>
            <div className="stat-value" style={{ color: 'var(--ok)' }}>
              {stats.active_licenses}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Revoked / Expired</div>
            <div className="stat-value" style={{ color: 'var(--danger)' }}>
              {stats.inactive_licenses}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Bound Machines</div>
            <div className="stat-value">{stats.total_activations}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Events (24h)</div>
            <div className="stat-value">{stats.events_24h}</div>
          </div>
        </section>
      )}

      {connected && (
        <>
          <nav className="tabs">
            {(['projects', 'licenses', 'activations', 'audit'] as Tab[]).map((t) => (
              <button
                key={t}
                className={`tab-btn ${tab === t ? 'active' : ''}`}
                onClick={() => setTab(t)}
              >
                {t.toUpperCase()}
              </button>
            ))}
          </nav>

          {tab === 'projects' && (
            <>
              <div className="card">
                <h2>Create New Protected Project</h2>
                <form className="form-grid" onSubmit={handleCreateProject}>
                  <div className="field">
                    <label>Project ID (slug)</label>
                    <input
                      required
                      placeholder="e.g. video_studio"
                      value={newProjId}
                      onChange={(e) => setNewProjId(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Display Name</label>
                    <input
                      required
                      placeholder="Video Studio Pro"
                      value={newProjName}
                      onChange={(e) => setNewProjName(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Description</label>
                    <input
                      placeholder="Desktop EXE application"
                      value={newProjDesc}
                      onChange={(e) => setNewProjDesc(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Feature Config JSON</label>
                    <input
                      value={newProjConfig}
                      onChange={(e) => setNewProjConfig(e.target.value)}
                    />
                  </div>
                  <button type="submit">Create & Generate Keys</button>
                </form>
              </div>

              <div className="card">
                <h2>Registered Projects ({projects.length})</h2>
                <table>
                  <thead>
                    <tr>
                      <th>Project ID</th>
                      <th>Name</th>
                      <th>Active Key (kid)</th>
                      <th>Ed25519 Public Key</th>
                      <th>Licenses / Seats</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {projects.map((p) => (
                      <tr key={p.id}>
                        <td className="mono">{p.id}</td>
                        <td>
                          <strong>{p.name}</strong>
                          <div style={{ fontSize: 12, color: 'var(--muted)' }}>{p.description}</div>
                        </td>
                        <td className="mono">{p.active_kid}</td>
                        <td className="mono">
                          {p.public_key ? `${p.public_key.slice(0, 18)}...` : '-'}
                        </td>
                        <td>
                          {p.license_count} keys / {p.activation_count} machines
                        </td>
                        <td>
                          <div className="actions">
                            <button
                              className="secondary small"
                              onClick={() => copyText(p.public_key)}
                            >
                              Copy PubKey
                            </button>
                            <button
                              className="secondary small"
                              onClick={() => handleExportAssetKey(p.id)}
                            >
                              Asset Key
                            </button>
                            <button
                              className="danger small"
                              onClick={() => handleRotateKey(p.id)}
                            >
                              Rotate Key
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === 'licenses' && (
            <>
              <div className="card">
                <h2>Generate License Keys</h2>
                <form className="form-grid" onSubmit={handleCreateLicense}>
                  <div className="field">
                    <label>Project</label>
                    <select
                      required
                      value={licProjectId}
                      onChange={(e) => setLicProjectId(e.target.value)}
                    >
                      <option value="">Select project...</option>
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.id})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label>Customer / Label</label>
                    <input
                      placeholder="Acme Corp"
                      value={licCustomer}
                      onChange={(e) => setLicCustomer(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Max Machines</label>
                    <input
                      type="number"
                      min={1}
                      max={1000}
                      value={licSeats}
                      onChange={(e) => setLicSeats(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Expiry (days, empty=lifetime)</label>
                    <input
                      type="number"
                      min={1}
                      value={licDays}
                      onChange={(e) => setLicDays(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Entitlements (comma-sep)</label>
                    <input
                      value={licEntitlements}
                      onChange={(e) => setLicEntitlements(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Batch Count</label>
                    <input
                      type="number"
                      min={1}
                      max={100}
                      value={licCount}
                      onChange={(e) => setLicCount(e.target.value)}
                    />
                  </div>
                  <button type="submit">Generate Keys</button>
                </form>
              </div>

              <div className="card">
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12, gap: 8, flexWrap: 'wrap' }}>
                  <h2 style={{ margin: 0 }}>Licenses ({licenses.length})</h2>
                  <div className="actions">
                    <select value={filterProject} onChange={(e) => setFilterProject(e.target.value)}>
                      <option value="">All Projects</option>
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>{p.id}</option>
                      ))}
                    </select>
                    <input
                      placeholder="Search key or customer..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                    <button className="secondary" onClick={() => refreshAll()}>Filter</button>
                  </div>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>License Key</th>
                      <th>Project</th>
                      <th>Customer</th>
                      <th>Status</th>
                      <th>Seats</th>
                      <th>Expires</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {licenses.map((l) => (
                      <tr key={l.id}>
                        <td className="mono">{l.license_key}</td>
                        <td className="mono">{l.project_id}</td>
                        <td>{l.customer_label || '-'}</td>
                        <td>
                          <span className={`pill ${l.status}`}>{l.status}</span>
                        </td>
                        <td>
                          {l.activation_count} / {l.max_machines}
                        </td>
                        <td>{formatTs(l.expires_at)}</td>
                        <td>
                          <div className="actions">
                            <button className="secondary small" onClick={() => copyText(l.license_key)}>
                              Copy
                            </button>
                            {l.status === 'active' ? (
                              <button
                                className="danger small"
                                onClick={() => handleToggleLicenseStatus(l, 'revoked')}
                              >
                                Revoke
                              </button>
                            ) : (
                              <button
                                className="secondary small"
                                onClick={() => handleToggleLicenseStatus(l, 'active')}
                              >
                                Reactivate
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === 'activations' && (
            <div className="card">
              <h2>Hardware-Bound Machine Activations ({activations.length})</h2>
              <table>
                <thead>
                  <tr>
                    <th>Project</th>
                    <th>License Key</th>
                    <th>Machine ID (HWID)</th>
                    <th>Version</th>
                    <th>Last IP</th>
                    <th>Last Seen</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {activations.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.project_id}</td>
                      <td className="mono">{a.license_key}</td>
                      <td className="mono">{a.machine_id.slice(0, 20)}...</td>
                      <td>{a.client_version}</td>
                      <td className="mono">{a.last_ip}</td>
                      <td>{formatTs(a.last_seen)}</td>
                      <td>
                        <button className="danger small" onClick={() => handleUnbind(a)}>
                          Unbind Seat
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'audit' && (
            <div className="card">
              <h2>Security & Audit Events ({logs.length})</h2>
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Project</th>
                    <th>License</th>
                    <th>Actor / IP</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((ev) => (
                    <tr key={ev.id}>
                      <td>{formatTs(ev.created_at)}</td>
                      <td className="mono">{ev.event_type}</td>
                      <td className="mono">{ev.project_id || '-'}</td>
                      <td className="mono">{ev.license_key || '-'}</td>
                      <td className="mono">
                        {ev.actor}
                        {ev.ip_address ? ` (${ev.ip_address})` : ''}
                      </td>
                      <td className="mono">{JSON.stringify(ev.details)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
