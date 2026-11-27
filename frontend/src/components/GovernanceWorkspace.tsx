import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { CheckCircle2, FolderPlus, ShieldAlert, ShieldCheck, Users } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AssetSummary,
  type AuditLogSummary,
  type AuthSession,
  type ProjectSummary,
  type RoleType,
  type ScopeValidationResponse,
  type UserSummary,
} from '../api/client';

interface GovernanceWorkspaceProps {
  session: AuthSession;
  onSignOut: () => void;
}

export function GovernanceWorkspace({ session, onSignOut }: GovernanceWorkspaceProps) {
  const token = session.accessToken;
  const role = session.user.role;
  const isAdmin = role === 'ADMINISTRATOR';
  const canEditScope = role !== 'VIEWER';
  const canViewAudit = isAdmin || role === 'SECURITY_ANALYST';

  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selectedProject, setSelectedProject] = useState('');
  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogSummary[]>([]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [projectKey, setProjectKey] = useState('');
  const [projectName, setProjectName] = useState('');
  const [assetName, setAssetName] = useState('');
  const [assetTarget, setAssetTarget] = useState('http://localhost:3001');
  const [authRefByAsset, setAuthRefByAsset] = useState<Record<number, string>>({});
  const [probeUrl, setProbeUrl] = useState('http://localhost:3001/rest/user/login');
  const [probeResult, setProbeResult] = useState<ScopeValidationResponse | null>(null);

  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<RoleType>('SECURITY_ANALYST');

  const loadWorkspace = useCallback(async () => {
    try {
      const list = await sentinelApi.listProjects(token);
      setProjects(list);
      setSelectedProject((prev) => prev || list[0]?.projectKey || '');
      if (isAdmin) {
        setUsers(await sentinelApi.listUsers(token));
      }
      if (canViewAudit) {
        setAuditLogs(await sentinelApi.listAuditLogs(token));
      }
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(`[${err.errorCode}] ${err.message}`);
      }
    }
  }, [canViewAudit, isAdmin, token]);

  useEffect(() => {
    let active = true;
    sentinelApi
      .listProjects(token)
      .then(async (list) => {
        if (!active) return;
        setProjects(list);
        setSelectedProject((prev) => prev || list[0]?.projectKey || '');
        if (isAdmin) {
          const userList = await sentinelApi.listUsers(token);
          if (active) setUsers(userList);
        }
        if (canViewAudit) {
          const logs = await sentinelApi.listAuditLogs(token);
          if (active) setAuditLogs(logs);
        }
      })
      .catch((err) => {
        if (active && err instanceof ApiClientError) {
          setErrorMessage(`[${err.errorCode}] ${err.message}`);
        }
      });
    return () => {
      active = false;
    };
  }, [canViewAudit, isAdmin, token]);

  useEffect(() => {
    if (!selectedProject) return;
    let active = true;
    sentinelApi
      .listAssets(token, selectedProject)
      .then((list) => {
        if (active) setAssets(list);
      })
      .catch((err) => {
        if (active && err instanceof ApiClientError) {
          setErrorMessage(`[${err.errorCode}] ${err.message}`);
        }
      });
    return () => {
      active = false;
    };
  }, [selectedProject, token]);

  const visibleAssets = selectedProject ? assets : [];

  function clearBanners() {
    setErrorMessage(null);
    setStatusMessage(null);
  }

  async function handleCreateProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    clearBanners();
    try {
      const created = await sentinelApi.createProject(token, {
        projectKey: projectKey.trim().toUpperCase(),
        name: projectName.trim(),
        description: 'Managed from SentinelX Dashboard',
        environment: 'LAB',
      });
      setProjectKey('');
      setProjectName('');
      setSelectedProject(created.projectKey);
      setStatusMessage(`Created project ${created.projectKey}`);
      await loadWorkspace();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Project creation failed');
    }
  }

  async function handleRegisterAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProject) return;
    clearBanners();
    try {
      await sentinelApi.registerAsset(token, selectedProject, {
        name: assetName.trim(),
        assetType: 'WEB_APP',
        baseUrlOrHost: assetTarget.trim(),
        criticality: 'HIGH',
      });
      setAssetName('');
      setAssets(await sentinelApi.listAssets(token, selectedProject));
      setStatusMessage('Registered asset as PENDING ADMIN AUTHORIZATION');
      await loadWorkspace();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Asset registration failed');
    }
  }

  async function handleAuthorize(assetId: number) {
    if (!selectedProject) return;
    clearBanners();
    const ref = (authRefByAsset[assetId] ?? 'AUTH-LAB-2026-001').trim();
    try {
      await sentinelApi.authorizeAsset(token, selectedProject, assetId, ref);
      setAssets(await sentinelApi.listAssets(token, selectedProject));
      setStatusMessage(`Authorized asset #${assetId} (${ref})`);
      await loadWorkspace();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Authorization failed');
    }
  }

  async function handleRevoke(assetId: number) {
    if (!selectedProject) return;
    clearBanners();
    try {
      await sentinelApi.revokeAsset(token, selectedProject, assetId);
      setAssets(await sentinelApi.listAssets(token, selectedProject));
      setStatusMessage(`Revoked authorization for asset #${assetId}`);
      await loadWorkspace();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Revocation failed');
    }
  }

  async function handleValidateScope(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProject) return;
    clearBanners();
    setProbeResult(null);
    try {
      const result = await sentinelApi.validateScope(token, selectedProject, probeUrl);
      setProbeResult(result);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Scope check failed',
      );
    }
    await loadWorkspace();
  }

  async function handleCreateUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    clearBanners();
    try {
      await sentinelApi.createUser(token, {
        username: newUsername,
        email: newEmail,
        fullName: newFullName,
        password: newPassword,
        role: newRole,
      });
      setNewUsername('');
      setNewEmail('');
      setNewFullName('');
      setNewPassword('');
      setStatusMessage(`Created operator account (${newRole})`);
      await loadWorkspace();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'User creation failed');
    }
  }

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div>
          <p className="text-xs text-slate-400">Authenticated Operator</p>
          <p className="text-sm font-semibold text-slate-100">
            {session.user.fullName} (<code>{session.user.username}</code>) —{' '}
            <span className="text-cyan-300">{role}</span>
          </p>
        </div>
        <button
          type="button"
          onClick={onSignOut}
          className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Sign Out
        </button>
      </section>

      {errorMessage && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200"
        >
          {errorMessage}
        </div>
      )}
      {statusMessage && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2.5 text-xs text-emerald-200">
          {statusMessage}
        </div>
      )}

      <section className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2">
            <FolderPlus className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Projects &amp; Target Assets</h2>
          </div>

          {canEditScope && (
            <form onSubmit={handleCreateProject} className="grid gap-2 sm:grid-cols-3">
              <input
                required
                value={projectKey}
                onChange={(e) => setProjectKey(e.target.value)}
                placeholder="JUICE_SHOP"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <input
                required
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="OWASP Juice Shop"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                New Project
              </button>
            </form>
          )}

          <div>
            <label className="text-xs text-slate-400">
              Active Project
              <select
                value={selectedProject}
                onChange={(e) => setSelectedProject(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              >
                {projects.length === 0 && <option value="">No projects registered yet</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.projectKey}>
                    {p.projectKey} — {p.name}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {selectedProject && canEditScope && (
            <form onSubmit={handleRegisterAsset} className="grid gap-2 sm:grid-cols-3">
              <input
                required
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Juice Shop Web"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <input
                required
                value={assetTarget}
                onChange={(e) => setAssetTarget(e.target.value)}
                placeholder="http://localhost:3001"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="rounded border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
              >
                Register Asset
              </button>
            </form>
          )}

          <div className="space-y-2">
            {visibleAssets.map((asset) => (
              <div
                key={asset.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
              >
                <div>
                  <p className="font-medium text-slate-100">
                    {asset.name} — <code>{asset.baseUrlOrHost}</code>
                  </p>
                  <p className="text-slate-400">
                    {asset.authorized ? `AUTHORIZED (${asset.authorizationRef})` : 'PENDING APPROVAL'}
                  </p>
                </div>
                {isAdmin && (
                  <div className="flex items-center gap-2">
                    {!asset.authorized ? (
                      <>
                        <input
                          value={authRefByAsset[asset.id] ?? 'AUTH-LAB-2026-001'}
                          onChange={(e) =>
                            setAuthRefByAsset((prev) => ({ ...prev, [asset.id]: e.target.value }))
                          }
                          aria-label={`Authorization ref for ${asset.name}`}
                          className="w-36 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                        />
                        <button
                          type="button"
                          onClick={() => void handleAuthorize(asset.id)}
                          className="rounded bg-emerald-500/20 px-2.5 py-1 font-medium text-emerald-300 hover:bg-emerald-500/30"
                        >
                          Approve
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleRevoke(asset.id)}
                        className="rounded bg-rose-500/20 px-2.5 py-1 font-medium text-rose-300 hover:bg-rose-500/30"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Live Target Scope Validator</h2>
          </div>

          {selectedProject ? (
            <form onSubmit={handleValidateScope} className="flex gap-2">
              <input
                required
                value={probeUrl}
                onChange={(e) => setProbeUrl(e.target.value)}
                placeholder="http://localhost:3001/rest/user/login"
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              />
              {canEditScope && (
                <button
                  type="submit"
                  className="rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Validate
                </button>
              )}
            </form>
          ) : (
            <p className="text-xs text-slate-400">Select or create a project to test target scope.</p>
          )}

          {probeResult && (
            <div className="flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-950/30 p-3 text-xs text-emerald-200">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <p className="font-semibold">ALLOWED ({probeResult.authorizationRef})</p>
                <p>{probeResult.reason}</p>
              </div>
            </div>
          )}

          {canViewAudit && (
            <div className="pt-2">
              <div className="mb-2 flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                  Recent Audit Events
                </h3>
              </div>
              <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1 text-[11px]">
                {auditLogs.slice(0, 12).map((entry) => (
                  <div
                    key={entry.id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5"
                  >
                    <span className="text-slate-200">
                      <code>{entry.action}</code> by <strong>{entry.actorUsername}</strong>
                    </span>
                    <span
                      className={
                        entry.outcome === 'SUCCESS'
                          ? 'text-emerald-300'
                          : entry.outcome === 'DENIED'
                            ? 'text-rose-300'
                            : 'text-amber-300'
                      }
                    >
                      {entry.outcome}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {isAdmin && (
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Admin RBAC User Management</h2>
          </div>
          <form onSubmit={handleCreateUser} className="grid gap-2 sm:grid-cols-6">
            <input
              required
              minLength={3}
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              placeholder="analyst1"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            />
            <input
              required
              type="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="analyst@sentinelx.local"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            />
            <input
              required
              minLength={2}
              value={newFullName}
              onChange={(e) => setNewFullName(e.target.value)}
              placeholder="Full Name"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            />
            <input
              required
              minLength={8}
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Password"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            />
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as RoleType)}
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
              <option value="QA_ENGINEER">QA_ENGINEER</option>
              <option value="VIEWER">VIEWER</option>
              <option value="ADMINISTRATOR">ADMINISTRATOR</option>
            </select>
            <button
              type="submit"
              className="rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Add User
            </button>
          </form>

          <div className="grid gap-2 sm:grid-cols-2">
            {users.map((u) => (
              <div
                key={u.id}
                className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-medium text-slate-100">{u.username}</span>{' '}
                  <span className="text-cyan-300">({u.role})</span>
                  <p className="text-slate-400">
                    {u.enabled ? 'ENABLED' : 'DISABLED'} | Failed: {u.failedLoginAttempts}
                  </p>
                </div>
                {u.username !== session.user.username && (
                  <button
                    type="button"
                    onClick={() =>
                      void sentinelApi
                        .updateUserStatus(token, u.id, !u.enabled, true)
                        .then(() => loadWorkspace())
                    }
                    className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    {u.enabled ? 'Disable' : 'Enable / Unlock'}
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
