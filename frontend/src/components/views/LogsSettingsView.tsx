import { useState, type FormEvent } from 'react';
import { Download, KeyRound, ScrollText, ShieldAlert, UserPlus, Users } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type ApiKeyCreatedResponse,
  type ApiKeySummary,
  type AuditLogSummary,
  type AuthSession,
  type OrgMemberSummary,
  type OrgRole,
  type ProjectSummary,
  type RoleType,
  type UserSummary,
} from '../../api/client';
import { ConfirmDialog, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface LogsSettingsViewProps {
  mode: 'logs' | 'settings';
  session: AuthSession;
  orgSlug: string;
  projects: ProjectSummary[];
  apiKeys: ApiKeySummary[];
  members: OrgMemberSummary[];
  users: UserSummary[];
  auditLogs: AuditLogSummary[];
  canManageOrg: boolean;
  isAdmin: boolean;
  canViewAudit: boolean;
  onRefresh: () => Promise<void>;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

const API_SCOPES = ['READ', 'SCOPE_WRITE', 'ASSESS_RUN'] as const;

export function LogsSettingsView({
  mode,
  session,
  orgSlug,
  projects,
  apiKeys,
  members,
  users,
  auditLogs,
  canManageOrg,
  isAdmin,
  canViewAudit,
  onRefresh,
  onStatus,
  onError,
}: LogsSettingsViewProps) {
  const token = session.accessToken;
  const [auditFilter, setAuditFilter] = useState('');

  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyProject, setNewKeyProject] = useState('');
  const [newKeyScopes, setNewKeyScopes] = useState<string[]>(['READ', 'ASSESS_RUN']);
  const [createdKeySecret, setCreatedKeySecret] = useState<ApiKeyCreatedResponse | null>(null);
  const [revokeKeyTarget, setRevokeKeyTarget] = useState<ApiKeySummary | null>(null);

  const [memberUsername, setMemberUsername] = useState('');
  const [memberRole, setMemberRole] = useState<OrgRole>('DEVELOPER');

  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<RoleType>('SECURITY_ANALYST');

  const filteredLogs = auditLogs.filter((entry) => {
    if (!auditFilter.trim()) return true;
    const q = auditFilter.trim().toLowerCase();
    return (
      entry.action.toLowerCase().includes(q) ||
      entry.actorUsername.toLowerCase().includes(q) ||
      entry.outcome.toLowerCase().includes(q)
    );
  });

  function toggleScope(scope: string) {
    setNewKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope],
    );
  }

  function csvCell(value: string | number | null | undefined) {
    const str = String(value ?? '');
    return `"${str.replace(/"/g, '""')}"`;
  }

  function exportAuditCsv() {
    const header = 'id,createdAt,actorUsername,action,resourceType,resourceId,outcome,ipAddress';
    const rows = filteredLogs.map((l) =>
      [l.id, l.createdAt, l.actorUsername, l.action, l.resourceType, l.resourceId, l.outcome, l.ipAddress]
        .map(csvCell)
        .join(','),
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinelx-audit-logs.csv';
    link.click();
    URL.revokeObjectURL(url);
  }

  async function handleCreateKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!orgSlug) return;
    try {
      const created = await sentinelApi.createApiKey(token, orgSlug, {
        name: newKeyName.trim(),
        projectKey: newKeyProject || undefined,
        scopes: newKeyScopes,
        expiresInDays: 90,
      });
      setCreatedKeySecret(created);
      setNewKeyName('');
      onStatus(`Generated CI/CD API key ${created.key.keyPrefix}...`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'API key failed');
    }
  }

  async function handleConfirmRevokeKey() {
    if (!orgSlug || !revokeKeyTarget) return;
    const key = revokeKeyTarget;
    setRevokeKeyTarget(null);
    try {
      await sentinelApi.revokeApiKey(token, orgSlug, key.id);
      onStatus(`Revoked API key #${key.id}`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Revoke failed');
    }
  }

  async function handleAddMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!orgSlug) return;
    try {
      const saved = await sentinelApi.upsertOrgMember(token, orgSlug, {
        username: memberUsername.trim(),
        orgRole: memberRole,
      });
      setMemberUsername('');
      onStatus(`Updated workspace member ${saved.username} (${saved.orgRole})`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Member failed');
    }
  }

  async function handleCreateUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
      onStatus(`Created operator account (${newRole})`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'User creation failed');
    }
  }

  async function handleToggleUserEnabled(target: UserSummary) {
    try {
      const updated = await sentinelApi.updateUserStatus(token, target.id, !target.enabled, true);
      onStatus(`Updated account ${updated.username} (${updated.enabled ? 'ENABLED' : 'DISABLED'})`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'User update failed');
    }
  }

  if (mode === 'logs') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              Activity &amp; Security Audit Trail
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Tamper-evident PostgreSQL <code>audit_logs</code> capturing auth, scope decisions,
              verifications, and assessments.
            </p>
          </div>
          {canViewAudit && filteredLogs.length > 0 && (
            <button
              type="button"
              onClick={exportAuditCsv}
              className="inline-flex items-center gap-1.5 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
            >
              <Download className="h-3.5 w-3.5" /> Export Audit CSV
            </button>
          )}
        </div>

        {!canViewAudit ? (
          <EmptyState
            title="Restricted Audit Visibility"
            description="Global audit logs require ADMINISTRATOR or SECURITY_ANALYST role. Workspace actions remain audited server-side."
          />
        ) : (
          <Panel
            title={`Audit Log Stream (${filteredLogs.length})`}
            actions={
              <input
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                placeholder="Search action, actor, outcome..."
                className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 font-mono text-[11px] text-[#E6EDF3]"
              />
            }
          >
            {filteredLogs.length === 0 ? (
              <EmptyState title="No audit events match filter" description="Adjust your search filter." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left font-mono text-[11px]">
                  <thead>
                    <tr className="border-b border-[#1F2833] text-[10px] uppercase text-[#6E7B88]">
                      <th className="py-2 pr-3">Timestamp</th>
                      <th className="py-2 pr-3">Actor</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 pr-3">Resource</th>
                      <th className="py-2 pr-3">Outcome</th>
                      <th className="py-2">Correlation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1F2833]">
                    {filteredLogs.slice(0, 50).map((entry) => (
                      <tr key={entry.id} className="hover:bg-[#10151B]">
                        <td className="py-2 pr-3 text-[#6E7B88]">{entry.createdAt}</td>
                        <td className="py-2 pr-3 text-[#E6EDF3]">{entry.actorUsername}</td>
                        <td className="py-2 pr-3 text-[#A3E635]">{entry.action}</td>
                        <td className="py-2 pr-3 text-[#9FB0C0]">
                          {entry.resourceType}:{entry.resourceId ?? '-'}
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge
                            label={entry.outcome}
                            tone={entry.outcome === 'SUCCESS' ? 'green' : 'red'}
                          />
                        </td>
                        <td className="py-2 text-[#6E7B88]">{entry.correlationId ?? 'none'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
          Settings, API Keys &amp; Access Control
        </h1>
        <p className="text-xs text-[#8B98A5]">
          Manage workspace members, scoped CI/CD API keys, and platform RBAC accounts.
        </p>
      </div>

      {canManageOrg && orgSlug ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            title="Scoped CI/CD API Keys"
            subtitle={`Organization ${orgSlug} · Keys store only SHA-256 hashes server-side`}
            actions={<KeyRound className="h-4 w-4 text-[#A3E635]" />}
          >
            <form onSubmit={(e) => void handleCreateKey(e)} className="space-y-2.5 text-xs">
              <div className="grid gap-2 sm:grid-cols-3">
                <input
                  required
                  minLength={2}
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                  placeholder="GitHub Actions CI"
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                />
                <select
                  aria-label="API Key Scope Project"
                  value={newKeyProject}
                  onChange={(e) => setNewKeyProject(e.target.value)}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                >
                  <option value="">All org projects</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.projectKey}>
                      {p.projectKey} only
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  className="rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                >
                  Generate Key
                </button>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px] text-[#CBD5E1]">
                {API_SCOPES.map((scope) => (
                  <label key={scope} className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={newKeyScopes.includes(scope)}
                      onChange={() => toggleScope(scope)}
                    />
                    <span className="font-mono">{scope}</span>
                  </label>
                ))}
              </div>
            </form>

            {createdKeySecret && (
              <div
                data-testid="api-key-plaintext-banner"
                className="mt-3 rounded border border-amber-500/40 bg-amber-950/30 p-3 text-xs text-amber-200"
              >
                <p className="font-semibold">Copy this API key now — it will not be shown again:</p>
                <code className="mt-1 block break-all font-mono text-amber-100">
                  {createdKeySecret.plaintextKey}
                </code>
              </div>
            )}

            <div className="mt-3 space-y-2 text-xs">
              {apiKeys.map((k) => (
                <div
                  key={k.id}
                  className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-3 py-2"
                >
                  <div>
                    <p className="font-medium text-[#E6EDF3]">
                      {k.name} (<code className="text-[#A3E635]">{k.keyPrefix}...</code>)
                    </p>
                    <p className="font-mono text-[10px] text-[#6E7B88]">
                      Scopes: {k.scopes.join(', ')}
                      {k.projectKey ? ` · Project: ${k.projectKey}` : ''}
                    </p>
                  </div>
                  {k.revokedAt ? (
                    <StatusBadge label="REVOKED" tone="red" />
                  ) : (
                    <button
                      type="button"
                      onClick={() => setRevokeKeyTarget(k)}
                      className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300"
                    >
                      Revoke Key
                    </button>
                  )}
                </div>
              ))}
            </div>
          </Panel>

          <Panel
            title={`Workspace Members (${orgSlug})`}
            subtitle="Two-layer tenant membership RBAC"
            actions={<UserPlus className="h-4 w-4 text-[#A3E635]" />}
          >
            <form onSubmit={(e) => void handleAddMember(e)} className="grid gap-2 sm:grid-cols-3">
              <input
                required
                minLength={3}
                value={memberUsername}
                onChange={(e) => setMemberUsername(e.target.value)}
                placeholder="developer_username"
                className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              />
              <select
                aria-label="Workspace Member Role"
                value={memberRole}
                onChange={(e) => setMemberRole(e.target.value as OrgRole)}
                className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              >
                <option value="DEVELOPER">DEVELOPER</option>
                <option value="ADMIN">ADMIN</option>
                <option value="VIEWER">VIEWER</option>
                <option value="OWNER">OWNER</option>
              </select>
              <button
                type="submit"
                className="rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-3 py-1.5 text-xs font-medium text-[#A3E635]"
              >
                Add / Update Member
              </button>
            </form>

            <div className="mt-3 space-y-2 text-xs">
              {members.map((m) => (
                <div
                  key={m.id}
                  className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-3 py-2"
                >
                  <span>
                    <strong className="text-[#E6EDF3]">{m.username}</strong>{' '}
                    <span className="font-mono text-[11px] text-[#6E7B88]">({m.email})</span>
                  </span>
                  <StatusBadge label={m.orgRole} tone="cyan" />
                </div>
              ))}
            </div>
          </Panel>
        </div>
      ) : (
        <Panel title="Workspace Permissions" actions={<ShieldAlert className="h-4 w-4 text-amber-400" />}>
          <p className="text-xs text-[#8B98A5]">
            Organization API key and membership controls require OWNER or ADMIN role within the
            active workspace.
          </p>
        </Panel>
      )}

      {isAdmin && (
        <Panel
          title="Admin RBAC User Management"
          subtitle="Platform-level account provisioning, role management & lockout recovery"
          actions={<Users className="h-4 w-4 text-[#A3E635]" />}
        >
          <form onSubmit={(e) => void handleCreateUser(e)} className="grid gap-2 sm:grid-cols-6">
            <input
              required
              minLength={3}
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              placeholder="analyst1"
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            />
            <input
              required
              type="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="analyst@sentinelx.local"
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            />
            <input
              required
              minLength={2}
              value={newFullName}
              onChange={(e) => setNewFullName(e.target.value)}
              placeholder="Full Name"
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
            />
            <input
              required
              minLength={8}
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Password"
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            />
            <select
              aria-label="Platform User Role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as RoleType)}
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            >
              <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
              <option value="QA_ENGINEER">QA_ENGINEER</option>
              <option value="VIEWER">VIEWER</option>
              <option value="ADMINISTRATOR">ADMINISTRATOR</option>
            </select>
            <button
              type="submit"
              className="rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
            >
              Add User
            </button>
          </form>

          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {users.map((u) => (
              <div
                key={u.id}
                className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-[#E6EDF3]">{u.username}</span>{' '}
                  <span className="font-mono text-[11px] text-[#A3E635]">({u.role})</span>
                  <p className="text-[11px] text-[#6E7B88]">
                    {u.enabled ? 'ENABLED' : 'DISABLED'} · Failed logins: {u.failedLoginAttempts}
                  </p>
                </div>
                {u.username !== session.user.username && (
                  <button
                    type="button"
                    onClick={() => void handleToggleUserEnabled(u)}
                    className="rounded border border-[#2B3746] px-2.5 py-1 text-[11px] text-[#CBD5E1] hover:bg-[#1B232D]"
                  >
                    {u.enabled ? 'Disable' : 'Enable / Unlock'}
                  </button>
                )}
              </div>
            ))}
          </div>
        </Panel>
      )}

      <Panel title="Execution Policy & Security Mandates" actions={<ScrollText className="h-4 w-4 text-cyan-400" />}>
        <div className="grid gap-3 text-xs sm:grid-cols-3">
          <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
            <p className="font-mono text-[10px] uppercase text-[#6E7B88]">Strict Scope Guard</p>
            <p className="mt-1 font-semibold text-[#A3E635]">ENABLED (Fail-Closed)</p>
          </div>
          <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
            <p className="font-mono text-[10px] uppercase text-[#6E7B88]">Session Token TTL</p>
            <p className="mt-1 font-semibold text-[#E6EDF3]">15m Access · 7d Rotated Refresh</p>
          </div>
          <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
            <p className="font-mono text-[10px] uppercase text-[#6E7B88]">Account Lockout</p>
            <p className="mt-1 font-semibold text-[#E6EDF3]">5 Failed Attempts · 15m Cooldown</p>
          </div>
        </div>
      </Panel>

      <ConfirmDialog
        open={Boolean(revokeKeyTarget)}
        title="Revoke CI/CD API Key"
        message={
          revokeKeyTarget
            ? `Revoking API key "${revokeKeyTarget.name}" (${revokeKeyTarget.keyPrefix}...) will immediately block all pipelines using it with HTTP 401.`
            : ''
        }
        confirmLabel="Revoke API Key"
        onConfirm={() => void handleConfirmRevokeKey()}
        onCancel={() => setRevokeKeyTarget(null)}
      />
    </div>
  );
}
