import { useCallback, useEffect, useState } from 'react';
import { X } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type ApiKeySummary,
  type AssessmentSummary,
  type AssetSummary,
  type AuditLogSummary,
  type AuthSession,
  type BugReportSummary,
  type DatabaseHealthSummary,
  type OrganizationSummary,
  type OrgMemberSummary,
  type PlatformModuleDescriptor,
  type ProjectSummary,
  type SystemStatusSummary,
  type UserSummary,
} from '../api/client';
import { type NavViewId } from '../data/platformCatalog';
import { AppShell } from './layout/AppShell';
import { AiModulesView } from './views/AiModulesView';
import { AssessmentsView } from './views/AssessmentsView';
import { FindingsView } from './views/FindingsView';
import { LogsSettingsView } from './views/LogsSettingsView';
import { MonitorView } from './views/MonitorView';
import { OverviewView } from './views/OverviewView';
import { PlaygroundView } from './views/PlaygroundView';
import { ReportsIntegrationsView } from './views/ReportsIntegrationsView';
import { TargetsView } from './views/TargetsView';
import { TestLibraryView } from './views/TestLibraryView';

interface GovernanceWorkspaceProps {
  session: AuthSession;
  backendStatus: 'checking' | 'online' | 'offline';
  statusMeta: SystemStatusSummary | null;
  dbHealth: DatabaseHealthSummary | null;
  modules: PlatformModuleDescriptor[];
  onSignOut: () => void;
}

export function GovernanceWorkspace({
  session,
  backendStatus,
  statusMeta,
  dbHealth,
  modules,
  onSignOut,
}: GovernanceWorkspaceProps) {
  const token = session.accessToken;
  const role = session.user.role;
  const isAdmin = role === 'ADMINISTRATOR';
  const canViewAudit = isAdmin || role === 'SECURITY_ANALYST';

  const [activeView, setActiveView] = useState<NavViewId>('overview');
  const [globalSearch, setGlobalSearch] = useState('');
  const [preselectedCategories, setPreselectedCategories] = useState<string[] | undefined>(undefined);
  const [selectedAssessmentKey, setSelectedAssessmentKey] = useState('');

  const [orgs, setOrgs] = useState<OrganizationSummary[]>([]);
  const [selectedOrgSlug, setSelectedOrgSlug] = useState('');
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selectedProject, setSelectedProject] = useState('');
  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([]);
  const [bugs, setBugs] = useState<BugReportSummary[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeySummary[]>([]);
  const [members, setMembers] = useState<OrgMemberSummary[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogSummary[]>([]);

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const activeOrg = orgs.find((item) => item.slug === selectedOrgSlug);
  const orgRole = activeOrg?.callerRole;
  const canEditScope =
    orgRole === 'OWNER' ||
    orgRole === 'ADMIN' ||
    orgRole === 'DEVELOPER' ||
    orgRole === 'PLATFORM_ADMIN' ||
    (!activeOrg && role !== 'VIEWER');
  const canManageOrg =
    orgRole === 'OWNER' ||
    orgRole === 'ADMIN' ||
    orgRole === 'PLATFORM_ADMIN' ||
    (!activeOrg && isAdmin);

  const handleStatus = useCallback((msg: string) => {
    setErrorMessage(null);
    setStatusMessage(msg);
  }, []);

  const handleError = useCallback((msg: string) => {
    setStatusMessage(null);
    setErrorMessage(msg);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const orgList = await sentinelApi.listOrgs(token);
      setOrgs(orgList);
      const effectiveSlug = selectedOrgSlug || orgList[0]?.slug || '';
      if (!selectedOrgSlug && effectiveSlug) {
        setSelectedOrgSlug(effectiveSlug);
      }

      const projectList = effectiveSlug
        ? await sentinelApi.listOrgProjects(token, effectiveSlug)
        : await sentinelApi.listProjects(token);
      setProjects(projectList);
      const effectiveProject = projectList.some((p) => p.projectKey === selectedProject)
        ? selectedProject
        : (projectList[0]?.projectKey ?? '');
      if (effectiveProject !== selectedProject) {
        setSelectedProject(effectiveProject);
      }

      if (effectiveProject) {
        const [assetList, assessmentList, bugList] = await Promise.all([
          sentinelApi.listAssets(token, effectiveProject),
          sentinelApi.listProjectAssessments(token, effectiveProject),
          sentinelApi.listProjectBugs(token, effectiveProject).catch(() => []),
        ]);
        setAssets(assetList);
        setAssessments(assessmentList);
        setBugs(bugList);
      } else {
        setAssets([]);
        setAssessments([]);
        setBugs([]);
      }

      if (effectiveSlug && canManageOrg) {
        const [keyList, memberList] = await Promise.all([
          sentinelApi.listApiKeys(token, effectiveSlug),
          sentinelApi.listOrgMembers(token, effectiveSlug),
        ]);
        setApiKeys(keyList);
        setMembers(memberList);
      }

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
  }, [canManageOrg, canViewAudit, isAdmin, selectedOrgSlug, selectedProject, token]);

  useEffect(() => {
    let active = true;
    sentinelApi
      .listOrgs(token)
      .then(async (orgList) => {
        if (!active) return;
        setOrgs(orgList);
        const initialSlug = orgList[0]?.slug || '';
        setSelectedOrgSlug((prev) => prev || initialSlug);
        const projList = initialSlug
          ? await sentinelApi.listOrgProjects(token, initialSlug)
          : await sentinelApi.listProjects(token);
        if (!active) return;
        setProjects(projList);
        setSelectedProject(projList[0]?.projectKey ?? '');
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
    if (!selectedOrgSlug) return;
    let active = true;
    sentinelApi
      .listOrgProjects(token, selectedOrgSlug)
      .then((projList) => {
        if (!active) return;
        setProjects(projList);
        setSelectedProject((prev) =>
          projList.some((p) => p.projectKey === prev) ? prev : (projList[0]?.projectKey ?? ''),
        );
      })
      .catch((err) => {
        if (active && err instanceof ApiClientError) {
          setErrorMessage(`[${err.errorCode}] ${err.message}`);
        }
      });

    if (canManageOrg) {
      Promise.all([
        sentinelApi.listApiKeys(token, selectedOrgSlug),
        sentinelApi.listOrgMembers(token, selectedOrgSlug),
      ])
        .then(([keyList, memberList]) => {
          if (!active) return;
          setApiKeys(keyList);
          setMembers(memberList);
        })
        .catch(() => {
          // Permissions may update smoothly after org selection settles.
        });
    }
    return () => {
      active = false;
    };
  }, [canManageOrg, selectedOrgSlug, token]);

  useEffect(() => {
    if (!selectedProject) return;
    let active = true;
    Promise.all([
      sentinelApi.listAssets(token, selectedProject),
      sentinelApi.listProjectAssessments(token, selectedProject),
      sentinelApi.listProjectBugs(token, selectedProject).catch(() => []),
    ])
      .then(([assetList, assessmentList, bugList]) => {
        if (!active) return;
        setAssets(assetList);
        setAssessments(assessmentList);
        setBugs(bugList);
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

  async function handleCreateOrg(slug: string, name: string) {
    try {
      const created = await sentinelApi.createOrg(token, {
        slug,
        name,
        planTier: 'TEAM',
      });
      setSelectedOrgSlug(created.slug);
      handleStatus(`Created workspace organization ${created.name} (${created.slug})`);
      await loadAll();
    } catch (err) {
      handleError(err instanceof ApiClientError ? err.message : 'Workspace creation failed');
    }
  }

  return (
    <AppShell
      session={session}
      orgs={orgs}
      selectedOrgSlug={selectedOrgSlug}
      onSelectOrg={setSelectedOrgSlug}
      onCreateOrg={handleCreateOrg}
      projects={projects}
      selectedProject={selectedProject}
      onSelectProject={setSelectedProject}
      activeView={activeView}
      onNavigate={setActiveView}
      backendStatus={backendStatus}
      statusMeta={statusMeta}
      dbHealth={dbHealth}
      globalSearch={globalSearch}
      onGlobalSearchChange={setGlobalSearch}
      recentEventCount={auditLogs.length}
      onQuickAssessment={() => setActiveView('assessments')}
      onSignOut={onSignOut}
    >
      {errorMessage && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded border border-rose-500/40 bg-rose-950/40 px-4 py-2 font-mono text-xs text-rose-200"
        >
          <span>{errorMessage}</span>
          <button type="button" onClick={() => setErrorMessage(null)} aria-label="Dismiss error">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {statusMessage && (
        <div className="flex items-center justify-between gap-2 rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-4 py-2 text-xs text-[#D9F99D]">
          <span>{statusMessage}</span>
          <button type="button" onClick={() => setStatusMessage(null)} aria-label="Dismiss status">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {activeView === 'overview' && (
        <OverviewView
          projects={projects}
          selectedProject={selectedProject}
          assets={assets}
          assessments={assessments}
          bugs={bugs}
          auditLogs={auditLogs}
          apiKeys={apiKeys}
          modules={modules}
          dbHealth={dbHealth}
          onNavigate={setActiveView}
          onSelectAssessment={(key) => setSelectedAssessmentKey(key)}
        />
      )}

      {activeView === 'targets' && (
        <TargetsView
          token={token}
          selectedOrgSlug={selectedOrgSlug}
          projects={projects}
          selectedProject={selectedProject}
          onSelectProject={setSelectedProject}
          assets={assets}
          canEditScope={canEditScope}
          isAdmin={isAdmin}
          globalSearch={globalSearch}
          onRefresh={loadAll}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {activeView === 'assessments' && (
        <AssessmentsView
          token={token}
          projectKey={selectedProject}
          assets={assets}
          assessments={assessments}
          canRun={canEditScope}
          preselectedCategories={preselectedCategories}
          onRefresh={loadAll}
          onInspectRun={(key) => {
            setSelectedAssessmentKey(key);
            setActiveView('monitor');
          }}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {activeView === 'monitor' && (
        <MonitorView
          token={token}
          assessments={assessments}
          selectedAssessmentKey={selectedAssessmentKey}
          onSelectAssessmentKey={setSelectedAssessmentKey}
          auditLogs={auditLogs}
          canRun={canEditScope}
          onRefresh={loadAll}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {activeView === 'library' && (
        <TestLibraryView
          globalSearch={globalSearch}
          onBuildSuiteAndOpenAssessments={(cats) => {
            setPreselectedCategories(cats);
            setActiveView('assessments');
          }}
        />
      )}

      {activeView === 'findings' && (
        <FindingsView
          token={token}
          projectKey={selectedProject}
          bugs={bugs}
          canWrite={canEditScope}
          globalSearch={globalSearch}
          onRefresh={loadAll}
          onStatus={handleStatus}
          onError={handleError}
          onTriggerRetestWorkflow={() => setActiveView('assessments')}
        />
      )}

      {activeView === 'playground' && (
        <PlaygroundView
          token={token}
          projectKey={selectedProject}
          assets={assets}
          canExecute={canEditScope}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {(activeView === 'rag' || activeView === 'agents' || activeView === 'score') && (
        <AiModulesView mode={activeView} assets={assets} assessments={assessments} />
      )}

      {(activeView === 'reports' || activeView === 'integrations') && (
        <ReportsIntegrationsView
          mode={activeView}
          selectedOrgSlug={selectedOrgSlug}
          projectKey={selectedProject}
          projects={projects}
          assets={assets}
          assessments={assessments}
          onGoToApiKeys={() => setActiveView('settings')}
        />
      )}

      {(activeView === 'logs' || activeView === 'settings') && (
        <LogsSettingsView
          mode={activeView}
          session={session}
          orgSlug={selectedOrgSlug}
          projects={projects}
          apiKeys={apiKeys}
          members={members}
          users={users}
          auditLogs={auditLogs}
          canManageOrg={canManageOrg}
          isAdmin={isAdmin}
          canViewAudit={canViewAudit}
          onRefresh={loadAll}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}
    </AppShell>
  );
}
