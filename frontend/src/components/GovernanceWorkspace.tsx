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
  type ScanSummary,
  type SystemStatusSummary,
  type UserSummary,
  type VulnerabilitySummary,
} from '../api/client';
import { type NavViewId } from '../data/platformCatalog';
import { AppShell } from './layout/AppShell';
import { AiCopilotView } from './views/AiCopilotView';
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
  const canViewAudit = isAdmin;

  const [activeView, setActiveView] = useState<NavViewId>('overview');
  const [globalSearch, setGlobalSearch] = useState('');
  const [preselectedCategories, setPreselectedCategories] = useState<string[] | undefined>(undefined);
  const [selectedAssessmentKey, setSelectedAssessmentKey] = useState('');
  const [aiInitialTab, setAiInitialTab] = useState<'chat' | 'threats' | 'fix' | 'optimize'>('chat');
  const [aiVulnId, setAiVulnId] = useState<number | null>(null);

  const [orgs, setOrgs] = useState<OrganizationSummary[]>([]);
  const [selectedOrgSlug, setSelectedOrgSlug] = useState('');
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selectedProject, setSelectedProject] = useState('');
  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([]);
  const [bugs, setBugs] = useState<BugReportSummary[]>([]);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilitySummary[]>([]);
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

  const loadAll = useCallback(
    async (overrides?: { orgSlug?: string; projectKey?: string }) => {
      try {
        const orgList = await sentinelApi.listOrgs(token);
        setOrgs(orgList);
        const effectiveSlug =
          overrides?.orgSlug !== undefined
            ? overrides.orgSlug
            : selectedOrgSlug || orgList[0]?.slug || '';
        if (effectiveSlug && effectiveSlug !== selectedOrgSlug) {
          setSelectedOrgSlug(effectiveSlug);
        }

        const callerOrg = orgList.find((item) => item.slug === effectiveSlug);
        const callerOrgRole = callerOrg?.callerRole;
        const callerCanManageOrg =
          callerOrgRole === 'OWNER' ||
          callerOrgRole === 'ADMIN' ||
          callerOrgRole === 'PLATFORM_ADMIN' ||
          (!callerOrg && isAdmin);

        const targetProjectHint =
          overrides?.projectKey !== undefined ? overrides.projectKey : selectedProject;

        const usersPromise = isAdmin
          ? sentinelApi.listUsers(token)
          : Promise.resolve<UserSummary[] | null>(null);
        const auditPromise = canViewAudit
          ? sentinelApi.listAuditLogs(token)
          : Promise.resolve<AuditLogSummary[] | null>(null);
        const projPromise = effectiveSlug
          ? sentinelApi.listOrgProjects(token, effectiveSlug)
          : sentinelApi.listProjects(token);
        const keysPromise =
          effectiveSlug && callerCanManageOrg
            ? sentinelApi.listApiKeys(token, effectiveSlug)
            : Promise.resolve([]);
        const membersPromise =
          effectiveSlug && callerCanManageOrg
            ? sentinelApi.listOrgMembers(token, effectiveSlug)
            : Promise.resolve([]);
        const preAssetsPromise = targetProjectHint
          ? sentinelApi.listAssets(token, targetProjectHint)
          : Promise.resolve<AssetSummary[]>([]);
        const preAssessmentsPromise = targetProjectHint
          ? sentinelApi.listProjectAssessments(token, targetProjectHint)
          : Promise.resolve<AssessmentSummary[]>([]);
        const preBugsPromise = targetProjectHint
          ? sentinelApi.listProjectBugs(token, targetProjectHint)
          : Promise.resolve<BugReportSummary[]>([]);
        const preScansPromise = targetProjectHint
          ? sentinelApi.listProjectScans(token, targetProjectHint)
          : Promise.resolve<ScanSummary[]>([]);
        const preVulnsPromise = targetProjectHint
          ? sentinelApi.listProjectVulnerabilities(token, targetProjectHint)
          : Promise.resolve<VulnerabilitySummary[]>([]);

        const [
          projectList,
          keyList,
          memberList,
          userList,
          logList,
          preAssets,
          preAssessments,
          preBugs,
          preScans,
          preVulns,
        ] = await Promise.all([
          projPromise,
          keysPromise,
          membersPromise,
          usersPromise,
          auditPromise,
          preAssetsPromise,
          preAssessmentsPromise,
          preBugsPromise,
          preScansPromise,
          preVulnsPromise,
        ]);

        setProjects(projectList);
        setApiKeys(keyList);
        setMembers(memberList);
        if (userList) setUsers(userList);
        if (logList) setAuditLogs(logList);

        const effectiveProject = projectList.some((p) => p.projectKey === targetProjectHint)
          ? targetProjectHint
          : (projectList[0]?.projectKey ?? '');
        if (effectiveProject !== selectedProject) {
          setSelectedProject(effectiveProject);
          setSelectedAssessmentKey('');
        }

        if (!effectiveProject) {
          setAssets([]);
          setAssessments([]);
          setBugs([]);
          setScans([]);
          setVulnerabilities([]);
        } else if (effectiveProject === targetProjectHint) {
          setAssets(preAssets);
          setAssessments(preAssessments);
          setBugs(preBugs);
          setScans(preScans);
          setVulnerabilities(preVulns);
        }
      } catch (err) {
        if (err instanceof ApiClientError) {
          setErrorMessage(`[${err.errorCode}] ${err.message}`);
        }
      }
    },
    [canViewAudit, isAdmin, selectedOrgSlug, selectedProject, token],
  );

  useEffect(() => {
    let active = true;
    Promise.all([
      sentinelApi.listOrgs(token),
      isAdmin ? sentinelApi.listUsers(token) : Promise.resolve<UserSummary[] | null>(null),
      canViewAudit ? sentinelApi.listAuditLogs(token) : Promise.resolve<AuditLogSummary[] | null>(null),
    ])
      .then(([orgList, userList, logList]) => {
        if (!active) return;
        setOrgs(orgList);
        const initialSlug = orgList[0]?.slug || '';
        setSelectedOrgSlug((prev) => prev || initialSlug);
        if (userList) setUsers(userList);
        if (logList) setAuditLogs(logList);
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
        .catch((err) => {
          if (active && err instanceof ApiClientError) {
            setErrorMessage(`[${err.errorCode}] ${err.message}`);
          }
        });
    }
    return () => {
      active = false;
    };
  }, [canManageOrg, selectedOrgSlug, token]);

  useEffect(() => {
    if (!selectedProject) {
      return;
    }
    let active = true;
    Promise.all([
      sentinelApi.listAssets(token, selectedProject),
      sentinelApi.listProjectAssessments(token, selectedProject),
      sentinelApi.listProjectBugs(token, selectedProject),
      sentinelApi.listProjectScans(token, selectedProject),
      sentinelApi.listProjectVulnerabilities(token, selectedProject),
    ])
      .then(([assetList, assessmentList, bugList, scanList, vulnList]) => {
        if (!active) return;
        setAssets(assetList);
        setAssessments(assessmentList);
        setBugs(bugList);
        setScans(scanList);
        setVulnerabilities(vulnList);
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

  const handleNavigateView = useCallback((view: NavViewId) => {
    if (view === 'assessments') {
      setPreselectedCategories(undefined);
    }
    setActiveView(view);
  }, []);

  function handleSelectOrg(slug: string) {
    setSelectedOrgSlug(slug);
    setSelectedProject('');
    setSelectedAssessmentKey('');
    setPreselectedCategories(undefined);
    setAssets([]);
    setAssessments([]);
    setBugs([]);
    setScans([]);
    setVulnerabilities([]);
    setApiKeys([]);
    setMembers([]);
  }

  function handleSelectProject(key: string) {
    setSelectedProject(key);
    setSelectedAssessmentKey('');
    setPreselectedCategories(undefined);
    setAssets([]);
    setAssessments([]);
    setBugs([]);
    setScans([]);
    setVulnerabilities([]);
  }

  const visibleAssets = selectedProject ? assets : [];
  const visibleAssessments = selectedProject ? assessments : [];
  const visibleBugs = selectedProject ? bugs : [];
  const visibleScans = selectedProject ? scans : [];
  const visibleVulnerabilities = selectedProject ? vulnerabilities : [];
  const visibleApiKeys = selectedOrgSlug && canManageOrg ? apiKeys : [];
  const visibleMembers = selectedOrgSlug && canManageOrg ? members : [];

  async function handleCreateOrg(slug: string, name: string): Promise<boolean> {
    try {
      const created = await sentinelApi.createOrg(token, {
        slug,
        name,
        planTier: 'TEAM',
      });
      handleSelectOrg(created.slug);
      handleStatus(`Created workspace organization ${created.name} (${created.slug})`);
      await loadAll({ orgSlug: created.slug, projectKey: '' });
      return true;
    } catch (err) {
      handleError(err instanceof ApiClientError ? err.message : 'Workspace creation failed');
      return false;
    }
  }

  return (
    <AppShell
      session={session}
      orgs={orgs}
      selectedOrgSlug={selectedOrgSlug}
      onSelectOrg={handleSelectOrg}
      onCreateOrg={handleCreateOrg}
      projects={projects}
      selectedProject={selectedProject}
      onSelectProject={handleSelectProject}
      activeView={activeView}
      onNavigate={handleNavigateView}
      backendStatus={backendStatus}
      statusMeta={statusMeta}
      dbHealth={dbHealth}
      globalSearch={globalSearch}
      onGlobalSearchChange={setGlobalSearch}
      recentEventCount={auditLogs.length}
      onQuickAssessment={() => handleNavigateView('assessments')}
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
          assets={visibleAssets}
          assessments={visibleAssessments}
          bugs={visibleBugs}
          scans={visibleScans}
          vulnerabilities={visibleVulnerabilities}
          auditLogs={auditLogs}
          apiKeys={visibleApiKeys}
          modules={modules}
          dbHealth={dbHealth}
          onNavigate={handleNavigateView}
          onSelectAssessment={(key) => setSelectedAssessmentKey(key)}
        />
      )}

      {activeView === 'targets' && (
        <TargetsView
          token={token}
          selectedOrgSlug={selectedOrgSlug}
          projects={projects}
          selectedProject={selectedProject}
          onSelectProject={handleSelectProject}
          assets={visibleAssets}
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
          key={selectedProject || 'none'}
          token={token}
          projectKey={selectedProject}
          assets={visibleAssets}
          assessments={visibleAssessments}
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
          key={selectedProject || 'none'}
          token={token}
          projectKey={selectedProject}
          assessments={visibleAssessments}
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
          key={selectedProject || 'none'}
          token={token}
          projectKey={selectedProject}
          bugs={visibleBugs}
          vulnerabilities={visibleVulnerabilities}
          canWrite={canEditScope}
          globalSearch={globalSearch}
          onRefresh={loadAll}
          onStatus={handleStatus}
          onError={handleError}
          onTriggerRetestWorkflow={() => handleNavigateView('assessments')}
          onOpenAiCopilot={(tab, vulnerabilityId) => {
            setAiInitialTab(tab);
            setAiVulnId(vulnerabilityId ?? null);
            setActiveView('ai');
          }}
        />
      )}

      {activeView === 'ai' && (
        <AiCopilotView
          key={`${selectedProject || 'none'}:${aiInitialTab}:${aiVulnId ?? 0}`}
          token={token}
          projectKey={selectedProject}
          vulnerabilities={visibleVulnerabilities}
          bugs={visibleBugs}
          initialTab={aiInitialTab}
          preselectedVulnerabilityId={aiVulnId}
          onGoToRetest={() => handleNavigateView('assessments')}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {activeView === 'playground' && (
        <PlaygroundView
          key={`${selectedProject || 'none'}:${visibleAssets[0]?.id ?? 0}`}
          token={token}
          projectKey={selectedProject}
          assets={visibleAssets}
          canExecute={canEditScope}
          onStatus={handleStatus}
          onError={handleError}
        />
      )}

      {(activeView === 'rag' || activeView === 'agents' || activeView === 'score') && (
        <AiModulesView
          mode={activeView}
          token={token}
          projectKey={selectedProject}
          assets={visibleAssets}
          assessments={visibleAssessments}
          vulnerabilities={visibleVulnerabilities}
          modules={modules}
        />
      )}

      {(activeView === 'reports' || activeView === 'integrations') && (
        <ReportsIntegrationsView
          mode={activeView}
          selectedOrgSlug={selectedOrgSlug}
          projectKey={selectedProject}
          projects={projects}
          assets={visibleAssets}
          assessments={visibleAssessments}
          bugs={visibleBugs}
          scans={visibleScans}
          vulnerabilities={visibleVulnerabilities}
          apiKeys={visibleApiKeys}
          modules={modules}
          onGoToApiKeys={() => handleNavigateView('settings')}
        />
      )}

      {(activeView === 'logs' || activeView === 'settings') && (
        <LogsSettingsView
          mode={activeView}
          session={session}
          orgSlug={selectedOrgSlug}
          projects={projects}
          apiKeys={visibleApiKeys}
          members={visibleMembers}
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
