import { Activity, ArrowUpRight, CheckCircle2, Database, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  type ApiKeySummary,
  type AssessmentSummary,
  type AssetSummary,
  type AuditLogSummary,
  type BugReportSummary,
  type DatabaseHealthSummary,
  type PlatformModuleDescriptor,
  type ProjectSummary,
  type ScanSummary,
  TESTING_CATEGORIES,
  type VulnerabilitySummary,
} from '../../api/client';
import { type NavViewId } from '../../data/platformCatalog';
import { EmptyState, KpiCard, Panel, StatusBadge } from '../ui/Primitives';
import { HorizontalBreakdownBar, SparklineTrendSvg } from '../ui/TelemetryCharts';

interface OverviewViewProps {
  projects: ProjectSummary[];
  selectedProject: string;
  assets: AssetSummary[];
  assessments: AssessmentSummary[];
  bugs: BugReportSummary[];
  scans?: ScanSummary[];
  vulnerabilities?: VulnerabilitySummary[];
  auditLogs: AuditLogSummary[];
  apiKeys: ApiKeySummary[];
  modules: PlatformModuleDescriptor[];
  dbHealth: DatabaseHealthSummary | null;
  onNavigate: (view: NavViewId) => void;
  onSelectAssessment: (assessmentKey: string) => void;
}

export function OverviewView({
  projects,
  selectedProject,
  assets,
  assessments,
  bugs,
  scans = [],
  vulnerabilities = [],
  auditLogs,
  apiKeys,
  modules,
  dbHealth,
  onNavigate,
  onSelectAssessment,
}: OverviewViewProps) {
  const authorizedCount = assets.filter((a) => a.authorized).length;
  const blockedEvents = auditLogs.filter((l) => l.outcome === 'DENIED').length;
  const completedRuns = assessments.filter((a) => a.status === 'COMPLETED').length;
  const openBugs = bugs.filter((b) => b.status === 'OPEN' || b.status === 'IN_PROGRESS').length;
  const openVulns = vulnerabilities.filter(
    (v) => v.status === 'OPEN' || v.status === 'TRIAGED' || v.status === 'IN_PROGRESS',
  ).length;
  const openDefects = openBugs + openVulns;
  const criticalCount =
    bugs.filter((b) => b.severity === 'CRITICAL').length +
    vulnerabilities.filter((v) => v.severity === 'CRITICAL').length;
  const highCount =
    bugs.filter((b) => b.severity === 'HIGH').length +
    vulnerabilities.filter((v) => v.severity === 'HIGH').length;
  const mediumCount =
    bugs.filter((b) => b.severity === 'MEDIUM').length +
    vulnerabilities.filter((v) => v.severity === 'MEDIUM').length;
  const lowCount =
    bugs.filter((b) => b.severity === 'LOW').length +
    vulnerabilities.filter((v) => v.severity === 'LOW').length;
  const infoCount = vulnerabilities.filter((v) => v.severity === 'INFO').length;
  const queuedOrRunning = assessments.filter(
    (a) => a.status === 'QUEUED' || a.status === 'RUNNING',
  ).length;
  const activeKeys = apiKeys.filter((k) => !k.revokedAt).length;

  const healthyDbCount = dbHealth
    ? [dbHealth.postgresql, dbHealth.redis, dbHealth.mongodb, dbHealth.neo4j].filter(
        (s) => s === 'UP',
      ).length
    : 0;

  // Transparent coverage indicator computed strictly from actual persisted verified assets & queued/completed assessments
  const activeModulesCount = modules.filter((m) => m.status === 'ACTIVE').length;
  const anyModuleUnavailable = modules.some(
    (m) => m.status === 'UNAVAILABLE' || m.status === 'DEGRADED',
  );
  const moduleSummaryLabel =
    modules.length === 0
      ? 'MODULE STATUS UNAVAILABLE'
      : anyModuleUnavailable
        ? `${activeModulesCount}/${modules.length} MODULES ACTIVE`
        : `${activeModulesCount}/${modules.length} MODULES ACTIVE`;

  const coveragePct =
    assets.length === 0
      ? 0
      : Math.round((authorizedCount / assets.length) * 50 + (assessments.length > 0 ? 50 : 0));

  const trendPoints =
    assessments.length >= 2
      ? assessments
          .slice(0, 8)
          .reverse()
          .map((item) => Math.round((item.categories.length / TESTING_CATEGORIES.length) * 100))
      : assessments.length === 1
        ? [Math.round((assessments[0].categories.length / TESTING_CATEGORIES.length) * 100)]
        : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Security &amp; Quality Overview
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Real-time control plane, QA automation, SAST/SCA, and DAST/API telemetry for{' '}
            <code className="text-[#A3E635]">{selectedProject || 'workspace'}</code>.{' '}
            {scans.length > 0 && `${scans.length} security scan(s) recorded.`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge
            label={moduleSummaryLabel}
            tone={modules.length > 0 && !anyModuleUnavailable ? 'lime' : 'amber'}
          />
          <StatusBadge label={`${healthyDbCount}/4 STORES UP`} tone={healthyDbCount === 4 ? 'green' : 'amber'} />
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          label="Active Projects"
          value={projects.length}
          hint="Tenant-isolated workspaces"
          onClick={() => onNavigate('targets')}
        />
        <KpiCard
          label="Onboarded Targets"
          value={assets.length}
          hint={`${authorizedCount} verified / allowlisted`}
          accent="cyan"
          onClick={() => onNavigate('targets')}
        />
        <KpiCard
          label="Assessments Run"
          value={assessments.length}
          hint={`${queuedOrRunning} queued · ${completedRuns} completed`}
          accent="lime"
          onClick={() => onNavigate('assessments')}
        />
        <KpiCard
          label="Coverage Readiness"
          value={`${coveragePct}%`}
          hint="Verified target + assessment plan"
          accent="violet"
          onClick={() => onNavigate('score')}
        />
        <KpiCard
          label="Open Defects & Findings"
          value={openDefects}
          hint={`${vulnerabilities.length} Security · ${bugs.length} QA bugs`}
          accent={openDefects > 0 ? 'red' : 'green'}
          onClick={() => onNavigate('findings')}
        />
        <KpiCard
          label="Blocked Policy Events"
          value={blockedEvents}
          hint="Scope/RBAC denials in audit trail"
          accent={blockedEvents > 0 ? 'red' : 'neutral'}
          onClick={() => onNavigate('logs')}
        />
        <KpiCard
          label="Testing Categories"
          value={TESTING_CATEGORIES.length}
          hint="Functional, API, Security & AI QA"
          onClick={() => onNavigate('library')}
        />
        <KpiCard
          label="Scoped API Keys"
          value={activeKeys}
          hint="Active CI/CD X-API-Key tokens"
          accent="green"
          onClick={() => onNavigate('settings')}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel
          title="Assessment & Coverage Telemetry"
          subtitle="Derived strictly from real persisted assets & assessment plans"
          className="lg:col-span-2"
        >
          <div className="space-y-4">
            {trendPoints.length > 0 ? (
              <SparklineTrendSvg
                points={trendPoints}
                label="Assessment Category Coverage Trajectory (% of 10 canonical suites)"
              />
            ) : (
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 text-[11px] text-[#8B98A5]">
                No assessment runs recorded yet — execute an assessment to plot real coverage trajectory.
              </div>
            )}
            <div>
              <p className="mb-2 text-[11px] font-medium text-[#9FB0C0]">
                Severity Breakdown (Persisted Findings Store)
              </p>
              <HorizontalBreakdownBar
                items={[
                  { label: 'Critical', count: criticalCount, color: '#EF4444' },
                  { label: 'High', count: highCount, color: '#F97316' },
                  { label: 'Medium', count: mediumCount, color: '#F59E0B' },
                  { label: 'Low', count: lowCount, color: '#3B82F6' },
                  { label: 'Info', count: infoCount, color: '#22D3EE' },
                ]}
              />
            </div>
          </div>
        </Panel>

        <Panel
          title="System Component Status"
          subtitle="Live Java Control Plane + 4 polyglot stores"
          actions={
            <button
              type="button"
              onClick={() => onNavigate('integrations')}
              className="inline-flex items-center gap-1 text-[11px] text-[#A3E635] hover:underline"
            >
              Details <ArrowUpRight className="h-3 w-3" />
            </button>
          }
        >
          <div className="space-y-2 text-xs">
            <div className="grid grid-cols-2 gap-2">
              {[
                { name: 'PostgreSQL 17', val: dbHealth?.postgresql ?? 'UNKNOWN' },
                { name: 'Redis 7', val: dbHealth?.redis ?? 'UNKNOWN' },
                { name: 'MongoDB 7', val: dbHealth?.mongodb ?? 'UNKNOWN' },
                { name: 'Neo4j 5', val: dbHealth?.neo4j ?? 'UNKNOWN' },
              ].map((store) => (
                <div
                  key={store.name}
                  className="flex items-center justify-between rounded border border-[#1F2833] bg-[#0A0D10] px-2.5 py-1.5"
                >
                  <span className="flex items-center gap-1.5 text-[11px] text-[#9FB0C0]">
                    <Database className="h-3 w-3 text-[#6E7B88]" />
                    {store.name}
                  </span>
                  <StatusBadge label={store.val} tone={store.val === 'UP' ? 'green' : 'amber'} />
                </div>
              ))}
            </div>
            <div className="space-y-1.5 pt-1">
              {modules.map((mod) => (
                <div
                  key={mod.id}
                  className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-2.5 py-1.5 text-[11px]"
                >
                  <span className="truncate font-medium text-[#E6EDF3]">{mod.name}</span>
                  <StatusBadge
                    label={mod.status}
                    tone={mod.status === 'ACTIVE' ? 'lime' : 'neutral'}
                  />
                </div>
              ))}
            </div>
          </div>
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Recent Assessment Runs"
          subtitle="Click any run to inspect its live monitor telemetry"
          actions={
            <button
              type="button"
              onClick={() => onNavigate('assessments')}
              className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2.5 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]/50"
            >
              <Play className="h-3 w-3 text-[#A3E635]" /> Launch / View All
            </button>
          }
        >
          {assessments.length === 0 ? (
            <EmptyState
              title="No assessments recorded yet"
              description="Onboard and verify a target application, then launch a Full or targeted assessment."
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('assessments')}
                  className="rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10]"
                >
                  Open Assessment Center
                </button>
              }
            />
          ) : (
            <div className="space-y-2">
              {assessments.slice(0, 5).map((run) => (
                <button
                  key={run.id}
                  type="button"
                  onClick={() => {
                    onSelectAssessment(run.assessmentKey);
                    onNavigate('monitor');
                  }}
                  className="flex w-full items-center justify-between rounded border border-[#1F2833] bg-[#10151B] p-2.5 text-left text-xs transition-colors hover:border-[#A3E635]/50"
                >
                  <div>
                    <p className="font-mono font-semibold text-[#E6EDF3]">
                      {run.assessmentKey}{' '}
                      <span className="text-[#8B98A5]">· {run.assetName}</span>
                    </p>
                    <p className="mt-0.5 text-[11px] text-[#6E7B88]">
                      {run.mode} · {run.categories.length} suites · Trigger: {run.triggerSource}
                    </p>
                  </div>
                  <StatusBadge
                    label={run.status}
                    tone={
                      run.status === 'COMPLETED'
                        ? 'green'
                        : run.status === 'FAILED' || run.status === 'BLOCKED_BY_POLICY'
                          ? 'red'
                          : 'cyan'
                    }
                  />
                </button>
              ))}
            </div>
          )}
        </Panel>

        <Panel
          title="Target Health & Recent Audit Stream"
          subtitle="Authorization status & security control plane activity"
          actions={
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="text-[11px] text-[#A3E635] hover:underline"
            >
              Full Audit Log
            </button>
          }
        >
          <div className="space-y-3">
            {assets.slice(0, 3).map((asset) => (
              <div
                key={asset.id}
                className="flex items-center justify-between rounded border border-[#1F2833] bg-[#0A0D10] px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2 truncate">
                  {asset.authorized ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#A3E635]" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                  )}
                  <span className="truncate font-medium text-[#E6EDF3]">{asset.name}</span>
                  <code className="truncate text-[10px] text-[#6E7B88]">{asset.baseUrlOrHost}</code>
                </div>
                <StatusBadge
                  label={asset.authorized ? 'AUTHORIZED' : 'UNVERIFIED'}
                  tone={asset.authorized ? 'lime' : 'amber'}
                />
              </div>
            ))}

            <div className="space-y-1.5 border-t border-[#1F2833] pt-2">
              {auditLogs.length === 0 ? (
                <p className="flex items-center gap-1.5 text-[11px] text-[#6E7B88]">
                  <Activity className="h-3.5 w-3.5" /> No recent audit entries visible for this role.
                </p>
              ) : (
                auditLogs.slice(0, 4).map((entry) => (
                  <div
                    key={entry.id}
                    className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="truncate text-[#CBD5E1]">
                      {entry.action} <span className="text-[#6E7B88]">by {entry.actorUsername}</span>
                    </span>
                    <StatusBadge
                      label={entry.outcome}
                      tone={entry.outcome === 'SUCCESS' ? 'green' : 'red'}
                    />
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="mt-3 flex items-center gap-2 rounded border border-[#1F2833] bg-[#0A0D10] px-2.5 py-1.5 text-[11px] text-[#8B98A5]">
            <ShieldCheck className="h-3.5 w-3.5 text-[#A3E635]" />
            <span>Unverified or external targets are blocked fail-closed by TargetScopeService.</span>
          </div>
        </Panel>
      </div>
    </div>
  );
}
