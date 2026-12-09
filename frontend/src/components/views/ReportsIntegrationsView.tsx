import { useState } from 'react';
import { CalendarClock, Download, FileBarChart2, Plug } from 'lucide-react';
import {
  type ApiKeySummary,
  type AssessmentSummary,
  type AssetSummary,
  type BugReportSummary,
  type PlatformModuleDescriptor,
  type ProjectSummary,
  type ScanSummary,
  type VulnerabilitySummary,
} from '../../api/client';
import { CodeViewer, Panel, StatusBadge } from '../ui/Primitives';

interface ReportsIntegrationsViewProps {
  mode: 'reports' | 'integrations';
  selectedOrgSlug: string;
  projectKey: string;
  projects: ProjectSummary[];
  assets: AssetSummary[];
  assessments: AssessmentSummary[];
  bugs?: BugReportSummary[];
  scans?: ScanSummary[];
  vulnerabilities?: VulnerabilitySummary[];
  apiKeys?: ApiKeySummary[];
  modules?: PlatformModuleDescriptor[];
  onGoToApiKeys: () => void;
}

export function ReportsIntegrationsView({
  mode,
  selectedOrgSlug,
  projectKey,
  projects,
  assets,
  assessments,
  bugs = [],
  scans = [],
  vulnerabilities = [],
  apiKeys = [],
  modules = [],
  onGoToApiKeys,
}: ReportsIntegrationsViewProps) {
  const [reportType, setReportType] = useState<'EXECUTIVE' | 'TECHNICAL' | 'REMEDIATION'>(
    'TECHNICAL',
  );
  const [maxCriticalAllowed, setMaxCriticalAllowed] = useState(0);
  const [scheduleCadence, setScheduleCadence] = useState('WEEKLY');

  const authorizedCount = assets.filter((a) => a.authorized).length;
  const activeApiKeysCount = apiKeys.filter((k) => !k.revokedAt).length;
  const sandboxModule = modules.find((m) => m.id === 'execution-sandbox');
  const securityModule = modules.find((m) => m.id === 'security-engine');

  function downloadSnapshot(format: 'json' | 'csv') {
    const filename = `sentinelx-${projectKey || 'workspace'}-${reportType.toLowerCase()}.${format}`;
    let content: string;
    let mime: string;
    if (format === 'json') {
      content = JSON.stringify(
        {
          organization: selectedOrgSlug,
          projectKey,
          reportType,
          generatedAt: new Date().toISOString(),
          projectsCount: projects.length,
          assets,
          assessments,
          scans,
          qaDefects: bugs,
          securityVulnerabilities: vulnerabilities,
        },
        null,
        2,
      );
      mime = 'application/json';
    } else {
      const header =
        'recordType,projectKey,keyOrRule,titleOrAsset,severityOrMode,status,locationOrTarget';
      const assessmentRows = assessments.map(
        (a) =>
          `ASSESSMENT,${a.projectKey},${a.assessmentKey},"${a.assetName.replace(/"/g, '""')}",${a.mode},${a.status},"${a.targetUrl.replace(/"/g, '""')}"`,
      );
      const vulnRows = vulnerabilities.map(
        (v) =>
          `VULNERABILITY,${v.projectKey},${v.ruleId ?? v.fingerprint},"${v.title.replace(/"/g, '""')}",${v.severity},${v.status},"${(v.packagePurl ?? v.filePath ?? '').replace(/"/g, '""')}"`,
      );
      const bugRows = bugs.map(
        (b) =>
          `QA_DEFECT,${b.projectKey},${b.bugKey},"${b.title.replace(/"/g, '""')}",${b.severity},${b.status},${b.caseKey ?? ''}`,
      );
      content = [header, ...assessmentRows, ...vulnRows, ...bugRows].join('\n');
      mime = 'text/csv';
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  if (mode === 'reports') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              Report Center &amp; Evidence Export
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Export live JSON and CSV workspace snapshots derived directly from PostgreSQL project
              assessments, scans, and findings.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => downloadSnapshot('json')}
              className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
            >
              <Download className="h-3.5 w-3.5" /> Export Live JSON
            </button>
            <button
              type="button"
              onClick={() => downloadSnapshot('csv')}
              className="inline-flex items-center gap-1.5 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </button>
          </div>
        </div>

        <Panel
          title="Report Preview Builder"
          subtitle="Reflects actual persisted projects, verified assets, and assessment runs"
          actions={
            <select
              aria-label="Report Format Type"
              value={reportType}
              onChange={(e) =>
                setReportType(e.target.value as 'EXECUTIVE' | 'TECHNICAL' | 'REMEDIATION')
              }
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 font-mono text-[11px] text-[#E6EDF3]"
            >
              <option value="EXECUTIVE">EXECUTIVE SUMMARY</option>
              <option value="TECHNICAL">TECHNICAL ASSESSMENT</option>
              <option value="REMEDIATION">REMEDIATION REPORT</option>
            </select>
          }
        >
          <div className="grid gap-3 text-xs sm:grid-cols-4">
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Scope &amp; Ownership</p>
              <p className="mt-1 font-mono text-base font-semibold text-[#E6EDF3]">
                {authorizedCount} / {assets.length} Verified
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Assessments &amp; Scans</p>
              <p className="mt-1 font-mono text-base font-semibold text-[#A3E635]">
                {assessments.length} runs · {scans.length} scans
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Persisted Findings</p>
              <p className="mt-1 font-mono text-base font-semibold text-[#F8FAFC]">
                {vulnerabilities.length} vulns · {bugs.length} bugs
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Evidence Storage</p>
              <p className="mt-1 font-mono text-xs text-cyan-300">Live JSON / CSV Export</p>
            </div>
          </div>
          <CodeViewer
            title={`report-preview://${projectKey || 'workspace'}/${reportType.toLowerCase()}.json`}
            className="mt-3"
            code={JSON.stringify(
              {
                reportType,
                organization: selectedOrgSlug || 'default',
                projectKey: projectKey || 'none',
                verifiedTargets: authorizedCount,
                assessmentsRecorded: assessments.length,
                whiteBoxScansRecorded: scans.length,
                securityVulnerabilitiesCount: vulnerabilities.length,
                qaDefectsCount: bugs.length,
                latestAssessment: assessments[0]?.assessmentKey ?? null,
              },
              null,
              2,
            )}
          />
        </Panel>
      </div>
    );
  }

  const cronSchedule =
    scheduleCadence === 'DAILY'
      ? '0 2 * * *'
      : scheduleCadence === 'MONTHLY'
        ? '0 2 1 * *'
        : '0 2 * * 1';

  const ghSnippet = `name: SentinelX Security & QA Gate
on:
  pull_request:
  schedule:
    - cron: '${cronSchedule}'
jobs:
  sentinelx:
    runs-on: ubuntu-latest
    steps:
      - name: Trigger Full Assessment via X-API-Key
        run: |
          curl -sf -X POST "http://localhost:8080/api/v1/projects/${projectKey || 'YOUR_PROJECT'}/assessments" \\
            -H "Content-Type: application/json" \\
            -H "X-API-Key: \${{ secrets.SENTINELX_API_KEY }}" \\
            -d '{"assetId":${assets[0]?.id ?? 1},"mode":"FULL","fullAssessment":true,"maxCriticalAllowed":${maxCriticalAllowed}}'`;

  const liveIntegrations = [
    {
      id: 'rest-api',
      name: 'SentinelX REST API & X-API-Key',
      status: activeApiKeysCount > 0 ? 'ACTIVE' : 'READY',
      tone: activeApiKeysCount > 0 ? ('lime' as const) : ('cyan' as const),
      detail: `${activeApiKeysCount} active API key(s) in org ${selectedOrgSlug || 'default'} for CI automation.`,
      meta: 'Implemented: POST /api/v1/projects/{key}/assessments',
    },
    {
      id: 'execution-sandbox',
      name: 'Ephemeral Execution Sandbox',
      status: sandboxModule?.status ?? 'UNKNOWN',
      tone: sandboxModule?.status === 'ACTIVE' ? ('lime' as const) : ('amber' as const),
      detail:
        sandboxModule?.status === 'ACTIVE'
          ? 'Worker sandbox subsystem reported ACTIVE by Control Plane.'
          : 'Check Targets -> Container Policy for live Docker image & daemon readiness.',
      meta: sandboxModule?.runtime ?? 'Container / Host Runner',
    },
    {
      id: 'security-worker',
      name: 'Python Security & AI Worker',
      status: securityModule?.status ?? 'UNKNOWN',
      tone: securityModule?.status === 'ACTIVE' ? ('lime' as const) : ('amber' as const),
      detail:
        securityModule?.status === 'ACTIVE'
          ? 'FastAPI security, ASPM & AI copilot worker reachable from backend.'
          : 'Start security-engine worker to enable SAST/DAST/ASPM and AI endpoints.',
      meta: securityModule?.runtime ?? 'FastAPI (:8000)',
    },
    {
      id: 'github-actions',
      name: 'GitHub Actions Workflow Template',
      status: 'CLIENT TEMPLATE',
      tone: 'cyan' as const,
      detail: 'Copy the generated YAML workflow below into .github/workflows/sentinelx.yml.',
      meta: 'Requires X-API-Key secret in GitHub repo',
    },
    {
      id: 'external-webhooks',
      name: 'Jira / Slack / GitLab / Jenkins Connectors',
      status: 'NOT IMPLEMENTED',
      tone: 'neutral' as const,
      detail: 'External bi-directional webhook connectors are not implemented in this build.',
      meta: 'Use JSON/CSV exports or REST API Polling instead',
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Integrations &amp; CI Workflow Generator
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Live subsystem connectivity and GitHub Actions workflow snippets using scoped API keys.
          </p>
        </div>
        <button
          type="button"
          onClick={onGoToApiKeys}
          className="rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
        >
          Manage Scoped API Keys ({activeApiKeysCount} active)
        </button>
      </div>

      <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {liveIntegrations.map((item) => (
          <Panel key={item.id} className="flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-[#F8FAFC]">
                  <Plug className="h-3.5 w-3.5 text-[#A3E635]" />
                  {item.name}
                </span>
                <StatusBadge label={item.status} tone={item.tone} />
              </div>
              <p className="mt-2 text-[11px] text-[#8B98A5]">{item.detail}</p>
            </div>
            <p className="mt-3 border-t border-[#1F2833] pt-2 font-mono text-[10px] text-cyan-300">
              {item.meta}
            </p>
          </Panel>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="GitHub Actions Integration Snippet"
          subtitle="Live workflow YAML generated from current project settings"
          actions={<FileBarChart2 className="h-4 w-4 text-[#A3E635]" />}
        >
          <CodeViewer title=".github/workflows/sentinelx.yml" code={ghSnippet} />
        </Panel>

        <Panel
          title="CI Workflow Snippet Parameters (Client-Side Only)"
          subtitle="Adjust threshold & cron values above without server-side persistence"
          actions={<CalendarClock className="h-4 w-4 text-cyan-400" />}
        >
          <div className="space-y-3 text-xs">
            <label className="block text-[#9FB0C0]">
              Max Critical Findings Threshold Parameter
              <input
                type="number"
                min={0}
                value={maxCriticalAllowed}
                onChange={(e) => setMaxCriticalAllowed(Number(e.target.value))}
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              />
            </label>
            <label className="block text-[#9FB0C0]">
              Workflow Cron Cadence
              <select
                value={scheduleCadence}
                onChange={(e) => setScheduleCadence(e.target.value)}
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              >
                <option value="DAILY">DAILY ({`cron '0 2 * * *'`})</option>
                <option value="WEEKLY">WEEKLY ({`cron '0 2 * * 1'`})</option>
                <option value="MONTHLY">MONTHLY ({`cron '0 2 1 * *'`})</option>
              </select>
            </label>
            <p className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#8B98A5]">
              Note: Server-side recurring schedules are not persisted in this control plane. Export or commit the YAML workflow on the left into your CI repository ({authorizedCount} authorized target(s) eligible).
            </p>
          </div>
        </Panel>
      </div>
    </div>
  );
}
