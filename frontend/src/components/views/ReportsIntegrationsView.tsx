import { useState } from 'react';
import { CalendarClock, Download, FileBarChart2, Plug, ShieldCheck } from 'lucide-react';
import {
  type AssessmentSummary,
  type AssetSummary,
  type BugReportSummary,
  type ProjectSummary,
  type ScanSummary,
  type VulnerabilitySummary,
} from '../../api/client';
import { INTEGRATION_CATALOG } from '../../data/platformCatalog';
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
  onGoToApiKeys,
}: ReportsIntegrationsViewProps) {
  const [reportType, setReportType] = useState<'EXECUTIVE' | 'TECHNICAL' | 'REMEDIATION'>(
    'TECHNICAL',
  );
  const [maxCriticalAllowed, setMaxCriticalAllowed] = useState(0);
  const [scheduleCadence, setScheduleCadence] = useState('WEEKLY');
  const [scheduleStatus, setScheduleStatus] = useState<string | null>(null);

  const authorizedCount = assets.filter((a) => a.authorized).length;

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
              Export live JSON and CSV workspace snapshots today. Signed PDF/SARIF forensic packages
              join in Phase 9.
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
              <p className="text-[10px] uppercase text-[#6E7B88]">PDF / Chain-of-Custody</p>
              <p className="mt-1 font-mono text-xs text-cyan-300">Phase 9 SHA-256 Vault</p>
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

  const ghSnippet = `name: SentinelX Security & QA Gate
on: [pull_request]
jobs:
  sentinelx:
    runs-on: ubuntu-latest
    steps:
      - name: Trigger Full Assessment via X-API-Key
        run: |
          curl -sf -X POST "http://localhost:8080/api/v1/projects/${projectKey || 'YOUR_PROJECT'}/assessments" \\
            -H "Content-Type: application/json" \\
            -H "X-API-Key: \${{ secrets.SENTINELX_API_KEY }}" \\
            -d '{"assetId":1,"mode":"FULL","fullAssessment":true}'`;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Integrations, CI/CD Security Gate &amp; Schedules
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Connect GitHub Actions with real scoped API keys (<code>sx_live_*</code>) and configure
            CI pass/fail policies.
          </p>
        </div>
        <button
          type="button"
          onClick={onGoToApiKeys}
          className="rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
        >
          Manage Scoped API Keys
        </button>
      </div>

      <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {INTEGRATION_CATALOG.map((item) => (
          <Panel key={item.id} className="flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-[#F8FAFC]">
                  <Plug className="h-3.5 w-3.5 text-[#A3E635]" />
                  {item.name}
                </span>
                <StatusBadge
                  label={item.connected ? 'ACTIVE' : 'PLANNED'}
                  tone={item.connected ? 'lime' : 'neutral'}
                />
              </div>
              <p className="mt-2 text-[11px] text-[#8B98A5]">{item.description}</p>
            </div>
            <p className="mt-3 border-t border-[#1F2833] pt-2 font-mono text-[10px] text-cyan-300">
              {item.phase}
            </p>
          </Panel>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="GitHub Actions Integration Snippet"
          subtitle="Uses Phase 3.5 X-API-Key endpoint POST /api/v1/projects/{key}/assessments"
          actions={<FileBarChart2 className="h-4 w-4 text-[#A3E635]" />}
        >
          <CodeViewer title=".github/workflows/sentinelx.yml" code={ghSnippet} />
        </Panel>

        <Panel
          title="CI/CD Security Gate & Assessment Scheduler Profile"
          subtitle="Recurring scheduler & pipeline webhooks activate in Phase 11 (only approved targets permitted)"
          actions={<CalendarClock className="h-4 w-4 text-cyan-400" />}
        >
          <div className="space-y-3 text-xs">
            <label className="block text-[#9FB0C0]">
              Max Critical Findings Threshold Before Gate Failure
              <input
                type="number"
                min={0}
                value={maxCriticalAllowed}
                onChange={(e) => setMaxCriticalAllowed(Number(e.target.value))}
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              />
            </label>
            <label className="block text-[#9FB0C0]">
              Recurring Assessment Schedule Cadence
              <select
                value={scheduleCadence}
                onChange={(e) => setScheduleCadence(e.target.value)}
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              >
                <option value="DAILY">DAILY (Authorized Targets Only)</option>
                <option value="WEEKLY">WEEKLY (Authorized Targets Only)</option>
                <option value="MONTHLY">MONTHLY (Authorized Targets Only)</option>
              </select>
            </label>
            <button
              type="button"
              disabled={authorizedCount === 0}
              onClick={() =>
                setScheduleStatus(
                  `Draft profile staged locally (${scheduleCadence}, critical threshold=${maxCriticalAllowed}). Automated cron execution arrives in Phase 11.`,
                )
              }
              className="inline-flex items-center gap-1.5 rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-3 py-1.5 text-xs font-medium text-[#A3E635] disabled:opacity-40"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Save Local Gate Draft ({authorizedCount} Authorized Targets Eligible)
            </button>
            {scheduleStatus && <p className="text-[11px] text-emerald-300">{scheduleStatus}</p>}
          </div>
        </Panel>
      </div>
    </div>
  );
}
