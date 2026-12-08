import { useState } from 'react';
import { Bot, Bug, CheckCircle2, Download, FileCode2, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AiFixCodeResponse,
  type BugReportSummary,
  type BugStatus,
  type VulnerabilityStatus,
  type VulnerabilitySummary,
} from '../../api/client';
import { PREVIEW_SAMPLE_FINDINGS, type SampleFindingItem } from '../../data/platformCatalog';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface FindingsViewProps {
  token: string;
  projectKey: string;
  bugs: BugReportSummary[];
  vulnerabilities?: VulnerabilitySummary[];
  canWrite: boolean;
  globalSearch: string;
  onRefresh: () => Promise<void>;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
  onTriggerRetestWorkflow: () => void;
  onOpenAiCopilot?: (tab: 'chat' | 'fix', vulnerabilityId?: number) => void;
}

export function FindingsView({
  token,
  projectKey,
  bugs,
  vulnerabilities = [],
  canWrite,
  globalSearch,
  onRefresh,
  onStatus,
  onError,
  onTriggerRetestWorkflow,
  onOpenAiCopilot,
}: FindingsViewProps) {
  const [showSamplePreview, setShowSamplePreview] = useState(false);
  const [tabOverride, setTabOverride] = useState<'bugs' | 'vulns' | null>(null);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [selectedBugId, setSelectedBugId] = useState<number | null>(null);
  const [selectedVulnId, setSelectedVulnId] = useState<number | null>(null);
  const [sampleItems, setSampleItems] = useState<SampleFindingItem[]>(PREVIEW_SAMPLE_FINDINGS);
  const [selectedSampleId, setSelectedSampleId] = useState(PREVIEW_SAMPLE_FINDINGS[0].id);
  const [inlineAiFix, setInlineAiFix] = useState<AiFixCodeResponse | null>(null);
  const [busy, setBusy] = useState(false);

  const activeTab =
    tabOverride ?? (bugs.length === 0 && vulnerabilities.length > 0 ? 'vulns' : 'bugs');

  const filteredBugs = bugs.filter((bug) => {
    if (severityFilter !== 'ALL' && bug.severity !== severityFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        bug.title.toLowerCase().includes(q) ||
        bug.bugKey.toLowerCase().includes(q) ||
        (bug.caseKey ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const filteredVulns = vulnerabilities.filter((vuln) => {
    if (severityFilter !== 'ALL' && vuln.severity !== severityFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        vuln.title.toLowerCase().includes(q) ||
        (vuln.scannerName ?? '').toLowerCase().includes(q) ||
        (vuln.ruleId ?? '').toLowerCase().includes(q) ||
        (vuln.filePath ?? '').toLowerCase().includes(q) ||
        (vuln.endpointUrl ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const activeBug =
    filteredBugs.find((b) => b.id === selectedBugId) ?? filteredBugs[0] ?? null;
  const activeVuln =
    filteredVulns.find((v) => v.id === selectedVulnId) ?? filteredVulns[0] ?? null;

  const visibleSamples = (showSamplePreview ? sampleItems : []).filter((item) => {
    if (severityFilter !== 'ALL' && item.severity !== severityFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        item.title.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const activeSample =
    visibleSamples.find((f) => f.id === selectedSampleId) ?? visibleSamples[0] ?? null;

  async function handleBugStatusUpdate(bug: BugReportSummary, nextStatus: BugStatus) {
    if (!projectKey) return;
    setBusy(true);
    try {
      await sentinelApi.updateBugStatus(token, projectKey, bug.id, nextStatus);
      await onRefresh();
      onStatus(`Updated defect ${bug.bugKey} status to ${nextStatus}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Update failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleVulnStatusUpdate(vuln: VulnerabilitySummary, nextStatus: VulnerabilityStatus) {
    if (!projectKey) return;
    setBusy(true);
    try {
      await sentinelApi.updateVulnerabilityStatus(token, projectKey, vuln.id, nextStatus, true);
      await onRefresh();
      onStatus(`Updated vulnerability ${vuln.ruleId ?? vuln.id} status to ${nextStatus}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Update failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateAiFix(vuln: VulnerabilitySummary) {
    if (!projectKey) return;
    setBusy(true);
    try {
      const fix = await sentinelApi.fixCodeWithAi(token, projectKey, {
        vulnerabilityId: vuln.id,
        code: vuln.codeSnippet ?? undefined,
        filePath: vuln.filePath ?? undefined,
        lineNumber: vuln.lineNumber ?? undefined,
      });
      setInlineAiFix(fix);
      onStatus(`Generated AI patch for #${vuln.id} at line ${fix.errorLineNumber}.`);
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'AI fix generation failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateBugAiFix(bug: BugReportSummary) {
    if (!projectKey) return;
    setBusy(true);
    try {
      const fix = await sentinelApi.fixCodeWithAi(token, projectKey, {
        bugId: bug.id,
        filePath: bug.caseKey ?? 'qa-check',
      });
      setInlineAiFix(fix);
      onStatus(`Generated AI patch for QA defect ${bug.bugKey} at line ${fix.errorLineNumber}.`);
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'AI fix generation failed');
    } finally {
      setBusy(false);
    }
  }

  function renderInlineAiFixCard(fix: AiFixCodeResponse) {
    return (
      <div className="space-y-2 rounded border border-violet-500/40 bg-violet-950/20 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-violet-200">
            {fix.issueSummary} (Line {fix.errorLineNumber})
          </span>
          <StatusBadge label="AI-GENERATED · VERIFY BEFORE APPLY" tone="violet" />
        </div>
        <p className="text-[#CBD5E1]">{fix.explanation}</p>
        <CodeViewer
          title={`ai-fix://${fix.filePath ?? fix.language}:${fix.errorLineNumber}`}
          code={fix.fixedCode}
        />
        <CodeViewer title="ai-fix.patch" code={fix.unifiedDiff} />
      </div>
    );
  }

  function exportBugsJson() {
    const payload =
      showSamplePreview && filteredBugs.length === 0 && filteredVulns.length === 0
        ? visibleSamples
        : activeTab === 'vulns'
          ? filteredVulns
          : filteredBugs;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinelx-${projectKey || 'workspace'}-${activeTab}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  function markSampleStatus(status: SampleFindingItem['status']) {
    if (!activeSample) return;
    setSampleItems((prev) => prev.map((f) => (f.id === activeSample.id ? { ...f, status } : f)));
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Defects &amp; Findings Workbench
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Review persisted QA defects (<code>bug_reports</code>), SAST/SCA/Secrets,
            and Black-Box DAST &amp; API findings (<code>vulnerabilities</code>).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded border border-[#1F2833] bg-[#0A0D10] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setTabOverride('bugs');
                setShowSamplePreview(false);
                setInlineAiFix(null);
              }}
              className={`rounded px-2.5 py-1 font-medium ${
                activeTab === 'bugs' && !showSamplePreview
                  ? 'bg-[#1B232D] text-[#A3E635]'
                  : 'text-[#8B98A5] hover:text-[#E6EDF3]'
              }`}
            >
              QA Defects ({filteredBugs.length})
            </button>
            <button
              type="button"
              onClick={() => {
                setTabOverride('vulns');
                setShowSamplePreview(false);
                setInlineAiFix(null);
              }}
              className={`rounded px-2.5 py-1 font-medium ${
                activeTab === 'vulns' && !showSamplePreview
                  ? 'bg-[#1B232D] text-[#A3E635]'
                  : 'text-[#8B98A5] hover:text-[#E6EDF3]'
              }`}
            >
              Security Vulnerabilities ({filteredVulns.length})
            </button>
          </div>
          <button
            type="button"
            onClick={() => setShowSamplePreview((prev) => !prev)}
            className={`rounded border px-3 py-1.5 text-xs font-medium ${
              showSamplePreview
                ? 'border-[#A3E635] bg-[#A3E635]/10 text-[#A3E635]'
                : 'border-[#2B3746] bg-[#151B22] text-[#CBD5E1]'
            }`}
          >
            {showSamplePreview ? 'Hide Sample Findings UI' : 'Preview Sample Findings UI'}
          </button>
          {(filteredBugs.length > 0 || filteredVulns.length > 0 || visibleSamples.length > 0) && (
            <button
              type="button"
              onClick={exportBugsJson}
              className="inline-flex items-center gap-1 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1]"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          )}
        </div>
      </div>

      {!showSamplePreview && activeTab === 'bugs' && (
        <div className="space-y-4">
          {bugs.length === 0 ? (
            <EmptyState
              title="0 persisted QA defects in project"
              description="Execute a QA assessment in Assessment Center or Live Monitor, or switch to Security Vulnerabilities above."
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-12">
              <Panel
                title={`Persisted QA Defects (${filteredBugs.length})`}
                subtitle={`PostgreSQL bug_reports for ${projectKey || 'project'}`}
                className="lg:col-span-5"
                actions={
                  <select
                    aria-label="Filter defects by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[10px] text-[#E6EDF3]"
                  >
                    <option value="ALL">ALL SEVERITIES</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                }
              >
                {filteredBugs.length === 0 ? (
                  <EmptyState
                    title={`0 QA defects matching filter (${severityFilter})`}
                    description="No persisted QA defects match the current severity or search filter."
                    action={
                      severityFilter !== 'ALL' ? (
                        <button
                          type="button"
                          onClick={() => setSeverityFilter('ALL')}
                          className="rounded border border-[#2B3746] px-2.5 py-1 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
                        >
                          Reset Severity Filter
                        </button>
                      ) : undefined
                    }
                  />
                ) : (
                  <div className="space-y-2">
                    {filteredBugs.map((bug) => (
                      <button
                        key={bug.id}
                        type="button"
                        onClick={() => {
                          setSelectedBugId(bug.id);
                          setInlineAiFix(null);
                        }}
                        className={`w-full rounded border p-3 text-left text-xs ${
                          activeBug?.id === bug.id
                            ? 'border-[#A3E635]/60 bg-[#1B232D]'
                            : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-[#A3E635]">{bug.bugKey}</span>
                          <div className="flex gap-1">
                            <StatusBadge
                              label={bug.severity}
                              tone={
                                bug.severity === 'CRITICAL' || bug.severity === 'HIGH' ? 'red' : 'amber'
                              }
                            />
                            <StatusBadge
                              label={bug.status}
                              tone={bug.status === 'VERIFIED' || bug.status === 'CLOSED' ? 'green' : 'cyan'}
                            />
                          </div>
                        </div>
                        <p className="mt-1.5 font-medium text-[#F8FAFC]">{bug.title}</p>
                        <p className="mt-1 font-mono text-[10px] text-[#6E7B88]">
                          Case {bug.caseKey ?? 'QA-CHECK'} · {bug.createdAt}
                        </p>
                      </button>
                    ))}
                  </div>
                )}
              </Panel>

              {activeBug && (
                <Panel
                  title={activeBug.title}
                  subtitle={`${activeBug.bugKey} · ${activeBug.severity} · Case ${activeBug.caseKey ?? 'QA'}`}
                  className="lg:col-span-7"
                  actions={
                    <div className="flex flex-wrap gap-1.5">
                      {canWrite && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleBugStatusUpdate(activeBug, 'IN_PROGRESS')}
                            className="rounded border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-300"
                          >
                            In Progress
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleBugStatusUpdate(activeBug, 'VERIFIED')}
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300"
                          >
                            <CheckCircle2 className="h-3 w-3" /> Verify Fix
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleGenerateBugAiFix(activeBug)}
                        className="inline-flex items-center gap-1 rounded border border-violet-500/40 bg-violet-500/15 px-2.5 py-1 text-[11px] font-medium text-violet-200 hover:border-violet-400"
                      >
                        <Bot className="h-3 w-3" /> AI Fix Error
                      </button>
                      {onOpenAiCopilot && (
                        <button
                          type="button"
                          onClick={() => onOpenAiCopilot('chat')}
                          className="rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-cyan-300 hover:border-cyan-400"
                        >
                          Ask AI Chat
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={onTriggerRetestWorkflow}
                        className="inline-flex items-center gap-1 rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10]"
                      >
                        <RefreshCw className="h-3 w-3" /> Retest
                      </button>
                    </div>
                  }
                >
                  <div className="space-y-3 text-xs">
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <div className="flex items-center gap-2 text-[10px] uppercase text-[#6E7B88]">
                        <Bug className="h-3.5 w-3.5 text-[#A3E635]" /> Diagnostic Failure Details
                      </div>
                      <p className="mt-2 whitespace-pre-wrap text-[#CBD5E1]">{activeBug.description}</p>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-3">
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">Current Status</span>
                        <p className="mt-1 text-[#F8FAFC]">{activeBug.status}</p>
                      </div>
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">Reported By</span>
                        <p className="mt-1 text-[#F8FAFC]">{activeBug.reportedByUsername ?? 'qa-engine'}</p>
                      </div>
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">Execution ID</span>
                        <p className="mt-1 text-[#F8FAFC]">{activeBug.testExecutionId ?? '—'}</p>
                      </div>
                    </div>
                    {inlineAiFix && renderInlineAiFixCard(inlineAiFix)}
                  </div>
                </Panel>
              )}
            </div>
          )}
        </div>
      )}

      {!showSamplePreview && activeTab === 'vulns' && (
        <div className="space-y-4">
          {vulnerabilities.length === 0 ? (
            <EmptyState
              title="0 persisted security vulnerabilities in project"
              description="Run a White-box SAST/SCA or Black-box DAST & API Security assessment to inspect persisted vulnerabilities."
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-12">
              <Panel
                title={`Persisted Security Findings (${filteredVulns.length})`}
                subtitle={`PostgreSQL vulnerabilities for ${projectKey || 'project'}`}
                className="lg:col-span-5"
                actions={
                  <select
                    aria-label="Filter vulnerabilities by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[10px] text-[#E6EDF3]"
                  >
                    <option value="ALL">ALL SEVERITIES</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                    <option value="INFO">INFO</option>
                  </select>
                }
              >
                {filteredVulns.length === 0 ? (
                  <EmptyState
                    title={`0 vulnerabilities matching filter (${severityFilter})`}
                    description="No persisted security findings match the current severity or search filter."
                    action={
                      severityFilter !== 'ALL' ? (
                        <button
                          type="button"
                          onClick={() => setSeverityFilter('ALL')}
                          className="rounded border border-[#2B3746] px-2.5 py-1 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
                        >
                          Reset Severity Filter
                        </button>
                      ) : undefined
                    }
                  />
                ) : (
                  <div className="space-y-2">
                    {filteredVulns.map((vuln) => (
                      <button
                        key={vuln.id}
                        type="button"
                        onClick={() => {
                          setSelectedVulnId(vuln.id);
                          setInlineAiFix(null);
                        }}
                        className={`w-full rounded border p-3 text-left text-xs ${
                          activeVuln?.id === vuln.id
                            ? 'border-[#A3E635]/60 bg-[#1B232D]'
                            : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-[#A3E635]">
                            {vuln.scannerName ?? 'SCANNER'} · CVSS {vuln.cvssScore}
                            {vuln.aspmRiskScore != null ? ` · ASPM ${vuln.aspmRiskScore}` : ''}
                          </span>
                          <div className="flex flex-wrap gap-1">
                            {vuln.inCisaKev && <StatusBadge label="CISA KEV" tone="red" />}
                            {vuln.aspmPriorityTier && (
                              <StatusBadge
                                label={vuln.aspmPriorityTier.replace('TIER_', 'T').replace('_', ' ')}
                                tone={
                                  vuln.aspmPriorityTier === 'TIER_1_EMERGENCY'
                                    ? 'red'
                                    : vuln.aspmPriorityTier === 'TIER_2_HIGH'
                                      ? 'amber'
                                      : 'cyan'
                                }
                              />
                            )}
                            <StatusBadge
                              label={vuln.severity}
                              tone={
                                vuln.severity === 'CRITICAL' || vuln.severity === 'HIGH' ? 'red' : 'amber'
                              }
                            />
                            <StatusBadge
                              label={vuln.status}
                              tone={
                                vuln.status === 'RESOLVED'
                                  ? 'green'
                                  : vuln.status === 'FALSE_POSITIVE' || vuln.status === 'ACCEPTED_RISK'
                                    ? 'neutral'
                                    : vuln.status === 'OPEN'
                                      ? 'amber'
                                      : 'cyan'
                              }
                            />
                          </div>
                        </div>
                        <p className="mt-1.5 font-medium text-[#F8FAFC]">{vuln.title}</p>
                        <p className="mt-1 font-mono text-[10px] text-[#6E7B88]">
                          {vuln.endpointUrl
                            ? `${vuln.httpMethod ?? 'GET'} ${vuln.endpointUrl}`
                            : vuln.filePath
                              ? `${vuln.filePath}:${vuln.lineNumber ?? 1}`
                              : vuln.fingerprint}
                        </p>
                      </button>
                    ))}
                  </div>
                )}
              </Panel>

              {activeVuln && (
                <Panel
                  title={activeVuln.title}
                  subtitle={`${activeVuln.scannerName ?? 'SECURITY'} · ${activeVuln.ruleId ?? activeVuln.fingerprint} · CVSS ${activeVuln.cvssScore}`}
                  className="lg:col-span-7"
                  actions={
                    <div className="flex flex-wrap gap-1.5">
                      {canWrite && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleVulnStatusUpdate(activeVuln, 'TRIAGED')}
                            className="rounded border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-300"
                          >
                            Triage
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleVulnStatusUpdate(activeVuln, 'IN_PROGRESS')}
                            className="rounded border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-300"
                          >
                            In Progress
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleVulnStatusUpdate(activeVuln, 'RESOLVED')}
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300"
                          >
                            <CheckCircle2 className="h-3 w-3" /> Resolve
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleVulnStatusUpdate(activeVuln, 'FALSE_POSITIVE')}
                            className="rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#9FB0C0]"
                          >
                            False Positive
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleVulnStatusUpdate(activeVuln, 'ACCEPTED_RISK')}
                            className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-[11px] text-amber-300"
                          >
                            Accept Risk
                          </button>
                          {activeVuln.status !== 'OPEN' && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleVulnStatusUpdate(activeVuln, 'OPEN')}
                              className="rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#CBD5E1]"
                            >
                              Reopen
                            </button>
                          )}
                        </>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleGenerateAiFix(activeVuln)}
                        className="inline-flex items-center gap-1 rounded border border-violet-500/40 bg-violet-500/15 px-2.5 py-1 text-[11px] font-medium text-violet-200 hover:border-violet-400"
                      >
                        <Bot className="h-3 w-3" /> AI Fix Error
                      </button>
                      {onOpenAiCopilot && (
                        <button
                          type="button"
                          onClick={() => onOpenAiCopilot('chat', activeVuln.id)}
                          className="rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-cyan-300 hover:border-cyan-400"
                        >
                          Ask AI Chat
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={onTriggerRetestWorkflow}
                        className="inline-flex items-center gap-1 rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10]"
                      >
                        <RefreshCw className="h-3 w-3" /> Retest
                      </button>
                    </div>
                  }
                >
                  <div className="space-y-3 text-xs">
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <div className="flex items-center gap-2 text-[10px] uppercase text-[#6E7B88]">
                        <ShieldAlert className="h-3.5 w-3.5 text-[#A3E635]" /> Security Advisory Details
                      </div>
                      <p className="mt-2 whitespace-pre-wrap text-[#CBD5E1]">{activeVuln.description}</p>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-3">
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">Location / Endpoint / PURL</span>
                        <p className="mt-1 break-all text-[#F8FAFC]">
                          {activeVuln.endpointUrl
                            ? `${activeVuln.httpMethod ?? 'GET'} ${activeVuln.endpointUrl}`
                            : (activeVuln.packagePurl ??
                              (activeVuln.filePath
                                ? `${activeVuln.filePath}:${activeVuln.lineNumber ?? 1}`
                                : '—'))}
                        </p>
                      </div>
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">CWE / OWASP</span>
                        <p className="mt-1 text-[#F8FAFC]">
                          {activeVuln.cweId ?? '—'} · {activeVuln.owaspCategory ?? '—'}
                        </p>
                      </div>
                      <div className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 font-mono text-[11px]">
                        <span className="text-[#6E7B88]">Fix &amp; ASPM Context</span>
                        <p className="mt-1 text-[#F8FAFC]">
                          {activeVuln.fixedVersion ?? (activeVuln.endpointUrl ? 'HTTP/API Hardening' : 'Code Fix')}
                        </p>
                        {(activeVuln.reachabilityStatus || activeVuln.epssScore != null) && (
                          <p className="mt-1 text-[10px] text-cyan-300">
                            {activeVuln.reachabilityStatus ?? 'SCOPED'}
                            {activeVuln.epssScore != null
                              ? ` · EPSS ${(activeVuln.epssScore * 100).toFixed(1)}%`
                              : ''}
                            {activeVuln.inCisaKev ? ' · KEV ACTIVE' : ''}
                          </p>
                        )}
                      </div>
                    </div>
                    {(activeVuln.codeSnippet || activeVuln.evidence) && (
                      <CodeViewer
                        title={
                          activeVuln.codeSnippet
                            ? `snippet://${activeVuln.filePath ?? 'source'}:${activeVuln.lineNumber ?? 1}`
                            : `evidence://${activeVuln.httpMethod ?? 'GET'}`
                        }
                        code={activeVuln.codeSnippet ?? (activeVuln.evidence as string)}
                      />
                    )}
                    {activeVuln.remediation && (
                      <div className="rounded border border-emerald-500/30 bg-emerald-950/20 p-3">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-300">
                          <FileCode2 className="h-3.5 w-3.5" /> Recommended Fix
                        </div>
                        <p className="mt-1 text-[#CBD5E1]">{activeVuln.remediation}</p>
                      </div>
                    )}
                    {inlineAiFix && renderInlineAiFixCard(inlineAiFix)}
                  </div>
                </Panel>
              )}
            </div>
          )}
        </div>
      )}

      {showSamplePreview && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title={`Reference Sample Findings (${visibleSamples.length})`}
            subtitle="Demo Reference Fixtures · Not live scanner telemetry"
            className="lg:col-span-5"
          >
            <div className="space-y-2">
              {visibleSamples.map((finding) => (
                <button
                  key={finding.id}
                  type="button"
                  onClick={() => setSelectedSampleId(finding.id)}
                  className={`w-full rounded border p-3 text-left text-xs ${
                    activeSample?.id === finding.id
                      ? 'border-[#A3E635]/60 bg-[#1B232D]'
                      : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-[#A3E635]">{finding.id}</span>
                    <div className="flex gap-1">
                      <StatusBadge
                        label={finding.severity}
                        tone={finding.severity === 'CRITICAL' ? 'red' : 'amber'}
                      />
                      <StatusBadge label={finding.status} tone="neutral" />
                    </div>
                  </div>
                  <p className="mt-1.5 font-medium text-[#F8FAFC]">{finding.title}</p>
                </button>
              ))}
            </div>
          </Panel>

          {activeSample && (
            <Panel
              title={activeSample.title}
              subtitle={`${activeSample.id} · CVSS ${activeSample.cvssScore} · ${activeSample.category}`}
              className="lg:col-span-7"
              actions={
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => markSampleStatus('FIXED')}
                    className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300"
                  >
                    <CheckCircle2 className="h-3 w-3" /> Mark Fixed
                  </button>
                  <button
                    type="button"
                    onClick={onTriggerRetestWorkflow}
                    className="inline-flex items-center gap-1 rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10]"
                  >
                    <RefreshCw className="h-3 w-3" /> Retest Fix
                  </button>
                </div>
              }
            >
              <div className="space-y-4 text-xs">
                <div className="grid gap-3 md:grid-cols-2">
                  <CodeViewer title="Sanitized Request" code={activeSample.sanitizedRequest} />
                  <CodeViewer title="Sanitized Response" code={activeSample.targetResponse} />
                </div>
                <div className="rounded border border-violet-500/30 bg-violet-950/20 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-semibold text-violet-200">
                      <Bot className="h-3.5 w-3.5 text-violet-400" />
                      AI Remediation Assistant
                    </span>
                    <StatusBadge label="AI-GENERATED · VERIFY BEFORE APPLY" tone="violet" />
                  </div>
                  <p className="mt-1.5 text-[#CBD5E1]">{activeSample.remediationFix}</p>
                  <CodeViewer
                    title="Defensive Patch Pattern"
                    code={activeSample.remediationSnippet}
                    className="mt-2"
                  />
                </div>
              </div>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
