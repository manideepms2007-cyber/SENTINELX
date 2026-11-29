import { useState } from 'react';
import { Bot, Bug, CheckCircle2, Download, RefreshCw } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type BugReportSummary,
  type BugStatus,
} from '../../api/client';
import { PREVIEW_SAMPLE_FINDINGS, type SampleFindingItem } from '../../data/platformCatalog';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface FindingsViewProps {
  token: string;
  projectKey: string;
  bugs: BugReportSummary[];
  canWrite: boolean;
  globalSearch: string;
  onRefresh: () => Promise<void>;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
  onTriggerRetestWorkflow: () => void;
}

export function FindingsView({
  token,
  projectKey,
  bugs,
  canWrite,
  globalSearch,
  onRefresh,
  onStatus,
  onError,
  onTriggerRetestWorkflow,
}: FindingsViewProps) {
  const [showSamplePreview, setShowSamplePreview] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [selectedBugId, setSelectedBugId] = useState<number | null>(null);
  const [sampleItems, setSampleItems] = useState<SampleFindingItem[]>(PREVIEW_SAMPLE_FINDINGS);
  const [selectedSampleId, setSelectedSampleId] = useState(PREVIEW_SAMPLE_FINDINGS[0].id);
  const [busy, setBusy] = useState(false);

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

  const activeBug =
    filteredBugs.find((b) => b.id === selectedBugId) ?? filteredBugs[0] ?? null;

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
      onStatus(`Updated defect ${bug.bugKey} status to ${nextStatus}`);
      await onRefresh();
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Update failed');
    } finally {
      setBusy(false);
    }
  }

  function exportBugsJson() {
    const payload = showSamplePreview && filteredBugs.length === 0 ? visibleSamples : filteredBugs;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinelx-${projectKey || 'workspace'}-defects.json`;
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
            Review persisted Phase 4 QA defects from PostgreSQL <code>bug_reports</code>, triage
            fixes, and trigger re-verification runs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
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
          {(filteredBugs.length > 0 || visibleSamples.length > 0) && (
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

      {filteredBugs.length === 0 && !showSamplePreview ? (
        <EmptyState
          title="0 persisted QA defects in project"
          description="Execute a Phase 4 QA assessment in Assessment Center or Live Monitor to detect functional, accessibility, compatibility, or latency defects."
        />
      ) : (
        !showSamplePreview && (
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
              <div className="space-y-2">
                {filteredBugs.map((bug) => (
                  <button
                    key={bug.id}
                    type="button"
                    onClick={() => setSelectedBugId(bug.id)}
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
                </div>
              </Panel>
            )}
          </div>
        )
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
